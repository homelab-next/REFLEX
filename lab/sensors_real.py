"""Run REAL Suricata and REAL Zeek (Docker, offline, no network) over pcaps and check what REFLEX's sensor parser makes of the real output.

  python -m lab.sensors_real --out DIR --report FILE --caps CAPDIR [--rules RULESDIR] [--suricata-config CFGDIR] [--zeek-scripts DIR]

Images come from --suricata-image / --zeek-image or env LAB_SURICATA_IMAGE / LAB_ZEEK_IMAGE (default: the official
`jasonish/suricata` and `zeek/zeek`, pulled, then pinned by digest). `check_outputs(out_dir)` needs no Docker."""
import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

from reflex import sensor
from reflex.contracts import load_policy

SAMPLES = 3
CUT = 300
DOCKER = ["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}", "--memory", "2g", "--cpus", "2",
          "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]


# ---- checking -------------------------------------------------------------------------------------------------
def _why(kind, line, is_json=None):
    """A short, evidence-based reason a line parsed to None."""
    if kind != "suricata" and not (line.lstrip().startswith("{") if is_json is None else is_json):
        return "tsv line: no #fields header seen before it, or wrong number of tab-separated values"
    try:
        d = json.loads(line)
    except ValueError as e:
        return f"not JSON: {e}"
    if not isinstance(d, dict):
        return "JSON but not an object"
    try:
        sensor.parse_suricata(d) if kind == "suricata" else sensor.parse_zeek(kind.split(":", 1)[1], d)
    except Exception as e:      # noqa: BLE001 - report whatever the parser raised
        return f"parser raised {type(e).__name__}: {e}"
    return "line longer than the parser limit or parser returned None"


def _policy():
    return load_policy(json.dumps({"sensors": {"enabled": True}}))


def _mismatches(kind, line, rec):
    """Field-level mismatches between what the tool wrote (raw line) and what the parser read (rec)."""
    out = []
    if kind == "suricata":
        try:
            d = json.loads(line)
        except ValueError:
            return out
        et = d.get("event_type")
        if rec.get("ts") is None:
            out.append(("timestamp_not_parsed", f"timestamp={d.get('timestamp')!r} parsed to None"))
        if et == "flow" and str(d.get("proto", "")).upper() == "TCP":
            tcp = d.get("tcp") if isinstance(d.get("tcp"), dict) else {}
            if "syn" not in tcp:
                out.append(("eve_flow_tcp_no_syn", f"flow proto=TCP tcp keys={sorted(tcp)} state={d.get('flow', {}).get('state')!r}: parser reads tcp.syn, absent, so opener=False"))
        if et == "alert" and not (rec.get("signature") or ""):
            out.append(("alert_signature_empty", f"alert keys={sorted(d.get('alert', {}))}"))
        if et == "alert" and not rec.get("sid"):
            out.append(("alert_sid_zero", f"alert.signature_id={d.get('alert', {}).get('signature_id')!r}"))
        if et in ("flow", "alert", "dns", "http", "tls") and rec.get("src") is None:
            out.append(("src_ip_not_parsed", f"src_ip={d.get('src_ip')!r}"))
        if et == "dns" and rec.get("type") == "dns" and not rec.get("query"):
            out.append(("dns_query_empty", f"dns keys={sorted(d.get('dns', {}))}, parser reads dns.rrname (event type 'dns' keys: type={d.get('dns', {}).get('type')!r})"))
        if et == "dns" and rec.get("type") == "other":
            out.append(("dns_event_ignored", f"dns.type={d.get('dns', {}).get('type')!r} not in (None, query, answer)"))
        if et == "http" and rec.get("type") == "http" and not rec.get("host"):
            out.append(("http_host_empty", f"http keys={sorted(d.get('http', {}))}, parser reads http.hostname"))
        if et == "tls" and rec.get("type") == "ssl" and not rec.get("server_name"):
            out.append(("tls_sni_empty", f"tls keys={sorted(d.get('tls', {}))}, parser reads tls.sni"))
        if et == "tls" and rec.get("type") == "ssl" and not rec.get("ja3") and isinstance(d.get("tls", {}).get("ja3"), dict) and d["tls"]["ja3"].get("hash"):
            out.append(("tls_ja3_rejected", f"ja3.hash={d['tls']['ja3'].get('hash')!r}"))
    else:
        zk = kind.split(":", 1)[1]
        raw = rec.get("_raw") or {}
        if rec.get("ts") is None:
            out.append(("timestamp_not_parsed", f"ts={raw.get('ts')!r} parsed to None"))
        if zk == "conn":
            hist = raw.get("history")
            if hist and rec["type"] == "conn" and not rec["opener"] and str(raw.get("proto")) == "tcp" and str(hist).startswith("S"):
                out.append(("conn_history_S_no_opener", f"history={hist!r} proto={raw.get('proto')!r}"))
            if hist and not rec["opener"] and str(raw.get("proto")) == "tcp" and not str(hist).startswith("S") and raw.get("conn_state") in sensor.OPENER_STATES:
                out.append(("conn_history_no_opener", f"history={hist!r} conn_state={raw.get('conn_state')!r}: no leading upper-case S, parser says not an opener"))
        if zk == "ssl" and raw.get("ja3") is not None and not rec.get("ja3"):
            out.append(("ssl_ja3_rejected", f"ja3={raw.get('ja3')!r}"))
        if zk == "ssl" and "ja3" not in raw and "ja4" not in raw:
            out.append(("ssl_no_ja3_field", f"ssl keys={sorted(raw)[:25]}: the parser reads ja3/ja4, absent from the default log (needs a package)"))
        if zk == "dns" and rec["type"] == "dns" and raw.get("query") is not None and not rec.get("query"):
            out.append(("dns_query_empty", f"query={raw.get('query')!r}"))
        if zk == "dns" and "qtype_name" not in raw:
            out.append(("dns_no_qtype_name", f"dns keys={sorted(raw)[:25]}"))
        if zk == "http" and rec["type"] == "http" and not rec.get("host") and raw.get("host"):
            out.append(("http_host_empty", f"host={raw.get('host')!r}"))
        if zk == "notice" and rec["type"] == "notice" and rec.get("note") == "unrecognised":
            out.append(("notice_note_unrecognised", f"note={raw.get('note')!r}"))
    return out


def _raw_zeek(kind, lines):
    """Pair each parsed Zeek record with its raw field dict (same walk as sensor._zeek_lines)."""
    first = next((ln for ln in lines if ln.strip()), "")
    gen = sensor._json_lines(iter(lines)) if first.lstrip().startswith("{") else sensor._zeek_tsv(iter(lines))
    return list(gen)


def check_outputs(out_dir):
    """Walk out_dir for eve*.json and Zeek *.log files, parse like stages.summarise_sensors, return a report dict."""
    out_dir = Path(out_dir)
    kinds = {}
    mism = {}
    recs_all = []
    files = []
    for p in sorted(out_dir.rglob("*")):
        if not p.is_file():
            continue
        kind = sensor.classify(p.name)
        if kind is None:
            continue
        lines = p.read_text(errors="replace").splitlines()
        files.append(str(p.relative_to(out_dir)))
        k = kinds.setdefault(kind, {"files": 0, "lines": 0, "parsed": 0, "invalid": 0, "other": 0, "by_type": {}, "invalid_samples": [], "other_event_types": {}})
        k["files"] += 1
        recs = list(sensor.records(kind, lines))
        is_json = next((ln for ln in lines if ln.strip()), "").lstrip().startswith("{")
        raws = _raw_zeek(kind, lines) if kind != "suricata" else None
        data_lines = [ln for ln in lines if ln and not (kind != "suricata" and ln.startswith("#"))]
        k["lines"] += len(data_lines)
        if len(recs) != len(data_lines):
            k.setdefault("note", f"records {len(recs)} != data lines {len(data_lines)} in {p.name}")
        types = Counter(k["by_type"])
        for i, r in enumerate(recs):
            src = data_lines[i] if i < len(data_lines) else ""
            if r is None:
                k["invalid"] += 1
                if len(k["invalid_samples"]) < SAMPLES:
                    k["invalid_samples"].append({"file": p.name, "line": src[:CUT], "why": _why(kind, src, is_json)})
                continue
            k["parsed"] += 1
            types[r["type"]] += 1
            if r["type"] == "other":
                k["other"] += 1
                try:
                    et = json.loads(src).get("event_type", "?")
                except ValueError:
                    et = "?"
                k["other_event_types"][et] = k["other_event_types"].get(et, 0) + 1
                continue
            recs_all.append(r)
            if raws is not None and i < len(raws) and raws[i] is not None:
                r = dict(r, _raw=raws[i])
            for code, ev in _mismatches(kind, src, r):
                m = mism.setdefault(f"{kind}:{code}", {"count": 0, "examples": []})
                m["count"] += 1
                if len(m["examples"]) < SAMPLES:
                    m["examples"].append(ev[:CUT])
        k["by_type"] = dict(types)
    pol = _policy()
    summ = sensor.summarise_sensor(iter(recs_all), pol)
    finds = sensor.findings(summ, pol, "2026-01-01T00:00:00Z")
    # Zeek TSV vs JSON: the opener count per form would be compared by the caller from the two run folders.
    return {"files": files, "kinds": kinds, "mismatches": mism,
            "summary": {"totals": summ["totals"], "outbound": len(summ["outbound"]), "alerts": len(summ["alerts"]), "notices": len(summ["notices"]),
                        "dns": len(summ["dns"]), "http": len(summ["http"]), "ssl": len(summ["ssl"]), "overflow": summ["overflow"]},
            "findings": [{"type": f["type"], "severity": f["severity"], "title": f["title"]} for f in finds[:20]], "findings_total": len(finds)}


# ---- running ----------------------------------------------------------------------------------------------------
def _sh(cmd, timeout=600):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr)


def pin(image):
    """Pull an official image and return repo@sha256:digest."""
    if "@sha256:" in image:
        return image
    _sh(["docker", "pull", image])
    rc, o = _sh(["docker", "image", "inspect", "--format", "{{index .RepoDigests 0}}", image])
    return o.strip() if rc == 0 else None


def run_suricata(img, pcap, outdir, rules, cfgdir):
    outdir.mkdir(parents=True, exist_ok=True)
    outdir.chmod(0o777)
    cmd = DOCKER + ["-v", f"{pcap.parent}:/caps:ro", "-v", f"{outdir}:/out", "--entrypoint", "suricata"]
    if cfgdir:
        cmd += ["-v", f"{cfgdir}:/cfg:ro"]
    if rules:
        cmd += ["-v", f"{rules.parent}:/rules:ro"]
    cmd += [img, "-r", f"/caps/{pcap.name}", "-l", "/out", "-k", "none"]
    if cfgdir:
        cmd += ["-c", "/cfg/suricata.yaml"]
    if rules:
        cmd += ["-S", f"/rules/{rules.name}"]
    rc, o = _sh(cmd)
    return {"rc": rc, "tail": o[-600:]}


def run_zeek(img, pcap, outdir, json_logs, scripts=None):
    outdir.mkdir(parents=True, exist_ok=True)
    outdir.chmod(0o777)
    cmd = DOCKER + ["-v", f"{pcap.parent}:/caps:ro", "-v", f"{outdir}:/out", "-w", "/out", "--entrypoint", "zeek"]
    if scripts:
        cmd += ["-v", f"{scripts}:/zs:ro"]
    cmd += [img, "-C", "-r", f"/caps/{pcap.name}"]
    if json_logs:
        cmd.append("LogAscii::use_json=T")
    if scripts:
        cmd.append("/zs")
    rc, o = _sh(cmd)
    return {"rc": rc, "tail": o[-600:]}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument("--caps", required=True, help="folder searched for *.pcap (read only)")
    ap.add_argument("--rules", help="one Suricata .rules file (mounted read only)")
    ap.add_argument("--suricata-config", help="folder holding suricata.yaml (read only)")
    ap.add_argument("--zeek-scripts", help="folder of .zeek scripts to load (read only)")
    ap.add_argument("--suricata-image", default=os.environ.get("LAB_SURICATA_IMAGE", "jasonish/suricata"))
    ap.add_argument("--zeek-image", default=os.environ.get("LAB_ZEEK_IMAGE", "zeek/zeek"))
    a = ap.parse_args(argv)
    out = Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    caps = sorted(Path(a.caps).resolve().rglob("*.pcap"))
    rep = {"images": {}, "runs": {}, "check": {}}
    for name, img in (("suricata", a.suricata_image), ("zeek", a.zeek_image)):
        rep["images"][name] = pin(img)
    s_img, z_img = rep["images"]["suricata"], rep["images"]["zeek"]
    if s_img:
        rep["images"]["suricata_version"] = _sh(DOCKER + ["--entrypoint", "suricata", s_img, "--build-info"])[1].splitlines()[0:1]
    if z_img:
        rep["images"]["zeek_version"] = _sh(DOCKER + ["--entrypoint", "zeek", z_img, "--version"])[1].strip()
    for pcap in caps:
        tag = re.sub(r"[^A-Za-z0-9_.-]", "_", pcap.stem)
        if s_img:
            rep["runs"][f"suricata/{tag}"] = run_suricata(s_img, pcap, out / "suricata" / tag, Path(a.rules).resolve() if a.rules else None,
                                                          Path(a.suricata_config).resolve() if a.suricata_config else None)
        if z_img:
            for form, js in (("json", True), ("tsv", False)):
                rep["runs"][f"zeek-{form}/{tag}"] = run_zeek(z_img, pcap, out / f"zeek-{form}" / tag, js, Path(a.zeek_scripts).resolve() if a.zeek_scripts else None)
    rep["check"] = check_outputs(out)
    Path(a.report).write_text(json.dumps(rep, indent=1))
    print(json.dumps(rep["check"]["mismatches"], indent=1)[:3000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
