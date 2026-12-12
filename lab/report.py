"""A readable page from the runner's JSON."""
from html import escape as e


def _row(cells):
    return "<tr>" + "".join(f"<td>{e(str(c))}</td>" for c in cells) + "</tr>"


def render(reports):
    out = ["<!doctype html><html><head><meta charset=utf-8><title>REFLEX local lab report</title>",
           "<style>body{font:14px sans-serif;margin:2em;max-width:1100px}table{border-collapse:collapse;margin:1em 0}td,th{border:1px solid #bbb;padding:3px 8px;text-align:left;vertical-align:top}"
           ".detected{background:#d8f0d8}.missed{background:#f6d0d0}.nbs{background:#eee}</style></head><body><h1>REFLEX local lab report</h1>",
           "<p>Everything here ran on this machine: a stand-in WAF and target on loopback, simulated AWS log delays, and REFLEX's real stage and fast-lane code on moto. "
           "A phase marked <b>not built yet</b> has no detector in the installed version; it is never a pass. See lab/README for what the lab cannot prove.</p>"]
    for mode, r in reports.items():
        out.append(f"<h2>{e(mode)} (REFLEX {e(r['reflex_version'])}, simulated start {e(r['simulated']['start'])})</h2>")
        out.append("<table><tr><th>phase</th><th>status</th><th>detected by</th><th>when (simulated)</th><th>after first request (s)</th><th>blocked</th><th>first block</th><th>blocked by</th><th>not built yet</th></tr>")
        for ph, v in r["phases"].items():
            st = v.get("status", "-")
            cls = {"detected": "detected", "missed": "missed", "not built yet": "nbs"}.get(st, "")
            d = (v.get("detected_by") or [{}])[0]
            pend = "; ".join(f"{p['detector']} (needs {p['since']})" for p in v.get("pending", []))
            out.append(f"<tr class='{cls}'>" + "".join(f"<td>{e(str(c))}</td>" for c in (
                ph, st, d.get("detector", ""), d.get("time", ""), d.get("after_s", ""), f"{v['blocked_requests']}/{v['requests']}" if v["blocked"] is not None else "n/a (outbound)",
                v["first_block"] or "", ",".join(v["blocked_by"]), pend)) + "</tr>")
        out.append("</table><h3>Harmless actors</h3><table><tr><th>actor</th><th>address</th><th>requests</th><th>flagged by REFLEX</th><th>blocked requests</th><th>false positive</th></tr>")
        for a, v in r["false_positives"].items():
            out.append(_row([a, v["address"], v["requests"], "; ".join(f["detector"] + " (" + f["state"] + ")" for f in v["flagged_by_reflex"]), v["blocked_requests"], "YES" if v["false_positive"] else "no"]))
        out.append("</table><h3>REFLEX's own processing time (wall clock)</h3><table><tr><th>stage</th><th>calls</th><th>median s</th><th>p95 s</th><th>max s</th></tr>")
        for k, v in r["reflex_wall_clock"].items():
            out.append(_row([k, v["calls"], v["median_s"], v["p95_s"], v["max_s"]]))
        out.append("</table>")
        out.append(f"<p>Fast lane, request to write (simulated delay plus REFLEX's wall time): {e(str(r['fast_lane_request_to_write_s']))} s. Requests {r['requests']}.</p>")
        if r.get("rollback_and_kill_switch"):
            out.append("<h3>Rollback and kill switch</h3><table>" + "".join(_row([k, json_s(v)]) for k, v in r["rollback_and_kill_switch"].items()) + "</table>")
        out.append(f"<h3>Final state</h3><pre>{e(json_s(r['final_state']))}</pre>")
    out.append("</body></html>")
    return "".join(out)


def json_s(v):
    import json
    return json.dumps(v)
