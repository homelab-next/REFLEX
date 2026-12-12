"""The runner: the scripted attacker and the harmless actors act on the target; the logs the target writes are delivered in simulated AWS time
into moto S3 and run through the REAL REFLEX stages and the fast-lane function (observe first, then enforce). Reports what REFLEX did.

Simulated time drives everything (the clock in simclock.py). REFLEX's own processing time is measured on the wall clock and reported
separately: it is added to the simulated time only for the fast lane's request-to-write figure (that is what the function itself records)."""
import dataclasses
import gzip
import base64
import heapq
import json
import os
import statistics
import time
from pathlib import Path

from . import actors, addrs
from .env import lab_account, put_policy, sync_never_block, fake_credentials
from .logs import Deliverer, Delays
from .simclock import SimClock, iso, parse, START
from .target import Target
from .waf import StandInWaf

HERE = Path(__file__).resolve().parent
ATTACK_AT = 1500.0               # seconds after the start: 10:25
SLOW_TICK = 900                  # the 15-minute timer
CHAIN = (("summarise", 0), ("first_seen", 60), ("propose", 120), ("validate", 180), ("score_stage", 240), ("apply_stage", 300), ("normalise", 360))
HONEYTOKEN = {"path": actors.HONEYTOKEN_PATH}


def _hits(want, s):
    """Does a detection's entity (an address, a /24, a path) name the address `want`? ('10.0.2.' means any address with that prefix.)"""
    import ipaddress
    if want.endswith("."):
        return want in s
    try:
        return ipaddress.ip_address(want) in ipaddress.ip_network(s, strict=False)
    except ValueError:
        return want == s


def version_tuple(v):
    return tuple(int(x) for x in v.split(".")[:3])


def lab_policy(mode):
    return {"version": 1, "mode": mode, "model": "off", "never_block": ["192.0.2.0/24"],
            "decoy_paths": {"suggested": [actors.DECOY_PATH, "/backup.zip"], "confirmed": [actors.DECOY_PATH]},
            "fast_lane": {"mode": mode, "honeytokens": [HONEYTOKEN]},
            # test-only: the 7-day learning period is skipped (the lab's baseline is the instance's own routine traffic) and the access-log join is on
            "first_seen": {"learning_days": 0}, "access": {"enabled": True}}


class FastClock:
    """The fast lane's own clock: simulated time at the start of the invocation, plus the wall-clock time REFLEX has spent since."""

    def __init__(self, base):
        self.base, self.w0, self.last = base, time.perf_counter(), base

    def __call__(self):
        from datetime import datetime, timezone
        self.last = self.base + (time.perf_counter() - self.w0)
        return datetime.fromtimestamp(self.last, tz=timezone.utc)


def awslogs_event(records):
    body = {"messageType": "DATA_MESSAGE", "owner": addrs.ACCOUNT, "logGroup": "aws-waf-logs-example-fw-fast", "logStream": "s", "subscriptionFilters": ["f"],
            "logEvents": [{"id": str(i), "timestamp": r["timestamp"], "message": json.dumps(r)} for i, r in enumerate(records)]}
    return {"awslogs": {"data": base64.b64encode(gzip.compress(json.dumps(body).encode())).decode()}}


def cfg_env(cfg):
    """Environment variables that make reflex.config.from_env give this cfg, so the real handlers can be called as Lambda would."""
    m = {"PREFIX": cfg.names.prefix, "LOG_BUCKET": cfg.log_bucket, "WORK_BUCKET": cfg.work_bucket, "SNAPSHOT_BUCKET": cfg.snapshot_bucket,
         "ARCHIVE_BUCKET": cfg.archive_bucket, "LEDGER_TABLE": cfg.ledger_table, "FIRST_SEEN_TABLE": cfg.first_seen_table, "POLICY_PARAM": cfg.policy_param,
         "SHADOW_GROUP_ARN": cfg.shadow_group_arn, "WATCH_SET_ARN": cfg.watch_set_arn, "NEVER_BLOCK_ARN": cfg.never_block_arn,
         "ENFORCE_GROUP_ARN": cfg.enforce_group_arn, "BLOCK_SET_ARN": cfg.block_set_arn, "HALT_PARAM": cfg.halt_param, "TOPIC_ARN": cfg.topic_arn}
    os.environ.update(m)


class Lab:
    def __init__(self, mode, delays=None, end_s=7200, harmless=True, attacker=True):
        self.mode, self.d, self.end = mode, delays or Delays(), end_s
        self.harmless, self.attacker = harmless, attacker
        self.wall = {}                 # stage -> [seconds]
        self.heap, self.seq = [], 0
        self.fast_runs = []
        self.log = []                  # notes the report carries

    # ---- the event heap --------------------------------------------------------------------------------
    def sched(self, t, fn):
        self.seq += 1
        heapq.heappush(self.heap, (t, self.seq, fn))

    def run_due(self, upto):
        while self.heap and self.heap[0][0] <= upto:
            t, _, fn = heapq.heappop(self.heap)
            fn(t)

    def timed(self, name, fn, *a, **k):
        w = time.perf_counter()
        try:
            return fn(*a, **k)
        finally:
            self.wall.setdefault(name, []).append(time.perf_counter() - w)

    # ---- one scenario -----------------------------------------------------------------------------------
    def run(self):
        from reflex import fastlane, stages
        import boto3
        self.mtimes = {}
        clock = SimClock()
        self.clock = clock
        with lab_account(self.mtimes) as (aws, cfg):
            sns = boto3.client("sns")
            cfg = dataclasses.replace(cfg, topic_arn=sns.create_topic(Name="example-fw-events")["TopicArn"])
            self.aws, self.cfg = aws, cfg
            policy = lab_policy(self.mode)
            put_policy(cfg, policy)
            sync_never_block(aws, cfg, policy)
            waf = StandInWaf(aws, [(cfg.names.shadow_group, cfg.shadow_group_arn), (cfg.names.enforce_group, cfg.enforce_group_arn)])
            self.waf = waf
            t0 = START.timestamp()
            self.t0 = t0
            target = Target(waf, clock)
            listener = actors.Listener()
            self.target, self.listener = target, listener
            try:
                driver = actors.Driver(target, listener, clock, t0, before_step=self.before_step, after_step=self.after_step)
                self.driver = driver
                self.deliv = Deliverer(cfg, target, driver.journal, self.mtimes, self.d, t0)
                t = SLOW_TICK
                while t <= self.end:
                    for name, off in CHAIN:
                        self.sched(t0 + t + off, lambda tt, n=name: self.slow_stage(n, tt))
                    t += SLOW_TICK
                steps = []
                if self.attacker:
                    steps += actors.attacker_script(ATTACK_AT)
                if self.harmless:
                    for s in actors.harmless_scripts().values():
                        steps += s
                driver.run(steps)
                self.run_due(t0 + self.end + 400)
                self.steps = steps
                self.collect()
                self.prove = self.prove_rollback_and_kill(driver, clock, steps) if self.mode == "enforce" else None
                self.final_state()
            finally:
                listener.close()
                target.close()
        return self.report()

    # ---- hooks -------------------------------------------------------------------------------------------
    def before_step(self, t):
        self.run_due(t)

    def after_step(self, res):
        rec = self.target.waf_log[-1][1] if self.target.waf_log else None
        if rec and any(":reflex:decoy" in l["name"] or ":reflex:honeytoken" in l["name"] for l in rec.get("labels", [])):
            self.sched(res["t"] + self.d.cwl_s, lambda tt, r=rec: self.fast(tt, r))

    def slow_stage(self, name, t):
        from reflex import stages
        self.deliv.deliver(t)
        fn = getattr(stages, name)
        now = iso(t)
        out = self.timed("slow:" + name, fn, self.aws, self.cfg, now)
        if name in ("apply_stage",):
            self.sched(t + self.d.slow_propagation_s, lambda tt: self.waf.refresh())
        self.stage_out = getattr(self, "stage_out", [])
        self.stage_out.append({"t": now, "stage": name, "out": {k: v for k, v in (out or {}).items() if isinstance(v, (int, str))}})

    def fast(self, t, rec):
        from reflex import fastlane
        base = t + self.d.cold_start_s
        clk = FastClock(base)
        w = time.perf_counter()
        out = fastlane.fast_handle(self.aws, self.cfg, awslogs_event([rec]), clk)
        self.wall.setdefault("fast_lane", []).append(time.perf_counter() - w)
        self.fast_runs.append({"t": iso(t), "out": {k: v for k, v in out.items() if isinstance(v, (int, str)) and v}})
        if out.get("blocked"):
            self.sched(clk.last + self.d.propagation_s, lambda tt: self.waf.refresh())
            self.block_written_at = clk.last

    # ---- what REFLEX found -------------------------------------------------------------------------------
    def collect(self):
        from reflex.contracts import STATES
        det = []
        for state in STATES:
            for r in self.aws.query_state(self.cfg.ledger_table, state, limit=500):
                f = r.get("fast")
                p = r.get("proposal") or {}
                if isinstance(f, dict) and f.get("trigger"):
                    ent = f.get("would_block") or (p.get("fields") or {}).get("address") or ""
                    det.append({"detector": "fast_lane:" + f["trigger"], "entities": [ent.split("/")[0]], "state": state,
                                "time": parse(f["request_time"][:19] + "Z") + float(f.get("seconds_request_to_write") or 0), "time_precise": f["request_time"],
                                "seconds_request_to_write": f.get("seconds_request_to_write"), "detail": (r.get("detail") or "")[:200]})
                elif p:
                    fl = p.get("fields") or {}
                    ents = [str(v).split("/")[0] for k, v in fl.items() if k in ("address", "path", "path_prefix")]
                    det.append({"detector": "slow_lane:proposal:" + str(r.get("kind")), "entities": ents, "state": state,
                                "time": parse(r["updated"]) if r.get("updated") else 0.0, "detail": (r.get("detail") or "")[:200],
                                "source": (p.get("source") or {}).get("name") if isinstance(p.get("source"), dict) else str(p.get("source"))})
        for k, _ in self.aws.list_keys(self.cfg.work_bucket, "findings/", None, 500):
            f = self.aws.get_json(self.cfg.work_bucket, k)
            data = f.get("data") or {}
            ents = [str(v) for v in data.values() if isinstance(v, str)]
            det.append({"detector": "finding:" + str(f.get("type")), "entities": ents, "state": "finding", "time": parse(f["time"]), "detail": f.get("title", "")[:200]})
        self.detections = det

    def final_state(self):
        c, a = self.cfg, self.aws
        self.final = {"block_set": a.get_ip_set(c.block_set_arn)[0]["Addresses"], "watch_set": a.get_ip_set(c.watch_set_arn)[0]["Addresses"],
                      "shadow_rules": [r["Name"] for r in a.get_rule_group(c.shadow_group_arn)[0].get("Rules", [])],
                      "enforce_rules": [(r["Name"], list(r["Action"])[0]) for r in a.get_rule_group(c.enforce_group_arn)[0].get("Rules", [])]}

    # ---- rollback and kill switch ------------------------------------------------------------------------
    def probe(self, driver, clock, actor, path="/"):
        """One real request from an actor now; returns the target's decision."""
        clock.set(clock.now() + 1)
        return driver._do(actors.Step(clock.now() - self.t0, actor, "proof", "http", path, "python-requests/2.31.0"), clock.now())

    def prove_rollback_and_kill(self, driver, clock, steps):
        from reflex import enforce, fastlane
        from reflex import handlers
        cfg, aws, p = self.cfg, self.aws, {}
        clock.set(max(clock.now(), self.t0 + self.end + 500))
        cfg_env(cfg)
        self.run_due(clock.now() + 1)
        # 1. the attacker is blocked now (the fast lane's block); roll the block set back by its own snapshot
        rows = [r for r in aws.query_state(cfg.ledger_table, "promoted", limit=500) if fastlane.fast_is_block(r)]
        p["blocked_before_rollback"] = self.probe(driver, clock, "attacker")["action"] == "BLOCK"
        p["fast_blocks"] = len(rows)
        if rows:
            mine = [r for r in rows if r["proposal"]["fields"]["address"] == addrs.logged(actors.SRC["attacker"]) + "/32"] or rows
            key = mine[0]["snapshot_key"]           # the snapshot taken just before the write that blocked the attacker
            handlers.apply_handler({"action": "rollback", "snapshot_key": key})
            self.waf.refresh()
            p["block_set_after_rollback"] = aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"]
            p["attacker_passes_after_rollback"] = self.probe(driver, clock, "attacker")["action"] != "BLOCK"
        # 2. the kill switch: attacker2 is blocked by the fast lane, then the switch is pulled
        for _ in range(1):
            clock.set(clock.now() + 1)
            self.probe(driver, clock, "attacker2", actors.DECOY_PATH)
            rec = self.target.waf_log[-1][1]
            n = len(self.fast_runs)
            self.fast(clock.now() + 3, rec)
            self.waf.refresh()
            p["attacker2_blocked_by_fast_lane"] = self.probe(driver, clock, "attacker2")["action"] == "BLOCK"
        out = handlers.kill_handler({"reason": "the lab pulls the kill switch"})
        self.waf.refresh()
        p["kill_result"] = {k: v for k, v in out.items() if isinstance(v, (int, str))}
        p["attacker2_passes_after_kill"] = self.probe(driver, clock, "attacker2")["action"] != "BLOCK"
        p["block_set_after_kill"] = aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"]
        p["enforce_actions_after_kill"] = sorted({list(r["Action"])[0] for r in aws.get_rule_group(cfg.enforce_group_arn)[0].get("Rules", [])})
        p["halt_param"] = aws.get_parameter(cfg.halt_param)
        # 3. a new decoy hit from attacker3 after the kill switch: the lane must block nothing
        self.probe(driver, clock, "attacker3", actors.DECOY_PATH)
        rec = self.target.waf_log[-1][1]
        self.fast(clock.now() + 3, rec)
        self.waf.refresh()
        p["attacker3_blocked_after_kill"] = self.probe(driver, clock, "attacker3")["action"] == "BLOCK"
        p["block_set_after_halted_decoy"] = aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"]
        p["ok"] = bool(p.get("blocked_before_rollback") and p.get("attacker_passes_after_rollback") and p.get("attacker2_blocked_by_fast_lane")
                       and p.get("attacker2_passes_after_kill") and not p["block_set_after_kill"] and p["enforce_actions_after_kill"] in ([], ["Count"])
                       and p["halt_param"] == "halted" and not p["attacker3_blocked_after_kill"] and not p["block_set_after_halted_decoy"])
        return p

    # ---- the report --------------------------------------------------------------------------------------
    def report(self):
        import reflex
        exp = json.loads((HERE / "expectations.json").read_text())
        ver = version_tuple(reflex.VERSION)
        ent_ip = exp["entities"]
        res_by_phase = {}
        for r in self.driver.results:
            if r["actor"].startswith("attacker") and r["actor"] not in ("attacker2", "attacker3") and r["phase"] != "proof":
                res_by_phase.setdefault(r["phase"], []).append(r)
        phases = {}
        for ph in ("probe", "marker_artex_ua", "marker_norma_ua", "decoy", "honeytoken", "honeytoken_alone", "exploit_lookalike", "callback", "fanout", "transfer", "return_visit"):
            rs = res_by_phase.get(ph, [])
            start = min((r["t"] for r in rs), default=None)
            e = exp["phases"].get(ph)
            row = {"requests": len(rs), "start": iso(start) if start else None}
            blocked = [r for r in rs if r["action"] == "BLOCK"]
            row["blocked_requests"] = len(blocked)
            row["first_block"] = iso(min(r["t"] for r in blocked)) if blocked else None
            row["blocked_by"] = sorted({r["rule"] for r in blocked})
            row["blocked"] = bool(blocked) if rs and rs[0]["kind"] == "http" else None
            if e:
                want = ent_ip[e["entity"]]
                dets, pending, applicable = [], [], []
                for x in e["expect"]:
                    if version_tuple(x["since"]) > ver:
                        pending.append(x)
                        continue
                    applicable.append(x)
                    for d in self.detections:
                        if d["detector"] == x["detector"] and any(_hits(want, s) for s in d["entities"] if s) and start is not None and d["time"] >= start - 1:
                            dets.append({"detector": d["detector"], "state": d["state"], "time": iso(d["time"]), "after_s": round(d["time"] - start, 1), "detail": d["detail"]})
                dets.sort(key=lambda d: d["time"])
                row["detected_by"] = dets[:3]
                row["expected_detectors"] = [x["detector"] for x in applicable]
                row["pending"] = [{"detector": x["detector"], "since": x["since"], "what": x["what"]} for x in pending]
                row["status"] = "detected" if dets else ("missed" if applicable else "not built yet")
                if dets and pending:
                    row["status"] = "detected"
                row["pending_status"] = "not built yet" if pending else None
            phases[ph] = row
        fps = {}
        for a in actors.HARMLESS_ACTORS:
            ip = addrs.logged(actors.SRC[a])
            reqs = [r for r in self.driver.results if r["actor"] == a]
            flagged = [{"detector": d["detector"], "state": d["state"], "detail": d["detail"]} for d in self.detections if any(_hits(ip, s) for s in d["entities"] if s)]
            blocked = [r for r in reqs if r["action"] == "BLOCK"]
            fps[a] = {"address": ip, "requests": len(reqs), "flagged_by_reflex": flagged, "blocked_requests": len(blocked),
                      "false_positive": bool(flagged or blocked), "blocked_false_positive": bool(blocked)}
        def pct(v, q):
            v = sorted(v)
            return round(v[min(len(v) - 1, int(q * len(v)))], 4) if v else None
        wall = {k: {"calls": len(v), "median_s": round(statistics.median(v), 4), "p95_s": pct(v, .95), "max_s": round(max(v), 4)} for k, v in self.wall.items()}
        fastlat = [d["seconds_request_to_write"] for d in self.detections if d["detector"].startswith("fast_lane") and d.get("seconds_request_to_write")]
        return {"mode": self.mode, "reflex_version": reflex.VERSION, "simulated": {"start": iso(self.t0), "end_s": self.end}, "assumed_delays": dataclasses.asdict(self.d),
                "phases": phases, "false_positives": fps, "detections": [dict(d, time=iso(d["time"])) for d in self.detections],
                "fast_lane_request_to_write_s": fastlat, "reflex_wall_clock": wall, "final_state": self.final, "rollback_and_kill_switch": self.prove,
                "requests": {"total": len(self.target.requests), "blocked": sum(1 for r in self.target.requests if r["action"] == "BLOCK")},
                "logs_written": self.deliv.written, "fast_runs": self.fast_runs[:50], "stages": getattr(self, "stage_out", [])[-12:],
                "listener": {"connections": self.listener.connections, "bytes": self.listener.received}}


def main():
    import argparse
    ap = argparse.ArgumentParser(description="Run the lab scenario in observe and then enforce.")
    ap.add_argument("--out", required=True, help="a folder for report.json and report.html")
    ap.add_argument("--end", type=int, default=7200)
    a = ap.parse_args()
    fake_credentials()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    reports = {}
    for mode in ("observe", "enforce"):
        reports[mode] = Lab(mode, end_s=a.end).run()
    (out / "report.json").write_text(json.dumps(reports, indent=2))
    from .report import render
    (out / "report.html").write_text(render(reports))
    print(json.dumps({m: {p: r["status"] for p, r in rep["phases"].items() if "status" in r} for m, rep in reports.items()}, indent=1))


if __name__ == "__main__":
    main()
