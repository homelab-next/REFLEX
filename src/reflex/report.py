"""The weekly report (design section 14: "it is how a customer comes to trust the thing"): one scheduled
function over the ledger. It says what was proposed, shadowed, promoted, discarded, refused and expired in
the last 7 days (by each row's current state), how many model tokens this month used, and, for each login
path the customer named, a suggested rate limit from the observed spread of honest clients.
It does not scan the logs, so it does not say how many requests the rules blocked: that is in WAF's own
metrics. It becomes one self-category event through the normal path, so every connector gets it."""
import json
from datetime import datetime, timedelta, timezone

from . import alerts, fastlane
from .contracts import load_policy
from .heuristics import tune_limit

FMT = "%Y-%m-%dT%H:%M:%SZ"
STATES = ("proposed", "rejected", "shadow", "scored", "waiting", "approved", "refused", "promoted", "discarded",
          "expired", "rolled_back", "drift_stopped", "apply_failed")


def suggestions(summary, policy):
    n = policy["login"]["requests_per_5min"]
    out = []
    for path in policy["login_paths"]:
        rows = [r for r in (summary or {}).get("login", []) if r["path"] == path and r["max_5min"] <= n]
        if rows:
            honest = max(r["max_5min"] for r in rows)
            out.append(f"{path}: the busiest honest client sent {honest} in 5 minutes; a limit of {tune_limit(honest, n)} would leave it alone")
        else:
            out.append(f"{path}: no honest login traffic in the latest window, so no suggestion")
    return out


def weekly(aws, cfg, now):
    policy = load_policy(aws.get_parameter(cfg.policy_param))
    t = datetime.strptime(now, FMT).replace(tzinfo=timezone.utc)
    since = (t - timedelta(days=7)).strftime(FMT)
    counts = {s: len(aws.query_state(cfg.ledger_table, s, since=since, limit=500)) for s in STATES}
    month = aws.get_item(cfg.ledger_table, "usage-month-" + now[:7], "TOKENS")
    tokens = int(month["tokens"]) if month else 0
    latest = aws.list_keys(cfg.work_bucket, "summaries/waf/", t - timedelta(days=1), 1)
    sugg = suggestions(aws.get_json(cfg.work_bucket, latest[-1][0]) if latest else None, policy)
    year, week, _ = t.isocalendar()
    data = {s: str(n) for s, n in counts.items()}
    fs = fastlane.fast_stats(aws, cfg, since) if policy["fast_lane"]["mode"] != "off" else None
    fast_text = ""
    if fs:                                   # the fast lane's own numbers, from the timestamps on each action (design section 19)
        data["fast_lane_mode"] = policy["fast_lane"]["mode"]
        parts = []
        for label, n, mw in (("blocks", fs["blocks"], fs["blocks_median_worst"]), ("would-have-blocked", fs["observed"], fs["observed_median_worst"])):
            key = f"fast_lane_{label.replace('-', '_')}"
            data[key] = str(n)
            text = label
            if label == "would-have-blocked":      # triggers and addresses are counted separately: one address can show several kinds
                data[key + "_addresses"] = str(fs["observed_addresses"])
                text = "would-have-blocked triggers from %d addresses (%s)" % (fs["observed_addresses"], ", ".join(f"{k} {v}" for k, v in fs["observed_by_kind"].items()) or "none")
            if mw:
                data[key + "_median_s"], data[key + "_worst_s"] = str(mw[0]), str(mw[1])
                parts.append(f"{n} {text}, request to write: median {mw[0]} s, worst {mw[1]} s")
            else:
                parts.append(f"{n} {text}")
        fast_text = " Fast lane (" + policy["fast_lane"]["mode"] + "): " + "; ".join(parts) + "."
    data["model_tokens_this_month"] = str(tokens)
    data["mode"] = policy["mode"]
    for i, text in enumerate(sugg[:5]):
        data[f"suggestion_{i + 1}"] = text
    desc = (f"Last 7 days, by current state: {counts['proposed']} proposed, {counts['shadow']} in shadow, {counts['promoted']} promoted, "
            f"{counts['discarded']} discarded, {counts['refused']} refused, {counts['waiting']} waiting for a person, {counts['expired']} expired. "
            f"Mode {policy['mode']}. Model tokens this month: {tokens}." + fast_text)
    alerts.emit(aws, cfg, [alerts.alert(f"weekly|{year}-W{week:02d}", "info", "REFLEX weekly report", desc, now, "weekly_report", data)], now)
    return {"report": 1, **{k: v for k, v in counts.items()}}
