"""Two read-only checks that run on a timer, under a role that can read the firewall and cannot write
it: DRIFT (is each of the product's four objects what the product last wrote?) and CONNECTED (do the
customer's web ACLs refer to the shadow and enforce groups, and with what override?). Each says so in
an alert; drift also stops further writes to that object, as a lock-token failure does."""
from . import alerts
from . import apply as ap
from . import rulebuilder as rb
from .aws_io import Aws, parse_waf_arn
from .config import Config
from .contracts import load_policy
from .untrusted import clean_text


def drift(aws: Aws, cfg: Config, now):
    n = cfg.names
    found = []
    for name, kind, arn in ((n.shadow_group, "group", cfg.shadow_group_arn), (n.enforce_group, "group", cfg.enforce_group_arn),
                            (n.watch_set, "set", cfg.watch_set_arn), (n.block_set, "set", cfg.block_set_arn)):
        want = ap.last_write(aws, cfg, name)
        if want is None:                    # the product has not written it yet: nothing to compare with
            continue
        if kind == "group":
            live = rb.digest(aws.get_rule_group(arn)[0].get("Rules", []))
        else:
            live = rb.digest(sorted(aws.get_ip_set(arn)[0]["Addresses"]))
        if live != want:
            found.append(name)
            aws.put_item(cfg.ledger_table, {"pk": ap._drift_pk(name), "sk": ap.DRIFT_SK, "state": "drift_stopped",
                                            "updated": now, "detail": "found changed by the drift check"})
    alerts.emit(aws, cfg, [alerts.alert(
        f"drift|{name}|{now[:13]}", "high", f"{name} was changed outside the product",
        f"{name} differs from what the product last wrote. Writing to it is stopped until a person restores or clears it.",
        now, "drift") for name in found], now)
    return {"drifted": len(found)}


def connected(aws: Aws, cfg: Config, now):
    """Is each group referred to by some web ACL, and is the override what it should be? The agent has no
    permission to connect anything (UpdateWebACL replaces the whole ACL); it only reports."""
    scope = cfg.names.scope
    refs = {cfg.shadow_group_arn: [], cfg.enforce_group_arn: []}
    for acl in aws.list_web_acls(scope):
        full = aws.get_web_acl(acl["Name"], scope, acl["Id"])
        for rule in full.get("Rules", []):
            arn = rule.get("Statement", {}).get("RuleGroupReferenceStatement", {}).get("ARN")
            if arn in refs:
                refs[arn].append((clean_text(acl["Name"], 60), "Count" in (rule.get("OverrideAction") or {})))
    day = now[:10]
    out = []
    mode = load_policy(aws.get_parameter(cfg.policy_param))["mode"]
    sh, en = refs[cfg.shadow_group_arn], refs[cfg.enforce_group_arn]
    if not sh:
        out.append(alerts.alert(f"connected|shadow-missing|{day}", "high", "The shadow group is not connected to any web ACL",
                                "No web ACL refers to the shadow group, so nothing is being counted. Add it by hand with the override set to Count.", now, "connected"))
    elif not any(c for _, c in sh):
        out.append(alerts.alert(f"connected|shadow-override|{day}", "medium", "The shadow group is not overridden to Count",
                                "A web ACL refers to the shadow group without the override to Count. Its rules are Count rules anyway; set the override as the install page says.", now, "connected"))
    if not en:
        out.append(alerts.alert(f"connected|enforce-missing|{day}", "high" if mode == "enforce" else "info",
                                "The enforce group is not connected to any web ACL",
                                "No web ACL refers to the enforce group, so promoted rules do not apply. Add it by hand without the override, only when you mean to enforce.", now, "connected"))
    elif all(c for _, c in en) and mode == "enforce":
        out.append(alerts.alert(f"connected|enforce-count|{day}", "medium", "The enforce group is overridden to Count",
                                "Every web ACL that refers to the enforce group overrides it to Count, so promoted rules cannot block.", now, "connected"))
    alerts.emit(aws, cfg, out, now)
    return {"alerts": len(out), "shadow_acls": len(sh), "enforce_acls": len(en)}


def check_stage(aws, cfg, now):
    d, c = drift(aws, cfg, now), connected(aws, cfg, now)
    return {"drifted": d["drifted"], "alerts": c["alerts"], "shadow_acls": c["shadow_acls"], "enforce_acls": c["enforce_acls"]}
