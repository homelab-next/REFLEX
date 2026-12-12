"""STANDING RULES: WAF's own inline reactions, kept in place by the apply stage from the policy (design section 19). WAF itself
evaluates them in the request path, so they need no lane and no timer; this file only keeps them written.

  shadow group (Count):   a decoy rule per confirmed decoy path (labelled), the honeytoken rules (labelled), a site-wide
                          rate-based rule per address, as the policy says (`inline.decoys`, `inline.rate`, `fast_lane`);
  enforce group (Block):  only in `enforce` mode, never while halted, and only where the customer wrote `block`: the answering decoy
                          rule per confirmed path, the rate-based rule, and (fast lane in enforce) the one rule that blocks the block set.

Every rule is 'the condition AND NOT the never-block set'. Every write is a snapshot, the lock token and the drift rule of
`enforce.update_group`. Nothing here is a proposal: the customer's policy is the instruction, and a rate rule `block` is the
customer's own explicit decision in place of the person the design asks for when the agent proposes one."""
from . import alerts
from . import enforce, riskbrake, risksignals
from . import rulebuilder as rb
from .aws_io import Aws
from .config import Config

OWNED_SHADOW = (rb.HONEY_PREFIX, rb.INLINE_RATE, rb.TOOL_PREFIX)         # names this file may also REMOVE from the shadow group when the policy no longer asks for them
OWNED_ENFORCE = (rb.INLINE_RATE, rb.TOOL_PREFIX)


def tool_entries(cfg: Config, policy):
    """The customer's own attack-tool entries that are on (count or block). `block` is honoured only while the risk scorer is on, because the token's brake lives
    there: with it off every entry is written as count."""
    risk_on = bool(cfg.risk_enabled) and policy["risk"]["mode"] == "observe"
    out = []
    for t in policy["inline"].get("tool_tokens") or []:
        if risksignals.check_token(t) or t.get("action", "count") == "off":
            continue
        out.append(dict(t, action=t.get("action", "count") if risk_on else "count"))
    return out


def standing_wanted(cfg: Config, policy, braked=frozenset()):
    """(shadow rules, enforce rules): what the policy asks for. Priorities are given when they are written."""
    never = cfg.never_block_arn
    inl, fl = policy["inline"], policy["fast_lane"]
    confirmed = sorted(policy["decoy_paths"]["confirmed"])[:policy["caps"]["shadow_decoys_total"]]
    fast_on = fl["mode"] != "off"
    shadow, enf = [], []
    if inl["decoys"] != "off" or (fast_on and fl["decoy"]):
        shadow += [rb.build_decoy_rule(p, never) for p in confirmed]
    if inl["decoys"] == "block":
        enf += [rb.build_answer_decoy_rule(p, never, policy["decoy_response"]) for p in confirmed]
    if fast_on and fl["honeytoken"]:
        shadow += [rb.build_honeytoken_rule(h, never) for h in fl["honeytokens"]]
    if inl["rate"] != "off" and not rb.touches_protected(inl["rate_path_prefix"], policy["protected_paths"]):
        shadow.append(rb.build_inline_rate_rule(inl["rate_path_prefix"], inl["rate_limit"], inl["rate_window_s"], never))
        if inl["rate"] == "block":
            enf.append(rb.build_inline_rate_rule(inl["rate_path_prefix"], inl["rate_limit"], inl["rate_window_s"], never, block=True))
    for t in tool_entries(cfg, policy):
        shadow.append(rb.build_tool_token_rule(t, never))
        if t["action"] == "block" and risksignals.token_key(t) not in braked:
            enf.append(rb.build_tool_token_rule(t, never, block=True))
    if fl["mode"] == "enforce":
        enf.append(rb.build_block_rule(cfg.block_set_arn, never))
    return shadow, enf


def standing_stage(aws: Aws, cfg: Config, policy, now):
    """Write what is missing, and take away the standing rules the policy no longer asks for. Returns counts."""
    out = {"standing_added": 0, "standing_removed": 0, "standing_problem": 0}
    mode = enforce.effective_mode(aws, cfg, policy)
    if mode == "halted":
        return out                                    # the kill switch has been pulled: nothing is written until a person resumes
    braked = riskbrake.braked_tokens(aws, cfg, policy) if policy["inline"].get("tool_tokens") else frozenset()
    want_shadow, want_enf = standing_wanted(cfg, policy, braked)
    if mode != "enforce":
        want_enf = []
    for rule in want_enf:
        bad = rb.enforce_rule_problems(rule, cfg.block_set_arn, cfg.never_block_arn)
        if bad:                                       # the builder and its self-check disagree: write nothing
            out["standing_problem"] += 1
            return out
    events = []
    for arn, name, want, owned, op in ((cfg.shadow_group_arn, cfg.names.shadow_group, want_shadow, OWNED_SHADOW, "standing"),
                                       (cfg.enforce_group_arn, cfg.names.enforce_group, want_enf, OWNED_ENFORCE, "standing")):
        have = aws.get_rule_group(arn)[0].get("Rules", [])
        names = {r["Name"] for r in have}
        add = [r for r in want if r["Name"] not in names]
        keep = {r["Name"] for r in want}
        drop = {r["Name"] for r in have if r["Name"].startswith(owned) and r["Name"] not in keep}
        if name == cfg.names.enforce_group and mode != "enforce":
            drop = set()                              # not in enforce mode: leave the enforce group to the kill switch and the promotion code
        if not add and not drop:
            continue

        def mutate(rules, add=add, drop=drop):
            rules = [r for r in rules if r["Name"] not in drop]
            nxt = max([r["Priority"] for r in rules], default=-1) + 1
            for r in add:
                rules.append(dict(r, Priority=nxt))
                nxt += 1
            return rules
        try:
            enforce.update_group(aws, cfg, arn, name, mutate, now, op)
            out["standing_added"] += len(add)
            out["standing_removed"] += len(drop)
        except (enforce.Drifted, ValueError) as e:
            out["standing_problem"] += 1
            events.append(alerts.alert(f"standing|{name}|{now[:13]}", "medium", "A standing rule could not be written",
                                       f"{name}: {str(e)[:200]}. The slow lane's other work goes on.", now, "standing"))
    alerts.emit(aws, cfg, events, now)
    return out
