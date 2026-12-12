"""STANDING RULES: WAF's own inline reactions, kept in place by the apply stage from the policy (design section 19). WAF itself
evaluates them in the request path, so they need no lane and no timer; this file only keeps them written.

  shadow group (Count):   a decoy rule per confirmed decoy path (labelled), the honeytoken rules (labelled), a site-wide
                          rate-based rule per address, as the policy says (`inline.decoys`, `inline.rate`, `fast_lane`);
  enforce group (Block):  only in `enforce` mode, never while halted, and only where the customer wrote `block`: the answering decoy
                          rule per confirmed path, the rate-based rule, and (fast lane in enforce) the one rule that blocks the block set.

Every rule is 'the condition AND NOT the never-block set'. Every write is a snapshot, the lock token and the drift rule of
`enforce.update_group`. Nothing here is a proposal: the customer's policy is the instruction, and a rate rule `block` is the
customer's own explicit decision in place of the person the design asks for when the agent proposes one."""
from botocore.exceptions import ClientError

from . import alerts
from . import enforce, riskbrake, risksignals
from . import rulebuilder as rb
from .aws_io import Aws
from .config import Config

OWNED_SHADOW = (rb.HONEY_PREFIX, rb.INLINE_RATE, rb.TOOL_PREFIX)         # names this file may also REMOVE from the shadow group when the policy no longer asks for them
OWNED_ENFORCE = (rb.INLINE_RATE, rb.TOOL_PREFIX)


# The order standing rules are added in when the group may not hold them all: what the product's own detection stands on first (the decoys and the honeytokens, which also feed the
# fast lane), then the site-wide rate rule, then the customer's attack-tool tokens, each of which costs the most. A rule that does not fit never stops one after it that does.
ADD_ORDER = (rb.BLOCK_RULE, rb.ANSWER_PREFIX, rb.DECOY_PREFIX, rb.HONEY_PREFIX, rb.INLINE_RATE, rb.TOOL_PREFIX)


def _rank(rule):
    for i, p in enumerate(ADD_ORDER):
        if rule["Name"].startswith(p):
            return i
    return len(ADD_ORDER)


def wcu_needed(policy_caps, max_tokens=risksignals.MAX_CUSTOMER_TOKENS, honeytokens=20):
    """What the SHIPPED rules and the ALLOWED customer rules can need, by `rulebuilder.estimate_wcu` (CHECK: an estimate), for each group, as
    ({"shipped", "with_tokens"} for the shadow group, the same for the enforce group). Shadow: the watch rule, the decoys up to the cap, the honeytokens, the site-wide rate rule, the rate-rule
    proposals up to the cap at the dearest kind (a fingerprint key) and the customer's attack-tool tokens at their dearest form. Enforce: the block rule, an answering decoy for each decoy,
    the site-wide rate rule as a block, each promoted rate rule and each token as a block. The template sizes each group from these; a group made smaller keeps what fits, in the order above."""
    never = "arn:never"
    e = rb.estimate_wcu
    decoy, answer = e(rb.build_decoy_rule("/x", never)), e(rb.build_answer_decoy_rule("/x", never))
    honey = e(rb.build_honeytoken_rule({"path": "/honey-path"}, never))
    rate = e(rb.build_inline_rate_rule("/x", 100, 60, never))
    fp = rb.rate_wcu({"path_prefix": "/x", "count_by": "ja4_path", "limit": 100, "window_s": 60})
    tok = max(e(rb.build_tool_token_rule({"token": "toolname", "match": m, "case": c}, never)) for m in ("exact", "starts_with", "contains", "word") for c in ("sensitive", "insensitive"))
    rates = policy_caps["shadow_rate_rules_total"]
    sh = rb.RULE_WCU_ESTIMATE["watch"] + decoy * policy_caps["shadow_decoys_total"] + honey * honeytokens + rate + fp * rates
    en = e(rb.build_block_rule("arn:set", never)) + answer * policy_caps["shadow_decoys_total"] + rate + fp * rates
    return {"shipped": sh, "with_tokens": sh + tok * max_tokens}, {"shipped": en, "with_tokens": en + tok * max_tokens}


def fit_in_order(aws, cfg, group, kept, add):
    """(fit, nofit): of the rules to add, in priority order, those the group's capacity can hold on top of `kept`. One check answers the common case (all fit); if not, they
    are tried one at a time, so a rule that does not fit never blocks the ones after it."""
    cap = group.get("Capacity", 0)
    add = sorted(add, key=lambda r: (_rank(r), r["Name"]))
    base = max([r["Priority"] for r in kept], default=-1) + 1

    def numbered(rs):
        return [dict(r, Priority=i) for i, r in enumerate(rs)]
    if not add or aws.check_capacity(cfg.names.scope, numbered(list(kept) + add)) <= cap:
        return add, []
    fit, nofit, cur = [], [], list(kept)
    for r in add:
        if aws.check_capacity(cfg.names.scope, numbered(cur + [r])) <= cap:
            cur.append(r)
            fit.append(r)
        else:
            nofit.append(r)
    return fit, nofit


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
        group = aws.get_rule_group(arn)[0]
        have = group.get("Rules", [])
        names = {r["Name"] for r in have}
        add = [r for r in want if r["Name"] not in names]
        keep = {r["Name"] for r in want}
        drop = {r["Name"] for r in have if r["Name"].startswith(owned) and r["Name"] not in keep}
        if name == cfg.names.enforce_group and mode != "enforce":
            drop = set()                              # not in enforce mode: leave the enforce group to the kill switch and the promotion code
        if add:
            try:
                add, nofit = fit_in_order(aws, cfg, group, [r for r in have if r["Name"] not in drop], add)
            except (ValueError, ClientError):          # the capacity check itself failed: add nothing this run, say so
                add, nofit = [], list(add)
            if nofit:
                out["standing_nofit"] = out.get("standing_nofit", 0) + len(nofit)
                events.append(alerts.alert(
                    f"standing-capacity|{name}|{now[:13]}", "high", "Some standing rules do not fit in the rule group",
                    f"{name} has capacity {group.get('Capacity')} and {len(nofit)} standing rules were left out ({', '.join(r['Name'] for r in nofit[:5])}), after the decoys and honeytokens "
                    f"(written first). Capacity is fixed when a group is created: make the stack again with a larger ShadowCapacity or EnforceCapacity (design: {wcu_needed_text()}). The rest of the rules were written.", now, "standing_capacity",
                    {"group": name, "left_out": str(len(nofit))}))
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


def wcu_needed_text():
    from .contracts import default_policy
    sh, en = wcu_needed(default_policy()["caps"])
    return f"shadow group about {sh['with_tokens']}, enforce group about {en['with_tokens']}, with the most attack-tool tokens allowed"
