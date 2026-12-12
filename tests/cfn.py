"""Reads template.yaml without CloudFormation: custom YAML tags to plain dicts, and a
small evaluator for the intrinsic functions the template uses."""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PSEUDO = {"AWS::Partition": "aws", "AWS::Region": "us-east-1", "AWS::AccountId": "111122223333",
          "AWS::StackName": "reflex"}


class _Loader(yaml.SafeLoader):
    pass


def _tag(loader, suffix, node):
    name = {"Ref": "Ref", "Condition": "Condition"}.get(suffix, "Fn::" + suffix)
    if isinstance(node, yaml.ScalarNode):
        val = loader.construct_scalar(node)
        if suffix == "GetAtt":
            val = val.split(".", 1)
    elif isinstance(node, yaml.SequenceNode):
        val = loader.construct_sequence(node, deep=True)
    else:
        val = loader.construct_mapping(node, deep=True)
    return {name: val}


_Loader.add_multi_constructor("!", _tag)


def load(path=None):
    return yaml.load((path or ROOT / "template.yaml").read_text(), _Loader)


def defaults(t):
    return {k: v.get("Default", "") for k, v in t["Parameters"].items()}


# The optional modules, all switched on (the install defaults switch them off): what a role may do when they are installed.
ALL_ON = {"NaclId": "acl-0123456789abcdef0", "NetworkFirewallGroups": "true", "ApprovalLinkEnabled": "true", "FastLane": "true", "Risk": "true",
          "ApprovalLinkSecretArn": "arn:aws:secretsmanager:us-east-1:111122223333:secret:example-fw/link-AbCdEf"}


def params_on(t, **extra):
    return {**defaults(t), **{k: v for k, v in ALL_ON.items() if k in t["Parameters"]}, **extra}


_NOVALUE = object()


def condition(name, t, params):
    """A tiny evaluator of the template's Conditions (Equals, Not, And, Or, Condition) for the given parameter values."""
    def ev(n):
        (k, v), = n.items()
        if k == "Fn::Equals":
            return resolve(v[0], t, params) == resolve(v[1], t, params)
        if k == "Fn::Not":
            return not ev(v[0])
        if k == "Fn::And":
            return all(ev(x) for x in v)
        if k == "Fn::Or":
            return any(ev(x) for x in v)
        if k == "Condition":
            return condition(v, t, params)
        raise AssertionError(k)
    return ev(t["Conditions"][name])


def resolve(node, t, params=None):
    params = params if params is not None else defaults(t)

    def sub(text, extra=None):
        def rep(m):
            k = m.group(1)
            if extra and k in extra:
                return str(extra[k])
            if k in PSEUDO:
                return PSEUDO[k]
            if k in params:
                return str(params[k])
            return f"<{k}>"
        return re.sub(r"\$\{([^}]+)\}", rep, text)

    def go(n):
        if isinstance(n, list):
            return [x for x in (go(y) for y in n) if x is not _NOVALUE]
        if not isinstance(n, dict):
            return n
        if len(n) == 1:
            (k, v), = n.items()
            if k == "Fn::If":
                return go(v[1] if condition(v[0], t, params) else v[2])
            if k == "Ref" and v == "AWS::NoValue":
                return _NOVALUE
            if k == "Ref":
                return PSEUDO.get(v) or (params[v] if v in params else f"<{v}>")
            if k == "Fn::Sub":
                if isinstance(v, list):
                    return sub(v[0], {a: go(b) for a, b in v[1].items()})
                return sub(v)
            if k == "Fn::FindInMap":
                m, a, b = (go(x) for x in v)
                return t["Mappings"][m][a][b]
            if k == "Fn::GetAtt":
                return f"<{v[0]}.{v[1]}>"
            if k == "Fn::Join":
                return v[0].join(str(go(x)) for x in v[1])
        return {a: x for a, x in ((a, go(b)) for a, b in n.items()) if x is not _NOVALUE}
    return go(node)


def role_statements(t, role_id, params=None):
    r = t["Resources"][role_id]
    out = []
    for pol in r["Properties"].get("Policies", []):
        st = resolve(pol["PolicyDocument"]["Statement"], t, params)
        out += st
    return out


def as_list(x):
    return x if isinstance(x, list) else [x]
