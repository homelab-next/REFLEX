"""A static scan: every AWS call the code of a function can reach is allowed by that function's role in the template.
The scan reads the source (no AWS), builds a name-based call graph over src/reflex (an over-approximation: a name that is
defined twice reaches both), maps each client call to its IAM action, and compares with the Allow actions of the role."""
import ast
from pathlib import Path

import cfn

SRC = Path(cfn.ROOT) / "src" / "reflex"
T = cfn.load()
R = T["Resources"]

OVERRIDE = {"transact_write_items": "PutItem",       # DynamoDB has no TransactWriteItems action: a transaction needs the item permissions (here Put) on each item
            "list_objects_v2": "ListBucket", "head_object": "GetObject", "converse": "InvokeModel", "invoke": "InvokeFunction",
            "list_web_acls": "ListWebACLs", "get_web_acl": "GetWebACL", "get_ip_set": "GetIPSet", "update_ip_set": "UpdateIPSet"}
PREFIX = {"bedrock-runtime": "bedrock", "lambda": "lambda"}
# actions every function's role carries for its own log group, and that the service itself uses (not called by our code)
PLAIN = {"logs:CreateLogStream", "logs:PutLogEvents"}
EVENT_SOURCE = {"sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ChangeMessageVisibility"}


def action(service, method):
    name = OVERRIDE.get(method) or "".join(w.capitalize() for w in method.split("_"))
    return f"{PREFIX.get(service, service)}:{name}"


def _modules():
    return {p.stem: ast.parse(p.read_text()) for p in sorted(SRC.glob("*.py"))}


# method names of the standard types: a call such as `seen.add(x)` must not be read as a call of our own `LedgerUsage.add`
BUILTIN_METHODS = {"add", "get", "append", "update", "items", "keys", "values", "pop", "extend", "join", "split", "startswith", "endswith",
                   "strip", "rstrip", "replace", "format", "setdefault", "sort", "read", "write", "close", "copy", "clear", "discard",
                   "remove", "index", "find", "encode", "decode", "lower", "upper", "count", "put", "set", "start", "hit", "summary"}


def _idents(node, everything=False, modules=frozenset()):
    """The names a body calls (and, for an entry point, every name it mentions: `_run(stages.summarise)` only mentions). A call is a pair (name, where):
    where is "same" for a plain name (Python scoping: a name defined in the calling module is that one), the module's name for `module.name(...)` where `module`
    is one of ours, else None (a method of some object: any definition of that name may be meant, the over-approximation that stays)."""
    out = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            f = n.func
            if isinstance(f, ast.Name):
                out.add((f.id, "same"))
            elif isinstance(f, ast.Attribute) and f.attr not in BUILTIN_METHODS:
                out.add((f.attr, f.value.id if isinstance(f.value, ast.Name) and f.value.id in modules else None))
        elif everything and isinstance(n, ast.Name):
            out.add((n.id, None))
        elif everything and isinstance(n, ast.Attribute):
            out.add((n.attr, None))
    return out


def _client_calls(node):
    """('s3', 'get_object') for every  x.c("s3").get_object(...)  /  boto3.client("x").m(...)  /  .get_paginator("m")."""
    out = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
            inner = n.func.value
            if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute) and inner.func.attr in ("c", "client") \
                    and inner.args and isinstance(inner.args[0], ast.Constant):
                svc = inner.args[0].value
                if n.func.attr == "get_paginator" and n.args and isinstance(n.args[0], ast.Constant):
                    out.add((svc, n.args[0].value))
                else:
                    out.add((svc, n.func.attr))
            elif n.func.attr == "converse":      # model.py: the Bedrock client is passed around as `c`
                out.add(("bedrock-runtime", "converse"))
    return out


def _defs():
    """name -> list of (module, identifiers referenced, client calls made) for every function and method."""
    defs, mods = {}, frozenset(_modules())
    for mod, tree in _modules().items():
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defs.setdefault(n.name, []).append((mod, _idents(n, modules=mods), _client_calls(n)))
        for n in tree.body:                      # `name = _run(stage)` and the like are entry points too
            if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name):
                defs.setdefault(n.targets[0].id, []).append((mod, _idents(n.value, True, mods), set()))
    return defs


def _entry(handler):
    tree, mods = _modules()["handlers"], frozenset(_modules())
    for n in tree.body:
        if isinstance(n, ast.FunctionDef) and n.name == handler:
            return {(a, w) for a, w in _idents(n, modules=mods)} | {(handler, None)}
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == handler for t in n.targets):
            return _idents(n.value, True, mods)
    raise AssertionError(handler)


def needed(handler):
    """Every client call the handler can reach. A plain name resolves to the definitions of the calling module when it has any; `module.name` to that module's;
    anything else to every definition of the name (an over-approximation, which only ever adds actions to what a role must allow)."""
    defs, seen, todo, calls = _defs(), set(), [(a, w, "handlers") for a, w in _entry(handler)], set()
    while todo:
        name, where, origin = todo.pop()
        if name not in defs:
            continue
        want = origin if where == "same" else where
        cands = [d for d in defs[name] if d[0] == want] if want else []
        group = cands or defs[name]
        for mod in sorted({d[0] for d in group}):
            if (name, mod) in seen:
                continue
            seen.add((name, mod))
            for m, idents, cc in group:             # every definition of the name in that module (a class method of the same name twice, say)
                if m == mod:
                    calls |= cc
                    todo += [(a, w, mod) for a, w in idents]
    return {action(s, m) for s, m in calls}


def functions():
    out = {}
    for rid, r in R.items():
        if r["Type"] == "AWS::Serverless::Function":
            h = r["Properties"]["Handler"].rsplit(".", 1)[1]
            role = r["Properties"]["Role"]["Fn::GetAtt"][0]
            out[rid] = (h, role)
    return out


def granted(role_id):
    """What the role may do with every optional module installed: the code of a function may reach a module call, which the role then needs."""
    return {a for st in cfn.role_statements(T, role_id, cfn.params_on(T)) if st["Effect"] == "Allow" for a in cfn.as_list(st["Action"])}


def test_every_function_has_a_handler_and_a_role_the_scan_can_read():
    assert len(functions()) >= 17
    assert all(r in R for _, r in functions().values())


def test_every_aws_call_a_function_can_make_is_allowed_by_its_role():
    missing = {}
    for rid, (h, role) in functions().items():
        gap = needed(h) - granted(role)
        if gap:
            missing[f"{rid} ({h})"] = sorted(gap)
    assert missing == {}, missing


def test_the_scan_sees_the_first_seen_query_that_was_missing():
    assert "dynamodb:Query" in needed("first_seen_handler")


def test_extra_permissions_are_listed_and_only_the_known_plain_ones():
    """Not a failure by itself: a role may hold an action its code never calls. This pins the list so a new one is looked at."""
    extra = {}
    for rid, (h, role) in functions().items():
        e = granted(role) - needed(h) - PLAIN - EVENT_SOURCE
        if e:
            extra[rid] = sorted(e)
    print(extra)
    assert extra == KNOWN_EXTRA, extra


KNOWN_EXTRA = {}


def test_the_risk_function_can_reach_no_firewall_no_model_and_no_proposal_ledger_write():
    """The risk function reads heuristics only through a name of its own, so the scan does not walk into the propose stage's model call or its ledger write."""
    n = needed("risk_handler")
    assert not {a for a in n if a.startswith(("wafv2:", "bedrock:", "network-firewall:", "ec2:", "iam:", "ssm:Put"))}
    assert "dynamodb:PutItem" not in n and "dynamodb:Scan" not in n and "dynamodb:UpdateItem" in n and "sqs:ReceiveMessage" not in n
    assert n <= granted("RiskRole")
