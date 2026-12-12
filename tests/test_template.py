import json
import re
import shutil
import subprocess
from fnmatch import fnmatchcase
from pathlib import Path

import pytest

import cfn
from reflex import handlers
from reflex.flow import FLOW_FORMAT

T = cfn.load()
R = T["Resources"]
ROOT = cfn.ROOT

ALLOWED_TYPES = {
    "AWS::Serverless::Function", "AWS::IAM::Role", "AWS::S3::Bucket", "AWS::S3::BucketPolicy",
    "AWS::DynamoDB::Table", "AWS::SSM::Parameter", "AWS::WAFv2::IPSet", "AWS::WAFv2::RuleGroup",
    "AWS::WAFv2::WebACL", "AWS::WAFv2::LoggingConfiguration", "AWS::EC2::FlowLog", "AWS::SNS::Topic",
    "AWS::SNS::Subscription", "AWS::SQS::Queue", "AWS::SQS::QueuePolicy", "AWS::Logs::LogGroup",
    "AWS::SNS::TopicPolicy", "AWS::Lambda::Permission", "AWS::CloudWatch::Alarm", "AWS::Events::Rule", "AWS::Serverless::LayerVersion", "AWS::IAM::ManagedPolicy",
    "AWS::Serverless::Api", "AWS::WAFv2::WebACLAssociation", "AWS::NetworkFirewall::RuleGroup", "AWS::SecretsManager::Secret",
    "AWS::Logs::SubscriptionFilter", "AWS::Logs::ResourcePolicy", "AWS::KinesisFirehose::DeliveryStream"}   # the last three only behind FastLane (the fast lane, 0.3.0)   # the last two only behind ApprovalLink (mode B)

ROLES = {k: v for k, v in R.items() if v["Type"] == "AWS::IAM::Role"}
PEOPLE_ROLES = {"ApproverRole"}         # for people, not for a function
SERVICE_ROLES = {"FastTapRole", "FastTapSubscriptionRole"}   # assumed by a service (Firehose, CloudWatch Logs) for the fast lane's log tap, not by a function

# What each role may do, by action. (Design section 8, plus the plain reads and writes the
# pipeline needs on its own buckets, tables and queue; the design's table leaves those out.)
EXPECTED_ACTIONS = {
    "SummariseRole": {"s3:GetObject", "s3:ListBucket", "s3:PutObject", "ssm:GetParameter", "logs:CreateLogStream", "logs:PutLogEvents"},
    "FirstSeenRole": {"s3:GetObject", "s3:ListBucket", "s3:PutObject", "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Query", "ssm:GetParameter", "logs:CreateLogStream", "logs:PutLogEvents"},
    "ProposeRole": {"s3:GetObject", "s3:ListBucket", "s3:PutObject", "dynamodb:GetItem", "dynamodb:PutItem", "bedrock:InvokeModel", "ssm:GetParameter", "logs:CreateLogStream", "logs:PutLogEvents"},
    "ValidateRole": {"s3:GetObject", "dynamodb:PutItem", "dynamodb:Query", "wafv2:GetIPSet", "ssm:GetParameter", "logs:CreateLogStream", "logs:PutLogEvents"},
    "ScoreRole": {"s3:GetObject", "s3:ListBucket", "s3:PutObject", "dynamodb:PutItem", "dynamodb:Query", "ssm:GetParameter", "logs:CreateLogStream", "logs:PutLogEvents"},
    "ApplyRole": {"wafv2:GetRuleGroup", "wafv2:UpdateRuleGroup", "wafv2:GetIPSet", "wafv2:UpdateIPSet", "wafv2:CheckCapacity", "s3:PutObject", "s3:GetObject", "ssm:GetParameter", "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query", "logs:CreateLogStream", "logs:PutLogEvents"},
    "KillRole": {"wafv2:GetRuleGroup", "wafv2:UpdateRuleGroup", "wafv2:GetIPSet", "wafv2:UpdateIPSet", "ssm:PutParameter", "s3:PutObject", "logs:CreateLogStream", "logs:PutLogEvents"},
    "BreakerRole": {"s3:GetObject", "s3:ListBucket", "s3:PutObject", "ssm:GetParameter", "lambda:InvokeFunction", "logs:CreateLogStream", "logs:PutLogEvents"},
    "CheckRole": {"wafv2:GetRuleGroup", "wafv2:GetIPSet", "wafv2:ListWebACLs", "wafv2:GetWebACL", "s3:GetObject", "s3:PutObject", "dynamodb:PutItem", "ssm:GetParameter", "logs:CreateLogStream", "logs:PutLogEvents"},
    "NormaliseRole": {"s3:GetObject", "s3:ListBucket", "s3:PutObject", "dynamodb:Query", "sns:Publish", "ssm:GetParameter", "logs:CreateLogStream", "logs:PutLogEvents"},
    "GuardDutyRole": {"sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ChangeMessageVisibility", "s3:PutObject", "logs:CreateLogStream", "logs:PutLogEvents"},
    "ReportRole": {"s3:GetObject", "s3:ListBucket", "s3:PutObject", "dynamodb:GetItem", "dynamodb:Query", "ssm:GetParameter", "logs:CreateLogStream", "logs:PutLogEvents"},
    "HeartbeatRole": {"s3:ListBucket", "s3:PutObject", "s3:GetObject", "ssm:GetParameter", "logs:CreateLogStream", "logs:PutLogEvents"},
    "NaclRole": {"ec2:CreateNetworkAclEntry", "ec2:DeleteNetworkAclEntry", "ec2:DescribeNetworkAcls", "wafv2:GetIPSet", "s3:PutObject", "s3:GetObject", "ssm:GetParameter", "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query", "logs:CreateLogStream", "logs:PutLogEvents"},
    "LinkRole": {"dynamodb:GetItem", "dynamodb:PutItem", "secretsmanager:GetSecretValue", "ssm:GetParameter", "s3:PutObject", "logs:CreateLogStream", "logs:PutLogEvents"},
    "LinkMintRole": {"dynamodb:GetItem", "dynamodb:PutItem", "secretsmanager:GetSecretValue", "ssm:GetParameter", "s3:PutObject", "logs:CreateLogStream", "logs:PutLogEvents"},
    "ApproveRole": {"dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query", "logs:CreateLogStream", "logs:PutLogEvents"},
    "ApproverRole": {"lambda:InvokeFunction", "dynamodb:GetItem", "dynamodb:Query"},
    "SlackRole": {"sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ChangeMessageVisibility", "secretsmanager:GetSecretValue", "logs:CreateLogStream", "logs:PutLogEvents"},
    "SplunkRole": {"sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ChangeMessageVisibility", "secretsmanager:GetSecretValue", "logs:CreateLogStream", "logs:PutLogEvents"},
    "ElasticRole": {"sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ChangeMessageVisibility", "secretsmanager:GetSecretValue", "logs:CreateLogStream", "logs:PutLogEvents"},
    "TeamsRole": {"sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ChangeMessageVisibility", "secretsmanager:GetSecretValue", "logs:CreateLogStream", "logs:PutLogEvents"},
    "RiskRole": {"sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ChangeMessageVisibility", "s3:GetObject", "s3:ListBucket", "s3:PutObject", "dynamodb:GetItem", "dynamodb:Query",
                 "dynamodb:UpdateItem", "ssm:GetParameter", "lambda:InvokeFunction", "logs:CreateLogStream", "logs:PutLogEvents"},
    "FastLaneRole": {"ssm:GetParameter", "s3:GetObject", "s3:PutObject", "wafv2:GetIPSet", "wafv2:UpdateIPSet", "wafv2:GetRuleGroup", "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query", "logs:CreateLogStream", "logs:PutLogEvents"},
    "FastTapSubscriptionRole": {"firehose:PutRecord", "firehose:PutRecordBatch"},
    "FastTapRole": {"s3:PutObject", "s3:AbortMultipartUpload", "s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketMultipartUploads"},
    "DeliverRole": {"sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ChangeMessageVisibility", "secretsmanager:GetSecretValue", "logs:CreateLogStream", "logs:PutLogEvents"},
}


def walk(n):
    if isinstance(n, dict):
        yield n
        for v in n.values():
            yield from walk(v)
    elif isinstance(n, list):
        for v in n:
            yield from walk(v)


def allows(role_id, action, resource):
    """A tiny IAM evaluator: an explicit Deny wins; otherwise some Allow must match."""
    allowed = False
    for st in cfn.role_statements(T, role_id):
        acts = cfn.as_list(st["Action"])
        res = cfn.as_list(st["Resource"])
        if any(fnmatchcase(action, a) for a in acts) and any(fnmatchcase(resource, r) for r in res):
            if st["Effect"] == "Deny":
                return False
            allowed = True
    return allowed


def test_yaml_parses_and_cfn_lint_is_clean():
    assert T["Transform"] == "AWS::Serverless-2016-10-31"
    lint = ROOT / ".venv" / "bin" / "cfn-lint"
    if not lint.exists() and not shutil.which("cfn-lint"):
        pytest.skip("cfn-lint is not installed")
    r = subprocess.run([str(lint) if lint.exists() else "cfn-lint", str(ROOT / "template.yaml")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_every_resource_type_is_one_the_design_names():
    assert {v["Type"] for v in R.values()} <= ALLOWED_TYPES


def test_the_template_creates_nothing_that_can_block_and_changes_no_network():
    # the enforce group and block set exist, but start empty: no Block action anywhere in the template
    for k, v in R.items():
        if k == "LinkWebAcl":                 # the approval door's own ACL (mode B, opt-in) blocks only its own abusers; it guards the door, not traffic
            assert v["Condition"] == "ApprovalLink"
            continue
        for n in walk(v):
            assert "Block" not in n, "a Block action"
    text = json.dumps(T["Resources"])
    for forbidden in ("Captcha", "Challenge"):
        assert forbidden not in text, forbidden
    # the template never creates a network object of the customer's: no ACL, no firewall, no firewall policy, no route
    assert not [k for k, v in R.items() if v["Type"].startswith(("AWS::EC2::NetworkAcl", "AWS::NetworkFirewall::Firewall", "AWS::EC2::Route", "AWS::EC2::Subnet"))]
    ipsets = {k for k, v in R.items() if v["Type"] == "AWS::WAFv2::IPSet"}
    assert ipsets == {"WatchIpSet", "BlockIpSet", "NeverBlockIpSet"}
    assert R["BlockIpSet"]["Properties"]["Addresses"] == []
    groups = {k for k, v in R.items() if v["Type"] == "AWS::WAFv2::RuleGroup"}
    assert groups == {"ShadowRuleGroup", "EnforceRuleGroup"}
    assert "Rules" not in R["EnforceRuleGroup"]["Properties"]            # it starts with no rules at all
    # the policy default is observe, and the halt flag is not a template resource (a stack update must not un-halt)
    assert json.loads(T["Parameters"]["PolicyDocument"]["Default"])["mode"] == "observe"
    assert "halt" not in json.dumps({k: v for k, v in R.items() if v["Type"] == "AWS::SSM::Parameter"})


def test_shadow_group_holds_only_count_rules_and_the_acl_forces_count():
    for rule in R["ShadowRuleGroup"]["Properties"]["Rules"]:
        assert rule["Action"] == {"Count": {}}
    acl = R["TestWebAcl"]["Properties"]
    refs = [r for r in acl["Rules"] if "RuleGroupReferenceStatement" in r["Statement"]]
    assert len(refs) == len(acl["Rules"]) == 2
    for r in refs:     # the test ACL forces BOTH groups to Count, so nothing in it can block whatever the policy says
        assert r["OverrideAction"] == {"Count": {}} and "Action" not in r
    assert {r["Statement"]["RuleGroupReferenceStatement"]["Arn"]["Fn::GetAtt"][0] for r in refs} == {"ShadowRuleGroup", "EnforceRuleGroup"}
    assert R["TestWebAcl"]["Condition"] == "CreateTestAcl"
    # every shadow rule exempts the never-block set
    for rule in R["ShadowRuleGroup"]["Properties"]["Rules"]:
        assert {"NotStatement": {"Statement": {"IPSetReferenceStatement": {"Arn": {"Fn::GetAtt": ["NeverBlockIpSet", "Arn"]}}}}} in rule["Statement"]["AndStatement"]["Statements"]


NFW_ACTIONS = {"network-firewall:DescribeRuleGroup", "network-firewall:UpdateRuleGroup"}
MODULE_ACTIONS = {"NormaliseRole": {"lambda:InvokeFunction"}, "ApplyRole": NFW_ACTIONS, "KillRole": NFW_ACTIONS | {"ec2:DeleteNetworkAclEntry", "ec2:DescribeNetworkAcls", "dynamodb:Query", "dynamodb:PutItem"}}      # the kill switch also removes REFLEX's own NACL entries (0.2.1)      # added when approval mode B is installed (it may invoke the one mint function)


@pytest.mark.parametrize("role", sorted(ROLES))
def test_each_role_has_exactly_its_actions(role):
    got = set()
    for st in cfn.role_statements(T, role):
        if st["Effect"] == "Allow":
            got |= set(cfn.as_list(st["Action"]))
    assert got == EXPECTED_ACTIONS[role]


@pytest.mark.parametrize("role", sorted(ROLES))
def test_each_role_with_the_optional_modules_installed(role):
    got = set()
    for st in cfn.role_statements(T, role, cfn.params_on(T)):
        if st["Effect"] == "Allow":
            got |= set(cfn.as_list(st["Action"]))
    assert got == EXPECTED_ACTIONS[role] | MODULE_ACTIONS.get(role, set())


def test_no_wildcard_actions_and_no_star_resource_on_a_write():
    for role in ROLES:
        for st in cfn.role_statements(T, role):
            if st["Effect"] != "Allow":
                continue
            for a in cfn.as_list(st["Action"]):
                assert not a.endswith("*"), (role, a)
                assert not a.startswith(("iam:", "network-firewall:")), (role, a)
                assert not a.startswith("ec2:") or (role, a) in (("NaclRole", "ec2:CreateNetworkAclEntry"), ("NaclRole", "ec2:DeleteNetworkAclEntry"), ("NaclRole", "ec2:DescribeNetworkAcls")), (role, a)
                assert not a.startswith("bedrock:") or (role, a) == ("ProposeRole", "bedrock:InvokeModel"), (role, a)
                if "*" in cfn.as_list(st["Resource"]):
                    assert (role, a) in (("ApplyRole", "wafv2:CheckCapacity"), ("CheckRole", "wafv2:ListWebACLs"), ("NaclRole", "ec2:DescribeNetworkAcls")), (role, a)
    # one function reaches the model, and only the one model named at install
    text = (ROOT / "template.yaml").read_text().replace("bedrock:*", "")
    assert text.count("bedrock:InvokeModel") == 2 and "foundation-model/${ModelId}" in text and "foundation-model/${EscalationModelId}" in text


def test_only_the_apply_role_can_write_a_firewall_object():
    for role in ROLES:
        acts = set()
        for st in cfn.role_statements(T, role):
            if st["Effect"] == "Allow":
                acts |= set(cfn.as_list(st["Action"]))
        writes = {a for a in acts if a.startswith("wafv2:") and a.split(":")[1].startswith(("Update", "Create", "Delete", "Put", "Associate"))}
        assert writes == (set() if role not in WRITERS else {"wafv2:UpdateRuleGroup", "wafv2:UpdateIPSet"} if role != "FastLaneRole" else {"wafv2:UpdateIPSet"}), role
    # nobody else can even read the rule group; the validator reads only the never-block set
    assert EXPECTED_ACTIONS["ValidateRole"] & {"wafv2:GetRuleGroup"} == set()


WRITERS = {"ApplyRole", "KillRole", "FastLaneRole"}      # the only roles that may write a firewall object; the fast lane's can update the block set and nothing else


def design_apply_role():
    text = (ROOT / "docs" / "design.md").read_text()
    i = text.index("### The apply role's permissions")
    block = re.search(r"```json\n(.*?)\n```", text[i:], re.S).group(1)
    return json.loads(block)["Statement"]


def test_apply_role_matches_design_section_8():
    ours = {s["Sid"]: s for s in cfn.role_statements(T, "ApplyRole") if "Sid" in s}
    seen = set()
    for d in design_apply_role():
        if d["Sid"] == "OwnNetworkFirewallGroupsOnly":
            assert d["Sid"] not in ours       # present only when the optional module is installed
            continue
        o = ours[d["Sid"]]
        seen.add(d["Sid"])
        assert o["Effect"] == d["Effect"]
        assert cfn.as_list(o["Action"]) == cfn.as_list(d["Action"]), d["Sid"]
        assert cfn.as_list(o["Resource"]) == cfn.as_list(d["Resource"]), d["Sid"]      # now including the enforce group and the block set
    assert {"OwnNetworkFirewallGroupsOnly"} <= {s["Sid"] for s in cfn.role_statements(T, "ApplyRole", cfn.params_on(T)) if "Sid" in s}       # tested in test_step23_nfw
    assert seen == {"OwnWafRuleGroupsOnly", "OwnIpSetsOnly", "ReadNeverBlock", "CapacityCheck", "NeverTheCustomersObjects"}
    # beyond the design's JSON, "write access to the snapshot bucket and the ledger table": exactly these
    extras = {s["Sid"] for s in ours.values()} - seen
    assert extras == {"WriteSnapshots", "ReadSnapshotsForRollback", "WriteAlertsAndLastWrite", "ReadPolicyAndHaltFlag", "LedgerReadWrite", "ReadApprovalRecords", "OwnLogs", "NeverInvokeApprove"}


# ---- the write role cannot touch anything but the product's own objects ----------------------
W = "arn:aws:wafv2:us-east-1:111122223333:regional/"


@pytest.mark.parametrize("action,resource,expected", [
    ("wafv2:UpdateRuleGroup", W + "rulegroup/example-fw-shadow/abc", True),
    ("wafv2:GetRuleGroup", W + "rulegroup/example-fw-shadow/abc", True),
    ("wafv2:UpdateIPSet", W + "ipset/example-fw-watch/abc", True),
    ("wafv2:GetIPSet", W + "ipset/example-fw-never-block/abc", True),
    ("wafv2:CheckCapacity", "*", True),
    ("wafv2:UpdateIPSet", W + "ipset/example-fw-never-block/abc", False),      # cannot edit the customer's list
    ("wafv2:UpdateIPSet", W + "ipset/customer-office/abc", False),
    ("wafv2:UpdateRuleGroup", W + "rulegroup/customer-rules/abc", False),
    ("wafv2:UpdateRuleGroup", W + "rulegroup/example-fw-shadow-evil/abc", False),
    ("wafv2:UpdateRuleGroup", "arn:aws:wafv2:us-east-1:" + "9" * 12 + ":regional/rulegroup/example-fw-shadow/abc", False),
    ("wafv2:UpdateRuleGroup", W + "rulegroup/example-fw-enforce/abc", True),
    ("wafv2:GetRuleGroup", W + "rulegroup/example-fw-enforce/abc", True),
    ("wafv2:UpdateRuleGroup", W + "rulegroup/example-fw-enforce-evil/abc", False),
    ("wafv2:UpdateIPSet", W + "ipset/example-fw-block/abc", True),
    ("wafv2:UpdateIPSet", W + "ipset/example-fw-block-evil/abc", False),
    ("wafv2:DeleteRuleGroup", W + "rulegroup/example-fw-enforce/abc", False),
    ("wafv2:DeleteIPSet", W + "ipset/example-fw-block/abc", False),
    ("wafv2:UpdateWebACL", W + "webacl/customer-acl/abc", False),
    ("wafv2:AssociateWebACL", W + "webacl/customer-acl/abc", False),
    ("ssm:PutParameter", "arn:aws:ssm:us-east-1:111122223333:parameter/example-fw/halt", False),
    ("ssm:GetParameter", "arn:aws:ssm:us-east-1:111122223333:parameter/example-fw/halt", True),
    ("ssm:GetParameter", "arn:aws:ssm:us-east-1:111122223333:parameter/customer/other", False),
    ("wafv2:UpdateWebACL", W + "webacl/customer-acl/abc", False),
    ("wafv2:UpdateWebACL", W + "webacl/example-fw-test/abc", False),
    ("wafv2:AssociateWebACL", W + "webacl/customer-acl/abc", False),
    ("wafv2:DeleteWebACL", W + "webacl/customer-acl/abc", False),
    ("wafv2:CreateRuleGroup", W + "rulegroup/example-fw-shadow/abc", False),
    ("wafv2:DeleteRuleGroup", W + "rulegroup/example-fw-shadow/abc", False),
    ("wafv2:CreateIPSet", W + "ipset/example-fw-watch/abc", False),
    ("wafv2:DeleteIPSet", W + "ipset/example-fw-watch/abc", False),
    ("wafv2:PutLoggingConfiguration", W + "webacl/customer-acl/abc", False),
    ("wafv2:DeleteLoggingConfiguration", W + "webacl/customer-acl/abc", False),
    ("wafv2:PutPermissionPolicy", "*", False),
    ("ssm:PutParameter", "arn:aws:ssm:us-east-1:111122223333:parameter/example-fw/policy", False),
    ("ssm:GetParameter", "arn:aws:ssm:us-east-1:111122223333:parameter/example-fw/policy", True),
    ("bedrock:InvokeModel", "*", False),
    ("iam:PassRole", "*", False),
    ("iam:PutRolePolicy", "*", False),
    ("network-firewall:UpdateRuleGroup", "*", False),
    ("ec2:CreateNetworkAclEntry", "*", False),
])
def test_apply_role_cannot_touch_anything_but_its_own_rule_group_and_ip_set(action, resource, expected):
    assert allows("ApplyRole", action, resource) is expected


# the kill role is fenced the same way on the firewall, and may write only the halt flag among settings
@pytest.mark.parametrize("action,resource,expected", [
    ("wafv2:UpdateRuleGroup", W + "rulegroup/example-fw-shadow/abc", True),
    ("wafv2:UpdateRuleGroup", W + "rulegroup/example-fw-enforce/abc", True),
    ("wafv2:UpdateIPSet", W + "ipset/example-fw-watch/abc", True),
    ("wafv2:UpdateIPSet", W + "ipset/example-fw-block/abc", True),
    ("wafv2:UpdateIPSet", W + "ipset/example-fw-never-block/abc", False),
    ("wafv2:UpdateRuleGroup", W + "rulegroup/customer-rules/abc", False),
    ("wafv2:UpdateRuleGroup", "arn:aws:wafv2:us-east-1:" + "9" * 12 + ":regional/rulegroup/example-fw-enforce/abc", False),
    ("wafv2:UpdateWebACL", W + "webacl/customer-acl/abc", False),
    ("wafv2:AssociateWebACL", W + "webacl/customer-acl/abc", False),
    ("wafv2:DeleteRuleGroup", W + "rulegroup/example-fw-enforce/abc", False),
    ("wafv2:PutLoggingConfiguration", W + "webacl/customer-acl/abc", False),
    ("ssm:PutParameter", "arn:aws:ssm:us-east-1:111122223333:parameter/example-fw/halt", True),
    ("ssm:PutParameter", "arn:aws:ssm:us-east-1:111122223333:parameter/example-fw/policy", False),
    ("ssm:GetParameter", "arn:aws:ssm:us-east-1:111122223333:parameter/example-fw/policy", False),
    ("dynamodb:PutItem", "*", False), ("dynamodb:Query", "*", False),       # no ledger
    ("sqs:SendMessage", "*", False), ("sns:Publish", "*", False),            # no queues, no topic
    ("bedrock:InvokeModel", "*", False), ("lambda:InvokeFunction", "*", False), ("iam:PassRole", "*", False),
])
def test_kill_role_is_fenced_and_independent_of_the_agent(action, resource, expected):
    assert allows("KillRole", action, resource) is expected


def test_kill_role_updates_the_same_named_resources_as_apply():
    ours = {s["Sid"]: s for s in cfn.role_statements(T, "KillRole") if "Sid" in s}
    apply_ = {s["Sid"]: s for s in cfn.role_statements(T, "ApplyRole") if "Sid" in s}
    for sid in ("OwnWafRuleGroupsOnly", "OwnIpSetsOnly"):                # design: "kill: update the same named resources as apply"
        assert ours[sid]["Action"] == apply_[sid]["Action"] and ours[sid]["Resource"] == apply_[sid]["Resource"]
    # its explicit Deny names the same customer objects
    deny_a = {x for s in apply_.values() if s["Effect"] == "Deny" for x in cfn.as_list(s["Action"])}
    deny_k = {x for s in ours.values() if s["Effect"] == "Deny" for x in cfn.as_list(s["Action"])}
    assert deny_a - deny_k == set() or deny_a - deny_k == {"ssm:PutParameter"}


def test_breaker_can_only_invoke_the_kill_function_and_check_cannot_write_a_firewall():
    kill_arn = "arn:aws:lambda:us-east-1:111122223333:function:example-fw-kill"
    assert allows("BreakerRole", "lambda:InvokeFunction", kill_arn)
    assert not allows("BreakerRole", "lambda:InvokeFunction", kill_arn.replace("-kill", "-apply"))
    assert not any(a.startswith("wafv2:") for s in cfn.role_statements(T, "BreakerRole") for a in cfn.as_list(s["Action"]))
    assert not allows("CheckRole", "wafv2:UpdateRuleGroup", W + "rulegroup/example-fw-enforce/abc")
    assert not allows("CheckRole", "wafv2:UpdateWebACL", W + "webacl/customer-acl/abc")
    assert allows("CheckRole", "wafv2:GetWebACL", W + "webacl/customer-acl/abc") and allows("CheckRole", "wafv2:ListWebACLs", "*")
    # the kill function has no timer and no queue: it runs only when invoked
    assert "Events" not in R["KillFunction"]["Properties"]
    assert R["BreakerFunction"]["Properties"]["Environment"]["Variables"]["KILL_FUNCTION"] == {"Fn::Sub": "${Prefix}-kill"}


def test_deny_beats_a_widened_allow():
    """A later careless edit that widens an Allow still cannot reach the customer's web ACL."""
    import copy
    t2 = copy.deepcopy(T)
    t2["Resources"]["ApplyRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"].append(
        {"Sid": "Careless", "Effect": "Allow", "Action": "wafv2:*", "Resource": "*"})
    st = cfn.role_statements(t2, "ApplyRole")

    def ok(action, res):
        allowed = False
        for s in st:
            if any(fnmatchcase(action, a) for a in cfn.as_list(s["Action"])) and any(fnmatchcase(res, r) for r in cfn.as_list(s["Resource"])):
                if s["Effect"] == "Deny":
                    return False
                allowed = True
        return allowed
    assert ok("wafv2:UpdateWebACL", W + "webacl/customer-acl/abc") is False
    assert ok("wafv2:UpdateRuleGroup", W + "rulegroup/anything/abc") is True      # the Allow itself did widen


def test_no_role_can_read_another_roles_secret_or_the_model():
    for role in ROLES:
        if role not in ("DeliverRole", "SlackRole", "TeamsRole", "SplunkRole", "ElasticRole"):
            assert not allows(role, "secretsmanager:GetSecretValue", "*")
        assert not allows(role, "bedrock:InvokeModel", "*")        # even the propose role: only its one named model


def test_functions_have_their_own_role_and_no_inbound_door():
    """With the defaults nothing in the stack listens for a connection from outside; the one door (approval mode B) exists only behind its condition."""
    fns = {k: v for k, v in R.items() if v["Type"] == "AWS::Serverless::Function"}
    roles = [v["Properties"]["Role"]["Fn::GetAtt"][0] for v in fns.values()]
    assert len(roles) == len(set(roles)) == len(ROLES) - len(PEOPLE_ROLES) - len(SERVICE_ROLES)      # one role per function; the people's role and the log tap's two have none
    assert {v["Properties"]["Role"]["Fn::GetAtt"][0] for v in fns.values()} == set(ROLES) - PEOPLE_ROLES - SERVICE_ROLES
    for k, v in fns.items():
        assert v["Properties"]["Handler"].startswith("reflex.handlers.")
        assert callable(getattr(handlers, v["Properties"]["Handler"].split(".")[-1])), k
        assert "FunctionUrlConfig" not in v["Properties"]
        for ev in v["Properties"].get("Events", {}).values():
            if ev["Type"] == "Api":
                assert k == "LinkFunction" and v["Condition"] == "ApprovalLink"        # the one door, and only when it is switched on
                assert ev["Properties"]["Path"] == "/a/{token}" and ev["Properties"]["Method"] in ("GET", "POST")
            else:
                assert ev["Type"] in ("Schedule", "SQS")
    assert T["Globals"]["Function"]["ReservedConcurrentExecutions"] == 1
    door = {k for k, v in R.items() if "ApiGateway" in v["Type"] or v["Type"] in ("AWS::Serverless::Api", "AWS::WAFv2::WebACLAssociation")}
    assert door == {"LinkApi", "LinkWebAclAssociation"} and all(R[k]["Condition"] == "ApprovalLink" for k in door)
    assert T["Parameters"]["ApprovalLinkEnabled"]["Default"] == "false" and T["Parameters"]["ApprovalLinkSecretArn"]["Default"] == ""
    assert not cfn.condition("ApprovalLink", T, cfn.defaults(T)) and cfn.condition("ApprovalLink", T, cfn.params_on(T))


def test_buckets_are_locked_down():
    for k, v in R.items():
        if v["Type"] != "AWS::S3::Bucket":
            continue
        p = v["Properties"]
        assert all(p["PublicAccessBlockConfiguration"].values()) and len(p["PublicAccessBlockConfiguration"]) == 4, k
        assert p["BucketEncryption"], k
        pol = R[k + "Policy"]["Properties"]["PolicyDocument"]["Statement"][0]
        assert pol["Effect"] == "Deny" and pol["Condition"] == {"Bool": {"aws:SecureTransport": "false"}}, k
    assert R["LogBucket"]["Properties"]["BucketName"]["Fn::Sub"].startswith("aws-waf-logs-")
    assert R["SnapshotBucket"]["Properties"]["VersioningConfiguration"] == {"Status": "Enabled"}


def test_flow_log_format_is_the_one_the_code_reads():
    assert R["TestVpcFlowLog"]["Properties"]["LogFormat"] == FLOW_FORMAT
    assert R["TestVpcFlowLog"]["Condition"] == "HasVpc"


def test_no_secret_value_in_the_template():
    text = (ROOT / "template.yaml").read_text().lower().replace("passwordlength", "")      # the property of the generated link key (a length, not a value)
    for bad in ("akia", "password", "api_key", "hooks.slack", "begin private key"):
        assert bad not in text
    assert "WebhookSecretArn" in T["Parameters"] and "WEBHOOK_SECRET_ARN" not in json.dumps(T["Globals"])
    assert re.fullmatch(r"\d{12}", "111122223333")


def test_the_rule_group_is_not_wired_to_a_customer_acl_by_the_agent():
    # the template creates only a test ACL (optional); the Outputs tell the customer to attach by hand
    assert {k for k, v in R.items() if v["Type"] == "AWS::WAFv2::WebACL"} == {"TestWebAcl", "LinkWebAcl"}      # the second is mode B's own, behind its condition
    assert "by hand" in T["Outputs"]["ShadowRuleGroupArn"]["Description"]


# ---- the fast lane (0.3.0) -----------------------------------------------------------------------------------------
def design_fast_role():
    text = (ROOT / "docs" / "design.md").read_text()
    i = text.index("### The fast lane role's permissions")
    return json.loads(re.search(r"```json\n(.*?)\n```", text[i:], re.S).group(1))["Statement"]


def test_fast_lane_role_matches_design_section_8():
    ours = {s["Sid"]: s for s in cfn.role_statements(T, "FastLaneRole") if "Sid" in s}
    seen = set()
    for d in design_fast_role():
        o = ours[d["Sid"]]
        seen.add(d["Sid"])
        assert o["Effect"] == d["Effect"]
        assert cfn.as_list(o["Action"]) == cfn.as_list(d["Action"]), d["Sid"]
        assert cfn.as_list(o["Resource"]) == cfn.as_list(d["Resource"]), d["Sid"]
    assert seen == {"WriteTheBlockSetOnly", "ReadTheBlockSetAndTheNeverBlockSet", "ReadTheEnforceGroupToSeeTheBlockRule", "NeverTheCustomersObjects"}
    assert {s["Sid"] for s in ours.values()} - seen == {"ReadPolicyAndHaltFlag", "ReadEstablishedClients", "WriteSnapshots", "WriteAlertsAndLastWrite", "LedgerRead",
                                                          "LedgerWrite", "LedgerCounts", "NeverInvokeApprove", "OwnLogs"}


@pytest.mark.parametrize("action,resource,expected", [
    ("wafv2:UpdateIPSet", W + "ipset/example-fw-block/abc", True),
    ("wafv2:UpdateIPSet", W + "ipset/example-fw-watch/abc", False),
    ("wafv2:UpdateIPSet", W + "ipset/example-fw-never-block/abc", False),         # it can read the customer's list and never change it
    ("wafv2:UpdateIPSet", W + "ipset/example-fw-block-evil/abc", False),
    ("wafv2:GetIPSet", W + "ipset/example-fw-never-block/abc", True),
    ("wafv2:GetIPSet", W + "ipset/example-fw-watch/abc", False),
    ("wafv2:GetRuleGroup", W + "rulegroup/example-fw-enforce/abc", True),
    ("wafv2:GetRuleGroup", W + "rulegroup/example-fw-shadow/abc", False),
    ("wafv2:UpdateRuleGroup", W + "rulegroup/example-fw-enforce/abc", False),     # it can write no rule
    ("wafv2:UpdateRuleGroup", W + "rulegroup/example-fw-shadow/abc", False),
    ("wafv2:UpdateWebACL", W + "webacl/customer-acl/abc", False),
    ("wafv2:DeleteIPSet", W + "ipset/example-fw-block/abc", False),
    ("ssm:PutParameter", "arn:aws:ssm:us-east-1:111122223333:parameter/example-fw/halt", False),
    ("ssm:PutParameter", "arn:aws:ssm:us-east-1:111122223333:parameter/example-fw/policy", False),
    ("ssm:GetParameter", "arn:aws:ssm:us-east-1:111122223333:parameter/example-fw/halt", True),
    ("ec2:CreateNetworkAclEntry", "*", False), ("network-firewall:UpdateRuleGroup", "*", False), ("bedrock:InvokeModel", "*", False), ("iam:PassRole", "*", False),
    ("lambda:InvokeFunction", "arn:aws:lambda:us-east-1:111122223333:function:example-fw-approve", False),
])
def test_fast_lane_role_is_fenced(action, resource, expected):
    assert allows("FastLaneRole", action, resource) is expected


def test_fast_lane_ledger_access_is_by_partition_key():
    st = {s["Sid"]: s for s in cfn.role_statements(T, "FastLaneRole")}
    assert st["LedgerRead"]["Condition"]["ForAllValues:StringLike"]["dynamodb:LeadingKeys"] == ["p-*", "resource-*"]
    assert st["LedgerWrite"]["Condition"]["ForAllValues:StringLike"]["dynamodb:LeadingKeys"] == ["p-*", "fast-seen-*", "fast-obs-*"]


def test_the_fast_lane_is_off_by_default_and_everything_of_it_is_behind_one_switch():
    assert T["Parameters"]["FastLane"]["Default"] == "false"
    assert not cfn.condition("FastLaneOn", T, cfn.defaults(T)) and cfn.condition("FastLaneOn", T, cfn.params_on(T))
    mine = {k for k, v in R.items() if k.startswith("Fast")}
    assert {"FastLogGroup", "FastLogGroupPolicy", "FastTrigger", "FastTap", "FastTapStream", "FastLanePermissionLogs", "FastGuardDutyRule", "FastLanePermissionEvents",
            "FastLaneRole", "FastTapSubscriptionRole", "FastTapRole", "FastLaneFunction", "FastLaneErrorsAlarm", "FastLaneLogs"} <= mine
    assert all(R[k].get("Condition") == "FastLaneOn" for k in mine)
    assert json.loads(T["Parameters"]["PolicyDocument"]["Default"]).get("fast_lane") is None          # the policy's own switch is off too (default `off`)
    assert R["TestWebAclLogging"]["Properties"]["LogDestinationConfigs"][0]["Fn::If"][0] == "FastLaneOn"        # S3 as before when it is off


def test_the_fast_lanes_filters_and_tap_say_what_the_design_says():
    from reflex import rulebuilder as rb
    f = R["FastTrigger"]["Properties"]
    assert rb.LABEL_DECOY in f["FilterPattern"] and rb.LABEL_HONEY in f["FilterPattern"]           # only labelled records reach the function
    assert R["FastTap"]["Properties"]["FilterPattern"] == ""                                       # every record goes to the tap that feeds the slow lane
    g = R["FastLogGroup"]["Properties"]
    assert g["LogGroupName"] == {"Fn::Sub": "aws-waf-logs-${Prefix}-fast"}                         # WAF requires the aws-waf-logs- prefix
    s3 = R["FastTapStream"]["Properties"]["ExtendedS3DestinationConfiguration"]
    prefix = cfn.resolve(s3["Prefix"], T)
    assert prefix.startswith("AWSLogs/111122223333/WAFLogs/") and "/WAFLogs/" in prefix           # the slow lane lists AWSLogs/ and reads keys that contain /WAFLogs/
    assert s3["CompressionFormat"] == "GZIP"
    kinds = [p["Type"] for p in s3["ProcessingConfiguration"]["Processors"]]
    assert kinds == ["Decompression", "CloudWatchLogProcessing", "AppendDelimiterToRecord"]       # one WAF record a line, as the slow lane's reader expects
    rule = R["FastGuardDutyRule"]["Properties"]["EventPattern"]
    assert rule["detail"]["severity"] == [{"numeric": [">=", 7]}]
    fn = R["FastLaneFunction"]["Properties"]
    assert fn["Handler"] == "reflex.handlers.fast_handler" and not fn.get("Events")
    tap = {s["Sid"]: s for s in cfn.role_statements(T, "FastTapRole")}
    assert cfn.as_list(tap["WriteLogsAndErrors"]["Resource"])[0].startswith("<LogBucket.Arn>/AWSLogs/111122223333/WAFLogs/")


# ---- the risk scorer (docs/risk-design.md, 0.4.0): optional, off by default, observe only
def test_the_risk_scorer_is_off_by_default_and_everything_of_it_is_behind_one_switch():
    assert T["Parameters"]["Risk"]["Default"] == "false"
    assert not cfn.condition("RiskOn", T, cfn.defaults(T)) and cfn.condition("RiskOn", T, cfn.params_on(T))
    mine = {"RiskTable", "RiskDeadLetterQueue", "RiskQueue", "RiskQueuePolicy", "RiskQueueAgeAlarm", "RiskLogs", "RiskRole", "RiskFunction"}
    assert all(R[k].get("Condition") == "RiskOn" for k in mine)
    assert T["Globals"]["Function"]["Environment"]["Variables"]["RISK_ENABLED"] == {"Ref": "Risk"}
    assert json.loads(T["Parameters"]["PolicyDocument"]["Default"]).get("risk") is None          # the policy's own switch is off too (contracts default `off`)
    assert R["LogBucket"]["Properties"]["NotificationConfiguration"]["Fn::If"][0] == "RiskOn"    # no notification, no queue traffic, when it is off


def test_the_risk_role_can_touch_no_firewall_no_model_no_parameter_write_and_no_other_table():
    st = {s["Sid"]: s for s in cfn.role_statements(T, "RiskRole", cfn.params_on(T))}
    deny = st["NeverTheFirewallsOrTheModelOrTheParameters"]
    assert deny["Effect"] == "Deny" and {"wafv2:*", "network-firewall:*", "ec2:*", "iam:*", "bedrock:*", "ssm:PutParameter"} <= set(cfn.as_list(deny["Action"]))
    assert st["NeverInvokeApprove"]["Effect"] == "Deny"
    tbl = cfn.as_list(st["OwnTable"]["Resource"])
    assert len(tbl) == 2 and all("RiskTable" in r for r in tbl)                                   # the risk table and its one index, never the ledger
    assert cfn.as_list(st["ReadPolicy"]["Resource"])[0].endswith("parameter/example-fw/policy")
    assert cfn.as_list(st["WakeNormalise"]["Resource"])[0].endswith("function:example-fw-normalise")
    q = R["RiskQueue"]["Properties"]
    assert q["VisibilityTimeout"] >= 720 and q["RedrivePolicy"]["maxReceiveCount"] == 5
    sched = R["RiskFunction"]["Properties"]["Events"]
    assert sched["Queue"]["Properties"]["FunctionResponseTypes"] == ["ReportBatchItemFailures"]


def test_the_risk_table_in_the_template_is_the_table_the_tests_run_against():
    import awsenv
    p = R["RiskTable"]["Properties"]
    assert {k["AttributeName"] for k in p["KeySchema"]} == {"pk", "sk"} and p["TimeToLiveSpecification"]["AttributeName"] == "ttl"
    g = p["GlobalSecondaryIndexes"][0]
    assert g["IndexName"] == "open-index" and [k["AttributeName"] for k in g["KeySchema"]] == ["gsi_open", "updated"]


def design_risk_role():
    text = (ROOT / "docs" / "design.md").read_text()
    i = text.index("### The risk role's permissions")
    return json.loads(re.search(r"```json\n(.*?)\n```", text[i:], re.S).group(1))["Statement"]


def test_risk_role_matches_design_section_8():
    ours = {s["Sid"]: s for s in cfn.role_statements(T, "RiskRole", cfn.params_on(T)) if "Sid" in s}
    seen = set()
    for d in design_risk_role():
        o = ours[d["Sid"]]
        seen.add(d["Sid"])
        assert o["Effect"] == d["Effect"]
        assert cfn.as_list(o["Action"]) == cfn.as_list(d["Action"]), d["Sid"]
        got = [r.replace("<RiskTable.Arn>", "arn:aws:dynamodb:us-east-1:111122223333:table/example-fw-risk") for r in cfn.as_list(o["Resource"])]
        assert got == cfn.as_list(d["Resource"]), d["Sid"]
    assert seen == {"OwnTable", "NeverTheFirewallsOrTheModelOrTheParameters", "NeverInvokeApprove"}
    assert {s for s in ours} - seen == {"OwnQueue", "ReadLogObjects", "ReadSlowLaneSummariesFindingsAndOwnFiles", "ListWork", "WriteFindingsAndOwnFiles", "ReadPolicy", "ReadFirstSeen", "WakeNormalise", "OwnLogs"}


def test_the_apply_role_reads_only_the_tool_token_brake_and_only_when_the_scorer_is_installed():
    off = {s["Sid"] for s in cfn.role_statements(T, "ApplyRole") if "Sid" in s}
    on = {s["Sid"]: s for s in cfn.role_statements(T, "ApplyRole", cfn.params_on(T)) if "Sid" in s}
    assert "ReadToolTokenBrake" not in off
    assert cfn.as_list(on["ReadToolTokenBrake"]["Resource"])[0].endswith("/risk/brake.json") and on["ReadToolTokenBrake"]["Action"] == "s3:GetObject"
    risk = {s["Sid"]: s for s in cfn.role_statements(T, "RiskRole", cfn.params_on(T)) if "Sid" in s}
    assert any(r.endswith("/established/*") for r in cfn.as_list(risk["ReadSlowLaneSummariesFindingsAndOwnFiles"]["Resource"]))
