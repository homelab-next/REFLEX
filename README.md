# REFLEX

REFLEX is a standalone agentic firewall for one AWS account. It is installed into the customer's account with one SAM/CloudFormation template, runs entirely inside that account, and sends out only the messages the customer configures. AWS WAF itself enforces; REFLEX only reads logs and writes rules. The full design is in [`docs/design.md`](docs/design.md); the four data contracts are in [`docs/contracts.md`](docs/contracts.md).

**Status: the first slice, built and tested on a laptop. It has never been deployed to any AWS account and has never run against real traffic.** Treat every AWS-facing detail as unproven until it has run in a throwaway account (see "What is unproven").

## What the first slice does

Steps 1 to 9 of the design's build order, all plain Python 3 (standard library plus boto3 in the Lambda):

1. Four contracts with checkers: proposal, ledger record, first-seen record, policy document.
2. SUMMARISE for WAF logs into a bounded summary (counts, top values, per-fingerprint actor rows). Every string from a log is cut, stripped of control characters, and never interpreted.
3. Three level-0 heuristics: loud address, probing, decoy hit.
4. VALIDATE and the rule builder: schema, limits, evidence looked up in the summary (no claimed count is trusted), the never-block list, the decoy pre-check, capacity estimate; rules are built as "condition AND NOT in the never-block set" and carry the action Count.
5. Replay and shadow scoring from stored logs, with the four proxies (established clients, known-good, breadth, protected paths).
6. APPLY: writes a decoy rule into the Count-only shadow rule group and addresses into the watch IP set, with an S3 snapshot first, a ledger row after, and WAF's lock token. A hand edit makes the write fail; the product then stops writing to that object and says so.
7. Events: a pinned OCSF profile, a date-named JSON-lines archive, and an HTTPS webhook connector (HMAC-signed, secret from Secrets Manager).
8. VPC Flow Log summary, the first-seen table, and the first-time-outbound-SSH (port 22) finding with a learning period and a "relearning" alert in place of a flood.
9. `template.yaml`: buckets, tables, one role per function, the shadow rule group, a watch set, the customer's never-block set, an optional test web ACL whose reference to the shadow group is forced to Count, WAF logging, optional flow logs for a test VPC, the timer chain, the fan-out topic, queue and deliver function.

## What the first slice does NOT do

**It blocks nothing.** There is no enforce rule group, no block IP set, no Block action anywhere (a test walks the template and the rule builder for one), no web ACL change on the customer's ACL, no NACL or Network Firewall change, no promotion, no expiry, no roll back, no kill switch, no approval flow. There is no model: level 0, heuristics only. The decoy only counts, the outbound-SSH finding is only an alert, and a scored rule is only scored. Path mutation, rotating actor, rate limits, GuardDuty as a source, email/Slack, alarms and the weekly report come in later steps.

## Running the tests

No AWS account, credentials or network access are needed. The tests set fake credentials and a fake region, and the AWS calls run against [moto](https://github.com/getmoto/moto), an in-memory imitation.

```
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

`cfn-lint` is in the requirements and the template test runs it. The webhook test starts a throwaway local HTTPS receiver on the loopback interface (it needs `openssl`; otherwise that one test is skipped). Sample inputs are invented; see [`tests/fixtures/README.md`](tests/fixtures/README.md), which also lists the field names that could not be verified.

## Where things are

`src/reflex/`: `contracts`, `waf_summary`, `heuristics`, `validate`, `rulebuilder`, `scoring`, `apply`, `events`, `webhook`, `flow`, `first_seen` are plain Python; `aws_io.py` is the one file that calls AWS; `stages.py` and `handlers.py` wire the scheduled chain (summarise, first-seen, propose, validate, score, apply, normalise, each a minute after the last, handing over through the work bucket and the ledger).

## Choices where the design was unclear or wrong

- **IP sets are IPv4 or IPv6, not both.** The design has one watch set; WAF needs one per address family. The slice has an IPv4 watch set and refuses IPv6 proposals.
- **A single address cannot meet the 1% client-breadth mark on a small site**, so one address is exempt from the client-share check (a pattern rule is not); the check is "at most 1% of clients, and never fewer than one".
- **Replay and the decoy pre-check need raw logs, but the design's validate role has none.** They run in the score function (which has log access) as a step between validate and apply, so a proposal passes through two extra ledger states, `validated` then `cleared`.
- **The design's role table has no emitter, no policy reads and no work-bucket reads.** I added a `normalise` role (ledger read, archive write, SNS publish) and the plain least-privilege reads and writes each stage needs. The apply role's JSON matches design section 8 statement for statement, minus the Network Firewall allow and the enforce group and block set (which do not exist in the slice); a test compares it with the JSON in the design.
- **Aggregated TCP flags cannot tell an opener from a reply** (see the fixtures README). The SSH detection uses the ports as well.
- **A decoy rule is proposed only after the decoy was hit** (the evidence check needs a hit), so the first hit is seen in the logs and the rule counts later ones.
- **moto has no `CheckCapacity`**, so tests use a small hand-written stand-in; the real call is untested.
- **`UpdateRuleGroup` replaces the whole rule list**, and the stack owns the group: a later stack update will reset the agent's rules to the template's. The apply code reads the group before each write, so it works from what is there.
- **Reserved concurrency of 1 per function** (the design's cap on copies) can fail on a new account whose total concurrency limit is low. **Check** before the first deploy.

## What is unproven

Everything that touches a real AWS account: the template's deployment, the WAF rule JSON being accepted, log delivery formats and key layouts, flow log fields, the IAM resource ARN forms (including `global/` for CloudFront), the OCSF numbers, and costs. Section 16 of the design lists the open checks.

## Support and responsibility

Best effort, through issues, with no guaranteed response. This slice cannot block traffic, but later versions can: the user is responsible for the product's settings.

## Licence

Apache-2.0; see [`LICENSE`](LICENSE).
