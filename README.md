# REFLEX

REFLEX is a standalone agentic firewall for one AWS account. It is installed into the customer's account with one SAM/CloudFormation template, runs entirely inside that account, and sends out only the messages the customer configures. AWS WAF itself enforces; REFLEX only reads logs and writes rules. The full design is in [`docs/design.md`](docs/design.md); the four data contracts are in [`docs/contracts.md`](docs/contracts.md).

**Status: steps 1 to 13 of the design's build order, built and tested on a laptop. It has never been deployed to any AWS account and has never run against real traffic.** Treat every AWS-facing detail as unproven until it has run in a throwaway account (see "What is unproven").

## What it does

Steps 1 to 9 (the first slice, no blocking): four contracts with checkers; SUMMARISE for WAF logs (bounded, with per-address and per-fingerprint rows); level-0 heuristics; VALIDATE and the rule builder (never-block wrapping on every rule); replay and shadow scoring with the four proxies; APPLY to a Count-only shadow group and a watch IP set with snapshot, ledger row and lock token; a pinned OCSF event profile, an archive and an HTTPS webhook; VPC Flow Log summary, the first-seen table and the first-outbound-SSH finding; one SAM template with one role per function.

Steps 10 to 13 (added since):

10. **Attacker traits.** Path mutation and rotating-actor heuristics; rate limits (per address, or counted by JA4/JA3 fingerprint as a custom key and scoped to a path prefix) built, replayed and held in shadow; the automated-attacker sample (`waf_automated_attacker.jsonl` and the same traffic without rotation, which must not fire "rotating actor").
11. **Level 1.** `model.py` is the one file that calls the model (Bedrock Converse, no tools); `agent.py` builds a prompt from the summary only and parses the answer as data; the model id is an install parameter (`ModelId`, default `none`) and the policy must also say `model: one_agent`. Every test uses a fake model. The injection set, the token ceilings and refusal handling are tested; the propose role may call exactly one model id and nothing else.
12. **Enforcement, only if the customer says so.** An enforce rule group and a block IP set, both created EMPTY. Promotion by policy (only when `mode` is `enforce` and the halt flag is not set), the answering decoy with fixed responses, caps, customer-set expiry (a number or "never"), one-step roll back.
13. **It stops when told.** The kill switch (its own role and function, no ledger, no queue, no model), the circuit breaker, the drift check, the "connected to the web ACL?" check, and the drill (`tests/test_kill.py`): promote, pull the switch, assert every enforce rule is Count and the block set is empty.

**With the install defaults nothing blocks.** The policy mode defaults to `observe`, the enforce group and block set start empty, the test web ACL forces both groups to Count, and in `observe` or `halted` the promotion code makes no firewall call at all (tests count the writes). Blocking needs the customer to set `mode` to `enforce`, to attach the enforce group to the web ACL without the override, and to stay within the caps.

## What it does NOT do yet

No approval flow (step 14: anything that needs a person waits in state `waiting`), no email/Slack/Teams, no GuardDuty source, no weekly report, no heartbeat or alarms, no level 2 graph, no NACL or Network Firewall module. No discard stage: a shadow rule that scored badly stays in the Count-only shadow group. The CloudWatch alarm path to the kill switch is not built (the breaker function does the same job from the logs).

**Pulling the switch:** invoke the `<prefix>-kill` function (`{"reason": "..."}`), or let the breaker do it. **Resuming:** put any value other than `halted` into `/<prefix>/halt`; restoring the snapshots the kill switch took (`apply` function, `{"action": "rollback", "snapshot_key": "..."}`) puts the rules back as they were. The manual switch with no product at all is in the design (set the enforce group's reference in the web ACL to override to Count).

## Running the tests

No AWS account, credentials or network access are needed. The tests set fake credentials and a fake region, and the AWS calls run against [moto](https://github.com/getmoto/moto), an in-memory imitation.

```
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

`cfn-lint` is in the requirements and the template test runs it. The webhook test starts a throwaway local HTTPS receiver on the loopback interface (it needs `openssl`; otherwise that one test is skipped). Sample inputs are invented; see [`tests/fixtures/README.md`](tests/fixtures/README.md), which also lists the field names that could not be verified.

## Where things are

`src/reflex/`: `contracts`, `waf_summary`, `heuristics`, `validate`, `rulebuilder`, `scoring`, `apply`, `events`, `webhook`, `flow`, `first_seen` are plain Python; `aws_io.py` is the one file that calls AWS and `model.py` the one that calls the model; `agent.py` (level 1), `enforce.py` (promote, expire, roll back), `kill.py`, `breaker.py`, `checks.py` (drift and connected) and `alerts.py` came with steps 11 to 13; `stages.py` and `handlers.py` wire the scheduled chain (summarise, first-seen, propose, validate, score, apply, normalise, each a minute after the last, handing over through the work bucket and the ledger).

## Choices where the design was unclear or wrong

- **IP sets are IPv4 or IPv6, not both.** The design has one watch set; WAF needs one per address family. The slice has an IPv4 watch set and refuses IPv6 proposals.
- **A single address cannot meet the 1% client-breadth mark on a small site**, so one address is exempt from the client-share check (a pattern rule is not); the check is "at most 1% of clients, and never fewer than one".
- **The last-written digest of each object is a small object in the work bucket** (`lastwrite/<name>.json`), not a ledger row, because the kill switch must work without the ledger and the drift check must still recognise the kill switch's own writes.
- **The test fake for moto** replaces "no rules" and "no response bodies" in `UpdateRuleGroup` as the real service does (moto leaves them unchanged); see `tests/conftest.py`.
- **Replay and the decoy pre-check need raw logs, but the design's validate role has none.** They run in the score function (which has log access) as a step between validate and apply, so a proposal passes through two extra ledger states, `validated` then `cleared`.
- **Two more roles than the design's table, for step 13.** `breaker` (reads logs, may invoke only the kill function) and `check` (reads the product's four objects and the web ACLs, writes only alerts and a drift marker). The design's `kill` role is as written: the same firewall resources as apply, the halt flag (not the policy), two buckets, an explicit Deny on the customer's objects; no ledger. The section-8 comparison test checks the apply role against the design's JSON (now including the enforce group and block set) and the kill role against the apply role.
- **The design's role table has no emitter, no policy reads and no work-bucket reads.** I added a `normalise` role (ledger read, archive write, SNS publish) and the plain least-privilege reads and writes each stage needs. The apply role's JSON matches design section 8 statement for statement, minus the Network Firewall allow and the enforce group and block set (which do not exist in the slice); a test compares it with the JSON in the design.
- **Aggregated TCP flags cannot tell an opener from a reply** (see the fixtures README). The SSH detection uses the ports as well.
- **A decoy rule is proposed only after the decoy was hit** (the evidence check needs a hit), so the first hit is seen in the logs and the rule counts later ones.
- **moto has no `CheckCapacity`**, so tests use a small hand-written stand-in; the real call is untested.
- **`UpdateRuleGroup` replaces the whole rule list**, and the stack owns the group: a later stack update will reset the agent's rules to the template's. The apply code reads the group before each write, so it works from what is there.
- **Path mutation is "fast, small edits, and irregular".** The design says a feedback-driven probe is "less regular than a word-list scanner", so the heuristic also needs an irregular gap (coefficient of variation of the gaps at or above 0.15); the evenly spaced scanner and loud-address samples therefore do not trigger it. It runs on one address's run and on one fingerprint's run.
- **A rate limit by fingerprint counts the fingerprint and is scoped to a path prefix** (WAF custom aggregation key `JA4Fingerprint` or `JA3Fingerprint`, no match if absent; the prefix is a scope-down). `count_by` is `address`, `ja4_path` or `ja3_path`. The rate statement sits inside the same "AND NOT never-block set" wrapper as every rule, so the exemption is in the rule WAF evaluates. A limit below 10 is refused (WAF's lowest limit as I know it: **check**). Replay of a rate rule counts the requests past the limit per key per window; a fingerprint shared by honest browsers fails the established-client proxy.
- **Level 1 is off twice over.** The policy must say `model: one_agent` AND an install parameter `ModelId` must name a model; the propose role may call only that one model id. `graph` (level 2, v1.1) is not built and runs as level 0. The model is called through Bedrock's Converse API in plain words asking for JSON (structured output on Bedrock is a **check**); a stop reason of refusal, guardrail or content filter, an error, or an empty answer is "unavailable": heuristics only, one finding. The model never chooses an id, source, time or evidence check; its reason is cleaned like any untrusted text. Free-text tables (user agents, rule names) stay out of the prompt unless `model_limits.include_text` is set. Token ceilings per run, day and month are policy settings (`model_limits`); counts are plain ledger rows. The call is made only when a heuristic fired or the window is near a threshold.
- **Promotion never goes beyond one address or one decoy alone.** A rate limit (any count key), a range wider than `widest_range_v4_prefix`, and any proposal written by a model always wait for a person (state `waiting`; the approval path is step 14). The design lets a model propose "add one address to the watch set" but does not say a model's proposal may be blocked alone; the reading closest to the safety rules is that it may not.
- **The kill switch's "mode" lives in its own parameter, `/<prefix>/halt`.** The policy parameter is the customer's and the agent cannot write it, so the kill switch (step 13) writes a separate parameter; the stack does not create it (a stack update must not un-halt). Absent or any value but `halted` means not halted; a person resumes by putting another value.
- **Caps count what is in force.** `blocks_total` and `pattern_rules_total` count promoted rows now in force (an expired or rolled-back block no longer counts); `blocks_per_hour` and `pattern_rules_per_day` count promotions in the window. At a cap the agent stops, leaves the rest `scored`, and writes one alert.
- **Expiry is the customer's number or "never".** It is fixed when the block is made and recorded on the row (`expires_at`). Expiry runs in every mode, since taking a block away is always safe. A zero is refused.
- **A roll back restores one snapshot of one of the product's four objects** (a key naming anything else is refused). A decoy promotion writes two objects (enforce group, then shadow group), so its full reversal is two restores. It is a person's deliberate act, so it clears a drift stop on that object.
- **Reserved concurrency of 1 per function** (the design's cap on copies) can fail on a new account whose total concurrency limit is low. **Check** before the first deploy.
- **Approval (step 14) is one authenticated call to one function, and it releases a proposal; it never makes one.** `<prefix>-approve` takes `{"decision", "proposal_id", "content_hash"}` (or `{"action": "list"}`); the hash is the digest of the validated proposal that waits, so only exactly what was shown can be approved. Only a waiting row moves (to `approved` or `refused`); the promotion code, under the apply role and with every cap, the never-block list, the policy mode and the halt flag, is what then acts, so an approval in `observe` mode blocks nothing. There is no URL, no function URL and no API Gateway: the people's role (`<prefix>-approver`, trusted by this account's root, so you choose who may assume it) may invoke the approve and kill functions and read the ledger; every product role has an explicit Deny on invoking the approve function.
- **An approval does not lift the hard limits.** A range wider than a /24 is refused at promotion even if a person approved it, as is anything overlapping the never-block, proxy or known-good lists. An approved rate limit becomes a Block rate rule in the enforce group (the same rule as the counting one, inside the same "AND NOT never-block" wrapper); a refusal sends the proposal to the new discard stage.
- **Discard (step 14).** A `scored` row whose verdict is `fail` or `discard`, and a `refused` row, is removed from the shadow group or the watch set by the apply stage, in every mode (it only takes Count objects away), and its ledger row becomes `discarded`.
- **The severity floor is a number in the policy** (`alerts.severity_floor`, default 4, High). People are told of events at or above it, every approval request and every kill-switch or breaker event (those two are never capped), and, from step 16, the heartbeat and the weekly report. SIEM connectors receive everything. A daily cap (`alerts.max_per_day`, default 100) bounds the rest; past it one "alert cap reached" event goes out. The normalise stage marks each event on the fan-out topic (`alert=yes`); the Slack and Teams queues subscribe with a filter on that mark. Email is a separate topic and plain text, so the SIEM's JSON never lands in an inbox.
- **Chat messages are built from fixed words and re-cleaned fields.** The Teams payload is an adaptive-card message (what current Teams webhooks accept: **check**). The Slack or Teams URL is held in Secrets Manager as `{"url": "https://..."}`; HTTPS only, no redirects, no embedded credentials. I did not add a host allow-list because Teams' hosts vary (**check**).
- **The alarm path to the kill switch (step 14)** is a CloudWatch alarm on WAF's `BlockedRequests` for the web ACL and the rule that refers to the enforce group, an SNS topic, and a Lambda subscription to the kill function. Nothing in the alarm message is read: its arrival is the whole signal. The metric's dimensions are as I know them (**check**); it exists only when a web ACL name is given or the test ACL is created. The breaker still does the same job from the logs.

## What is unproven

Everything that touches a real AWS account: the template's deployment, the WAF rule JSON being accepted, log delivery formats and key layouts, flow log fields, the IAM resource ARN forms (including `global/` for CloudFront), the OCSF numbers, and costs. Section 16 of the design lists the open checks.

## Support and responsibility

Best effort, through issues, with no guaranteed response. The product can block real traffic once the customer sets `mode` to `enforce`: the user is responsible for the product's settings.

## Licence

Apache-2.0; see [`LICENSE`](LICENSE).
