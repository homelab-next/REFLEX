# REFLEX

REFLEX is a standalone agentic firewall for **one AWS account**. You install it with one template, it runs entirely inside your account, and the only things that leave are the messages you configure (events to a SIEM, alerts to people). **AWS WAF does the enforcing; REFLEX only reads logs and writes rules into two rule groups and three IP sets that it creates and owns.** A language model is optional, is never in the traffic path, and never calls AWS. The full design is in [`docs/design.md`](docs/design.md); the four data contracts are in [`docs/contracts.md`](docs/contracts.md).

**Status: version 0.1.0. Built and tested on a laptop against an in-memory imitation of AWS. It has never been deployed to any AWS account and has never seen real traffic.** Read "What is unproven" before you trust any AWS-facing detail, and run it first in a throwaway account or, at most, in `observe` mode as `docs/deploy-first-test.md` describes.

**With the install defaults nothing blocks.** The policy mode is `observe`, the enforce rule group and the block IP set start empty, and the optional test web ACL forces both rule groups to Count. Blocking needs you to set `mode` to `enforce` and to attach the enforce group to your web ACL without the Count override.

## What you need before you start

- An AWS account and credentials that can create IAM roles, S3 buckets, DynamoDB tables, Lambda functions, WAF objects, SNS and SQS. Use them to deploy, then put them away. A throwaway account or one you can afford to experiment in is best.
- A **billing alarm first** (Billing console, Budgets or CloudWatch). REFLEX costs about $20 to $30 a month in a small deployment (design section 11); the web ACL, an ALB and logging are on top. Every figure in the design is "about" and is for the US East region.
- The AWS CLI and the AWS SAM CLI, and Python 3.13 to build (or Docker, and `sam build --use-container`).
- A web ACL, or a place to attach one: **AWS WAF attaches only to CloudFront, an Application Load Balancer, API Gateway or a few other managed fronts, never to an EC2 instance directly.**
- Optional: an email address, a Slack or Teams incoming-webhook URL, a SIEM webhook, GuardDuty switched on, VPC Flow Logs for a VPC you name.

## Check what you downloaded

A release has three files and a list of their SHA-256 hashes. Put them in one folder and run:

```
sha256sum -c SHA256SUMS
```

Every line must say `OK`. Then read `template.yaml`: it is the one file that says everything REFLEX creates and every permission each of its functions has. The release is not signed; the checksums only tell you the files are the ones that were listed.

## Install

```
tar xzf reflex-0.1.0-source.tar.gz
cd reflex-0.1.0
sam build
sam deploy --stack-name reflex --resolve-s3 \
  --capabilities CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND \
  --parameter-overrides Prefix=example-fw Scope=REGIONAL CreateTestWebAcl=true AlertEmail=alerts@example.com
```

Use your own address for `AlertEmail` (AWS sends one confirmation link) or leave it out. The template creates only things named with your `Prefix`; it changes nothing that already exists. The parameters that matter:

| Parameter | Meaning |
|---|---|
| `Prefix` | Name prefix for everything created (3 to 20 characters, lower case). The other examples here use the default, `example-fw`. |
| `Scope` | `REGIONAL` (an ALB or API Gateway, in the region you deploy to) or `CLOUDFRONT` (only in `us-east-1`). One install per scope. |
| `CreateTestWebAcl` | `true` creates a new web ACL named `example-fw-test` that refers to both rule groups, forces them to Count, and logs to REFLEX's log bucket. It is not attached to anything; you attach it yourself. |
| `PolicyDocument` | Your settings (below). The default is `{"version":1,"mode":"observe","model":"off"}`. |
| `AlertEmail`, `SlackSecretArn`, `TeamsSecretArn`, `WebhookSecretArn` | Where people and your SIEM hear. Each is off while empty. |
| `UseGuardDuty` | Route GuardDuty findings to REFLEX (default `true`; REFLEX does not switch GuardDuty on). |
| `TestVpcId` | A VPC to switch flow logs on for, for the first-outbound-connection detections. |
| `ModelId` | A Bedrock model id for the optional model step. `none` by default; the policy must also say `"model": "one_agent"`. |
| `AlarmWebAclName`, `EnforceRuleMetricName`, `BlockAlarmThreshold` | The alarm that pulls the kill switch when the enforce group blocks too much (design section 6). |
| `MonthlyChargeAlarmUsd` | An optional alarm on the whole account's estimated bill (`us-east-1` only; it cannot stop anything). |

## After the install

1. **Fill the never-block list first.** It is the WAF IP set `example-fw-never-block` (it starts empty and only you may change it). Put in your offices, monitoring services, partners, payment providers and your own outbound addresses. Every rule REFLEX writes excludes this set, and no proposal that overlaps it is accepted.
2. **Write your settings.** Everything is in the `PolicyDocument` parameter, read-only to REFLEX (design section 6 lists each setting). Put the file in a folder, then `aws ssm put-parameter --name /example-fw/policy --type String --overwrite --value file://policy.json`. A later stack update that does not pass the same `PolicyDocument` resets it to the default, which is `observe`: the safe direction. Useful settings: `never_block`, `proxy_list`, `protected_paths`, `decoy_paths.confirmed` (nothing is a decoy until you confirm it), `login_paths`, `alerts.severity_floor` (default 4, High), `first_seen.known` (outbound connections you know about), `expiry` and `caps`.
3. **Connect the rule groups to your web ACL, by hand.** REFLEX never has permission to edit a web ACL (updating one replaces the whole rule list, which could damage your own rules). In the WAF console, open the web ACL, Add rules, Add my own rules and rule groups, Rule group: choose `example-fw-shadow`, name the rule `reflex-shadow-group`, **switch on "Override rule group action to Count"**, and place it after your own rules. Do the same for `example-fw-enforce` as rule `reflex-enforce-group`, with the Count override **on** until you mean to enforce. REFLEX checks every 15 minutes that both references exist and alerts if not. (`CreateTestWebAcl=true` does all of this for the test ACL.)
4. **Turn on WAF logging** for that web ACL into the bucket `aws-waf-logs-example-fw-111122223333` (your account id), which the stack created. A web ACL has one logging destination.
5. **Optional connectors.** Store each secret in Secrets Manager, then pass its ARN as a parameter:
   - webhook: `{"url": "https://...", "secret": "at-least-16-characters"}` (the secret signs each message with HMAC-SHA256)
   - Slack and Teams: `{"url": "https://..."}`
   Run `aws secretsmanager create-secret --name example-fw/slack --secret-string file://slack.json` and use the ARN it prints. The URL is itself a password: REFLEX never puts it in the template, an environment variable or a log. Each connector has its own queue, its own retry and a dead-letter queue with an alarm. Email gets a plain-text message; Slack and Teams get the same text; the SIEM gets everything as JSON (a small pinned profile of OCSF).

## Using it

- **Watch it for a week in `observe` mode.** REFLEX proposes, writes counting rules to the shadow group and scores them. It cannot block. The weekly report (Mondays) and the heartbeat (daily) arrive on every connector. Outbound-connection findings are silent for the first 7 days except SSH, which alerts from day one.
- **Approve or refuse a proposal (only in `enforce` mode do any wait).** Alerts for a waiting proposal carry the exact command. To list what waits and to decide, use the people's role (`example-fw-approver`) and invoke the approve function:
  ```
  aws lambda invoke --function-name example-fw-approve --cli-binary-format raw-in-base64-out --payload '{"action":"list"}' response.json
  ```
  The decision call quotes the proposal's id and content hash, so only exactly what was shown can be approved. There is no web address and no open port: AWS checks who you are and CloudTrail records it. An approval releases a proposal; the usual limits, caps and never-block list still apply.
- **Pull the kill switch.** `aws lambda invoke --function-name example-fw-kill --cli-binary-format raw-in-base64-out --payload '{"reason":"testing"}' response.json`. Everything goes back to Count within one function run: every rule in the enforce group becomes a Count rule, the block set is emptied into the watch set, and promotion is refused. It is also pulled by the circuit breaker (more than 5% of requests blocked by REFLEX's own rules over 10 minutes) and by the blocked-requests alarm. To resume, put any value other than `halted` into the parameter `/example-fw/halt`. The switch that needs no REFLEX at all: in the WAF console, set the enforce group's reference to "Override to Count", or remove it.
- **Roll back one step.** Every write to a firewall object has a snapshot in the snapshot bucket. Invoke the apply function with `{"action": "rollback", "snapshot_key": "snapshots/example-fw-block/..."}` to restore it.
- **Move to `enforce` only when you are ready.** Set `"mode": "enforce"` and, in the web ACL, remove the Count override from the enforce group's reference. Read what `observe` proposed and how it scored first.

## Remove everything

1. In the web ACL, delete the rule that refers to each REFLEX rule group (CloudFormation cannot delete a rule group that a web ACL still refers to; the delete stops there, which is better than a silent gap).
2. Empty the four buckets (`aws-waf-logs-example-fw-111122223333`, `example-fw-work-111122223333`, `example-fw-snapshots-111122223333`, `example-fw-archive-111122223333`; two are versioned, so old versions go too). `docs/deploy-first-test.md` has the commands.
3. `sam delete --stack-name reflex`.

## Running the tests

No AWS account, credentials or network access are needed. The tests set fake credentials and a fake region, and the AWS calls run against [moto](https://github.com/getmoto/moto), an in-memory imitation.

```
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

`cfn-lint` is in the requirements and the template test runs it. The webhook test starts a throwaway local HTTPS receiver on the loopback interface (it needs `openssl`; otherwise that one test is skipped). Sample inputs are invented; see [`tests/fixtures/README.md`](tests/fixtures/README.md), which also lists the field names that could not be verified. `python3 tools/placeholder_scan.py` checks that nothing unfinished (a to-do word, a slot such as an angle-bracket name) is left in a shipped file; `python3 tools/release.py` (after `git tag v0.1.0`) builds the release files and `SHA256SUMS` into `dist/` and publishes nothing.

## What it does

Level 0 (always on, no model): SUMMARISE for WAF logs and VPC Flow Logs; heuristics (loud address, probing, decoy hit, path mutation, rotating actor, login pressure, GuardDuty says so); VALIDATE and the rule builder (every rule is "the condition AND NOT in the never-block set"); replay and shadow scoring with four proxies; APPLY to the Count-only shadow group and watch set with a snapshot, a ledger row and the lock token; promotion by policy, the answering decoy, caps, expiry, roll back; discard of what scored badly; the kill switch, circuit breaker, drift check and "connected to the web ACL?" check; first-time outbound connections (SSH, new port, new country, rare destination); a pinned OCSF event profile, an archive and the connectors; approval by an authenticated call; the heartbeat, the watchdog, the alarms and the weekly report. Level 1 (optional): one small model reads the summary and may add proposals; it never removes a heuristic's.

## What it does NOT do yet

No level 2 graph of agents, no Suricata or Zeek ingest, no NACL or Network Firewall module, no signed approval link (mode B), no Splunk, Elastic or syslog connector and no forwarder, no join with ALB or CloudFront access logs (so no answer-code detections), no geo rules. The design lists these as version 1.1 and later.

## Where things are

`src/reflex/`: `contracts`, `waf_summary`, `heuristics`, `validate`, `rulebuilder`, `scoring`, `apply`, `events`, `webhook`, `connectors`, `flow`, `first_seen`, `guardduty`, `report`, `heartbeat`, `approval` are plain Python; `aws_io.py` is the one file that calls AWS and `model.py` the one that calls the model; `agent.py` (level 1), `enforce.py` (promote, expire, discard, roll back), `kill.py`, `breaker.py`, `checks.py` and `alerts.py`; `stages.py` and `handlers.py` wire the scheduled chain (summarise, first-seen, propose, validate, score, apply, normalise, each a minute after the last, handing over through the work bucket and the ledger). `tools/` holds `placeholder_scan.py`, the release builder and `normal_traffic.py` (a gentle browsing script for a known-good baseline).

## Costs and the caps that bound them

About $20 to $30 a month with no model, plus the web ACL, logging and an ALB if you have none (design section 11). What bounds the bill: at most one copy of each function runs at once; a summary is bounded in size whatever the traffic; model tokens have per-run, per-day and per-month ceilings (at a ceiling REFLEX drops to level 0 and says so); at most `alerts.max_per_day` messages reach people; queues retry five times and then set a message aside; logs and files expire after `RetentionDays`; and about 25 CloudWatch alarms at $0.10 each are the price of noticing silence. The optional `MonthlyChargeAlarmUsd` alarm tells you when the account's whole bill passes a limit.

## Design points resolved (where the design was unclear or wrong)

- **IP sets are IPv4 or IPv6, not both.** The design has one watch set; WAF needs one per address family. The slice has an IPv4 watch set and refuses IPv6 proposals.
- **A single address cannot meet the 1% client-breadth mark on a small site**, so one address is exempt from the client-share check (a pattern rule is not); the check is "at most 1% of clients, and never fewer than one".
- **The last-written digest of each object is a small object in the work bucket** (one object per firewall object under `lastwrite/`), not a ledger row, because the kill switch must work without the ledger and the drift check must still recognise the kill switch's own writes.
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
- **The kill switch's "mode" lives in its own parameter, `/example-fw/halt` (with the default prefix).** The policy parameter is the customer's and the agent cannot write it, so the kill switch (step 13) writes a separate parameter; the stack does not create it (a stack update must not un-halt). Absent or any value but `halted` means not halted; a person resumes by putting another value.
- **Caps count what is in force.** `blocks_total` and `pattern_rules_total` count promoted rows now in force (an expired or rolled-back block no longer counts); `blocks_per_hour` and `pattern_rules_per_day` count promotions in the window. At a cap the agent stops, leaves the rest `scored`, and writes one alert.
- **Expiry is the customer's number or "never".** It is fixed when the block is made and recorded on the row (`expires_at`). Expiry runs in every mode, since taking a block away is always safe. A zero is refused.
- **A roll back restores one snapshot of one of the product's four objects** (a key naming anything else is refused). A decoy promotion writes two objects (enforce group, then shadow group), so its full reversal is two restores. It is a person's deliberate act, so it clears a drift stop on that object.
- **Reserved concurrency of 1 per function** (the design's cap on copies) can fail on a new account whose total concurrency limit is low. **Check** before the first deploy.
- **Approval (step 14) is one authenticated call to one function, and it releases a proposal; it never makes one.** `example-fw-approve` takes `{"decision", "proposal_id", "content_hash"}` (or `{"action": "list"}`); the hash is the digest of the validated proposal that waits, so only exactly what was shown can be approved. Only a waiting row moves (to `approved` or `refused`); the promotion code, under the apply role and with every cap, the never-block list, the policy mode and the halt flag, is what then acts, so an approval in `observe` mode blocks nothing. There is no URL, no function URL and no API Gateway: the people's role (`example-fw-approver`, trusted by this account's root, so you choose who may assume it) may invoke the approve and kill functions and read the ledger; every product role has an explicit Deny on invoking the approve function.
- **An approval does not lift the hard limits.** A range wider than a /24 is refused at promotion even if a person approved it, as is anything overlapping the never-block, proxy or known-good lists. An approved rate limit becomes a Block rate rule in the enforce group (the same rule as the counting one, inside the same "AND NOT never-block" wrapper); a refusal sends the proposal to the new discard stage.
- **Discard (step 14).** A `scored` row whose verdict is `fail` or `discard`, and a `refused` row, is removed from the shadow group or the watch set by the apply stage, in every mode (it only takes Count objects away), and its ledger row becomes `discarded`.
- **The severity floor is a number in the policy** (`alerts.severity_floor`, default 4, High). People are told of events at or above it, every approval request and every kill-switch or breaker event (those two are never capped), and, from step 16, the heartbeat and the weekly report. SIEM connectors receive everything. A daily cap (`alerts.max_per_day`, default 100) bounds the rest; past it one "alert cap reached" event goes out. The normalise stage marks each event on the fan-out topic (`alert=yes`); the Slack and Teams queues subscribe with a filter on that mark. Email is a separate topic and plain text, so the SIEM's JSON never lands in an inbox.
- **Chat messages are built from fixed words and re-cleaned fields.** The Teams payload is an adaptive-card message (what current Teams webhooks accept: **check**). The Slack or Teams URL is held in Secrets Manager as `{"url": "https://..."}`; HTTPS only, no redirects, no embedded credentials. I did not add a host allow-list because Teams' hosts vary (**check**).
- **The alarm path to the kill switch (step 14)** is a CloudWatch alarm on WAF's `BlockedRequests` for the web ACL and the rule that refers to the enforce group, an SNS topic, and a Lambda subscription to the kill function. Nothing in the alarm message is read: its arrival is the whole signal. The metric's dimensions are as I know them (**check**); it exists only when a web ACL name is given or the test ACL is created. The breaker still does the same job from the logs.
- **GuardDuty (step 15) is a source, not a switch.** `UseGuardDuty` (default true) adds an EventBridge rule that puts findings in a queue; REFLEX does not turn GuardDuty on (that is yours, and it costs). Each finding is parsed field by field (the type name, id, severity, time, instance id and remote address must each match a strict pattern, else the finding is dropped and counted, never retried), stored as a small record under `guardduty/` and relayed to the SIEM as a finding. Only a listed type (`guardduty.types` in the policy) with direction INBOUND (the remote side attacked us; for an OUTBOUND finding the remote is the victim) and an address that also appears in the firewall logs proposes the watch set, and that proposal still goes through every check, including the evidence floor.
- **The second opinion is a rewrite, not a new finding.** If GuardDuty names the same instance with a listed type (`guardduty.second_opinion_types`: the unusual-port type and SSH brute force) within an hour of a first-seen finding about a port, the finding is written again under the same id one step more severe and marked `second_opinion`. It works in either order, and a source that is a group, a subnet or an ENI id (not an instance id) cannot be matched.
- **First-seen, generalised.** One table, four row shapes (the pair, `port#n`, `country#CC`, and rows whose key starts `dest#` for "how many machines have contacted this"). Findings, in the design's order: SSH first (alone, and from day one), a new destination port, a new destination country, a rare destination (fewer than `rare_max_sources`, default 2, machines have contacted it). During the learning period everything is recorded and only SSH alerts. A busy port (`busy_ports`, default 80 and 443) records the destination's /24 (a /64 for IPv6). `known` lets the customer mark connections they know (`"cidr"` or `"cidr|port"`): recorded, never alerted. Direction (v0.1.1): see "Who opened a flow" below.
- **No country table is bundled.** The design wants one and leaves "which free one may be redistributed" as a check; I did not guess. New-country detection works only if the customer puts their own table at `config/countries.json` in the work bucket (`{"ranges": [["203.0.113.0/24", "XA"], ...]}`, two-letter codes, at most 200,000 ranges); without one it is silently off.
- **Group keys are the customer's, not looked up.** The design wants the source keyed by a tag or autoscaling group, but the first-seen role may not call EC2 (section 8), so the key comes from the flow record's own address: a named range (`first_seen.groups`: `{"name", "cidr"}`) or, with `group_by: subnet`, the private /24.
- **Login pressure and rate tuning are one heuristic.** For each customer-named login path (`login_paths`), an address that sends more than `login.requests_per_5min` (default 20) requests in any 5 minutes is the trigger. The proposed per-address limit is half as much again as the busiest honest client of the same path, never below 10 and never above the trigger. The summary carries a `login` table for this (the evidence table `login`), so the check is against the summary itself. A rate limit always waits for a person to be promoted.
- **The weekly report reads the ledger only.** It counts rows by their current state over 7 days, says how many model tokens this month used, and gives the tuned limit for each login path. It does not scan logs, so it does not say how many requests the rules blocked (WAF's own metrics have that). It goes out through every connector.
- **Silence is noticed in three ways (step 16).** A heartbeat (one event a day, written once per day, through every connector, whatever the floor); a watchdog (every 15 minutes: a log source that has delivered before and has now been quiet for `heartbeat.stale_minutes`, default 60, is one alert per source per day; WAF logs that have never arrived are also said once; flow logs that have never arrived are not, because not everyone uses them; it reads object names, never log content); and CloudWatch alarms for a failed run of any function, a non-empty dead-letter queue, and no run of the first stage in 30 minutes (which the design names as the alarm for "blocks due to expire stay until the agent runs again").
- **"Cost caps" means the bounds that already exist, plus two additions.** One copy of each function at a time, bounded summaries, token ceilings, retention and the five-retry queues are in place from earlier steps and are now one test; step 16 adds the per-day alert cap and the optional whole-account bill alarm. The bill alarm counts every workload in the account (AWS keeps one estimate per account, in `us-east-1`) and cannot stop anything: the design has no automatic spending stop and I did not invent one.
- **The release is local and unsigned.** `tools/release.py` builds three files from the tagged commit (the source tree as `git archive`, the function code as a zip with fixed timestamps, and the template) and `SHA256SUMS`; building twice gives the same hashes. Nothing is published.
- **A proposal that ended can be proposed again (v0.1.1).** The id is the hash of what is proposed, so the same address once rejected, discarded, expired, refused or rolled back would never have been proposed again, and a throwaway proposal could burn an id. Now the id gets a generation suffix: `p-` and 16 hex digits the first time, then the same with `-g1`, `-g2` and so on when the row of the last generation has ended AND the new sighting comes from a different summary (the same evidence is not judged twice). A live proposal is never duplicated. An approval quotes the hash of one proposal, whose id is in it, so an approval is single-use per generation.
- **A padded request is still a request (v0.1.1).** A WAF log line over 16 KB used to be dropped as invalid, so padding a request made it invisible. It is now kept: parsed, every long field cut as before, and counted in `totals.oversized_lines`; a line over 1 MB is read by pattern for its address, time, action and path only. When the unreadable plus oversized share of a window passes `log_quality.unusable_share_max` (default 5%, at least `min_lines` lines, default 20) one High event is written, and the summarise stage's counts (`waf_invalid_lines`, `waf_oversized_lines`, `waf_unusable_share_pct`) go in its log line, which is the product's metric (no CloudWatch metric filter is created).
- **Who opened a flow (v0.1.1).** Flow-log flags are the OR of a whole interval, so SYN and ACK on an egress record do not say who spoke first; the first slice read a reply from a service on a high port, caused by an attacker's SYN from a source port below 1024, as an outbound SSH. Now a lone SYN (no ACK) is the one record taken as an opener from any source port; a SYN-and-ACK record counts only from an ephemeral source port (32768 or more) to a destination below it; and a record from a port the machine was seen accepting connections on (an accepted ingress TCP record for that interface and port in the same window) is a reply, never an opener. Residual uncertainty, stated plainly: a service on an ephemeral port that received no connection in the same window looks like a client, and the exact flags real flow logs show for an opener are still a **check**.
- **A first-seen flood is not made the baseline (v0.1.1).** Over `first_seen.max_alerts_per_run` the run writes one `first_seen_flood` event listing the counts by kind, does NOT record the sightings that would have alerted (so the next run still sees them as new and an attacker cannot hide a connection behind a flood), and does NOT restart the learning period (which had silenced everything but SSH for days). Sightings that would not have alerted are recorded as before. If the table was simply emptied the flood repeats each run until you raise `max_alerts_per_run` for a run or list the connections under `first_seen.known`.
- **The breaker measures traffic a person might have sent (v0.1.1).** A promoted botnet's blocked requests and the answers to decoys used to count as "the product blocked this", so a successful defence tripped the breaker mid-attack. Now every request from an address the block-set rule blocked in the window, and every request that hit a confirmed decoy path or was answered by a decoy rule, is left out of both the blocked count and the total (the alert says how many). What is measured is everything else; a rate rule (or any other product rule) blocking more than `breaker.threshold_share` of that still pulls the kill switch. A person wrongly put in the block set is not seen by the breaker; the block set is capped (`blocks_per_hour`, `blocks_total`) and each entry is judged alone.

## What is unproven

Everything that touches a real AWS account: the template's deployment, the WAF rule JSON being accepted, log delivery formats and key layouts, flow log fields, the IAM resource ARN forms (including `global/` for CloudFront), the WAF metric names the alarm uses, the OCSF numbers, Teams' message format, and costs. Section 16 of the design lists the open checks.

## Support and responsibility

Best effort, through issues, with no guaranteed response. The product can block real traffic once you set `mode` to `enforce`: you are responsible for its settings.

## Licence

Apache-2.0; see [`LICENSE`](LICENSE).
