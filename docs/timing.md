# How long each reaction takes

Added with version 0.3.0 (2026-12-12). The owner's reason for the name: REFLEX "should naturally 'immediately' respond to activity". This page says how immediate each part really is, what each delay is made of, and how to measure it on your own account.

**Nothing here has been measured.** REFLEX has never run on an AWS account. Every figure marked **check** is an estimate, or something AWS documents loosely, that must be confirmed with `tools/measure_reaction.py` (below) on a real account before you rely on it. Figures marked **AWS documents** are values AWS publishes. Figures marked **ours** are set by this repository's own template or policy defaults and are exact.

## The table

"From a request to a block" means: the first request that shows the attacker's behaviour arrives at the web ACL, and the first later request from that address is refused.

| Reaction | What triggers it | From request to block (expected) | What the delay is made of |
|---|---|---|---|
| **WAF inline rule** (a Block rule WAF itself evaluates: the answering decoy, a rule in the enforce group) | the request itself matches the rule | **0 for the request that matches**: WAF refuses or answers it in the request path, with no log, no timer and no function | nothing, once the rule is in the enforce group and the enforce group is not overridden to Count. The only delay is the one before the rule exists (see the other rows) |
| **WAF rate-based rule** (`inline.rate: block`, or an approved rate limit) | one address passes the limit inside the window | **seconds to about a minute after the limit is passed (check)** | WAF counts per address itself over its window (**AWS documents** the window choices 60, 120, 300 and 600 seconds; the time WAF takes to start refusing after the count passes is **check**: AWS describes rate-based evaluation as near real time and not instant) |
| **Fast lane** (this version, off by default): a decoy hit, a High GuardDuty finding, a honeytoken | the one request (or finding) that is a trigger | **about 5 to 15 seconds to "write done", plus WAF's own propagation of an IP set update (check): expected 10 to 40 seconds end to end** | see below |
| **Slow lane** (the brain, unchanged) | the same request, seen later in the logs | **about 35 to 70 minutes, typically about 50** | see below |

## The fast lane's seconds, step by step

Each step has the timestamp the lane records. Every action carries three: the request time (the log record's own time), the trigger seen (when the function started on it) and the write done (when the block set update returned). The weekly report gives the median and the worst of request-to-write.

| Step | Expected | Basis |
|---|---|---|
| 1. WAF writes the log record to the CloudWatch Logs group | about 1 to 5 s | **check.** WAF delivers to CloudWatch Logs without the 5-minute buffer of S3, but AWS does not state a figure here |
| 2. The subscription filter matches the label and calls the function | about 1 to 3 s | **check.** CloudWatch Logs subscription delivery is near real time; the invocation is asynchronous |
| 2b. (GuardDuty trigger instead) EventBridge delivers the finding to the function | under 1 s after the finding exists | **check.** The finding itself comes from GuardDuty's own detection, which takes as long as it takes (usually minutes after the activity; not controlled by REFLEX). This is why the fast lane's GuardDuty trigger is "fast after the finding", not "fast after the attack" |
| 3. Cold start of the function (new Python process, boto3) | about 0.5 to 1.5 s, none when warm | **check.** Our own estimate for a 512 MB Python function |
| 4. The function's work: policy and halt flag, the never-block set, the established list, the caps, the enforce group read, the block set read and the write, the ledger rows | about 0.5 to 1.5 s | **check.** About ten small AWS calls, each tens of milliseconds |
| 5. WAF applies the updated IP set at its edge | seconds, possibly up to about a minute | **check.** AWS WAF changes are eventually consistent and AWS documents a short propagation delay without a hard figure |
| **Total, request to blocked** | **about 10 to 40 s** | the sum, with a wide band because three terms are unmeasured |

The first number, "request to write done", is the one REFLEX can time itself and the weekly report shows; step 5 is only visible from outside, which is what `tools/measure_reaction.py` does.

## The slow lane's minutes, step by step

The slow lane is what the design describes; nothing in it changed. Its timers are in `template.yaml` and its shadow period is the policy's `shadow.min_minutes_address`.

| Step | Delay | Basis |
|---|---|---|
| 1. WAF delivers the log file to S3 | up to about 5 minutes | **AWS documents** delivery about every 5 minutes (with the fast lane installed, the Firehose tap makes this up to about 1 to 2 minutes, **check**; the slow lane still runs on its own timers) |
| 2. Wait for the next summarise run (every 15 minutes, at :00, :15, :30, :45) | 0 to 15 minutes, 7.5 on average | **ours** |
| 3. The chain: first-seen :01, propose :02, validate :03, score :04, apply :05 | 5 minutes after the summarise run | **ours** |
| 4. The shadow period for one address (a watch set entry that counts and cannot block) | at least 15 minutes, in practice until the second score run after it | **ours**, the policy default `shadow.min_minutes_address` of 15; the score runs at :04 and the next at :19 is a minute too early, so the third at :34 decides |
| 5. Promotion by the apply stage, in `enforce` mode | at the :05 run after the score | **ours** |
| 6. WAF applies the IP set update | seconds to about a minute | **check** |
| **Total** | **about 35 minutes (the run is on the tick and the log was already there) to about 70 (a log delivered just after the tick, then one more cycle)**; typical about 50 | the sum |

That is why the slow lane cannot be called a reflex, and why the fast lane exists. The slow lane stays because it can do what the fast lane must not: look at a day of traffic, score a rule, ask a person. And it reviews every fast-lane block on its next run.

## What each figure rests on

| Figure | Kind |
|---|---|
| WAF logs to S3 about every 5 minutes | **AWS documents** |
| Rate-based rule windows of 60, 120, 300, 600 seconds | **AWS documents** |
| Firehose buffering of at least about 60 seconds for S3 | **AWS documents** the interval range (60 to 900 seconds); whether a zero-buffering option exists for this destination is **check** |
| The timers :00 to :08 and the 15-minute shadow | **ours**, exact |
| WAF to CloudWatch Logs delivery time; subscription delivery time; Lambda start and run times; EventBridge delivery time; the time WAF takes to apply an IP set update; the time WAF takes to start refusing under a rate rule; GuardDuty's detection time | **check** |

## How to measure it on a real account

You need your own web ACL with REFLEX's groups connected (README, "After the install"), the policy's `decoy_paths.confirmed` holding a path (for example `/.env`), and the lane you want to time switched on. Use a test account or a site you own: **the address you measure from will be blocked.**

1. **See the lane's own number first, without blocking anyone.** Set `"fast_lane": {"mode": "observe"}` in the policy. Request the decoy path once from a machine of yours (any address not on the never-block list). Within seconds the ledger holds a row of state `fast_observed` whose detail says "would have blocked 203.0.113.9/32 (decoy), 4.2 seconds after the request". That is steps 1 to 4 above measured, with nothing blocked. Do it a few dozen times from different addresses over a day; the weekly report gives the median and the worst.
2. **Then measure what the attacker sees.** Switch the lane to `enforce` (and the policy `mode` to `enforce`, with the enforce group connected without the Count override), and run:

   ```
   python3 tools/measure_reaction.py --url https://www.example.com/.env --i-own-this-target
   ```

   The tool sends one request to the decoy path, then polls an ordinary page of the same site once a second, from the same machine, and prints the seconds until the answer first becomes HTTP 403. That figure includes step 5 (WAF's propagation) which nothing inside the account can see. It refuses to run without both `--url` and `--i-own-this-target`, never sends more than one decoy request, polls no faster than every half second, and gives up after the timeout (120 seconds by default; at most 3600).
3. **Do the same with the lane off** to see the slow lane's minutes: set `--timeout 4200` and expect a result in the tens of minutes, or "not blocked" if the policy is in `observe` mode.
4. **Put your measuring address back.** Add it to the never-block IP set, or wait for the expiry (24 hours by default), or let the slow lane's review release it.
5. **Write the numbers down** next to the figures above and change the "check" marks to measured values in your own copy of this page.

The tool's tests use a fake sender and a fake clock and never open a connection.
