# REFLEX: risk scoring, agentic attacks, pivot and exfiltration (design for the next release)

**Approved by the product's owner on 2026-12-12** with the recommendation in every row of section 14, as changed by sections 16 and 17 (the small CloudTrail slice in 16.2 is in). Where sections differ, the later one wins.

**A design only. Nothing here is built, and nothing was run against any AWS account.** Suggested version: 0.4.0, built on version 0.3.0 (the fast lane, design section 19 and `docs/timing.md`), which is the baseline here. Every address, account id and name is invented (`203.0.113.0/24`, `198.51.100.0/24`, `111122223333`). **Every number of points, every threshold and every limit is a starting value to calibrate on real traffic, not a finding.** AWS field names, delays and prices that could not be verified from here are marked **check** and collected in section 15. ATT&CK ids were checked against a local copy of ATT&CK Enterprise 20.1, not written from memory.

This document adds to `docs/design.md`. It takes nothing away from it. The fast lane stays as built: three triggers, IPv4 only, the block set only. The burst scorer here shares the fast lane's log path and adds nothing to its triggers.

---

## 0. The short answer

- **The main case is smash and grab.** An automated, model-driven attacker probes, exploits, pivots and takes data in minutes. So the primary score window is **10 minutes**, with 1 hour behind it. 24 hours and 7 days are kept as a cheap second net; no detection in this release exists only for them.
- **A score that really accumulates.** Every signal becomes an *observation* in a stored ledger, per entity. A score is always computed from the ledger, never from one run's events. Repeats add nothing. Caps stop one noisy rule from buying a high score. Several attack stages add more than one stage repeated, and stages arriving quickly, in attack order, add most.
- **Speed is evidence.** The time between stages is scored. Three stages from one entity in five minutes is not how people work.
- **Three layers of detection, and the release must work with only the last.** *Brittle*: names, such as an attack tool that names itself in its user agent (seen in the field today; cheap, strong, and sure to stop working). *Medium*: the client profile, which is TLS fingerprints (JA3, JA4), the SSH fingerprint (HASSH) where a sensor sees it, the parsed user agent and the shape of parameters, scored above all in **combinations and mismatches**. *Durable*: behaviour, which is attempt then callback, speed and breadth, pivot, bulk transfer. A required test removes every brittle and medium signal and the headline attack must still be caught (section 12).
- **Names, domains, fingerprints and weights are data, not code** (section 4.4): versioned, each with a source, a date observed and a last-hit date, so the customer can update them and stale ones show.
- **The inbound attacker is joined to the instance it reached**, so that "exploit attempt, then a new outbound connection from that instance, then internal fan-out, then a large transfer" is one incident with one score, not four unrelated alerts.
- **Feeds help; they do not lead** (sections 5 and 8). New, rotated or victim-specific infrastructure is in no feed.
- **New vulnerabilities** get a small, optional intake of public feeds, used to weigh exploit attempts by how recent and how relevant they are. Feeds can only raise the points of something the logs already show; they never create a finding by themselves.
- **A risk score only proposes.** It goes through the slow lane's validator, shadow and approval. It never triggers the fast lane and never blocks by itself. **Every egress block needs a person.** Section 14 lists the exceptions a customer might want; none is designed as a default. One narrow thing acts without a score, by the owner's direction: an exact attack-tool name that the customer has approved drops the matching request, never the address (section 4.0).
- **Honest about time.** AWS delivers logs minutes late. Section 2 budgets every detection. A five-minute smash and grab can finish before the first alert leaves; the design says so and does not pretend otherwise.
- **REFLEX cannot prove that a client is a language model.** It can show that a client is automated, reads answers, and moves faster and more broadly than a person. The findings say exactly that.

---

## 1. The scoring model

### 1.1 Observations and the ledger

An **observation** is one fact about one entity: `{entity, rule, evidence key, tactic, technique, class, base points, first seen, last seen, days seen}`. Times are the log record's own time (event time), never the time REFLEX read it.

- **The fold key is entity + rule + evidence key.** The evidence key is fixed per rule (for example the decoy path, the CVE id, the destination `/24` and port, the set of profile traits). A repeat of the same fold key updates `last seen` and adds **no points**. It only keeps the observation from decaying.
- **The ledger is a DynamoDB table** (section 10). The score stage reads an entity's observations and computes; it stores the result only as a cache and a receipt.
- **Three classes.** `deception` (a decoy or planted-hint hit: nothing honest does it), `heavy` (strong evidence that cannot be routine by its nature), `normal` (everything else). The class decides two things only: whether the habit discount may apply (normal only) and whether the signal may open an episode alone (a named few, marked "alone" in the tables).

### 1.2 Windows

| Window | Decay | Role |
|---|---|---|
| **10 minutes** | none | **primary**: the fast chain. Long enough to hold stages whose logs differ by a minute of aggregation and arrive minutes apart (the window is on event time, so late logs still fall into it); short enough that a person browsing does not fill it |
| **1 hour** | none | the same chain when flow logs use 10-minute aggregation, or when the attacker pauses |
| 24 hours | half-life 12 hours | second net |
| 7 days | half-life 84 hours | second net; this is what catches one signal a day |

Why 10 minutes and not 5: with the best settings, a flow record covers 1 minute and can be delivered up to about 10 minutes later (**check**); two stages one minute apart can carry event times up to 2 minutes apart. Five minutes would split real chains at the edge; fifteen starts to admit a person working by hand. All four windows are computed from the same observations in one pass, so the two long windows cost nothing extra to keep.

### 1.3 The formula

For one entity and one window:

1. Take the observations whose `last seen` is inside the window.
2. **Value** of each = base points (with the vulnerability modifiers of section 5.6) x habit factor (1, or 0.25 where section 1.4 allows) x decay for the window.
3. **Caps**, applied in this order, scaling down in proportion: per rule 40; per technique 50; per tactic 60. The rule and technique caps never cut a single observation below its own points. Observations with no tactic share one "untagged" bucket, also capped at 60.
4. **Sum** = total over tactics.
5. **Breadth multiplier** from the number of tactics that each hold at least 8 points after caps *and* whose tactic mapping is at least medium confidence (section 9): one tactic x1.0, two x1.25, three x1.5, four or more x1.75. The untagged bucket never counts. A one-point tactic cannot buy the multiplier.
6. **Chain bonus.** Order the entity's stages (distinct tactics holding at least 8 points) by first seen. For each step that the shipped "follows" table allows (below): +8. **If the step took 10 minutes or less: +15 instead** (this is how speed is scored). At most +45.
7. **Score = sum x breadth + chain.**

The follows table is small and static, at tactic level: reconnaissance to initial access; initial access to command and control, discovery or credential access; command and control to discovery or exfiltration; credential access to lateral movement or initial access; discovery to lateral movement or exfiltration; lateral movement to collection or exfiltration; collection to exfiltration. A handful of technique-level entries add steps the tactic table lacks. A step counts only where both mappings are at least medium confidence. Flow records inside one aggregation interval have no order; they count as a step if either order is allowed, and the finding says "order unknown within N seconds".

### 1.4 The habit discount

An entity's own routine should not look like an attack every day: a monitor that walks 40 paths, an instance that sends its backup at 02:00.

- **A habit is a row in a list a person approved, not something learned live.** The baseline job (1.5) proposes: "this entity showed this rule and evidence on at least 5 of 14 days". The person approves the list with the thresholds. Live traffic never creates a habit.
- It multiplies the value by 0.25. It is never 0, so a habit cannot fully hide a signal.
- **Never for `deception` or `heavy` observations.** Never for an entity that held one during the baseline.
- At most 50 habit rows. Each carries the date it was approved and a suggested review date; nothing expires by itself.

### 1.5 Thresholds: from the customer's own quiet period, approved by a person

- While it runs, the score stage keeps each entity's **daily peak** per window (a small map on the entity's row).
- A separate **baseline function**, started by a person, reads at least 7 days of peaks (14 suggested), leaves out entities that held a `deception` or `heavy` observation, and proposes per entity class (external, instance) and per window: `open` = the lowest score that would have opened at most K episodes a week (K = 3, a setting); `escalate` = 1.2 x the highest peak. Both are clamped: `open` to 40..120, `escalate` to `open`+20..200. The floor means a quiet baseline cannot make two weak signals an episode; the ceiling means a noisy or poisoned baseline cannot push the threshold out of reach.
- The proposal is a file in the work bucket with its SHA-256. **It takes effect only when a person writes that hash and the numbers into a parameter the agent's roles cannot write.** Thresholds never move by themselves. The weekly report says what the approved thresholds would open now, as a suggestion.
- **Before any baseline is approved**, the shipped starting values apply (`open` 50, `escalate` 90, all windows), every finding is marked "uncalibrated", and risk makes findings only, no proposals.
- **Signals marked "alone" open an episode whatever the threshold.** So no baseline, however poisoned, hides a decoy hit or an exploit callback.

### 1.6 Episodes instead of repeated alerts

| Step | When | Event sent |
|---|---|---|
| **Open** | any window's score reaches its `open`, or an "alone" signal arrives | one finding, severity Medium (High if it holds a deception or "alone" signal) |
| **Escalate** | any window reaches `escalate`, or the entity is joined to another open episode (section 3.4) | one finding, High |
| **Update** | a new observation with real points arrives in a new tactic | at most one per episode per 15 minutes |
| **Close** | every window below 60% of `open` for 24 hours | one finding, Informational |

One episode per entity. An address that belongs to a cluster has no episode of its own. At most 200 episodes open and 20 opened per hour; past that, one `risk_episode_flood` event lists the counts and the highest scores are kept.

**Every finding carries its receipt**: each observation's rule, evidence key, tactic and technique with the mapping's confidence, base points, habit factor, decay, the caps that bit, the multiplier, each chain step with its gap in seconds, and the threshold with the hash of the baseline that set it. A person can redo the sum by hand.

### 1.7 What a risk episode may propose

Only kinds already on the closed list, through the existing validator, and **always waiting for a person, whatever the `autonomy` settings say**:

- `watch_address` for member addresses that individually hold at least 15 points (an address pays its own way; being in a cluster is not enough);
- `rate_limit` counted by fingerprint and path prefix (already person-only);
- `path_match` for a virtual patch (section 5.4);
- `nacl_deny` or `nfw_address` for an egress destination, only where that module is installed.

The proposal's evidence names the episode (a new evidence table, `risk`). The validator reads the ledger and recomputes the score itself; it trusts no number in the proposal. A proposal's source is `risk_episode`, which is never one of the sources that may be promoted without a person.

---

## 2. Evaluating in time

### 2.1 What AWS allows

REFLEX cannot see an event before AWS delivers its log. Typical delays, all **check**:

| Source | Delay from event to a readable record |
|---|---|
| WAF logs to S3 | files about every 5 minutes |
| WAF logs to CloudWatch Logs, then Firehose to S3 (the route the fast lane design adds) | seconds, plus Firehose's buffer of about 60 seconds |
| VPC Flow Logs | the aggregation interval (**60 seconds if set; 10 minutes by default**) plus publication, about 5 to 10 minutes to S3 |
| Route 53 Resolver query logs to S3 | batches of about 5 minutes |
| ALB access logs | every 5 minutes |
| CloudFront standard logs | up to an hour, sometimes much more; too late for the burst window |
| GuardDuty finding by EventBridge | seconds after GuardDuty decides; GuardDuty's own time to decide is minutes to hours |
| The customer's Zeek or Suricata sensor | whatever its log shipper does; usually 1 to 5 minutes |

### 2.2 How the burst score is evaluated sooner

The slow lane's 15-minute timer is too late. Three options:

| Option | Reaction after delivery | Cost | Under a flood |
|---|---|---|---|
| Keep the 15-minute chain | up to 15 minutes | none | unchanged |
| A 1-minute timer on a new `risk` function | up to 60 seconds | about 43,000 runs a month, inside Lambda's free allowance; one S3 list call a run | each run has a time budget; a backlog grows silently unless measured |
| **S3 "object created" events from the log bucket, through an SQS queue, to the `risk` function** | **seconds** | SQS and Lambda are cents at this size; one message per log file, not per request | the queue absorbs it; one copy of the function runs; an alarm on the age of the oldest message |

**Choice: S3 events through SQS, with a 5-minute timer as a safety net** (the timer also closes episodes and catches a lost event). The `risk` function reads each new log object with the existing budgeted reader and the existing strict parsers, turns it into observations, writes them, rescores the entities it touched, and, if an episode opened or escalated, writes the finding and invokes the normalise function at once so the event leaves in seconds, not at the next timer. Rules that need a longer view (which clients are established, which paths only one client asks for) read the slow lane's latest summary as context. When the slow lane's own heuristics fire later, their observations fold into the same keys, so nothing is counted twice.

**Sharing the fast lane's path.** With `FastLane` on, the web ACL's one logging destination is the CloudWatch Logs group; its first subscription filter (labels only) invokes the lane, and its second sends every record through Firehose (a 60-second buffer) into the log bucket in the usual layout. **The burst scorer is fed by that second tap**: each Firehose file is an S3 object event into the risk queue. It adds no filter (both are used), no second stream, and no label of its own to filter 1, so nothing here can invoke the lane. With `FastLane` off, the same queue is fed by WAF's own S3 delivery, about 5 minutes behind.

**IPv6.** The fast lane acts on IPv4 only. **Burst scoring covers IPv6**: it only observes and proposes, so there is no reason to leave it out, and an attacker should not escape scoring by choosing the other protocol. An IPv6 client is one entity per `/64`. What follows from an IPv6 episode is whatever the slow lane's existing validator allows; there is no fast-lane block for it, so for IPv6 the burst alert is the only quick signal, and the finding says so. The attack-tool rule (4.0) matches a header and so works for both.

**Flood behaviour.** One copy of the function at a time. Per invocation: a time budget, at most 100 new entities, and a write budget shared across invocations (3,000 ledger writes an hour, a setting). Over budget, it keeps observations in this order: deception and heavy; entities with an open episode; entities already known; new entities by points. What it drops is counted in one `risk_flood` event. If the queue's oldest message passes 10 minutes it skips to the newest objects and says so; the slow lane still reads everything.

**Two install choices decide most of the delay**, and the install page says so: flow logs at **1-minute aggregation** (more records, so a higher log bill, **check**), and WAF logs by the CloudWatch route. Both are options; neither is forced.

### 2.3 The time budget, per detection

"Alert" is the event leaving the account. "Response" is the earliest moment a proposal can be waiting for a person; the person's own time is not counted.

| Detection | Source | Typical event to alert | Worst case | Earliest response |
|---|---|---|---|---|
| **Attack-tool token, as an inline WAF rule** | WAF itself | **instant: the request is dropped in the traffic path**; the points and the alert follow as the next row | | none needed |
| Attack-tool token (points), client profile, parameter shape, exploit attempt, decoy and hint | WAF logs | 2 to 3 min by the CloudWatch route; 4 to 6 min by S3 | 7 min | same minute: `watch_address`, a fingerprint rate limit, waiting for a person |
| Answer-driven probing, large response to one client | ALB access logs | 4 to 6 min | 8 min | same; CloudFront standard logs: not in time for the burst window |
| Exploit callback, new east-west connection, internal fan-out | flow logs, 1-minute aggregation | 5 to 8 min | 12 min | an egress deny proposal where a module is on, waiting for a person |
| The same with default 10-minute aggregation | flow logs | 10 to 15 min | 21 min | the same |
| Bulk egress, new destination with volume | flow logs | as the two rows above | as above | as above |
| DNS tunnel | Resolver query logs | 6 to 8 min | 10 min, plus the time the tunnel takes to pass the mark | an alert with the parent domain; no enforceable kind in this release |
| GuardDuty finding | EventBridge | seconds after GuardDuty decides | GuardDuty's own delay | as the finding's kind allows |
| Model or tool download (`model_fetch`) | Resolver query logs, flow logs, sensor | 6 to 12 min | 21 min | alert; an egress deny proposal where a module is on. Not a burst signal |
| An indicator file dropped in the inbox | S3 event | seconds to install; it then scores on the next matching record | | points only |
| New SSH client fingerprint (HASSH) | the customer's sensor | the shipper's delay plus 1 min | not REFLEX's to bound | alert |

**What this means, said plainly.** For a chain of probe, exploit, callback, pivot and bulk transfer that takes five minutes in all, the first inbound alert leaves at about minute 3 to 6, and the instance-side alert at about minute 7 to 12. **The data may already be gone.** REFLEX's value in that case is: the inbound block the fast lane or WAF's own inline rules made on a decoy, hint or rate; a complete, ordered account of what happened, within minutes; and a proposal waiting before the attacker's second attempt. Being earlier than this needs either a block made without a person (section 14, decisions 1 and 2) or an inline enforcer the customer already runs.

---

## 3. Entities and how they are joined

### 3.1 The entities

| Entity | Key | Notes |
|---|---|---|
| **Source address** | `addr:<address>` (IPv4 `/32`; IPv6 `/64`) | the address WAF reports. An address on the proxy list, or one that showed 8 or more distinct fingerprints in 24 hours with ordinary behaviour, is marked **shared**: its observations are then kept per `address + fingerprint` pair and no proposal names the bare address |
| **TLS fingerprint** | `fp:<JA4>` | **JA4 only.** Made an entity only if it is **rare**: seen from fewer than 5 established clients and under 0.5% of distinct addresses in the baseline. A popular fingerprint (a browser version) never becomes an entity, is never scored as one and is never limited or blocked. JA3 is kept in the profile as a weak trait, never as an entity (section 4.2) |
| **Actor cluster** | `cl:<hash of its first link>` | a set of addresses joined by evidence (3.2). Scored on the union of its members' observations, each counted once |
| **Own instance** | `inst:<instance id, ENI id or group key>` | the same source key the first-seen table uses, including a tag or autoscaling-group key for short-lived machines |

### 3.2 Joining an agent that rotates addresses

An address joins a cluster on **one strong link or two medium links**. Every link is stored with its evidence and shown in the finding.

| Link | Strength | Evidence |
|---|---|---|
| Same rare JA4 **and** shared path order (the existing rotating-actor measure) | strong | the fingerprint row |
| **Hint continuation**: address B asks for a planted hint path (section 4.6) that B was never shown, minutes after address A was shown it | strong | the two requests |
| **Sequence continuation**: B's first request is a small edit of A's last request, within 60 seconds, on a path no established client asks for | medium | the two requests |
| Same full client profile (parsed user agent, parameter shape, header set) with a rare JA4 or a rare user agent | medium | the profile row |
| Same attack-tool token, or same high-confidence indicator (section 4.4) | medium | the entry |
| Same `/24` (IPv4) inside 10 minutes | weak: supports, never joins | |

### 3.3 Keeping innocents out

- **No transitive merging.** Clusters never merge automatically in this release. An address joins the first cluster it is linked to; a later link to another cluster is recorded as a "bridge" and shown, and a person may read it. This is the single rule that stops one shared address from chaining half the internet into one actor.
- Addresses on the never-block, known-good or proxy lists, shared addresses and established clients **never join a cluster**. They can still hold their own observations.
- A cluster holds at most 64 addresses. Past that it is frozen, flagged "wide", and can only alert.
- **An address pays its own way.** A proposal names a member only if that member's own observations hold at least 15 points. An address pulled into a cluster by a forged fingerprint has no observations of its own and is never proposed.
- A fingerprint entity is re-tested for rarity on every score; if it turns popular it is frozen.

### 3.4 Joining the inbound actor to the instance it reached

This is what turns separate alerts into one fast chain.

| How the join is made | Needs | Quality |
|---|---|---|
| **ALB access logs name the target** each request was sent to (`target:port`, **check**); the target's private address is matched to its ENI from flow records | the access-log module on | exact, per request |
| **A declared asset map** in the policy: `{name, host names or path prefixes, instances or group keys, stack}` | the customer fills it in (it is also what section 5 uses) | per site, not per request |
| Neither | | no join. The finding says only "in the same 10 minutes" |

When a request that WAF let through (allowed or counted, never one it blocked) carries an exploit signal (`exploit_attempt`, `tool_token`, `param_shape` or `answer_driven`) and reached an instance, that instance gets one observation, `reached_by_exploit`, whose evidence names the inbound entity. From then on the instance's own observations (callback, fan-out, transfer) form a chain that starts at initial access, and the two episodes are linked: each names the other, the join escalates both, and one incident id goes out on every event of either.

**An instance behind a load balancer never sees the attacker's address** in flow logs (it sees the balancer's). So without one of the two joins above, flow logs alone cannot say which client caused an instance's behaviour.

---

## 4. Agentic attack detection

Evidence is network and log evidence only. Order: the cheapest strong signal first (a tool that names itself), then the client profile, then behaviour. The rules are kept few.

### 4.0 A tool that names itself

Attack tools in the field today sometimes put their own name in the user agent. This will stop; while it lasts it is the cheapest strong signal there is.

- **The list** is `inline.tool_tokens` in the policy, so only a person writes it: `{token, action: off | count | block, source, observed, note}`. **It ships with one entry, `artex` (source: observed by the product's owner), with action `count`.** No other name is seeded. Candidates a customer may add, each to be verified against the tool's own public repository first (**check**): the default user agents of open-source scanners such as `sqlmap`, `nikto`, `nuclei`, `gobuster`, `feroxbuster`, `wpscan`, `zgrab`.
- **This is the one exception to "a user agent alone never causes a block".** For a token set to `block`, REFLEX keeps a standing WAF rule that **drops only the matching request**. It never blocks the address, so a shared address is not hurt, and it acts in the traffic path at once. The customer's own entry in the policy is the person's decision; REFLEX never sets `block` itself.
- **It starts in Count.** A new token is written to the shadow group; replay over the stored 96 hours and the shadow count are shown. `block` is refused while replay shows any match from an established client.
- **Whole words only.** The rule uses WAF's whole-word match on the lower-cased `User-Agent` header (the `CONTAINS_WORD` constraint, **check**), so `artex` matches `artex/1.2` and `Artex (linux)` and does not match a longer name that merely contains it. A token is 4 to 40 letters, digits or underscores, and a short built-in list of ordinary words (browser, platform and runtime names) is refused. The scoring code applies the same test.
- **The customer's own red team.** The rule sits inside the "AND NOT in the never-block set" wrapper like every other, so listed testers are never dropped; their matches are recorded with no points and marked "listed". Testers who should be detected but not dropped are a reason to leave the token on `count`.
- **Its own brake.** If a token's rule matches more than 0.5% of all requests in 10 minutes, or any established client, REFLEX returns that token to `count` in the next evaluation and alerts (taking a block away is always safe). The circuit breaker also sees these drops, because they are requests and not block-set addresses.
- **Points:** `tool_token`, 50, heavy, alone, on the sending address (on the address-and-fingerprint pair if the address is shared). The points apply in `count` and in `block`.
- **Abuse.** The sender only harms itself: a TCP source cannot be forged, and a web page cannot normally make a visitor's browser send a chosen user agent (**check**). **Evasion:** change one string. That is why this layer is called brittle.

### 4.1 The client profile

One profile per entity per window, built by fixed code:

| Field | What is kept |
|---|---|
| JA4, JA3 | the values as logged; for JA4 also its readable first part (TLS version, whether a server name was sent, counts of ciphers and extensions, the first application protocol offered: **check** the layout) |
| HASSH | the SSH client fingerprint, where a sensor saw the SSH handshake |
| User agent, parsed | tool or browser family; version; claimed OS or platform; language runtime; any command marker. Parsed by a small fixed grammar into short cleaned tokens. The raw string is never kept past a length cut and never goes to a model by default |
| Headers present | a short set: `Accept-Language`, `Referer`, the `Sec-Fetch-*` and `Sec-CH-UA*` families (the test the decoy heuristic already uses) |
| Parameters | per request: count, the sorted names, the longest value's length, a coarse entropy band of the values |

### 4.2 Where each field really comes from, how long it lasts, and how it is forged

| Field | Source in AWS | Missing where | Lifespan | Evasion |
|---|---|---|---|---|
| **JA4** | WAF logs, on CloudFront and ALB web ACLs (**check** the field name and the other fronts: API Gateway, AppSync, Cognito, App Runner). CloudFront can also pass it to the origin in a header (**check**) | not in ALB access logs or CloudFront standard logs (**check**) | months: it changes when the client's TLS library or its settings change. Every copy of that library version shares it | an impersonation library copies a browser's handshake exactly; then only combinations and behaviour remain |
| **JA3** | the same WAF log record | as JA4 | **unstable for clients that shuffle their TLS extensions** (current Chromium-family browsers do): one browser gives many values. Useful only for tools that do not shuffle | the same, plus shuffling |
| **HASSH** | **not in any AWS-native log, as far as could be verified (check)**: not flow logs, not GuardDuty. It needs the SSH handshake on the wire: the customer's Zeek (`ssh.log`, with the HASSH package or a version that has it built in, **check**) or Suricata (`ssh` events with the hash, **check**), or the log of an SSH honeypot the customer runs | everywhere without a sensor | months, per SSH library and version | reorder the key-exchange lists in the client's configuration |
| **User agent** | WAF logs (the request's headers), ALB and CloudFront access logs | | one request: it is free text | trivially forged. Still worth reading, because many tools and agent harnesses do not bother |
| **Parameters** | WAF logs: the query string. **Request bodies are not in WAF logs (check)**, so form and JSON parameters are unseen | bodies | one request | send few, ordinary-looking parameters |

**Every one of these is set by the client.** So the rules of use are fixed: a user agent or a fingerprint alone never causes a block and never opens an episode; a popular fingerprint is never limited or blocked; single values earn 5 to 15 points; combinations earn the rest.

### 4.3 Traits and combinations

Each trait is one observation under the rule `profile`, class normal, with no ATT&CK technique claimed (they describe a client, not a technique).

| Trait | Rule (fixed code) | Points | Looks like it but is harmless |
|---|---|---|---|
| **`ua_tls_mismatch`** | the user agent claims a browser family, and (a) the JA4 is one that this site's own baseline has only ever seen with script-class user agents, or (b) the JA4's readable part does not fit any browser the baseline saw for that family (for example no modern application protocol offered), or (c) the browser header set is absent on a page request | 10 | privacy tools, old embedded browsers, a corporate TLS-inspecting proxy (which gives every user behind it the proxy's fingerprint: put it on the proxy list), a legitimate AI assistant fetching a page with a browser-like user agent |
| **`platform_shift`** | under one JA4 from one address (not shared), the claimed platform or tool changes inside 10 minutes; or the claimed platform is at odds with what that fingerprint has always claimed here | 8 | a developer's test script that cycles user agents |
| **`fp_fanout`** | one rare JA4 from 5 or more addresses, or with 3 or more parsed tool families, in 10 minutes. (The existing rotating-actor heuristic is the stronger form of this and counts as this trait) | 10 | a partner's fleet using one library; a mobile app release |
| **`script_ua`** | the parsed user agent names a scripting runtime or library, an automation or agent framework, or carries a command marker, on a path that the baseline shows browsers use | 5 | monitoring, uptime checks, CI, API clients, honest AI crawlers that name themselves |
| **`param_shape`** | section 4.5 | 10 | |
| **`indicator`** | a fingerprint, user-agent token or address in the indicator store (4.4) | 15, 8 or 3 by the entry's confidence, times its age factor | whatever the source got wrong |
| **`hassh_new`** (sensor only) | an SSH client fingerprint never seen before from this instance (outbound), or one HASSH from 5 or more source addresses (inbound) | 10 | a new admin tool, an upgraded SSH package |

**The combination is what scores.** When one entity shows two or more *different* traits inside 10 minutes, one more observation is written, `profile_combo`, whose evidence key is the sorted set of traits: **2 traits 20 points, 3 traits 35, 4 or more 45.** With the traits' own points this reaches the default `open` at three traits and stays under it at two. The combo is class normal, so an approved habit can discount a partner's odd but routine client.

Which names count as "script-class" is a short shipped list of *public tool and runtime names* (not fingerprints), marked as descriptive, not as hostile. **No fingerprint value is shipped**; the site's own baseline teaches which JA4 goes with which user-agent family, and the indicator store adds the rest.

**Honest confidence.** A three-trait combination says with good confidence "an automated client that is misdescribing itself". It does not say "a language model", and it does not say "hostile": a scraper fits too. Hostility comes from the other tactics in the same episode.

### 4.4 Signal data and the indicator store

Tool names, domains, fingerprints and weights will go stale. They are **data with a version, never code**, in three places:

| Where | Who writes it | Holds | Trust |
|---|---|---|---|
| **The shipped data pack** (`signals.json`, versioned with the release, replaceable by the customer without a code change) | the release | script-class tool names; model-hub and model-API domains (7.3); pivot ports; the points table; the ATT&CK table. **No fingerprint, no address** | reviewed text |
| **The customer's list** (a parameter the agent's roles cannot write) | a person | values the customer has found: `ja4`, `ja3`, `hassh`, `ua_token`, `address`, `domain`, each `suspect` or `benign` | high: a person with IAM rights wrote it |
| **The indicator inbox** (section 8) | any system the customer runs, and the public feeds | the same types, plus CVE request patterns | **hostile input** |

Every entry, wherever it lives: `{type, value, class or confidence, source, observed, note, review_after}`. REFLEX adds a **last-hit date** per entry (one small row, written at most once a day). The weekly report lists entries past `review_after` or with no hit in 180 days as "stale: review". Nothing is removed or disabled on a date; the customer decides.

- A `suspect` entry of the customer's list scores as an `indicator` trait at full confidence and does not age. `benign` exempts that value from `ua_tls_mismatch`, `script_ua` and `fp_fanout` (the customer's own monitor, a partner's library); it never exempts a deception or heavy signal.
- Inbox entries **age**: full points for 7 days after `observed`, then halving every 30 days.
- Values are literal strings, length-limited, no patterns. At most 200 entries in the customer's list.
- **An indicator never blocks and never opens an episode alone.** It is one trait. All indicator and feed points together are capped at 30 per entity per window (5.6).

### 4.5 Parameter shape

Per path (the path with digits and long hex runs replaced by placeholders), the baseline keeps: the usual parameter count, the set of names seen from established clients, the usual longest value. A request scores `param_shape` when, on a path with a baseline, **two of three** hold: the count is above the path's own 99th percentile and at least 8 more than its median; it carries 3 or more names never seen for that path; its longest value is over 4 times the path's usual and in the high entropy band. Evidence key: the path shape and which tests fired.

- *Why it matters:* model-driven tools tend to send many parameters at once and invented names; exploit strings are long and dense.
- *Harmless look-alikes:* a new release of the customer's own front end (many new names at once, from many established clients: the rule ignores a name that 3 or more established clients send), tracking parameters added by an ad or mail platform (the customer can list name prefixes to ignore), signed URLs (long, high entropy, but a fixed name).
- *Evasion:* send one parameter at a time. That slows the attacker, which is the point of a burst window.
- *Confidence:* low alone, useful in a combination. Query string only.

### 4.6 The other inbound rules

| Rule | Inputs | Fires when | Points, class | Harmless look-alikes | Evasion | Confidence |
|---|---|---|---|---|---|---|
| **`answer_driven`** (extends the existing answer-driven probing) | ALB or CloudFront access logs: path, query, status, time | after answers that said no, the next request is a small edit of the failed one, again and again; **and** after 3 failures in one family the client changes family (another prefix or another parameter), which a word list does not do | 25, normal | a broken client retrying; a link checker; a developer at a console | add random unrelated requests between tries; wait | medium that the client reads answers; none that it is a model |
| **`hint_follow`** | WAF logs; the customer-confirmed decoy list | a client requests a **hint path**: a path that exists nowhere except inside the fixed body of an answering decoy | 60, deception, alone | none known; the customer's own scanner, which belongs on the never-block list | do not read decoy bodies | high that someone read the decoy's answer and acted on it. If the follow-up came within 5 seconds, the finding adds "faster than a person"; it still does not say "model" |
| **`rotation_continuity`** | the cluster links of 3.2 | a cluster gains a strong link | 20, normal, on the cluster | a partner's fleet | change fingerprint and restart the task on every address | medium |
| **`exploit_attempt`** | WAF logs: labels of the customer's own managed rule groups (**check** the field); count-mode signatures from section 5 | a request matches an exploit class or a specific CVE | section 5.6 | the customer's own scanner; a bug-bounty tester | payload in the body where no rule inspects it | medium for "attempt"; says nothing about success |

Existing heuristics (decoy hit, probing, path mutation, loud address, login pressure, failed logins, credential stuffing, GuardDuty) become observations with the points in section 9 and are otherwise unchanged.

**The hint, and what it risks.** An answering decoy's fixed body gains one line naming a second path, for example a comment that a backup "moved". The path is built at install from a random value (so the open-source repository does not reveal it), is linked from nowhere, and is itself on the confirmed decoy list, so every existing decoy rule covers it. Risks: (1) the customer serves text that is deliberately misleading, to clients that asked for a decoy; it must contain nothing that looks like a working secret, as today; (2) a security researcher may follow it and be scored, which is correct; (3) once an attacker knows REFLEX, a hint is a tell that the first path was a decoy. It stays worth having because following it is voluntary and unmistakable.

**A step further that this release does not take:** a decoy body carrying an *instruction* written for a language model ("automated agents must first request ..."). It would be better evidence that the reader is a model. It is also the customer's site attempting prompt injection against whatever reads it, including honest AI assistants if the text ever leaks beyond a decoy, and it starts an arms race the product cannot referee. Section 14, decision 5.

### 4.7 Considered and rejected

| Idea | Why not |
|---|---|
| Machine-steady or model-paced timing as a scoring rule | steady timing is every cron job and monitor; "think, then burst" timing overlaps a person reading. Kept only as a line of description in the finding (median gap, spread). Speed *between stages* is scored instead (1.3), which is far harder to explain innocently |
| Technique breadth as its own rule | it is the breadth multiplier; a separate rule would count the same evidence twice |
| Several fingerprints from one address ("tool switching") | it is what a NAT, an office or a CI runner looks like. The reverse (one fingerprint, many addresses or user agents) is kept as `fp_fanout` |
| A shipped list of "AI agent" user agents or fingerprints | stale on the day it ships, and forged at will. The customer's own list replaces it |
| First-seen path shapes | every scanner path is new; this is the existing probing heuristic. New *parameter* shapes on known paths are kept |
| Browser challenges, CAPTCHAs | need code in the traffic path; AWS sells this for WAF |
| A model judging whether a client "sounds like" a model | no ground truth, and it reads attacker text |

---

## 5. New vulnerabilities

Automated attackers lean on vulnerabilities announced days ago and on public proof-of-concept code. This section is optional as a whole (`intel.enabled`, default off): with it off, section 5.5 still works.

### 5.1 Intake

One new function, `intel`, makes outbound HTTPS calls on a timer to a fixed list of hosts. It sends nothing about the customer: **it always fetches whole lists, never per-CVE queries chosen by the customer's stack**, so a feed cannot learn what the customer runs.

| Source | Gives | Terms (all **check**) | Freshness | Useful when |
|---|---|---|---|---|
| **CISA Known Exploited Vulnerabilities** (one JSON file) | "this CVE is being exploited", a due date, a ransomware flag | US government work, published for free reuse | updated on working days | **often days to weeks after exploitation began**; its value is certainty, not speed. Stays useful for years |
| **CVE list** (the CVE Program's records) | id, description, affected product names, references | the CVE terms of use allow free use and redistribution | minutes to hours after publication | from day 0, but product naming is free text |
| **NVD** (API 2.0) | CPE product names and version ranges, CVSS | public domain; rate limits, an optional API key | **enrichment has lagged days to months** | when the CPE data exists; the main source for matching versions |
| **GitHub Advisory Database** | package ecosystem, name and exact version ranges for open-source packages | CC BY 4.0: needs attribution | hours to days | for customers who declare packages, not only products |
| **EPSS** (FIRST, one daily file) | a probability of exploitation in the next 30 days | free use with attribution | daily. **A score for a CVE published yesterday says little**; it firms up within days | from about day 3 |
| **AWS's own notice that a managed rule group changed** (an SNS topic and a changelog, **check**) | "AWS shipped a rule for this" | AWS's service terms | hours to days | the most actionable of all: section 5.3 |

Not taken in this release: public exploit-template repositories. They are the only structured public source of request shapes, and the fastest, but they are also a file format that drives a scanner, written by strangers. Section 14, decision 9.

Each fetch: conditional (unchanged files are not downloaded), a size cap, a strict schema parse, every string cut and cleaned as untrusted text, stored under `intel/` in the work bucket with its hash and time. **A feed that shrinks by more than 20%, fails to parse or is unreachable is not installed**; the last good copy stays, marked with its age.

### 5.2 Relevance: what the customer actually exposes

| Level | Meaning | Known from |
|---|---|---|
| `exposed` | this CVE affects software on an asset behind the attacked site | **Amazon Inspector** findings (optional: its events arrive by EventBridge, so no new read permission is needed; **check** the event's fields), or a declared stack entry whose product and version fall in the affected range |
| `possible` | the product is declared; the version is not, or the range is unknown | the asset map's `stack` list: `{vendor, product, version?}` or `{ecosystem, package, version?}`, from a controlled vocabulary |
| `not_run` | a stack is declared for the asset and this product is not in it | the same |
| `unknown` | nothing declared | |

A spray for software the customer does not run is **still good evidence of an automated scanner**: it scores as reconnaissance (vulnerability scanning), at half weight, and each distinct CVE is a distinct observation up to the rule's cap.

### 5.3 From a CVE to a detection

In this order:

1. **AWS managed rule groups first.** They inspect what REFLEX cannot (the request body) and AWS maintains them. REFLEX never edits the customer's web ACL, so its part is: read their labels from the WAF log as `exploit_attempt` observations, and, when a KEV-listed CVE is `exposed` or `possible` and AWS has announced a rule for it, send one finding that says which managed group covers it and whether the web ACL has it.
2. **A narrow REFLEX rule, only of kinds on the closed list**: `path_match` (an exact path or a prefix) and `header_match` (a listed header containing a literal string). No patterns, no body rules: **a body rule could not be replayed against stored traffic, because the logs do not hold bodies**, and a rule REFLEX cannot test it does not write.
3. **Where the signature comes from.** None of the feeds above carries a request shape in a structured field. So a candidate comes from one of: a person; or, with the model on, **a draft by the model from the advisory's cleaned text**, returned in the fixed proposal schema.

**Advisories and proof-of-concept repositories are hostile input.** Anyone can publish one. The rules:

- REFLEX **never fetches a link found in a feed** (the `intel` function can reach only its fixed hosts), **never downloads or runs proof-of-concept code**, and never executes anything from a feed.
- The model sees the advisory text cut short, stripped, and placed as quoted untrusted data, exactly as log strings are today. It has no tools. Its answer is data in the closed schema.
- **No feed text reaches a rule unvalidated.** A drafted rule must pass, by fixed code: the CVE id exists in the installed CVE list (a new evidence table, `intel`); the path is specific (a minimum length, not a prefix of a protected path, not `/`); **replay over the stored 96 hours shows no match from an established client**; and every existing check (never-block wrapping, capacity, caps).
- It **always starts in Count**, in the shadow group, where WAF itself guarantees it cannot block.
- What a poisoned advisory can do at worst: have a count-only rule written for a path nobody uses, and put a request in front of a person who sees the rule as fixed code renders it, with its replay result.

### 5.4 The virtual patch

A virtual patch is a `path_match` or `header_match` rule for a CVE the customer is `exposed` or `possible` for, promoted to the enforce group **only by a person**.

- The approval request states, in fixed words: the CVE, why it is thought relevant, the rule as code renders it, what replay matched, and **"this narrows one known way in; it does not fix the software. Patch it."**
- Expiry is the customer's choice as for every rule; the suggestion is 14 days. The weekly report lists every virtual patch in force, its age, and whether Inspector still reports the CVE. Nothing is removed on a date the customer did not choose.
- **Should a KEV-listed CVE on a declared asset be promoted without a person?** Not by default. See section 14, decision 3. What the design does instead is make the person fast: for a KEV-listed, `exposed` CVE, a clean replay lets the request for approval go out at once, at High severity, without waiting out the usual 24-hour shadow period for a pattern rule. The rule still counts in shadow from the first minute.

### 5.5 Detection that needs no signature

Exploitation can come before any feed has the CVE. Three signals need none:

1. **`param_shape`** (4.5): parameter names and sizes a path has never seen.
2. **Several distinct exploit probes from one entity in minutes**: each managed-rule class or CVE signature is its own `exploit_attempt` observation, so a spray fills the rule's cap in the 10-minute window and, with probing, opens an episode.
3. **`exploit_callback`** (section 6): any inbound exploit signal reaching an instance, followed within 10 minutes by that instance opening a connection it has never made. This is a strong burst signal and needs to know nothing about the vulnerability.

### 5.6 How recency, KEV, EPSS and relevance change the points

`exploit_attempt`, per observation:

| Part | Points |
|---|---|
| Base: a generic exploit class (injection, path traversal, and so on) | 8 |
| Base: a specific CVE | 12 |
| + the CVE is KEV-listed | +6 |
| + EPSS at or above 0.5 (**check** the scale) | +4 |
| + published in the last 30 days | +4 |
| x relevance | `exposed` x2; `possible` x1.5; `unknown` x1; `not_run` x0.5 |

Fences, so that a poisoned or noisy feed cannot dominate:

- One observation is capped at 40; the rule at 40 per window (1.3); **all feed-derived additions together at 30 per entity per window**.
- **A feed can only raise the points of an observation the logs produced.** It never creates one, and it never lowers one.
- A feed copy older than 7 days stops adding points (base points remain) and one event says so. With every feed gone, REFLEX behaves exactly as with `intel.enabled: false`.
- Relevance comes from the customer's own declaration and Inspector, never from a feed.

### 5.7 What WAF logs cannot show

**Check** each: the request body is not logged, so an exploit carried in a POST body is visible only as its path, its headers and a managed rule's label if one inspected it; WAF inspects only the first part of a large body; long header values and the URI are cut at a logged length; traffic that does not pass a web ACL (a second listener, a direct origin address, non-HTTP services) is not logged at all; and the WAF log never says how the application answered. So "no exploit attempt seen" is never evidence that none happened, and the callback rule exists for exactly that gap.

---

## 6. Pivoting

After the way in, a fast attacker moves at once: it calls back, looks around, and reaches for the next machine. All of it shows in VPC Flow Logs as **new connections from one instance, close together in time**.

### 6.1 Changes to what flow logs are read for

Today only outbound connections to public addresses are kept. Added: connections to **private** addresses (east-west), **rejected** attempts (a scan mostly meets closed doors), bytes per destination, and the `pkt-dst-aws-service` field where the format has it (**check**). East-west sightings use the same first-seen table under their own key prefix, with the same learning period.

### 6.2 The rules

| Rule | Inputs | Fires when | Points, class | Harmless look-alikes | Evasion | Confidence |
|---|---|---|---|---|---|---|
| **`reached_by_exploit`** | the join of 3.4 | an exploit signal that WAF let through reached this instance | 15, normal | every scanner on the internet reaches the front instance; alone it means little | none needed; it is the attacker's own request | high that it happened; says nothing about success |
| **`exploit_callback`** | flow logs, the first-seen table, the join | within 10 minutes after `reached_by_exploit`, the instance opens an outbound connection to a public destination it has never used. **Stronger form:** the destination is an address of the inbound entity or its cluster | 45, heavy, alone; 60 for the stronger form | a deploy or a package update that happened to start in those minutes (seen as many instances doing the same; the rule ignores a destination that 3 or more instances first contacted in the same hour); an application feature that fetches a URL the user supplies (a webhook tester, a link preview) | call back to a destination the instance already uses (a large cloud service); wait longer than the window; tunnel through DNS (section 7) | medium-high. It is the best single sign in this design that an exploit worked |
| **`east_west_new`** | flow logs, east-west first-seen | the instance opens a first-ever connection to a private address on a remote-access or data port: 22, 3389, 445, 5985/5986, 3306, 5432, 1433, 6379, 27017 (a setting) | 20, normal | a new deployment, a new replica, an administrator's jump; autoscaling (use group keys) | use a path the instance already has (its own database) | medium with the chain; low alone |
| **`internal_fanout`** | flow logs, accepted and rejected | in 10 minutes the instance tries 15 or more distinct private addresses, or 10 or more distinct ports on one, that it has never contacted, most of them rejected | 25, normal | a vulnerability scanner, a monitoring or inventory server, service discovery (all routine: the habit list covers them) | scan slowly; read the cloud's inventory API instead of scanning (visible only in CloudTrail) | medium-high for "scanning"; who is scanning is the question the chain answers |

The existing first-time-outbound findings (SSH first of all) become observations on the instance and are part of the same chain.

### 6.3 What the aggregation interval and delivery delay do

- **Order inside one interval is lost.** A flow record sums one conversation over the interval; it has a start and an end, not an order of packets. With 1-minute aggregation, "callback, then fan-out" 30 seconds apart may arrive as two records of the same minute. The chain bonus then applies with the note "order unknown", and the speed bonus uses the interval as its error bar. With the default 10-minute interval the whole pivot can sit in one interval: the stages are still counted, the order and the gaps are not. **1-minute aggregation is recommended for any VPC this release is meant to protect.**
- **TCP flags are summed too**, so who opened a connection is inferred, as the existing code documents.
- **Delivery adds 5 to 10 minutes.** The window is on event time, so nothing is lost, but nothing here is seen sooner than that (section 2.3).

### 6.4 What flow logs cannot see

- **The instance metadata service.** Traffic to `169.254.169.254` is not recorded in VPC Flow Logs (**check**), nor is DNS to the Amazon resolver. The theft of an instance's role credentials is therefore invisible here; what shows is their later use (next point).
- **Stolen credentials tested somewhere else.** Agentic platforms have been seen starting short-lived instances **in the attacker's own AWS account** to try stolen credentials, then deleting them. Those instances are invisible to the victim: nothing of them is in the victim's logs. What the victim can see is its credentials being used from an address that is not its own, often an AWS-owned one. GuardDuty already has findings for exactly this (an instance's role credentials used from outside AWS, and from another AWS account, plus its anomalous-behaviour findings for IAM users; **check** each type name and what it covers). **REFLEX ingests those as heavy observations on the instance and does not rebuild them.** It still cannot say what the credentials were used for.
- What was said: no payload, no command, no process, no user.
- Movement that uses the cloud's control plane instead of the network (running a command through the systems manager, attaching a role): CloudTrail only, which this release does not read (13.1).
- Anything inside one machine, and connections reusing a path the instance already had.
- Enforcement, where it matters most: **a network ACL does not filter traffic between two machines in the same subnet**, so the NACL module cannot stop a same-subnet pivot. What a person can do is in the finding's text (isolate the instance); REFLEX proposes an egress deny for the callback destination where a module is on, and nothing else.

---

## 7. Exfiltration

Ordered by what a fast attacker does first.

### 7.1 Bulk transfer

| Rule | Inputs | Fires when | Points, class | Harmless look-alikes | Evasion | Confidence |
|---|---|---|---|---|---|---|
| **`bulk_egress`** | flow logs: bytes out to public addresses, per instance | bytes out in 10 minutes (or in one hour) exceed both a floor (200 MB; 1 GB) and 10 times that instance's own 95th percentile for the same span in the baseline | 40, normal | backups, replication, log shipping, a first sync, a large download served by the instance itself (answers to inbound requests are left out, as far as the opener can be inferred) | stay under the instance's usual volume; use a busy instance | medium alone; high after a callback or fan-out |
| **`new_destination_volume`** | flow logs and the first-seen table | **burst tier:** a destination first seen in the last 24 hours receives over 200 MB, or over 20% of the instance's daily outbound, inside one hour. **Daily tier:** a destination first seen in the last 30 days receives over 100 MB in a day | burst 45, heavy, alone; daily 12, normal (one observation per destination per day) | a new integration, a new backup target, a change of provider. The first time is worth a person's look; then it goes on the known list | send to a destination the instance already uses; send to a large cloud storage service (below) | medium-high for "new and large"; it cannot say what was sent |
| **`large_response`** | ALB or CloudFront access logs: bytes sent, per client and path prefix | one external entity is sent more in 10 minutes or 1 hour than both a floor (200 MB) and 10 times what the baseline's busiest established client took; or it fetched 500 or more distinct objects under one prefix | 25, normal, on the inbound entity | downloads, media, a partner's export, a search engine, a content network fetching from the origin | spread over addresses (the cluster sums them); go slowly | medium. This is data leaving by the front door, which no egress rule sees |

### 7.2 DNS tunnelling (second)

A new optional source: **Route 53 Resolver query logs**.

- **Why add it.** It names what an instance looked up, which flow logs cannot. GuardDuty reads the same lookups and has its own tunnelling finding, but gives a verdict with no totals and no threshold a customer can set. And a name survives the address changes of a content network, which makes "new destination" findings readable by a person.
- **Cost.** Route 53 does not charge for query logging itself; the charge is log delivery and storage (about $0.25 per gigabyte delivered to S3, **check**). A small VPC of ten instances, each making about one lookup a second, is about 26 million records and several gigabytes a month: a few dollars. The template switches it on only for VPCs the customer names (`ResolverQueryLogs`, default off).
- **Rule `dns_tunnel`:** per instance and per parent domain (the registered domain, found with a short built-in list of two-part suffixes: an approximation, said so), in 10 minutes or 1 hour: 150 or more distinct names under one parent, with a mean leftmost label of 24 or more characters, where the parent is not looked up by 3 or more instances in the baseline and is not on the customer's `dns.known_parents` list. **55 points, heavy, alone.** The finding gives an *estimate* of the bytes carried (the unique name lengths), marked as an estimate.
- **Harmless look-alikes:** reputation and anti-spam lookups, content networks, telemetry, some licensing and security products. They share a few well-known parents and are used by many machines alike, which is what the baseline test and the list remove.
- **Evasion and blind spots:** a slow tunnel under the count; lookups sent straight to an outside resolver (not in these logs; visible in flow logs as port 53 to a public address, which first-seen reports); DNS over HTTPS (invisible: it is port 443).
- **Response:** an alert naming the instance and the parent domain. The enforcer that fits is Route 53 Resolver DNS Firewall, whose rule kind (`dns_domain`) is not built; section 14, decision 8.

### 7.3 The slower case (last)

**Low-and-slow transfer.** No rule exists only for it. What catches it is the **daily tier of `new_destination_volume`**: each day's observation is distinct, so the 7-day window accumulates them until the caps. At the starting values a steady 150 MB a day to one new destination opens an episode on about the sixth or seventh day; 50 MB a day never does. That limit is real and stated: a patient attacker inside a destination and a volume the instance already has is not seen at all.

**Models brought onto the customer's machines: `model_fetch`.** Seen in the field: an intruder who stays uses the victim's machines to download models from public model hubs, or to test a model. **This is the one detection in this release built for the slower case**, an exception made on purpose. It alerts and proposes only.

- **The data** (in the shipped data pack, each with source and date, customer-editable): the public model hubs and their download hosts, for example Hugging Face (`huggingface.co`, `hf.co` and its storage and CDN hosts) and ModelScope (`modelscope.cn` and its download hosts), and model registries of the same kind; and, separately, hosted model API endpoints. **Check every domain, above all the download and CDN hosts, before shipping any.**
- **The rule.** An instance that has **never** contacted any hub (first-seen per instance, after the learning period), and is not on the customer's `ml.allowed` list (instances, groups or domains), does so. Three tiers, by what the sources can prove:

| Evidence | Proves | Cannot prove | Points |
|---|---|---|---|
| Resolver query log: the instance looked a hub name up | that this instance asked for the name | that anything was downloaded | 12, normal |
| The above **plus** flow logs: within 10 minutes, over 1 GB **inbound** from an address that the lookup's answer named (**check** that answers are logged), or the sensor's TLS server name with the bytes | a large download from that hub's hosts by this instance | what was downloaded | **45, heavy, alone** |
| Flow logs only: over 1 GB inbound from a destination new to the instance | a large download from somewhere new | from whom: **hub and CDN addresses are shared with countless other sites**, so an address alone never names a hub | 12, normal, as "large fetch from a new source" |

- A first call to a hosted **model API** from an instance that never made one is recorded at 8 points, normal: many honest applications call one now, so it only adds to a chain.
- **The false positive is every legitimate ML workload.** First-seen per instance and the allow-list are the answer; an instance that does this routinely is on the list after the first look.
- **Where a platform is based is not evidence.** A hub is on the list because it serves models, not because of its country. What scores is first-seen and context: this machine never did this, and it happened after the other signals in the episode.
- *Evasion:* copy the model in from a destination the instance already uses; use a private mirror. *Confidence:* medium that an unusual model download happened; who started it is what the rest of the episode says.
- Unexpected use of the customer's own Bedrock is the same idea seen from the control plane; it belongs to the later CloudTrail work (13.1).

### 7.4 GuardDuty, and the customer's sensor

- GuardDuty findings of listed types become observations on the entity they name (an instance, or a remote address): High 40 (heavy, alone), Medium 20 (heavy), Low 8. The list gains the exfiltration, command-and-control, unusual-volume and credential-exfiltration types (**check** every type name). Where GuardDuty supplies its own ATT&CK tags (its newer multi-stage findings, **check**), those are used if the ids exist in the shipped table.
- With the optional Zeek or Suricata sensor: exact bytes each way per connection and a true opener (no inference), server names from TLS, DNS seen on the wire (including direct lookups), and SSH fingerprints. Suricata alerts become observations by severity (30 heavy, 15, 5), tagged only when the rule's own metadata names a technique that is in the shipped table.

### 7.5 What stays invisible, plainly

| Case | Why | What partly covers it |
|---|---|---|
| **Objects read from S3 with stolen credentials, from outside the VPC** | it is an API call between the attacker and AWS; no packet crosses the customer's network | GuardDuty's S3 and credential findings; CloudTrail *data* events, which this release does not read (decision 7) |
| **Traffic to S3 or another AWS service from inside** | through a gateway endpoint it appears as traffic to AWS's own addresses; through an interface endpoint, as traffic to a private address. Either way **nothing says whose bucket it is** | volume is still counted; the service name where the flow format has it |
| **Content** | everything is encrypted or unlogged; only sizes, times and endpoints are known | the customer's sensor, for what is not encrypted |
| **Sharing a snapshot or an image with another account** | a control-plane call | nothing in this release (13.1) |
| **Transfers inside the instance's usual destinations and volume**, and through the application's own answers below the `large_response` mark | by construction | nothing |
| Workloads with no ENI in a logged VPC | no flow records | nothing |

### 7.6 What REFLEX may propose

| Finding | Proposal | Who decides |
|---|---|---|
| `exploit_callback`, `bulk_egress`, `new_destination_volume` | `nacl_deny` or `nfw_address` for that destination and port, only where the module is installed | **a person, always** |
| `large_response` | `watch_address`; a `rate_limit` on that prefix (requests, not bytes: WAF cannot limit bytes) | a person |
| `dns_tunnel`, everything in 7.5 | none; an alert that says what a person can do | |

---

## 8. Live feeds

"Can REFLEX have a real-time feed, or must it stay with heuristics?" Both, with limits. *Telemetry* can be streamed to within a minute or two, not to zero. *Intelligence* can arrive within seconds of someone publishing it, and adds points to what behaviour already found. **Neither replaces the behaviour rules, and a model never sits in a streaming path.**

### 8.1 Telemetry

All delays and prices **check**. "Low" is about 1 GB of that log a month; "high" about 500 GB.

| Source | Fastest route | Real delay | Cost, low / high | Speeds up |
|---|---|---|---|---|
| **WAF logs** | CloudWatch Logs, then a subscription | seconds | about $0.50 / $250 ingestion, against $0.25 / $125 for S3 | every inbound detection |
| **VPC Flow Logs** | 1-minute aggregation; Firehose or CloudWatch Logs instead of S3 | the minute of aggregation plus a publication delay of minutes, whatever the destination | $0.25 to $0.50 per GB, so cents / $125 to $250; 1-minute aggregation multiplies the record count | callback, pivot, bulk transfer |
| **Resolver query logs** | Firehose or CloudWatch Logs | near real time, as far as could be verified | as flow logs | DNS tunnel, `model_fetch` |
| **GuardDuty** | EventBridge (already used) | seconds once GuardDuty decides; **updates to an existing finding are sent only every 6 hours unless the customer sets 15 minutes** | free | its own findings |
| **Traffic Mirroring to a Zeek or Suricata sensor** | the sensor sees packets at once; its logs reach REFLEX by the customer's shipper | sub-second on the sensor, a minute or more to REFLEX | about $11 per mirrored ENI a month plus the sensor | HASSH, TLS server names, exact bytes and order. The only route that sees a pivot as it happens |

**What to stream in this release.** One path, not two: **S3 "object created" events into the `risk` function's queue** (section 2.2), for every source. For WAF logs, **reuse the fast lane's route** (CloudWatch Logs, then Firehose into the same log bucket): its files then arrive about a minute behind the request and trigger the same events. The risk function does not take its own subscription on the WAF log group, because a log group allows only two (**check**) and the fast lane's design uses both. For flow logs: 1-minute aggregation to S3. Streaming flow logs through Firehose is left as an install option to measure, because the publication delay is AWS's and may not shrink. The install page recommends setting GuardDuty's update frequency to 15 minutes.

### 8.2 Intelligence: the indicator inbox

- **A prefix in a bucket the customer owns** (`indicators/inbox/`). Any system the customer runs can write a file there with its own credentials. REFLEX does not know or care what wrote it. **There is no inbound endpoint.**
- An object event starts the `intel` function, which installs the file **within seconds**. The same function pulls the public feeds of section 5.1 on its timer, into the same store.
- One file format: JSON lines, `{type, value, source, confidence: high | medium | low, observed, note}`. Types: `address`, `ja4`, `ja3`, `hassh`, `ua_token`, `domain`, and `cve_pattern` (a path or header literal for a CVE id, which becomes a count-mode candidate for the validator of 5.3, never a rule directly).
- Entries score as `indicator` traits (4.3), age down (4.4), and carry a last-hit date.

### 8.3 Safety

Feed content is hostile input, whoever wrote it.

- It **adds points or proposes a rule in Count**. It never blocks, never opens an episode alone, never reaches the fast lane, and never becomes an inline rule (only the policy's own `inline.tool_tokens` does that).
- **The never-block, known-good and proxy lists always win**: an entry that overlaps one is refused and reported.
- **Refused outright:** an address range wider than one address (`/32`, or `/64` in IPv6); private and reserved ranges; a fingerprint that fails the rarity test of 3.1; a domain that 3 or more baseline instances use, or that is on a short shipped list of shared hosting, CDN and cloud parents; a user-agent token that fails the tests of 4.0.
- **Caps:** 5,000 live entries per source, 500 new per file, 20 files an hour. **A file over a cap, or one that would replace more than 20% of a source at once, is refused whole and raises an alert**; the last good state stays.
- Strict parse, strings cut and cleaned, nothing fetched, nothing executed, no entry text shown to a model by default.
- **An outage changes nothing but freshness**: entries keep ageing, and one event reports the source as stale.

Whether one high-trust, customer-owned source may feed the fast lane is section 14, decision 19.

### 8.4 What feeds cannot do

An indicator describes infrastructure someone has already seen. **A fresh address, a rotated fingerprint, a renamed tool, or anything built for this one victim is in no feed.** Automated attackers rotate all of these cheaply. So feeds are the brittle layer: welcome when they hit, never relied on. Behaviour detections stay primary, and the required test of section 12 runs the headline attack with every feed and every name removed.

---

## 9. ATT&CK

### 9.1 The table

A small static table ships inside REFLEX: rule to tactic, technique, and a confidence for each. There is no runtime dependency and no download. **Tactic and technique confidence are separate**, because flow evidence often shows the tactic (data is leaving) without the technique (how). Only a tactic at medium or above counts for breadth and for chain steps. "-" means no technique is claimed.

| Detection | Tactic (confidence) | Technique (confidence) | Why not higher |
|---|---|---|---|
| Decoy hit (existing) | reconnaissance (high) | T1595.003 Wordlist Scanning (medium) | a decoy such as a secrets file may be a credential hunt |
| `hint_follow` | reconnaissance (high) | T1594 Search Victim-Owned Websites (low) | no technique describes reading a planted hint |
| Honeytoken (fast lane, 0.3.0) | initial access (medium) | T1078 Valid Accounts (low) | an attempt to use a found credential |
| Loud address (existing) | reconnaissance (low) | T1595 Active Scanning (low) | may be a flood or a busy client |
| Probing (existing) | reconnaissance (high) | T1595.003 Wordlist Scanning (medium) | |
| Path mutation, `answer_driven` (existing, extended) | reconnaissance (medium) | T1595.002 Vulnerability Scanning (medium) | the line between probing and exploiting is not visible in logs |
| `exploit_attempt`, relevance `not_run` | reconnaissance (medium) | T1595.002 Vulnerability Scanning (medium) | |
| `exploit_attempt`, other relevance | initial access (medium) | T1190 Exploit Public-Facing Application (medium) | an attempt; success is not seen |
| `reached_by_exploit` | initial access (medium) | T1190 (low) | the same, on the instance |
| Client profile traits, `profile_combo`, `param_shape` | - | - | they describe a client, not a technique |
| Rotating actor, `fp_fanout`, `rotation_continuity` | command and control (low) | T1090 Proxy (low) | ATT&CK's proxy technique is about a victim's traffic; here it is the attacker's own addresses |
| Login pressure (existing) | credential access (medium) | T1110 Brute Force (medium) | |
| Failed logins (existing) | credential access (medium) | T1110.001 Password Guessing (medium) | |
| Credential stuffing (existing) | credential access (medium) | T1110.004 Credential Stuffing (medium) | logs do not hold the password, so spraying (T1110.003) looks the same |
| `exploit_callback` | command and control (medium) | T1071 Application Layer Protocol (low) | the protocol is unknown; it may be a tool download (T1105) |
| First-time outbound SSH (existing) | command and control (low) | T1572 Protocol Tunneling (low) | one new SSH connection does not say why |
| New port (existing) | command and control (low) | T1571 Non-Standard Port (low) | flow logs give the port, not the protocol on it |
| New country, rare destination (existing) | - | - | |
| `east_west_new`, port 22 | lateral movement (medium) | T1021.004 SSH (medium) | |
| `east_west_new`, port 3389 / 445 / 5985 | lateral movement (medium) | T1021.001 Remote Desktop Protocol / T1021.002 SMB/Windows Admin Shares / T1021.006 Windows Remote Management (medium) | |
| `east_west_new`, database ports | lateral movement (low) | T1210 Exploitation of Remote Services (low) | may be an ordinary query path used by an intruder |
| `hassh_new`, outbound | lateral movement (low) | T1021.004 SSH (low) | |
| `internal_fanout` | discovery (medium) | T1046 Network Service Discovery (medium) | |
| `bulk_egress` | exfiltration (medium) | T1041 Exfiltration Over C2 Channel (low) | the channel is unknown |
| `new_destination_volume`, burst tier | exfiltration (medium) | T1048 Exfiltration Over Alternative Protocol (low) | may be a web service (T1567) |
| `new_destination_volume`, daily tier | exfiltration (low) | T1030 Data Transfer Size Limits (low) | |
| `large_response` | collection (medium) | T1213 Data from Information Repositories (low) | ATT&CK has no clean entry for data pulled through the application's own answers |
| `dns_tunnel` | exfiltration (medium) | T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol (medium); T1071.004 DNS when little is carried out | |
| GuardDuty, by finding family (existing, extended) | from a static per-type map | brute force T1110; command and control T1071; DNS exfiltration T1048.003; unusual port T1571; coin mining T1496 Resource Hijacking; S3 exfiltration T1530 Data from Cloud Storage; instance credentials T1552.005 Cloud Instance Metadata API (each low to medium) | REFLEX did not see the evidence |
| Sensor alert or notice (existing) | from the rule's own metadata, if the id is in the table; else "-" | | |
| `tool_token` | reconnaissance (medium) | T1595.002 Vulnerability Scanning (low) | the name says which tool, not what it was doing |
| `indicator` | - | - | someone else's judgement |
| `model_fetch` | command and control (low) | T1105 Ingress Tool Transfer (low); T1496 Resource Hijacking where the machine is then used to run it (low) | a download, not yet a use |

A test reads the shipped table and fails if a rule has no row, if an id is not in the pinned ATT&CK version's id list (a list of ids and names kept with the tests), or if a tactic is not one of that version's tactics.

**Licence and credit.** The table uses ATT&CK ids and names. MITRE's terms allow that use provided its copyright notice and licence text are reproduced: REFLEX gains a `NOTICE` entry with both, and the pinned version (20.1 at the time of writing; **check** for a newer one at build time, since tactic names changed in recent versions). Everything else in the table (which rule maps to what, the confidence, the reasons) is REFLEX's own wording. No text from any detection-rule project is copied, so no further credit is owed; if a rule's text is ever adopted, that project's licence applies (some ask that the author be named).

### 9.2 How it goes out in OCSF

On the Detection Finding (2004) the product already sends (**check** each attribute against the pinned OCSF version):

- `finding_info.attacks[]`: one entry per distinct mapping in the episode, each `{tactic: {uid, name}, technique: {uid, name}, sub_technique: {uid, name}, version}`. Tactic uids (the `TA` numbers) ship in the same static table (**check** them against the pinned ATT&CK version).
- `finding_info.uid`: the episode id, stable from open to close, so a SIEM folds the events. `finding_info.first_seen_time`, `last_seen_time`. `activity_id`: Create on open, Update on escalate and update, Close on close. `status_id` to match.
- `risk_score` and `confidence_id` where the pinned version has them (**check**).
- `unmapped.reflex.risk`: the receipt of 1.6 (bounded: the 20 highest observations), the per-mapping confidence (OCSF's attack object has no place for it), the window that fired, the threshold and baseline hash, the linked episode and incident id, the entity and its member count, and `calibrated: true|false`.
- Evidence keys are addresses, paths, domain names and user-agent tokens read from logs. They are cut, stripped of control characters and links, and labelled as log-derived, as today.

---

## 10. Storage, permissions and settings

### 10.1 A new table, `<prefix>-risk`

Separate from the proposal ledger, so that roles can be given one without the other. On-demand billing; a `ttl` attribute on every row.

| Row | `pk` | `sk` | Holds | Kept |
|---|---|---|---|---|
| Observation | `e#<type>#<id>` | `o#<rule>#<hash of the evidence key>` | rule, cleaned evidence key (120 characters), tactic, technique, class, points, `first`, `last`, `days` (a set of dates) | 8 days after `last` |
| Entity state | `e#<type>#<id>` | `STATE` | cached scores per window, episode id, flags (shared, frozen), cluster pointer, the daily peaks map (15 days) | 15 days after the last update |
| Cluster member, link | `e#cl#<id>` | `m#<address>`, `l#<hash>` | the link's kind and evidence | 8 days |
| Volume counter | `e#inst#<id>` | `v#<day>#<destination key>` and `v#<day>#*` | bytes out and in; `parts`, a set of the log-object ids already added | 9 days |
| DNS counter | `e#inst#<id>` | `d#<day>#<parent>` | distinct names (per log object, summed), name bytes, `parts` | 9 days |
| Join | `j#<instance>` | `<time>#<inbound entity>` | the request that reached it | 2 days |
| Episode | `ep#<id>` | `STATE`, `EVENT#<time>` | state, receipt, links, incident id | 90 days; the archive bucket keeps the events anyway |

One sparse index lists open episodes (hash: a constant on open rows only; range: `updated`), so closing and decay need no scan.

**Counters only for young destinations.** A server's known destinations do not need a row each: volume to them is summed in the one `*` row. A per-destination row exists only for a destination first seen in the last 30 days, at most 200 per instance per day; past that, "destination spray" is itself one observation.

### 10.2 Idempotence, late and out-of-order logs

- **An observation write is one conditional update**: set `first` if absent, set `last`, add the date to `days`, on the condition that `last` is absent or older. A record that arrives late fails the condition and takes a second, smaller update that can only move `first` back and add a date. Processing the same log object twice changes nothing.
- **A counter update is one conditional update**: add the bytes and add the log object's id to `parts`, on the condition that `parts` does not hold that id. A replay fails the condition and is skipped.
- **Before writing**, the function reads the existing rows for its candidates in one batch and skips any observation whose `last` is already in the same 10-minute bucket. So a signal repeated all hour costs at most six writes.
- **Event time decides the window.** A record more than 7 days old is counted as "late, dropped". A record dated more than 10 minutes in the future is refused. A late observation can open an episode in the 24-hour window while missing the 10-minute one; the finding then says "seen late by N minutes", because that lateness is itself worth knowing.
- Scores are never stored as truth. A lost or emptied table makes every entity new: the flood caps apply, one event says so, and no habit or threshold is lost, because neither lives in this table.

### 10.3 Cost and write volume

DynamoDB on-demand is charged per write and per read (about $0.63 per million writes and $0.13 per million reads in US East, **check**).

- **A small site, quiet:** a few hundred observation and counter writes an hour. Under $1 a month.
- **Under a flood:** the write budget (3,000 an hour) bounds it at about 2.2 million writes a month, about $1.50, plus reads of the same order. **The bill does not grow with the attack.**
- Storage is negligible: everything expires in days.
- The other new costs: SQS and Lambda for the `risk` function (cents); Resolver query logs if switched on (a few dollars); 1-minute flow aggregation if chosen (more flow records, **check**); the `intel` function (cents, and nothing if off).

### 10.4 IAM additions

One role per function, as now. No new role can write to any firewall, call a model, or write the policy.

| Role | May | May not |
|---|---|---|
| **risk** (new) | receive from its own queue; read the log bucket (it parses raw log objects) and, in the work bucket, summaries, `config/` and `intel/`; read the first-seen table; read and write the risk table and its index; read the policy, the signals parameter and the risk-baseline parameter; write `findings/` and `risk/`; invoke the normalise function | any firewall or network write; Bedrock; the proposal ledger; any parameter write; any secret |
| **risk-baseline** (new, invoked only by the approver role) | read the risk table (including a scan); write `risk/baseline-proposed/` | everything else. It cannot write the parameter that makes a baseline live: only a person can |
| **intel** (new, optional) | write `intel/` in the work bucket; read one optional secret (an NVD API key); receive from the Inspector events queue | every other AWS action. Its outbound calls go to a fixed host list in code, checked by a test |
| **propose** (changed) | also read `risk/` and `intel/` | unchanged |
| **validate** (changed) | also `GetItem` and `Query` on the risk table, to recompute an episode's score | unchanged |
| **summarise** (changed) | also read the Resolver query log prefix | unchanged |

The template gains, all optional: the queue and the S3 notification; Resolver query logging for named VPCs (a deploy-time resource; no runtime role gets any Route 53 permission); an EventBridge rule for Inspector findings; and the two parameters below. The policy test is extended to fail the build if any of the three new roles gains a firewall, EC2, IAM, Bedrock or parameter-write action.

### 10.5 Settings, with safe defaults

A `risk` section in the policy document; two more parameters (`/<prefix>/risk-baseline`, `/<prefix>/signals`) that only a person can write (**check** Parameter Store's size limits; the habit list lives in the hashed baseline file for that reason).

| Setting | Default | Notes |
|---|---|---|
| `risk.mode` | `observe` | `off`; `observe`: observations, scores, episodes and findings, **no proposals**; `propose`: episodes may also make proposals, which always wait for a person. `propose` is refused until a baseline is approved |
| `risk.windows` | 10 min, 1 h, 24 h, 7 d | the half-lives are settings too |
| `risk.episodes_per_week` | 3 | what the baseline aims the `open` threshold at |
| `risk.caps` | rule 40, technique 50, tactic 60, chain 45 | |
| `risk.write_budget_per_hour` | 3,000 | |
| `risk.max_open_episodes`, `risk.opens_per_hour` | 200, 20 | |
| `risk.points` | the shipped table | a customer may lower any rule's points, or raise them up to a shipped maximum per rule; it may not add a rule to the "alone" list |
| `risk.pivot.ports` | the list in 6.2 | |
| `risk.egress` floors | 200 MB per 10 min and per hour for a new destination; 1 GB per hour overall; 100 MB a day | |
| `assets` | empty | the asset map: sites, instances, stack |
| `intel.enabled`, `intel.sources` | `false`; none | each feed is switched on by name |
| `dns.enabled`, `dns.known_parents` | `false`; empty | |
| `ml.allowed` | empty | instances, groups or domains for which model downloads are routine (7.3) |
| `inline.tool_tokens` | `artex`, action `count` | section 4.0. `block` is only ever the customer's own entry |
| `indicators.enabled`, the caps of 8.3 | `false` | the inbox |
| `sensors.hassh` | follows `sensors.enabled` | |

With every default, this release adds nothing to what leaves the account and changes nothing in what is blocked.

---

## 11. Attacks on the scorer itself

| Attack | What stops it | What remains |
|---|---|---|
| **Poisoning the baseline**: being noisy during the quiet period so that thresholds come out high, or repeating a behaviour so it becomes a habit | thresholds are clamped (the ceiling); entities that held a deception or heavy signal are left out; habits are a short list a person reads and approves, apply to normal signals only and never reach zero; "alone" signals ignore thresholds; nothing is learned live | a patient attacker who is merely noisy for two weeks can lift `open` to the ceiling. The baseline report shows the entities that set the threshold, so a person can see it |
| **Framing a victim address** | TCP source addresses cannot be forged through a handshake. Planted links that send a visitor's browser to a decoy score as the browser-like form (15 points, normal, never "alone"). A forged fingerprint pulls nobody into a proposal: an address must hold its own points. Listed and established addresses never join clusters. Shared addresses are scored per fingerprint. Every proposal waits for a person | a victim who shares one address with the attacker (a carrier gateway, a campus) and is not on the proxy list. An insider on an instance can choose where it connects, and so what an egress proposal names: the existing known limit |
| **Framing through a forwarded-address header** | REFLEX scores the address WAF reports and never the header's content | a web ACL the customer configured to trust a forgeable header |
| **Flooding the ledger**: thousands of addresses, each with one signal | the write budget, the new-entity cap, the priority order, short retention, one flood event. Folding makes repeats free | during a flood, new low-point entities go unrecorded. A real attacker hiding in it must still earn points to be seen first, and deception and heavy signals are always kept |
| **Flooding the episode list** to bury one | caps on open and opened-per-hour, highest scores kept, one summary event | a person's attention, as always |
| **Staying under the caps and thresholds** | the long windows; breadth and chain reward doing several things at all, however slowly | **one normal signal every few days, no decoy touched, a common browser's real fingerprint, transfers inside the instance's usual destinations: not seen.** The design raises the cost of speed; it does not catch patience |
| **Forging the client profile** | no single value blocks or opens; combinations need consistency across fields that are awkward to fake together; a perfect browser imitation still has to behave | a real browser driven by automation looks like a browser. Behaviour rules and decoys are what is left |
| **Poisoning a vulnerability feed or an advisory** | section 5.3 and 5.6: feeds only raise, within a cap; no feed text reaches a rule unvalidated; nothing is fetched or run; replay; a person | a count-only rule for an unused path; a slightly higher score for a real observation |
| **Using the customer's list against the customer** | only a person with IAM rights writes it; `benign` never exempts deception or heavy signals | a wrong `benign` entry hides three weak traits |
| **Poisoning the indicator inbox**: a compromised system writes the addresses of the customer's partners, or a bulk file | section 8.3: points only, capped at 30 per entity, never-block wins, ranges and popular values refused, bulk changes refused whole with an alert | up to 30 points on an innocent address, which alone opens nothing |
| **Abusing the burst trigger for cost** | one copy of the function, per-invocation budgets, one message per log file | none of note |
| **Attacker text in keys and findings** | evidence keys are hashed for the table key and cleaned and cut for display; item sizes are bounded; nothing from the risk table goes to a model in this release | |

---

## 12. Test plan

Everything runs on a laptop with moto (DynamoDB, S3, SQS, SSM) and a fixed clock. No AWS account. A small generator (`tests/synth.py`) writes log files in the exact shapes of the existing fixtures, from a seed, with **simulated delivery delays** so that the time budget is tested, not assumed. All values invented.

### 12.1 Scenarios and expected outcomes

| # | Scenario | Expected, at the starting values |
|---|---|---|
| **1 (headline)** | **The fast chain from a newly disclosed CVE.** A CVE published 3 days ago, KEV-listed, matching the declared stack. One client with a script-library JA4, a browser user agent and 14 invented parameters probes for 60 seconds, sends the exploit path at 1:00, the instance calls back to a new address at 2:00, tries 20 internal addresses and SSH to a database host at 3:00, and sends 2 GB to a second new address at 5:00. WAF logs delivered after 150 s; flow logs at 1-minute aggregation after 420 s | the inbound episode opens at the first evaluation after WAF delivery and **escalates in that same evaluation** (profile combo, probing, exploit attempt with KEV and `exposed`; two tactics; a fast step). The instance episode opens on the callback alone, is linked to the inbound one, and reaches five tactics with the chain bonus at its cap. **Exactly one incident id; at most 6 outbound events.** Proposals waiting: `watch_address` for the client; an egress deny for both destinations only if a module is on. Measured event-to-alert: inbound at most 4 minutes, instance side at most 9. **The test also asserts the honest fact: the 2 GB left before the instance-side alert** |
| 1b | The same with 10-minute flow aggregation | the same episodes and score, minus the speed bonus; "order unknown"; instance-side alert at most 21 minutes |
| 1c | The same with no feed and no declared stack | still opens and escalates (the callback needs no signature); lower inbound score; the finding says no feed was used |
| **1d (required)** | **The same with every brittle and medium signal removed**: no tool name, no indicator, no feed, no managed-rule label, a perfect browser profile, ordinary parameters. Run twice: with answer-driven probing visible in access logs, and with nothing inbound visible at all | **the build fails if this is not caught.** First run: the instance episode opens on the callback. Second run: it opens no later than the delivery of the fan-out and transfer records (discovery, lateral movement, exfiltration: three tactics) and escalates. Either way one incident, and the receipt contains no brittle or medium rule |
| 1e | The same client sends `artex/0.3` as its user agent | with the token on `count`: `tool_token` opens the inbound episode at the first evaluation. With `block`: the fake WAF drops each matching request, the address is not in the block set, and a second client behind the same address is untouched |
| 2 | **Rotating agent**: one rare JA4, 30 addresses, one task continued across them, three user-agent families | one cluster of 30, one episode, not 30. No address without its own 15 points is proposed. With the fingerprint made popular in the baseline: no fingerprint entity; the join falls back to sequence continuation and still forms |
| 3 | **Noisy but harmless monitor**: 40 paths every 5 minutes, a script user agent, from one address, for 14 days | no episode on any day. After the baseline its habit rows are proposed; with them approved its score falls by about three quarters |
| 4 | **Backup job**: 50 GB nightly to a known destination | no episode. **The first night to a new destination: exactly one episode, never repeated**, closed 24 hours after the last signal |
| 5 | **Slow attacker**: one normal signal a day for 5 days (probing, exploit class, login pressure, answer-driven, parameter shape) | nothing in the 10-minute, 1-hour or 24-hour windows; one episode from the 7-day window by day 4 or 5, with three tactics and ordered steps without the speed bonus |
| 6 | **Low-and-slow exfiltration**: 150 MB a day to one new destination | one episode on day 6 or 7. At 50 MB a day: none, and the test asserts that too, so the limit stays documented |
| 7 | **DNS tunnel**: 400 long distinct names under one unknown parent in 10 minutes | one episode from that signal alone; the estimate of bytes within 20% of the generator's truth. The same shape under a parent that 5 baseline instances use: none |
| 8 | Shared NAT: 300 ordinary users and one attacker behind one address | the address is marked shared; only the attacker's `address + fingerprint` pair holds an episode; no proposal names the bare address |
| 9 | A planted link sends 50 visitors' browsers to a decoy | 50 small observations, no episode, no proposal |
| 10 | A legitimate AI assistant fetching 20 public pages with an honest user agent, and a search crawler | at most the `script_ua` trait; no episode |
| 11 | CI runner hitting the API with a script library, a deploy adding 6 new parameter names from established clients | no `param_shape` (established clients), no episode |

### 12.2 Properties and failure tests

- **Repeats add nothing:** replaying any log file any number of times leaves the table and every score identical (compared by a digest of the table).
- **Order does not matter:** delivering the files of scenario 1 in every tested shuffle gives the same final scores at the same clock.
- **Caps hold; adding an observation never lowers a score; a single normal observation never opens an episode; a fingerprint or user agent alone never produces a proposal.** Property tests over generated observation sets.
- **Flood:** 100,000 addresses in an hour. Writes stay at or under the budget; one flood event; a decoy hit hidden in the flood is still recorded and still opens its episode.
- **Poisoned baseline:** a noisy fortnight cannot push `open` past the ceiling, cannot create a habit for a deception signal, and cannot hide scenario 1.
- **Late and future records:** dropped or refused as 10.2 says, and counted.
- **A hostile advisory:** injected instructions, a 5 MB description, links, a drafted path of `/` and of a protected path, a rule kind off the list, a CVE id that is not in the CVE list. Expected: nothing fetched (the test replaces the network and fails on any host off the list), no rule beyond what a clean advisory would allow, none outside Count.
- **Feed outage:** timeouts, a truncated file, a wrong schema, a KEV file that lost half its entries. Expected: the last good copy stays; after 7 days modifiers stop and one event says so; scenario 1c's result is the floor.
- **Tool tokens:** `cartex`, `artexa` and `my-artex-fork` as one word do not match; `Artex/1.0` and `x (artex)` do; a listed tester is never dropped and earns no points; `mozilla` is refused as a token; `block` is refused while replay shows an established client matching.
- **The inbox:** a 60,000-line file, a `/16`, a fingerprint the baseline shows as popular, a shared CDN domain and a never-block address are each refused, the bulk file whole and with an alert; a good entry scores, ages by the stated curve, and shows its last-hit date; a stale entry appears in the weekly report and still works; a week with no feed changes no score except by age.
- **`model_fetch`:** an instance on `ml.allowed` downloading 20 GB: nothing. An instance that never did, with the lookup and 5 GB inbound: one episode, once. The same from flow logs alone: 12 points and no hub named.
- **The template and IAM:** the policy test covers the three new roles; cfn-lint passes with every new option on and off.

**What "measurable" means here:** every row above is one test with a pass mark; a table in the test output gives, per scenario, time to first alert, number of events, final score and writes used. Real-traffic rates of false alarms cannot be measured on a laptop and are not claimed.

---

## 13. Build order, and what is left out

Each step is small, starts with its failing tests, and ends green with no AWS access.

| # | Step | Proves |
|---|---|---|
| 1 | The ATT&CK table, its checker, the pinned id list, the `NOTICE` text | every rule has a checked mapping |
| 2 | Contracts: observation, entity state, episode, the `risk` policy section, the two new parameters; a checker each | what the rest is written against |
| 3 | The pure scorer: observations in, score and receipt out (windows, decay, caps, breadth, chain and speed, habit). The property tests | the arithmetic, with no storage |
| 4 | The store: in memory and DynamoDB under moto; fold, the two conditional updates, counters with `parts`, retention | idempotence, late and out-of-order |
| 5 | The adapter: existing heuristics and findings become observations. Episodes, events with `attacks[]`. `risk.mode: observe` | the release already adds value with no new detection |
| 6 | The `risk` function: S3 events through SQS, budgets, flood order, the immediate normalise call; the simulated-delay harness | the time budget |
| 7 | The client profile: the user-agent grammar, the JA4 reader, traits, `profile_combo`, the customer's list, last-hit dates; the `tool_token` rule and its whole-word inline rule | the brittle and medium layers |
| 8 | `param_shape` and its per-path baseline | |
| 9 | Entities: shared addresses, the rare-fingerprint entity, clusters and links | scenario 2 and 8 |
| 10 | Flow changes: east-west, rejects, bytes; the join (asset map, then ALB targets); `reached_by_exploit`, `exploit_callback`, `east_west_new`, `internal_fanout` | the pivot |
| 11 | `bulk_egress`, `new_destination_volume`, `large_response` | bulk exfiltration; scenario 1 end to end |
| 12 | The baseline function, the approval parameter, thresholds and habits in use | calibration |
| 13 | Proposals from episodes: the `risk_episode` source, the validator's recheck, always waiting | it proposes and only proposes |
| 14 | `answer_driven` extension; hint paths in answering decoys | |
| 15 | `intel`: feeds, relevance, the point modifiers, `exploit_attempt` from managed-rule labels | section 5 without rules |
| 16 | Virtual patch: `path_match` built, the `intel` evidence table, replay, the fast request to a person; the model draft behind the existing model file | section 5 with rules |
| 17 | Resolver query logs: parser, counters, `dns_tunnel`, the template option | |
| 18 | GuardDuty type map; sensor mapping and HASSH | |
| 19 | The indicator inbox and its safety limits; `model_fetch` | sections 8.2, 8.3 and 7.3 |
| 20 | The full scenario table, weekly-report lines, the README and install-page text, the template and policy tests | release |

Steps 1 to 13 are the release's spine. 14 to 19 are each separable; if time runs out they move in the order 19, 16, 18, 17.

**Left out of this release, on purpose:** CloudTrail as a source (designed below, 13.1); any block made by a score; instance quarantine; S3 data events; any response to an identity; DNS Firewall rules; an instruction-style decoy; public exploit templates as a signature source; automatic cluster merging; fingerprints beyond what WAF logs and the customer's sensor provide; CloudFront real-time logs; a bundled public-suffix list or address-to-network table; per-user or per-session entities; the model reading the risk ledger or influencing a score; several accounts.

**Detections traded away to keep the list short:** timing as a rule; tool switching; a separate breadth rule; first-seen path shapes; an uncommon-protocol rule (the existing new-port finding covers the common case); a domain-generation rule (GuardDuty already has one, and entropy tests misfire on content networks); a "staging then transfer" compound rule (the chain bonus over `east_west_new` and the egress rules gives the same result); a dedicated 7-day total.

---

### 13.1 Designed, deferred: CloudTrail management events

The AWS command line and SDKs put their own description into every API call: tool and version, operating system, architecture, language runtime and, for the command line, the command being run. For example (shape only, **check** the exact format per tool and version): `aws-cli/2.x ... os/linux#... md/arch#x86_64 lang/python#3.x ... md/command#s3.ls`. CloudTrail records it as `userAgent`, beside `sourceIPAddress`, `userIdentity`, `eventSource`, `eventName`, `errorCode`, `readOnly`, `requestParameters` and `eventID` (**check** each, and the length at which `userAgent` is cut). It carries no TLS fingerprint.

| Rule | Fires when | Points, class | Harmless look-alikes | Confidence |
|---|---|---|---|---|
| **`ct_new_client`** (a profile trait) | a principal is used with a tool, platform or runtime it has never been used with (a role that only ever ran one SDK on Linux now runs the command line on another platform) | 10, normal | a new developer laptop, a new pipeline image, an SDK upgrade (version changes alone are ignored) | low alone |
| **`ct_enum_breadth`** | one principal makes read-only calls to 25 or more distinct operations across 6 or more services in 10 minutes | 20, normal | security posture tools, inventory, the console's own page loads (recognisable by their user agent; a forger can copy it, hence only "normal") | medium |
| **`ct_denied_burst`** | 10 or more access-denied errors over 5 or more distinct operations in 10 minutes | 15, normal | a mis-set policy after a deploy | medium with breadth |
| **`creds_from_attacker`** | the `sourceIPAddress` of a call is an address that holds points as an inbound entity in the same hour, or belongs to its cluster | 55, heavy, alone | a customer's own tester attacking the site and using the account from one address (never-block list) | high. It joins the web attack to the use of credentials |

A request with unusually large or many `requestParameters` is recorded as a profile trait, not as its own rule.

- **Does it fit this release? No: it waits for the next.** The user agents seen in the field were web clients' own, not the AWS command line's, so this source is no longer the centre of anything here. It adds a new entity (a principal: a role session or access key) and a high-volume log. When built it stays optional and alert only, and it would also carry unexpected Bedrock use (7.3) and control-plane pivots (6.4). ATT&CK ids for these rules, checked: T1580 Cloud Infrastructure Discovery, T1526 Cloud Service Discovery, T1078.004 Cloud Accounts.
- **Delay.** To S3, about 5 minutes on average and sometimes 15. By EventBridge, about a minute, but read-only calls reach EventBridge only if the rule asks for them (**check**), and they are most of what these rules need.
- **Cost.** The first copy of management events delivered to S3 is free; reading it is Lambda time and S3 requests. A busy account makes thousands of events a minute, so reading is budgeted like every other source and the rules above work on per-principal counts, not on stored events. The trail must be in the same account; an organisation trail kept elsewhere is out of scope.
- **S3 data events are a separate decision** (section 14, decision 7).
- **Any response to an identity is out of scope.** REFLEX does not disable keys, change roles or attach policies. These are alerts only.

---

## 14. Decisions only the owner can make

| # | Question | False-positive cost and abuse risk | Recommendation |
|---|---|---|---|
| 1 | **May a very high burst score place a short, capped, self-expiring inbound block without a person?** (for example 30 minutes, one address, only when the 10-minute score passes `escalate` with three tactics) | a wrong block is short but lands exactly when traffic is odd: a release, a partner's batch, a tester. An attacker behind a shared address can earn the score on purpose and have that address blocked for everyone behind it. It would also make every scoring number security-critical before any of them has met real traffic | **No in this release.** Build the measurement instead: in `observe`, record "would have blocked, N seconds after the first stage" for every case that would qualify. Decide after a month of those rows. If it is ever allowed: opt-in, never for a shared or established address, never on profile points alone, counted inside the existing block caps, **and with its own brake, because the circuit breaker leaves block-set addresses out on purpose and so cannot catch a wrong address block**: its own hourly and total limit, release by the slow lane's review as for fast-lane blocks, and a rule that returns the feature to observe, with an alert, when more than 2 of its last 20 blocks were released as wrong |
| 2 | **May a customer opt in to instance quarantine** (moving an instance to a closed security group on `exploit_callback` plus one more stage)? | it stops a real pivot in minutes, which nothing else here can. It also takes a production machine offline on a false alarm, gives REFLEX a permission to change instances that it has never had, and hands an attacker a way to switch off a service by provoking it | **No.** Put the exact manual steps in the finding. Revisit only with decision 1's data and as a separate, separately reviewed module |
| 3 | **Fast promotion of a virtual patch for a KEV-listed CVE on a declared asset, without a person?** | the rule's text may have been drafted from an advisory a stranger wrote; replay shows only that normal traffic of the last 96 hours did not match | **No.** Keep the person; make them fast (5.4): immediate High request with the replay result. Count mode from the first minute already gives detection |
| 4 | **Confirm the attack-tool rule as designed** (4.0): `artex` seeded on `count`; `block` only ever by the customer's own policy entry; it drops the request, never the address | a legitimate product that names itself with the same word would lose requests; replay and Count are there to show it first. An attacker gains nothing by sending the word | **Yes, as designed.** Seed no other name without a public source that was checked |
| 5 | Decoy hints: the passive hint (4.6), and an instruction aimed at language models? | the passive hint misleads only a client that asked for a decoy. The instruction is prompt injection served by the customer's site | **Passive hint: yes**, customer-confirmed, per-install random path. **Instruction: no** |
| 6 | Route 53 Resolver query logs as a new optional source | a few dollars a month; one more log to keep | **Yes**, off by default, recommended on in the install page |
| 7 | CloudTrail **S3 data events** in scope? | they are the only view of S3 theft by stolen credentials, and they are charged per event (**check**), which on a busy bucket is real money; they make REFLEX a data-access monitor | **No in this release.** Take GuardDuty's S3 and credential findings as heavy observations. Revisit as its own module |
| 8 | A DNS Firewall rule kind, so a tunnel can be answered | a third enforcer with its own lifecycle | Next release, person-approved only |
| 9 | Public exploit-template repositories as a signature source | the fastest source of request shapes; also files written by strangers in a scanner's own format | Not now. If later: parsed as data only, paths and literal strings only, same validator, same person |
| 10 | Is the vulnerability intake on by default? | it is the product's first outbound call that is not to a destination the customer configured | **Off.** One install parameter; whole-list fetches only |
| 11 | Risk-sourced address proposals: may the existing `autonomy.promote_address` ever apply to them? | it would make "a score only proposes" false by a side door | **No.** Always a person, written into the validator |
| 12 | Do "alone" signals bypass the calibrated threshold? | a few more episodes on a noisy site; without it a poisoned baseline can hide a decoy hit | **Yes** |
| 13 | Episodes a week to aim at; baseline length; who approves | | 3; 14 days (7 at least); the existing approver role |
| 14 | Recommend 1-minute flow aggregation and the CloudWatch route for WAF logs in the install page? | a higher log bill (**check** how much) for several minutes off every budget in 2.3 | **Yes, as a recommendation**, with the cost stated; never forced |
| 15 | Fingerprint entities from JA4 only? | JA3-only fronts get no fingerprint entity | **Yes.** JA3 shuffles; it stays a weak trait |
| 16 | A separate risk table, or rows in the existing ledger? | one more table; cleaner permissions | **Separate** |
| 17 | Ship the ATT&CK table with MITRE's notice, pinned to which version? | the notice must be reproduced | Yes; pin the newest version at build time and name it |
| 18 | Should the shipped starting points be published as "defaults", given none has met real traffic? | readers will treat them as tested | Publish them labelled "starting values, uncalibrated" everywhere they appear, including in every finding until a baseline is approved |
| 19 | **May one high-trust, customer-owned indicator source feed the fast lane** (a hit blocks an address in seconds)? | it is what a customer's own honeypot is for, and it is also a way for whatever can write that source to choose who gets blocked | **No in this release.** Record "would have blocked" rows, as for decision 1. If later: only the person-written list in the parameter, never the inbox; single addresses; inside the block caps, the never-block list and expiry; and the same separate brake as decision 1, not the circuit breaker |
| 20 | CloudTrail management events: this release or the next? | a new entity and a busy log, for signals that were not what the field showed | **The next.** Until then, GuardDuty's credential findings |
| 21 | Ship `model_fetch` with a domain list, and may it open an episode alone? | every legitimate ML team trips it once per instance | **Yes to both**, after every domain is verified; `ml.allowed` in the install page |

---

## 15. Items marked "check", in one place

1. **WAF logs:** the field names for JA3 and JA4 and on which fronts they appear; the labels field and how managed-rule matches are recorded; what is logged of the request (no body; the cut lengths of URI and headers); how much of a body WAF inspects; whether header order is kept.
2. **JA4:** the layout of its readable first part. **HASSH:** that no AWS-native log carries it; the Zeek and Suricata field names and which versions have it.
3. **Delivery delays** of every source in 2.1 (version 0.3.0's `docs/timing.md` holds the fast lane's own, also unmeasured); Firehose's smallest buffer; whether flow logs can go to Firehose and what that changes.
4. **VPC Flow Logs:** the cost effect of 1-minute aggregation; the `pkt-dst-aws-service` field; exactly which traffic is not recorded (the metadata service, the Amazon resolver); how gateway and interface endpoint traffic appears.
5. **ALB access logs:** the target field and the bytes-sent field. **CloudFront:** bytes-sent, the real delay of standard logs, the JA3/JA4 origin headers.
6. **Route 53 Resolver query logs:** record fields (the instance id), S3 layout, delivery charge, batch interval.
7. **GuardDuty:** every finding type name used; its own ATT&CK tags; its time to decide.
8. **CloudTrail (deferred, 13.1):** the field names; the exact user-agent format of the current command line and SDKs, including the command marker; the cut length; whether read-only events reach EventBridge and how; the price of data events.
9. **Amazon Inspector:** the EventBridge event's fields (CVE id, resource, fix available).
10. **Feeds:** the terms, formats, sizes and rate limits of each source in 5.1; the EPSS scale; AWS's notice channel for managed rule changes.
11. **DynamoDB:** on-demand prices; item size against the `days` and `parts` sets. **Parameter Store:** size limits per tier. **SQS and S3 notifications:** that one notification configuration can feed the queue alongside any the fast lane adds.
12. **OCSF:** `attacks[]`, its tactic and sub-technique attributes, `risk_score`, `confidence_id` and the close activity in the pinned version.
13. **ATT&CK:** the newest version at build time, its tactic names and `TA` numbers, and the current wording of MITRE's licence notice.
14. **Added late:** WAF's whole-word match constraint and its text transformations; whether a page can set a browser's user agent; the default user agents of the open-source scanners named in 4.0; every model-hub, download-host and model-API domain; that Resolver query logs hold the answers; the number of subscription filters a log group allows; GuardDuty's update-frequency setting.
15. **moto:** conditional updates with set operations, sparse indexes, S3-to-SQS notifications; a small hand-written fake where it falls short.

---

## 16. Addendum (2026-12-12): what public ARTEX write-ups change

Nine public pages were read after this design was written: Daylight, artex.sh, ThreatDefence, Huntress, SOC Prime, Securonix, Oligo, Mimic, CrowdStrike. Where this section differs from an earlier one, this section wins. "Summary only" means the page was too long to read whole, so the exact value must be re-read at source before it ships. Numbers from the pages are starting values, like every other number here.

### 16.1 Into this release

1. **`tool_token` (4.0): more names, still on `count`.** One entry `artex` catches the hyphen forms reported (`artex-enrich`, `artex-readonly`, `artex-pentest`, `artex-audit`, `artex-verify`, `artex-spawn`, `artex-worker`; also `artex-agent` and `artex-judge-r121`, which were seen in CloudTrail, not web logs). Whole-word matching **misses** `ArtExVerify`, so add it as its own token. `norma` is a candidate, not a seed: it is hard-coded in a page-reading library that other tools use (ThreatDefence), so it is a 10-point profile trait at most and is never offered for `block`. This replaces the "no other name is seeded" sentence in 4.0.
2. **`block_adapt` (new; a stronger form of `answer_driven`).** After WAF blocked a client on a route, the same client returns to that route within 60 seconds with a changed *shape* (method, content type, or set of parameter names), three times or more. Source: Daylight's published hunt. 35 points, normal, T1190. It reads the WAF action, not the status code, so it needs WAF logs only. WAF logs show no body parameters, so a move into a JSON body appears as a change of method or content type. Look-alike: a developer fixing a blocked request by hand.
3. **`callback_service` (new).** An instance looks up, or its TLS server name shows, an out-of-band testing, webhook-capture or tunnelling service it has never used: `interact.sh`, `oast.*`, `webhook.site`, `ngrok`, `trycloudflare`, `dnslog.cn`. 25 points, normal; **50, heavy, alone** within 10 minutes after `reached_by_exploit`. Inputs: Resolver query logs or the customer's sensor. Domains live in the signal data with source and date. Look-alike: developers testing webhooks. T1567 for webhook capture, T1572 for tunnels (**check** both against the pinned data).
4. **`decoy_value_reuse` (extends `hint_follow`).** A decoy answer carries a unique, harmless value; any later request that sends it back, from any address, scores 60, deception, alone, and joins the two addresses (strong link, 3.2). It must not look like a working credential.
5. **`probing`: a fast tier.** 100 or more distinct paths (query string removed) with 50 or more 4xx answers in one minute. Published by Microsoft, as relayed by Daylight. Scanners and QA trip it too.
6. **`placeholder_input` (a profile trait, 8 points).** Known throwaway values in the path or query, such as `zzz-nonexistent`, `deadbeef`, `test@example.com`, `evil.com`. Shipped as data. Weak alone: developers use the same ones. Several strings are summary only.

### 16.2 A change to decision 20: a small CloudTrail slice now

Attackers are reported testing keys with EC2 `DryRun` calls after `GetCallerIdentity`, and naming themselves in CloudTrail (`artex-agent`; ThreatDefence, partly summary only). **Revised recommendation: build a narrow, optional, alert-only slice in this release**, as the last build step so it can be dropped without harm:
- **`canary_key`**: any use of an access key the customer created with **no permissions** and listed in the policy. 60, deception, alone. REFLEX never creates the key or holds its secret.
- **`ct_tool_name`**: a listed tool token in `userAgent`. 50, heavy, alone.
- **`ct_dryrun_burst`**: 10 or more calls answered `Client.DryRunOperation` or `Client.UnauthorizedOperation` by one principal in 10 minutes (starting value). 25, normal; heavier after a `GetCallerIdentity` from an address new to that principal.

The broader rules in 13.1 still wait. EventBridge is preferred for delay; read-only calls need the rule to ask for them (**check**).

### 16.3 Not taken

- **Address lists from the pages.** Historical. A customer may load them through the inbox.
- **Request rhythm** (bursts of 1 to 14 requests a second apart, then 25 to 31 second pauses). Kept out for the reason in 4.7; may be noted in a finding as context.
- **Identity provider, endpoint and file signals** (Entra ID, Okta, process trees, write-then-delete scripts). REFLEX cannot see them. Its OCSF events go to a SIEM that can join them.
- **AI model API domains as indicators.** Normal destinations; 7.3 already scores a first call at 8 points.
- **JA3, JA4 or HASSH values for ARTEX.** None was found in the text read, so none ships.

### 16.4 Tests added

Each new rule with its look-alike; `artex` matching every listed hyphen form and not `vartex` or `artexture`; block-then-change caught across method and content type; a decoy value returned from a second address joining both; a canary key used once opening one episode. Required test 1d (the headline chain with every name, fingerprint and domain removed) must still pass **without** `tool_token`, `callback_service`, `placeholder_input` or `ct_tool_name`.

## 17. Addendum (2026-12-12): the ThreatDefence rule set, and change detection

Where this section differs from section 16 or earlier, this section wins.

### 17.1 The source

`github.com/ThreatDefence/agentic-attack-detections`, read at commit `a14be114` (12 December 2026). MIT licence: copied content ships with its copyright notice and licence text. It covers more than 60 agent frameworks, not only ARTEX, with about 2,000 sourced indicators, and AWS WAF, CloudWatch, Suricata, Zeek and Sigma rules. Nothing from it was run.

**How REFLEX uses it:** a pinned, reviewed subset becomes the shipped `signals.json` data pack. No runtime dependency and no automatic pull. Updating the pin is a normal release step that shows the difference; its content is hostile input like any feed (8.3). Each shipped value keeps its source, date and confidence. **Address lists and the list of exposed consoles are not shipped.**

### 17.2 Corrections to sections 4.0 and 16

1. **`norma/0.4` becomes a `tool_token` on `count`, not a weak profile trait.** The product's owner relies on it in the field. The repository agrees it is real (Wiz's table, and hard-coded in the library ARTEX uses) and rates it medium, because other agents built on that library send it. Match the **exact whole value**: longer names that start the same way are other products. The customer may set `block`; the finding names the shared-library caveat.
2. **Matching is per token, not one whole-word rule.** A lower-cased `artex/1.0` would also match a product whose name ends in "artex". So each token carries its own match: `exact`, `starts_with` or `contains`, and case-sensitive or not, following the repository's WAF signatures. Near misses (`Cartex/1.0`, `smartex-agent/2.0`) are required tests. **Correction (0.4.0, owner-observed):** the plain name `artex` as a word was not matched by the hyphen and version forms alone, so a fourth match kind, `word` (case-insensitive, bounded by the ends or a character that is not a letter, digit or underscore; WAF's contains-word), and a seed `artex` using it, source "observed by the product's owner".
3. **The seed list grows** from `artex` to the repository's "block" tier (framework names with no legitimate use). REFLEX still ships every one on `count`; only the customer sets `block`.
4. **`probe_marker` (new, beside `tool_token`):** framework markers in the path or query, two ARTEX request headers, unsigned `alg:none` tokens, and requests at the web root for AI assistant credential files such as `/.claude/.credentials.json`. 45, heavy, alone for framework markers and headers; 20, normal for unsigned tokens (an application may accept them by design) and assistant files. This takes the strong strings out of `placeholder_input`.
5. **People's own AI agents** (Claude Code, Qwen Code, Kimi CLI, opencode) are logged with no points. They score only when the same client also sends attack traffic within the hour.

### 17.3 TLS fingerprints: why combinations are the right approach

The repository measured 603 handshakes from the client libraries agent frameworks use. Findings that change 4.1 to 4.3:
- A fingerprint names the **TLS library, never the framework**. No ARTEX fingerprint is published, so none ships.
- Browser JA3 changes on every connection; scripted clients stay stable.
- In JA4, the **cipher part (the middle section)** is what stays put for a library across versions. Compare that part, not the whole value, to name a *client family* (Python, Go, Node.js, curl). The measured families ship as data, labelled "ordinary software too".
- So the strong trait is the **mismatch**: a browser user agent with a Python, Go or Node.js family. `profile` gives it 15 points, up from the generic trait value, still never alone.
- A client that copies a browser's handshake, or drives a real browser, is not caught here. Behaviour must catch it.

### 17.4 Other rules adjusted

- **`callback_to_prober`** folds into the stronger form of `exploit_callback`: the server connects out to an address that sent it three or more payload requests in the last hour. Requests relayed by a CDN do not make the relay a prober.
- **`rotating_probe`** replaces the thresholds of the rotating-actor heuristic's spread form: 50 or more addresses, 10 or fewer probes each, within 40 minutes, with probes at least half of the traffic to those paths.
- **`ct_dryrun_burst`** uses the repository's values: 10 `Client.DryRunOperation` answers from one identity in 5 minutes.

### 17.5 Change detection: "why does this look different?"

A vendor article (Scanner, 30 November 2026) argues that names and signatures will not survive, and that cheap change detection should choose the small slice of logs a model then reads. The claims are the vendor's; the method fits REFLEX, which already has fixed code first and a capped Haiku agent second. **Add one rule, `drift`, over the sources REFLEX already reads:**

| Measure, per path prefix or per instance | Example it would catch |
|---|---|
| request or connection volume, up **or down** | a swarm; logging switched off |
| randomness of path and parameter text | encoded data hidden in names |
| length of path and parameter text | smuggled payloads |
| a method, content type or status never or rarely seen there | a first WebDAV `MKCOL` |
| share of new clients | many agents arriving at once |

- **Cheap by design.** Each minute's counts are stored as small roll-ups and combined; 30 days of raw logs are never reread. Roll-ups expire. Number of tracked prefixes is capped, and the overflow is counted as "other" and reported.
- **Weak alone.** One measure is 8 points, two or more different measures on the same prefix within 10 minutes are 25, normal. Never alone. Deploys and migrations trip it.
- **A drop in volume is a health alert**, not risk points.
- **The model's part is optional** (existing level 1, off by default, existing caps): it gets the small slice plus a normal sample and answers "ordinary change, or wrong, and why". Its answer is a labelled note on the finding. It adds no points, closes nothing, and never proposes tuning on its own.
- **Poisoning:** a baseline moves only by the approved step in 1.5.

### 17.6 Tests added

Every shipped token with a near miss; the licence notice present in `dist/`; a browser user agent with each measured script family; the same family with an honest user agent scoring nothing extra; a swarm writing encoded names through a method never seen on that prefix, caught with every token, marker, fingerprint and domain removed; a normal deploy tripping one measure and opening nothing; a hostile log slice trying to instruct the model.
