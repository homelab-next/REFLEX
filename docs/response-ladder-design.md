# REFLEX: the response ladder (design for the next release)

**A proposal, not yet approved.** Written 2026-12-12 at the owner's request, on version 0.4.2. **A design only: nothing here is built, no template or product code is changed, and nothing was run against any AWS account.** Every address, account id, fingerprint and name is invented (`203.0.113.0/24`, `111122223333`).

The owner's question: "Is there a way to divert anomalies for aws agentic detection? Like trigger to kill connection once and pass to a forced MFA or to a honeypot or dmz enclave or to some other elevated level of protection?" The answer in outline was yes. This document is the full answer: what AWS really allows, what it does not, and a design that fits REFLEX's existing rules.

**How sure this is.** Every AWS fact used here was read on AWS's own current pages on 2026-12-12; section 13 lists each with its page title and address. Where a page does not settle a point the text says **to prove in a test account**, and section 15 collects those. Prices are list prices for US East and are "about". **Every threshold, time and cap is a starting value, uncalibrated.** This document adds to `docs/design.md` and `docs/risk-design.md`; section 2 lists the three places where it changes a rule of theirs, and nothing else is taken away.

A drawing of the ladder and one visitor's history is in `docs/mockups/response-ladder.html`.

---

## The rungs

Weakest to strongest. "Cost if wrong" is what a real person suffers when REFLEX has misjudged them; it, not the strength, decides who may place a visitor there.

| Rung | Name | What the visitor meets | Done by | Needs from the installer | Placed by | Cost if wrong | Release |
|---|---|---|---|---|---|---|---|
| 0 | **Watch** | nothing; requests are counted | WAF Count (today) | nothing | automatic (today) | none | built |
| 1 | **Challenge** | a silent browser test; a browser passes in about a second, a script gets HTTP 202 and nothing else | WAF Challenge action | a web ACL on CloudFront or an ALB, HTTPS | **automatic** | a short pause; **a legitimate non-browser client is refused** | **0.5.0** |
| 2 | **Puzzle** | a CAPTCHA puzzle (HTTP 405 until solved) | WAF CAPTCHA action | the same | automatic, one rung at a time | a puzzle; a non-browser client is refused | 0.5.1 |
| 3 | **Step-up sign-in** | the installer's sign-in page, again, with its second factor | WAF marks the request; an ALB listener rule runs the balancer's authenticate action | an ALB with an HTTPS listener, an identity provider (Cognito or OIDC), an application for signed-in users | a person by default; automatic if the installer raises the ceiling | must sign in again; anonymous parts of the site are closed to them | 0.6.0 |
| 4 | **Guarded enclave** | the real application, from separate machines, behind tighter limits and full logging | the mark; a listener rule forwards to another target group | an ALB; an enclave target group the installer supplies | **a person** | slower, more closely logged, rate limited | 0.7.0 |
| 5 | **Decoy** | not the real application | the mark; a listener rule forwards to another target group | an ALB; a decoy target group the installer supplies | **a person** | a real person is shown a fake and is recorded there | 0.7.0 |
| 6 | **Block** | HTTP 403, or a decoy answer | WAF Block (today) | nothing new | as today | refused | built |
| 7 | **Cut** | an open connection stops | a network ACL entry (the existing optional module) | an ALB reached directly (no CloudFront), the NACL module | **a person** (today's rule) | every machine behind that address loses the site; uses one of very few rule slots | built; see 3.3 |

Three things in the outline the owner saw are different here, each for a reason given below: **session kill at the identity provider is not a rung** (3.2); **the enclave sits below the decoy**, because a real person wrongly sent to the enclave still gets the real application; and **Network Firewall is not a way to cut a connection** (3.3).

---

## 0. The short answer

- **Yes, AWS can do this, with WAF and a load balancer alone.** WAF can test a client (Challenge, CAPTCHA) and can mark a request with a header it inserts; an Application Load Balancer can route on that header to a sign-in step or to another target group. No function sits in the traffic path.
- **The agent still only writes WAF rules.** A new, third rule group (`<prefix>-ladder`) holds one small rule per subject on the ladder. The routing (three listener rules) is created once by the template from the installer's parameters. **No REFLEX role ever gets a load balancer, identity provider, CloudFront or routing permission.**
- **The mark cannot be forged or removed by the visitor, for four separate reasons** (section 6): WAF overwrites a header of the same name; a guard rule AWS itself recommends blocks any request that arrives already carrying a header of WAF's prefix; the mark's value is a random secret per install and per destination; and a mark only ever sends a request somewhere more restricted. The visitor never holds the mark: WAF adds it after the request has left him.
- **What a rung is applied to is a fingerprint combination** (the JA4 TLS fingerprint with the exact user agent), never an address alone above rung 1. **The honest limit: a client that changes its fingerprint is a new visitor at rung 0** until the risk scorer joins it to the same actor again.
- **Challenge and puzzle are automatic; everything that sends a person somewhere else needs the existing approval record.** A wrong challenge costs a second. A wrong decoy shows a real person a fake. No product role can approve (the 0.4.2 rule).
- **One rung up at a time without a person, never past the automatic ceiling.** Every placement carries its own recorded expiry and steps down at that time and no other.
- **The first release is small:** rung 1 only, automatic, on fingerprint subjects, with the ladder's records, expiry, observe mode and kill switch in place. It needs no load balancer rule, no identity provider and no marker.
- **Honest about what a challenge proves.** It proves a browser that runs scripts. An attacker driving a real browser passes. The ladder's worth is that the cheap rungs sort scripts from browsers at once, and that what happens next (solved, not solved, carried on regardless) is evidence the scorer did not have.

---

## 1. Words used

Terms `docs/design.md` section 1 does not have.

| Word | Meaning |
|---|---|
| **Rung** | one level of response, 0 to 7 in the table above |
| **Subject** | what a rung is applied to: the thing WAF can recognise on the next request (section 4) |
| **Placement** | one record: this subject, on this rung, from this time, until this recorded expiry, for this reason |
| **Challenge** | a WAF rule action: WAF answers with a script that a browser runs silently; on success the browser holds a token and the request is sent again |
| **CAPTCHA** | a WAF rule action: the same, with a puzzle a person solves |
| **Token** | an encrypted cookie named `aws-waf-token` that WAF gives a browser that passed; it records when |
| **Immunity time** | how long after passing a client is not tested again |
| **Label** | a name a WAF rule attaches to a request, which later rules in the same web ACL can match. It never leaves WAF except in the log |
| **Mark, marker** | a request header WAF inserts so that the load balancer can route on it |
| **Listener rule** | one line of an ALB's routing: conditions (a header, a path) and actions (authenticate, forward) |
| **Target group** | the set of machines an ALB sends matching requests to |
| **Authenticate action** | an ALB listener-rule action that sends a visitor with no valid session cookie to an identity provider and lets the request through only after sign-in |
| **Identity provider (IdP)** | the system that signs people in: Amazon Cognito, or any provider that speaks OpenID Connect (OIDC) |
| **Step-up** | asking a visitor who is already in to prove who they are again, more strongly |
| **Enclave** | a target group that serves the real application from separate machines under tighter rules |
| **Decoy** | a target group that does not serve the real application. REFLEX names no product: it is "a target group the installer supplies" |

---

## 2. What this changes in the existing rules, said plainly

1. **A risk score may now act, narrowly.** `docs/risk-design.md` says "a risk score only proposes" and "never blocks by itself". With the ladder a score may place a subject on rung 1 and rung 2 without a person. It still never blocks, never diverts and never touches an address set. This is the point of the ladder, and it is owner question 1.
2. **A fingerprint may now be acted on without a person, narrowly.** `docs/design.md` (question 9) says the product never blocks on a fingerprint alone and only rate-limits on one with approval. A Challenge is not a block for a browser, **but it is a block for a client that cannot run scripts.** So the automatic rungs take a fingerprint subject only when it is rare (4.2) and matched no established client in the stored history. Owner question 2.
3. **A third rule group.** The enforce group's self-check accepts Block and nothing else; that fence stays. Challenge, CAPTCHA and the marker live in their own group, which the installer can remove from the web ACL without touching the other two.

Unchanged: the never-block list inside every rule; caps; snapshots and the lock token; the kill switch; approvals in their own table; outbound only; the model never in the traffic path and never near this. **No model takes any part in the ladder**: placements come from scores and findings that fixed code computed.

---

## 3. The rungs (question 1)

### 3.1 Which rungs exist in which install

| Install | 1 Challenge | 2 Puzzle | 3 Step-up | 4 Enclave, 5 Decoy | 7 Cut | Fingerprint subjects |
|---|---|---|---|---|---|---|
| **(A) ALB, web ACL on the ALB** | yes | yes | yes, with an IdP and an HTTPS listener | yes, with the target groups | yes, with the NACL module | yes |
| **(B) CloudFront in front of an ALB, web ACL on CloudFront** | yes | yes | yes, with conditions (6.4) | yes, with conditions (6.4) | **no**: the VPC sees CloudFront's addresses, not the visitor's | yes |
| **(C) CloudFront in front, web ACL on the ALB** | address subjects only | address subjects only | not supported | not supported | no | **no**: the TLS connection WAF sees is CloudFront's own (**to prove**) |
| **(D) API Gateway, AppSync, App Runner, a Cognito user pool** | address subjects only, and only where the clients are browsers | the same | no (no listener rules) | no | no | **no**: AWS documents JA3 and JA4 for CloudFront, ALB and Envoy-proxy load balancers only |

REFLEX reads the install's shape from the template parameters (`Scope`, and the new optional ones in 6.3) and offers only the rungs that shape has. A rung that is not available is skipped by the decision in section 5, never approximated.

### 3.2 Session kill is not a rung

The outline had "session kill at the identity provider so the next request must sign in". AWS's documentation says this does not work as stated, for three reasons.

- **The balancer honours its own cookie.** After sign-in the ALB keeps the session in its own encrypted cookie. It goes back to the identity provider only when the access token inside expires, to refresh it. So revoking at the provider takes effect at the next refresh (up to the access token's life; Cognito's API page says of a global sign-out that "other requests might be valid until your user's token expires"), not at the next request. If the provider gave no refresh token, the balancer keeps the session until its own timeout (7 days by default).
- **Revoking does not sign the browser out of the provider.** Cognito's `AdminUserGlobalSignOut` "doesn't clear the managed login session cookie", so a redirected visitor may be let straight back in.
- **REFLEX does not know who the user is.** WAF logs hold no user identity, and REFLEX redacts cookies. To revoke it would need a new permission on the identity provider and a way to map a fingerprint to an account. Neither belongs in this product.

**What replaces it.** Rung 3 gets the same effect from the next request, with no call to the provider: its listener rule uses **its own session cookie name**, which the visitor does not hold, so the balancer must send him to sign in (AWS: a unique cookie name "ensures that clients are always authenticated with the IdP before being routed"); and it passes `prompt=login` so the provider asks again even if it remembers him.

**What stays for a person.** When a placement on rung 3 or above concerns an application with sign-in, the alert carries the provider's own revoke command as text for the operator to run if they choose. REFLEX prepares it; it never runs it.

### 3.3 Cut: what it really adds, and why Network Firewall is not it

The outline said "a WAF block only refuses the next request". **WAF inspects every HTTP request, including each one on a connection that is already open**, so for ordinary web traffic a Block (rung 6) already stops the visitor's next request and every one after it. A network-level cut adds something only for what WAF does not see again: a WebSocket after its opening request, a long download already in progress, and anything that is not HTTP.

- **A network ACL entry does cut it.** AWS: network ACLs are stateless, and "adding a network ACL that blocks traffic in either direction breaks existing connections".
- **A security group change does not.** AWS: "When you change a security group rule, its tracked connections are not immediately interrupted." (And a security group has no deny rule at all.)
- **A Network Firewall rule does not, without more.** Its reject action sends a TCP reset, but AWS states that "changes to stateful rules are applied only to new traffic flows"; an established flow is cut only by a separate flow-flush operation, which marks flows for timeout and cannot be cancelled. That, and about $288 a month per endpoint, is why Network Firewall is not a rung.

So rung 7 is the existing NACL module and nothing new: one address, person-approved, 8 reserved slots per direction of the default 20 per ACL. **It keys on an address**, against the ladder's own rule, which is why it stays last, stays person-only, and is refused for an address on the proxy list or one marked shared. Behind CloudFront it does not exist. Whether WAF on an ALB sees anything of a WebSocket after the upgrade request is not stated on the pages read (**to prove**).

### 3.4 Considered and rejected

| Idea | Why not |
|---|---|
| A redirect to a sign-in page from WAF (Block with a 302 and a `Location` header, which AWS documents) | WAF keeps no state, so every request from the subject is redirected for ever, signed in or not. The balancer's authenticate action keeps the state in its cookie |
| Diverting at CloudFront with a function that picks another origin | it works on paper (AWS documents origin selection in a viewer-request function, and its blog says WAF's inserted headers are available to such a function), and it isolates a decoy better than one balancer can. But it puts REFLEX's code on every request and gives the installer a function to own. Later, as an installer's choice (6.4) |
| Keying on the WAF token or a session cookie | section 4.4 |
| A rate limit as a rung | it already exists as a proposal kind. The enclave uses one (8.2) |
| A tarpit (slow answers) | WAF cannot delay; it would need a function in the path |
| Letting the model choose the rung | no |

---

## 4. The subject (question 2)

### 4.1 The record and the rule

The ladder's record belongs to **an entity of the risk scorer** (an address, a rare fingerprint, or a cluster of addresses joined by evidence: `docs/risk-design.md` section 3) and its episode. A subject is how WAF recognises that entity on the next request. One entity may have several subjects; all sit on the entity's rung.

| Subject kind | What WAF matches | Used on | Notes |
|---|---|---|---|
| `fp_ua` | the JA4 fingerprint exactly **and** the User-Agent header exactly | rungs 1 to 5 | the default. Both values are in the WAF log REFLEX already reads |
| `fp_ua_addr` | the same **and** the address in the ladder's address set | rungs 1 to 5 | narrower; used when `fp_ua` alone fails the rarity test |
| `addr` | the address in the ladder's address set | **rung 1 only** | the last resort, and the only kind on fronts with no fingerprint. Never for a proxy-list or shared address |

Each subject is one rule in the ladder group, in the existing form "the condition AND NOT in the never-block set", with action Count and one label (`reflex:ladder:1` to `reflex:ladder:5`). The actions hang on the labels (6.2). **So a never-block address never carries a ladder label**, whatever its fingerprint, and that is enforced by WAF, not by REFLEX's code.

AWS documents that WAF matches JA3 and JA4 in a string match (and regular expression and size) statement, on CloudFront and ALB web ACLs, with a required fallback for a request with no fingerprint (REFLEX sets "no match"), and that the web ACL must log. JA4 only, as decision 15 of the risk design already says.

### 4.2 Keeping other people out of a subject

A fingerprint is a client program, not a person. Every copy of one browser version shares one. Before a subject rule is written, fixed code (the existing replay, over the 96-hour history) requires all of:

- the JA4 passes the risk design's rarity test (seen from fewer than 5 established clients and under 0.5% of distinct addresses);
- the exact JA4 and user agent pair matched **no established client** and no known-good or never-block address;
- the pair matched at most `ladder.max_clients_per_subject` distinct addresses outside the entity (default 3). Past that the subject is narrowed to `fp_ua_addr`, or refused;
- the breadth pass mark of the existing scoring (at most 2% of requests, 1% of clients).

A subject that later fails any of these is released at the next review (7.2).

### 4.3 How an attacker slips down the ladder, plainly

- **Change the user agent.** One header. The exact-match rule no longer matches. The risk scorer still holds the JA4 and the behaviour, joins the new pair to the same entity on its next run (minutes), and the ladder function adds the new subject on the entity's current rung. For those minutes the attacker is at rung 0.
- **Change the TLS fingerprint** (another library, or one that copies a browser's handshake). A new entity. Only the scorer's cluster links can join it (shared path order, continuation of a sequence, a planted hint). If they do not, the attacker has a fresh start. If the copied handshake is a popular browser's, the rarity test refuses the subject and the ladder cannot follow at all.
- **Change address.** Nothing happens to an `fp_ua` subject. An `addr` subject is lost at once, which is why it stops at rung 1.
- **Pass the test.** A headless browser passes Challenge. Some automated solvers and paid services pass CAPTCHA. Passing costs the attacker time and money, and tells REFLEX it is facing a browser, not a script.
- **Go around WAF.** Anything that reaches the application without passing the web ACL is outside the ladder altogether. That is the installer's network, as today.

**The ladder raises the attacker's cost and sorts clients; it does not hold a determined one.** A subject that keeps slipping is itself a signal: the scorer already scores rotation.

### 4.4 Subjects that were looked at and not taken

| Subject | Finding | Verdict |
|---|---|---|
| **The WAF token** (one browser session) | the token is an encrypted cookie; AWS gives a per-session label (`awswaf:managed:token:id:...`) **"only when you use one of these intelligent threat mitigation managed rule groups"** (Bot Control and the fraud groups, charged separately). A custom rule cannot match one token | not available to REFLEX alone. A later option for an installer who already runs those groups |
| **The application's session cookie** | WAF can match a cookie's value exactly. But REFLEX redacts the Cookie header in the log by design (0.4.2) and never sees a value; and the value would sit in a WAF rule and in snapshots, where it is a credential | no |
| **A rate rule keyed on the token cookie** | AWS lists a cookie as a rate-rule aggregation key, so "at most N requests per token" is possible after a challenge | noted for the enclave; not in the first releases |
| **Parameter shape, path order, timing** | the scorer uses them. WAF cannot match them | they decide the rung; they cannot be the subject |
| **JA3** | shuffles in current browsers | no, as today |

---

## 5. The decision (question 3)

### 5.1 The function

One new function, `ladder`, with its own role (9.3). It is the only writer of the ladder group. It runs when the risk function tells it an episode opened, escalated, updated or closed (one asynchronous call), and every 5 minutes for expiry and review. It has no model, reads no raw log, and decides by the table below. Everything it reads to decide is in the risk table and the ledger, so a reviewer can redo the decision by hand.

### 5.2 From a score to a rung

`open` and `escalate` are the episode thresholds of the approved risk baseline. The ladder adds no thresholds of its own; it names which existing mark gates which rung.

| Move | Needs all of | Who |
|---|---|---|
| 0 to 1 | an episode is open for the entity (any window at `open`, or an "alone" signal); a subject passes 4.2 | automatic |
| 1 to 2 | the episode is escalated; **the subject solved the challenge** (the log's `challengeResponse` shows a solve time) and went on; at least `ladder.dwell_minutes` (10) on rung 1 | automatic |
| 2 to 3 | escalated, with observations in at least two tactics; the subject solved the puzzle and went on; dwell passed; rung 3 is installed | a person, unless `ladder.auto_ceiling` is 3 |
| to 4 or 5 | escalated; the rung is installed and its routing check is green (7.3) | **always a person** |
| to 6, 7 | the existing rules of `docs/design.md`, unchanged. The ladder never blocks | as today |

**Why "solved, and went on" gates the way up.** A client that cannot pass rung 1 is already refused everything; moving it higher changes nothing. The higher rungs exist for the client that passes the test and continues the behaviour that opened the episode. So an unsolved challenge keeps a subject where it is, and adds an observation (`challenge_unsolved`, a few points, normal class) so that the record shows it.

### 5.3 The rules of movement

1. **One rung up at a time without a person.** An automatic move goes from rung n to n+1 only, and only after the dwell time. It never skips, whatever the score.
2. **The automatic ceiling.** `ladder.auto_ceiling` is 2 by default and may be set to 1, 2 or 3. **It cannot be set above 3**: the validator refuses it, as it refuses `risk.mode: propose` without a baseline. Above the ceiling the function writes a proposal and waits.
3. **A person may place a subject on any installed rung** in one step, by approving a proposal that names the subject, the rung and the expiry. A person may also start one: the operator's command makes a proposal which then needs the approval record like any other.
4. **Approval is the existing record.** A ladder proposal is a new closed kind, `ladder_move` (`{entity, subjects, from, to, expires_minutes}`), validated like every proposal (the validator recomputes the score from the risk table and trusts no number in it). Promotion needs the record in the approvals table with the matching content hash. **The ladder role can read that table and cannot write it; no product role can approve.** A move to rung 3, 4 or 5 is a "wide" action: with the approval link on it still needs mode A.
5. **Hysteresis.** A rung is entered at its mark and held at 80% of it (`ladder.hold_share`). Between the two nothing moves.
6. **Everything expires, at its own recorded time.** A placement is written with `placed_at` and `expires_at`; the expiry comes from the policy at the moment of writing (suggested: rung 1 and 2, 60 minutes; rung 3, 4 hours; rungs 4 and 5, 4 hours; "never" is refused for the ladder, unlike a block, because a forgotten diversion is worse than a forgotten block). **Nothing about a placement changes at any time other than its own recorded expiry, a new decision by the rules above, or a release.** There is no calendar rule, no "at midnight", no global sweep.
7. **At expiry, re-read the evidence.** If the episode still holds the rung (score at or above the hold mark) an automatic rung is renewed with a new recorded expiry, at most `ladder.renewals` (3) times; after that it needs a person or steps down. A rung a person approved is **not** renewed by the function: it steps down to the highest automatic rung the evidence still holds, because nobody approved a second term. If the episode has closed, the subject goes to rung 0.
8. **Stepping down never needs approval.** Any person with the operator role, the review (7.2), the routing check (7.3), the kill switch and expiry may all lower a rung. Every one is recorded.
9. **Observe first.** `ladder.mode` is `off` (default), `observe` or `enforce`. In `observe` nothing is written to WAF; each decision is a ledger row, "would have placed fp 3f1a…/example-client on rung 1 at 14:02, score 52". **`enforce` is refused until a risk baseline is approved**, since without one the thresholds are untested numbers.
10. **Caps**, checked in the function that writes: `subjects_total` 16, `placements_per_hour` 8, `puzzle_subjects` 8, `diverted_subjects` 4. At a cap the function stops and one event says which.
11. **Established clients.** A subject that matches an established client is never placed automatically above rung 1, and a proposal to move one higher says so on the approval page.

---

## 6. The marker and the routing (question 4)

### 6.1 The crux: can the visitor forge the mark, or remove it?

What AWS documents, on the page "Inserting custom request headers for non-blocking actions":

- **Which actions can insert a header:** "the rule actions Allow, Count, CAPTCHA, and Challenge" and a web ACL default action of Allow. (CAPTCHA and Challenge only when the token is valid.) Block cannot.
- **The prefix WAF forces:** "AWS WAF prefixes all request headers that it inserts with `x-amzn-waf-`". A header configured as `reflex-rung` arrives as `x-amzn-waf-reflex-rung`.
- **A header of the same name that the client sent:** "If the request already has a header with the same name that AWS WAF is inserting, AWS WAF overwrites the header."
- **A client that sends the prefix itself:** nothing on the page says WAF removes it, and the page gives the remedy, which implies it does not: "As a security practice, you can add a string match rule that blocks requests where the header already starts with `x-amzn-waf-`."
- **When it is inserted:** "AWS WAF inserts custom headers into a web request when it finishes inspecting the request", so no later rule sees it; and with several rules, "the last rule to inspect the request and find a match would have its header added".

So, exactly:

| Question | Answer |
|---|---|
| **Can a marked visitor remove the mark?** | No. He never has it. WAF adds it after his request has been inspected, between WAF and the balancer's routing. There is nothing on his side to strip. He loses the mark only by no longer matching the subject rule (4.3) |
| **Can a marked visitor change the mark** by sending his own header of that name? | No. WAF overwrites it (documented) |
| **Can an unmarked visitor add a mark?** | **Without a guard, yes: WAF passes a client's `x-amzn-waf-` header through when no rule inserts one.** Three things stop it. (1) **The guard rule**, AWS's own recommended practice: the first rule of the ladder group blocks any request with a header whose name starts with `x-amzn-waf-`. (2) **The value is a secret**: 32 random bytes per install and per destination, generated by the template, so the name alone routes nowhere. (3) **A mark only moves a request to a more restricted place.** An unmarked request goes to the real application by the installer's own rules. Forging a mark can only take the forger out of the real application |
| **What does a forger gain if all three failed?** | He reaches the decoy or the enclave on purpose and can study it. That lowers the decoy's worth; it reaches nothing real |

**Not used:** WAF labels alone cannot route, because "labels don't persist outside of the protection pack (web ACL) evaluation" (documented); a label can only choose which header is inserted, which is how 6.2 uses it. A signed, time-limited value would need something outside WAF to sign and something at the balancer to verify; an ALB condition can only compare strings. Separate listeners or ports per destination would need the visitor's client to be sent to another port, which he can see and refuse.

### 6.2 The rules in the ladder group, in order

| # | Rule | Statement | Action | Written by |
|---|---|---|---|---|
| 1 | guard | any header name starts with `x-amzn-waf-` | Block | the template; carried through unchanged |
| 2… | one per subject | the subject (4.1) AND NOT never-block | Count, label `reflex:ladder:n` | **the ladder function** |
| a | challenge | label `reflex:ladder:1` | Challenge, immunity 300 s | the template |
| b | puzzle | label `reflex:ladder:2` | CAPTCHA, immunity 300 s | the template |
| c | step-up mark | label `reflex:ladder:3` | Count, insert `reflex-rung: <secret 3>` | the template |
| d | enclave mark | label `reflex:ladder:4` | Count, insert `reflex-rung: <secret 4>`, label for the enclave's rate rule | the template |
| e | decoy mark | label `reflex:ladder:5` | Count, insert `reflex-rung: <secret 5>` | the template |

- **The ladder function writes only rows 2….** WAF replaces a rule group's rules as a whole, so the function reads the group, keeps rule 1 and rules a to e byte for byte, and its self-check refuses any write in which they differ from the hash the template stored. It never learns the secrets as values; they are just part of rules it must not alter.
- **Marks are Count, so evaluation goes on** to anything after the group; and they are ordered weakest to strongest so that, if a request ever carried two labels, the strongest header is the one inserted.
- **The challenge covers every request from the subject, not only page loads.** AWS's best-practice page advises putting Challenge on `GET` requests for HTML only, because other requests cannot run the script. For a suspect that advice is the wrong way round: a rule scoped to HTML page loads would let a script through untouched by asking for JSON. So the subject is refused everything until its browser has passed on a page load. **What a real person sees:** a moment's pause on the next page load; but a page already open whose scripts call the server gets HTTP 202 answers until the page is reloaded. That is stated on the install page.
- **Rungs 1 and 2 need no mark** and so no load balancer rule. That is why the first release is small.

### 6.3 The listener rules, created once by the template

With `LadderRouting=true` the template creates up to three rules on the HTTPS listener the installer names, at priorities the installer gives, which must come before every rule of the installer's own:

| Priority | Condition | Actions |
|---|---|---|
| p1 | header `x-amzn-waf-reflex-rung` equals secret 5 | forward to the decoy target group |
| p2 | the header equals secret 4 | forward to the enclave target group |
| p3 | the header equals secret 3 | `authenticate-cognito` or `authenticate-oidc` with its own `SessionCookieName`, `OnUnauthenticatedRequest: authenticate`, a short `SessionTimeout`, `prompt=login` in `AuthenticationRequestExtraParams`; then forward to the application's target group |
| (the installer's) | as before | as before |

What AWS documents about these: rules are evaluated lowest number first and the default rule last; an `http-header` condition compares a named header without regard to case and takes no wildcard in the name; a rule may hold an authenticate action followed by exactly one routing action; the authenticate actions exist only on HTTPS listeners; where the target group's protocol version is HTTP/2 or gRPC "the only supported actions are forward actions"; 100 rules per balancer by default; a target group belongs to one load balancer.

**Can the authenticate action be forced on one request by a rule?** Yes, in that it runs whenever its rule's conditions are met, and the rule's condition here is the mark. **But it tests only for its own session cookie.** A visitor who holds that cookie is let through. Hence the cookie name of its own, and `prompt=login`. **And the balancer cannot ask for a second factor**: whether MFA is demanded is the provider's setting. With Cognito's managed login the request may also carry `acr_values` and `max_age` to ask for a level and a fresh sign-in (documented; needs the Essentials or Plus plan, and AWS says the feature "is rolling out gradually"). The install page says: **rung 3 gives a forced second factor only if the provider requires one for this client.**

**What step-up proves, and what it does not.** It proves that whoever drives this client can sign in at the installer's provider now. It does not prove they are the person whose application session the client holds, unless the application compares the balancer's signed identity header (`x-amzn-oidc-data`) with its own session. For an application with open self-registration it proves little. For a site with no sign-in it is a closed door: say so, and prefer rung 2.

**Honest limits of the first routing release.** One application target group behind the step-up rule and one enclave: a listener that routes by path or host to several target groups needs one step-up rule per route, which the installer adds by hand from the guide. The provider's sign-in page is on the provider's own domain and does not pass this web ACL.

**To prove in a test account before any of 6.3 is built:** that a header WAF inserts on an ALB web ACL is visible to that ALB's listener rules. AWS's security blog says a load balancer "can read the headers and route"; the load balancer's own guide does not mention it. Everything from rung 3 up rests on this, and it is the first test of release 0.6.0.

### 6.4 With CloudFront in front

- **Web ACL on CloudFront (install B).** WAF runs first (AWS: "the Lambda@Edge viewer request is executed after any AWS WAF rules are applied"). The inserted header travels on to the origin, and the balancer's listener rules route on it as on any header. Conditions the installer must meet:
  - **The balancer must accept only CloudFront** (the CloudFront prefix list on its security group and a secret origin header, or a VPC origin: AWS's documented practice). Otherwise a client that reaches the balancer directly passes no WAF at all.
  - **Caching.** A response served from the decoy must never be stored and given to someone else, and a marked visitor must not be answered from the cache without reaching the balancer. AWS states the inserted header is available for the cache key. The installer either puts the header in the cache key or does not cache the protected paths. With the authenticate action AWS already requires forwarding all headers, cookies and query strings, which in practice means no caching there.
  - **Tokens.** Where the web ACL is on the balancer and CloudFront is in front, AWS requires forwarding the `aws-waf-token` cookie and adding the CloudFront domain to the web ACL's token domains.
  - **To prove:** whether an inserted header reaches the origin without being named in an origin request policy.
- **A function that picks the origin** (rejected for now, 3.4): the decoy becomes a separate origin that the real balancer never serves. Better isolation, more for the installer to own.
- **Web ACL on the balancer behind CloudFront (install C):** not supported above rung 1. CloudFront can pass the visitor's JA4 in a header of its own (`CloudFront-Viewer-JA4-Fingerprint`, documented), which WAF could match as a header; whether a visitor can forge that header is not stated on the page read, so it is not relied on (**to prove**).

---

## 7. Failure and safety (question 5)

### 7.1 A real person wrongly placed

| Rung | What they see | How it is noticed | How it is undone |
|---|---|---|---|
| 1 | a second's pause; a broken open page until reload; **refused if their client is not a browser** | the review; a known-good or established match; their complaint | expiry within the hour; release |
| 2 | a puzzle | the same | the same |
| 3 | the sign-in page; one more sign-in | the same, and the alert every placement at rung 3 or above sends | release: one command, effective in WAF's propagation time (seconds to about a minute, **check**) |
| 4 | the real application, slower and rate limited | the same | the same |
| 5 | **a fake.** REFLEX cannot show them a notice without telling an attacker the same thing | only the review, the alert, and the person who approved it | the same; and the installer decides what a wrongly diverted person is told afterwards |

Three nets, as for a block: a person approves rungs 3 to 5; the slow lane reviews every placement; and each expires.

### 7.2 The review

On every score run the slow lane judges each live placement with the same four proxies it uses for a fast-lane block, over the 96-hour history, plus the 4.2 tests again. It writes `kept` or `release` with reasons (the subject now matches an established client; it matched a known-good address; it has grown past the client limit). The ladder function releases a `release` row in every mode. The weekly report lists placements, moves, solves and releases.

### 7.3 When a part is down

"Open" means the visitor reaches the real application as if on rung 0. "Closed" means that visitor is refused; nobody else is affected in any row.

| What is down | Rungs 1, 2 | Rung 3 | Rungs 4, 5 | Why acceptable |
|---|---|---|---|---|
| **The ladder function** | placements stay; **those due to expire stay until it runs again** (AWS has no expiry on a rule) | the same | the same | the existing honest limit of blocks; the "no run" alarm; the kill function is separate and can empty the group |
| **The risk function** | no new placements; expiry still works | the same | the same | the ladder only ever follows it |
| **WAF unreachable from the balancer** | AWS: the balancer "returns an HTTP 500 error and does not forward the request" unless the installer enabled fail-open; then every request passes unmarked: **open** | open | open | the installer's own existing choice; with fail-open the guard does not run either, and only the secret values stand |
| **The ladder group removed from the web ACL, or an Allow rule ahead of it** | open | open | open | the installer can always take the product out of the path; the product notices and alerts, as today |
| **A listener rule missing or changed** | not used | **open**: the marked request falls through to the installer's rules | open | better the real application than an error for a possibly real person; see the check below |
| **The identity provider down or misconfigured** | not used | **closed** for that subject (the balancer returns an error; the exact codes are a **check**) | not used | only a suspect is affected; expiry and release still work |
| **The decoy target group has no healthy target** | not used | not used | **closed**: an error from the balancer (**check** what it does with no healthy target; the pages read say only that it does not fail over between weighted groups) | a suspect gets an error |
| **The enclave target group has no healthy target** | not used | not used | closed, **then stepped down by the check** | a possibly real person must not be left with errors |

**The routing check.** A read-only function (`ladder-check`, its own role: describe listeners, rules, target groups and target health, and nothing else) runs at install and every 5 minutes. It confirms each REFLEX listener rule exists as the template made it, still precedes every other rule, and its target group has a healthy target. A rung whose check fails is marked unavailable: no new placement goes there, and subjects on it are stepped down to the highest rung that works. One event says so.

**The trap to know: a Count override does not stop a diversion.** Today's manual stop for the enforce group is "override it to Count in the console". For the ladder group that turns Challenge and CAPTCHA into Count, **but the marker rules are already Count and would go on inserting their header.** The manual stop for the ladder, with no product at all, is to **remove the ladder group's reference from the web ACL** (or to delete the three listener rules). The install page says this in a box.

### 7.4 The kill switch

The existing kill function gains one resource: it may update the ladder group, and it writes it back to the guard and rules a to e with no subject rules. Every subject is then at rung 0. It reads no secret and touches no listener.

### 7.5 What the agent can never do

- Create, change or delete a listener rule, a target group, a load balancer, a distribution, a function at the edge, or anything at the identity provider. **No REFLEX role has any such permission.** The template creates the routing once; CloudFormation, run by the installer, is the only thing that changes it.
- Write the guard or the marker rules differently, or read a marker secret as a value.
- Place a subject above the automatic ceiling without the approval record, or raise the ceiling: it is in the policy, which no product role can write.
- Approve.
- Put a never-block address on any rung.
- Block. The ladder group's self-check accepts Count with a ladder label for rows it writes, and nothing else.

---

## 8. Isolation of the decoy and the enclave (question 6)

Both are target groups the installer builds and supplies. REFLEX routes to them and builds neither.

### 8.1 The decoy

What the install page requires, and what the routing check can and cannot see:

| Requirement | REFLEX checks at install and on a timer | Cannot check |
|---|---|---|
| reachable only through the listener rule: its own target group, no public address, inbound only from the balancer's security group | the target group is not the application's and shares no target with it; targets have no public address; the targets' security groups admit only the balancer's (these need read-only EC2 describe calls: **check** that they can be limited usefully) | another path the installer built by hand (a second balancer, a peering) |
| its own subnets, with no route to the application's or the data's | the targets' subnets differ from the application's | what the route tables and other accounts allow in practice |
| no credentials: no instance role, or an empty one; nothing real on disk | whether an instance profile is attached | what is on the disk; what the role can really do |
| outbound closed, or only to its own log destination | no | all of it |
| its own logs, kept where the decoy cannot write over them | no | all of it |
| nothing in it claims to be a real third party; nothing in it is a working secret | no | all of it |

The decoy receives the marker header with its own secret. That is why each destination has a different secret: **a taken-over decoy learns only how to reach the decoy.**

### 8.2 The enclave

The enclave serves the real application, so it must hold real access to real data. Isolation here means limits, not emptiness:

- separate machines in separate subnets, so that load or a crash caused by the suspect does not touch other visitors;
- the least access the application can run with (the installer's choice: for example read-only);
- **a rate limit inside WAF**: the enclave mark rule adds a label, and one rate rule counts all requests carrying it (AWS documents "count all" with a scope-down on a label);
- full logging: the balancer's access log, the application's own, flow logs on the enclave subnets;
- **a person approved it, for hours, not days.**

REFLEX checks the same visible facts as for the decoy. It cannot check that the enclave is in fact tighter than the application.

---

## 9. Evidence and alerts (question 7)

### 9.1 What is written

One ledger item per placement (`pk` = `l-` and 16 hex digits, from the entity and a generation number), with `STATE` and `EVENT#` rows as for proposals:

| Field | Holds |
|---|---|
| `entity`, `episode` | the risk entity and episode id |
| `subjects` | each subject's kind, its rule name, the JA4, the user agent cleaned and cut, the address where used. Never a cookie, never a marker secret |
| `rung_from`, `rung_to` | |
| `trigger` | one of `score`, `solved_and_continued`, `person`, `expiry`, `renewal`, `review`, `routing_check`, `kill`, `release` |
| `receipt` | the hash of the episode's score receipt at that moment (the receipt itself is in the risk table: every observation, its points, the caps, the threshold and the baseline hash) |
| `approval` | for rungs above the ceiling: the key of the record in the approvals table, the content hash, and who (the approver role's caller) |
| `placed_at`, `expires_at`, `renewals` | recorded when made |
| `request_time`, `seen`, `write_done` | the three times the fast lane already records |
| `hash_before`, `hash_after`, `snapshot_key` | of the ladder group, as for every write |
| `review` | each `kept` or `release` with its reasons |
| `mode` | `observe` rows say "would have" |

### 9.2 What goes out

Each move is one outbound event (the existing entity-management class, the placement as the entity, rung before and after, trigger, expiry, the code-rendered rule). A move to rung 3 or above is High and goes to people. A cap reached, a routing check failed and a refused write are findings of category "self". Approval requests go out as today. **Nothing new listens for anything.** The marker secrets are never in an event.

### 9.3 Roles

| Role | May | May not |
|---|---|---|
| **ladder** (new) | read and update **only the ladder rule group and the ladder address set**; read the never-block set; read the risk table and the established-client list; read (`GetItem`) the approvals table; write snapshots and its own `l-*` ledger rows and findings | any other WAF object; any load balancer, EC2, identity or CloudFront action; any secret; a model; the approve function; the policy |
| **ladder-check** (new, with routing) | describe listeners, rules, target groups, target health, and the instances and security groups behind them | any write anywhere but its own findings |
| **risk** (changed) | also invoke the ladder function | unchanged |
| **kill** (changed) | also update the ladder group | unchanged |

The existing template test that fails the build when a role gains a forbidden action is extended to these.

### 9.4 How a reviewer reconstructs it later

Start from the subject or the visitor's request id. The ledger gives the placement and every event in order. Each event names the episode; the risk table's receipt shows the sum behind the score. A person's move names the approval record, which holds the hash of exactly what was shown to them. The WAF log proves what was done to each request: the label `reflex:ladder:n`, the `challengeResponse` or `captchaResponse` with its solve time or failure reason, and `requestHeadersInserted`. The balancer's access log shows which target group answered (**check** the field). The snapshot shows the ladder group before and after every write.

**A caution.** `requestHeadersInserted` puts the marker's value into the WAF log. Whoever can read the log bucket can read it. That reader is already trusted with every request's detail, and a mark only leads somewhere more restricted, but the secrets are rotated by a stack update and the install page says so. Whether log redaction can cover that field is **to prove**.

---

## 10. Cost and capacity (question 8)

### 10.1 Capacity

A rule group's capacity is fixed when it is created, so the existing two groups cannot grow; a third group is the only way to add room without making the stack again. By AWS's published table (a string match "exactly" or "starts with" is 2, an IP set match 1, a label match 1, a rate rule 2 plus its scope-down; the logical statements "depend on the nested statements"; no charge is listed for an action, a label or an inserted header):

| Rule | WCU by AWS's table |
|---|---|
| guard | 2 |
| one `fp_ua` subject (JA4 exact 2, user agent exact 2, never-block 1) | 5 |
| one `fp_ua_addr` subject | 6 |
| the `addr` rule for rung 1 | 2 |
| five label rules (a to e) | 5 |
| the enclave rate rule | 3 |
| **16 subjects and the rest** | **about 95** |

REFLEX's own estimator adds one unit per logical statement and would say about 130. **Default `LadderCapacity`: 150; WAF's CheckCapacity is the authority, as today.** With the existing 650 and 550 that reserves **1350 of the web ACL's included 1500, leaving 150** for the installer's own rules. That is tight: AWS's core rule set alone is 700. An installer who needs room lowers the other two at a fresh install, or accepts the charge below. The first release needs only the subjects and rule a (about 85), but the capacity is set once, for all the rungs.

### 10.2 What it costs

"Small" is the existing cost notes' size: one site, 5 million requests a month. **The other three sizes are this document's own**, ten times each, because the existing notes define only "small". Assumptions, all to be replaced by measurement: 0.5% of requests come from subjects on rung 1 that never solve; 0.01% are puzzle attempts; the listener already has ten or more rules. List prices, US East, **through 2027-01-31**.

| | Small, 5 M | Medium, 50 M | Large, 500 M | Very large, 5,000 M |
|---|---|---|---|---|
| The ladder group and its rules ($1 a group, $1 a rule, **check** the per-rule charge inside a group; 24 rules at the caps) | up to about $25 | the same | the same | the same |
| Challenge responses served, $0.40 per million | about $0.01 | $0.10 | $1 | $10 |
| CAPTCHA attempts, $0.40 per thousand | about $0.20 | $2 | $20 | $200 |
| Each 500 WCU the web ACL goes past 1500, $0.20 per million requests | $1 | $10 | $100 | $1,000 |
| Three more listener rules (counted only past the first 10, 1,000 evaluations a second per capacity unit at $0.008 an hour, and only if rule evaluations are the balancer's largest dimension) | under $0.05 | about $0.35 | about $3.50 | about $35 |
| Functions, table rows, snapshots | cents | cents | cents | a few dollars |
| **The ladder's own total, every row but the WCU one** | **about $25** | **about $28** | **about $50** | **about $270** |

Not REFLEX's costs, but the installer must see them: the decoy's and the enclave's machines; Cognito at about $0.015 per monthly active user past the first 10,000 on the Essentials plan (which the `acr_values` request needs), plus the message charge for an SMS code; an ALB at about $16 a month before traffic if there is none.

**Two things that change the model.**

- **CAPTCHA is the one rung an attacker can spend the installer's money on**, at $0.40 per thousand attempts. The cap on puzzle subjects and the short expiry bound it; the estimate above is not a ceiling.
- **AWS has announced new WAF prices from 2027-02-01**: no charge per web ACL, rule or rule group; $0.01 an hour per protected resource; the same $0.60 per million requests; **CAPTCHA and Challenge included; up to 2,500 WCU included.** From that date the first four rows above fall to nothing (against about $7 a month per protected resource, which replaces the web ACL's own $5) and the 1500 line moves to 2500. The design does not depend on it; the install page should give both.

---

## 11. Legal and policy cautions (question 9)

**REFLEX decides none of these. The installer does, before switching on rung 4 or 5, and the install page asks them to confirm in the policy document that they have (`ladder.diversion_acknowledged`, a date and a name they write).** REFLEX gives no legal advice.

- **Sending a person to a decoy is deceiving them.** If REFLEX is wrong, that person is a customer. Whether and how the installer may do it depends on their law, their contracts and their own terms of use.
- **Recording what a visitor does on a decoy or in an enclave is collecting data about them**, possibly personal data, possibly credentials they type. The installer decides what is kept, for how long, who may read it, and whether their privacy notice covers it. REFLEX itself records only what 9.1 lists.
- **A decoy must not pretend to be someone else's service or hold anything that works** elsewhere.
- **Step-up sends the visitor to the identity provider**, which records the sign-in. That is the installer's provider and its terms.
- **Telling the hosting provider.** The deploy guide's test site is already described as a honeypot (its sections 5.0 and 5.7). A decoy invites attack traffic on purpose, and AWS's testing policy says abuse reports that follow from testing are forwarded to the customer to answer. **As a precaution, before opening a decoy to the internet, send AWS Support a short note** saying what it is, in which account, and who to contact. AWS's policy page does not require it and does not mention decoys; it does require prior approval for some kinds of simulated attack, which a decoy is not. (This note is written into the ladder's install page. A matching sentence was not found in `docs/deploy-first-test.md` at this commit, and should be added there when that guide is next touched.)
- **REFLEX never attacks back, never sends anything to the visitor's address, and never plants anything on a visitor's machine.**

---

## 12. Releases (question 10)

Each release is useful alone, off by default, and observe before enforce.

| Release | What | Needs from the installer |
|---|---|---|
| **0.5.0 The ladder, rung 1** | the third rule group; `ladder` section of the policy; the `ladder_move` kind; the ladder function and role; subjects `fp_ua`, `fp_ua_addr`, `addr`; Challenge; placements, expiry, renewal, hysteresis, dwell, caps; observe and enforce; the review; kill switch; report lines; the `challenge_unsolved` observation | `Ladder=true` at install; a web ACL on CloudFront or an ALB; an approved risk baseline before `enforce` |
| **0.5.1 Rung 2** | CAPTCHA; the "solved and went on" gate; the puzzle cap | nothing more |
| **0.6.0 Rung 3** | the guard and marker rules; the secrets; the step-up listener rule; the routing check; `auto_ceiling` | an ALB HTTPS listener, an identity provider, a single application target group |
| **0.7.0 Rungs 4 and 5** | the enclave and decoy listener rules; the enclave rate rule; the isolation checks; the acknowledgement | the target groups |
| **later** | origin selection at CloudFront; per-route step-up rules; a token-keyed rate rule; subjects from the token label for installs that run the managed bot groups | |

**Why this first release.** It is the whole ladder mechanism (records, expiry, one-rung moves, the approval hook, observe) proved on the one rung that needs nothing from the installer and costs a real person a second. Everything later adds a destination, not a mechanism.

### 12.1 Proved offline (the repository's tests make no AWS call)

| Test | Holds |
|---|---|
| the rule builder | a subject rule is exactly "JA4 exact AND user agent exact AND NOT never-block", Count, one ladder label; nothing else passes the self-check |
| the group write | rule 1 and rules a to e are carried byte for byte; a write that would alter them is refused |
| never-block | no subject overlapping the list is written; and the rule holds the exemption |
| rarity and replay | a popular fingerprint, an established client's pair, a pair over the client limit: each refused, with the reason |
| one rung | from any state and any score, one automatic decision moves at most one rung, never past the ceiling; a ceiling above 3 is refused by the policy check |
| the gate | no move from 1 to 2 without a solve in the log and the dwell |
| hysteresis | a score between hold and entry moves nothing, in both directions |
| expiry | a fixed clock: nothing changes before `expires_at`; at it, renewal, step-down or release by the rules; an approved rung is not renewed; no placement accepts "never" |
| approval | a `ladder_move` above the ceiling does nothing without a matching record in the approvals table; a ledger row marked approved with no record is skipped (the 0.4.2 test, extended) |
| IAM, from the template | the ladder role names one rule group and one address set; no role has a load balancer, identity, CloudFront or secret action; the ladder role cannot write the approvals table |
| observe | no WAF write; one "would have" row per decision |
| caps and floods | at each cap the function stops and says so; a thousand episodes opening at once place at most the cap |
| kill | the group returns to guard and label rules only |
| the lab | the existing loopback stand-in for WAF learns Challenge (202 until a token) and the label; the harmless actors (browser, monitor, crawler, backup job, command-line client) are never placed, **and the test states which of them a wrong rung 1 would refuse** |
| routing (0.6.0 on) | the template's listener rules, read as text: conditions, action order, cookie name, priorities; the routing check against a fake describe answer for each failure in 7.3 |

### 12.2 Out, explicitly

Session revocation at the identity provider by REFLEX. Network Firewall as a rung. Any block made by the ladder. Any automatic move to rung 4 or 5, in any version planned here. Building, supplying or naming a decoy. Anything on API Gateway, AppSync or App Runner beyond address subjects at rung 1. Subjects keyed on a cookie. A model anywhere in the decision. Per-visitor notices on a decoy. IPv6 for `addr` subjects in the first release (fingerprint subjects do not care which protocol carried them).

---

## 13. What AWS documents and where

Read on 2026-12-12. Addresses under `https://docs.aws.amazon.com/` unless shown in full.

### WAF

| Fact used | Page title | Address |
|---|---|---|
| Custom request headers can be inserted by Allow, Count, CAPTCHA and Challenge (and a default Allow); the forced `x-amzn-waf-` prefix; a same-named header is overwritten; the last matching rule's header wins; headers are inserted when inspection finishes; AWS recommends a rule that blocks client headers starting with the prefix | Inserting custom request headers for non-blocking actions | `waf/latest/developerguide/customizing-the-incoming-request.html` |
| Count is non-terminating; Challenge and CAPTCHA act like Count with a valid token and like Block without; both may add labels and headers when the token is valid | Using rule actions in AWS WAF | `waf/latest/developerguide/waf-rule-action.html` |
| Challenge answers 202 and CAPTCHA 405, with the script only if the request accepts `text/html`; a valid token means "similar to a Count action" | CAPTCHA and Challenge action behavior | `waf/latest/developerguide/waf-captcha-and-challenge-actions.html` |
| Immunity: default 300 s for both; minimum 300 s for Challenge and 60 s for CAPTCHA; maximum 259,200 s; settable per rule | Setting timestamp expiration and token immunity times in AWS WAF | `waf/latest/developerguide/waf-tokens-immunity-times.html` |
| Neither runs on POST, CORS preflight or other non-GET requests; HTTPS only; advice to scope them to `GET` `text/html` | Best practices for using the CAPTCHA and Challenge actions | `waf/latest/developerguide/waf-captcha-and-challenge-best-practices.html` |
| The token is a cookie `aws-waf-token`, encrypted, with the solve timestamps | AWS WAF token characteristics | `waf/latest/developerguide/waf-tokens-details.html` |
| The per-session and status labels are applied "only when you use one of these intelligent threat mitigation managed rule groups" | Types of token labels in AWS WAF | `waf/latest/developerguide/waf-tokens-labeling.html` |
| Behind CloudFront, a web ACL on the ALB needs the token cookie forwarded and the CloudFront domain in the token domain list | Required configuration for Application Load Balancers that are CloudFront origins | `waf/latest/developerguide/waf-tokens-with-alb-and-cf.html` |
| JA3 and JA4 can be matched (string, regex, size) "only for Amazon CloudFront distributions, Application Load Balancers, and Elastic Load Balancing for Envoy proxies"; a fallback is required; logging must be on | Request components in AWS WAF | `waf/latest/developerguide/waf-rule-statement-fields-list.html` |
| JA3, JA4, a header, a cookie, a label namespace and others are rate-rule aggregation keys; "count all" with a scope-down | Aggregating rate-based rules in AWS WAF | `waf/latest/developerguide/waf-rule-statement-type-rate-based-aggregation-options.html` |
| A rate rule is 2 WCU plus 30 per custom key plus its scope-down | Using rate-based rule statements in AWS WAF | `waf/latest/developerguide/waf-rule-statement-type-rate-based.html` |
| A label is 1 WCU to match; "labels don't persist outside of the protection pack (web ACL) evaluation" | Label match rule statement | `waf/latest/developerguide/waf-rule-statement-type-label-match.html` |
| String match: exactly, starts with, ends with 2 WCU; contains 10; each text transformation 10 | String match rule statement | `waf/latest/developerguide/waf-rule-statement-type-string-match.html` |
| IP set match 1 WCU; 10,000 entries a set | IP set match rule statement | `waf/latest/developerguide/waf-rule-statement-type-ipset-match.html` |
| AND: "depends on the nested statements" | AND rule statement | `waf/latest/developerguide/waf-rule-statement-type-and.html` |
| A rule group's capacity is fixed at creation; a web ACL's maximum is 5,000; CheckCapacity gives the figure | Web ACL capacity units (WCUs) in AWS WAF | `waf/latest/developerguide/aws-waf-capacity-units.html` |
| Overriding a group's rule actions to Count makes them behave "exactly as if the configured rule's action were the override setting" (so a Count rule that inserts a header is unaffected) | Overriding rule group actions in AWS WAF | `waf/latest/developerguide/web-acl-rule-group-override-options.html` |
| A Block may send any status, a body and any header but `content-type`, including a 3xx with `Location` | Sending custom responses for Block actions | `waf/latest/developerguide/customizing-the-response-for-blocked-requests.html` |
| Log fields: `labels`, `challengeResponse`, `captchaResponse` (solve time or failure reason), `requestHeadersInserted`, `ja3Fingerprint`, `ja4Fingerprint`, `nonTerminatingMatchingRules` | Log fields for protection pack (web ACL) traffic | `waf/latest/developerguide/logging-fields.html` |
| Prices to 2027-01-31 and from 2027-02-01 (section 10) | AWS WAF Pricing | `https://aws.amazon.com/waf/pricing/` |
| A load balancer "can read the headers and route to different origin pools"; inserted headers "are also available to Amazon CloudFront Functions" and for the cache key; header values and block pages may now interpolate labels, the address, JA3, JA4 and the request id. **A blog post, not the service guide** (dated 21 July 2026, updated 29 September 2026) | Do more with AWS WAF labels using dynamic label interpolation | `https://aws.amazon.com/blogs/security/do-more-with-aws-waf-labels-using-dynamic-label-interpolation/` |

### Application Load Balancer

| Fact used | Page title | Address |
|---|---|---|
| Rules in priority order, default last; exactly one of forward, redirect or fixed-response, performed last | Listener rules for your Application Load Balancer | `elasticloadbalancing/latest/application/listener-rules.html` |
| Conditions: host, header, method, path, query string, source address; header name and value compared without case, no wildcard in the name; three match evaluations a condition, five a rule; the source address is the proxy's when there is one | Condition types for listener rules | `elasticloadbalancing/latest/application/rule-condition-types.html` |
| Actions; authenticate only on HTTPS listeners, with a routing action after it; with an HTTP/2 or gRPC protocol version only forward; no failover between weighted target groups | Action types for listener rules | `elasticloadbalancing/latest/application/rule-action-types.html` |
| The session cookie; a unique cookie name per rule makes clients authenticate before being routed; `SessionTimeout` default 7 days; `OnUnauthenticatedRequest`; `AuthenticationRequestExtraParams` (the example passes `prompt=login`); the refresh behaviour and "the load balancer keeps the authentication session until it times out"; logout; the CloudFront settings; the signed `x-amzn-oidc-data` header | Authenticate users using an Application Load Balancer | `elasticloadbalancing/latest/application/listener-authenticate-users.html` |
| 100 rules a balancer (adjustable); a target group belongs to one load balancer | Quotas for your Application Load Balancers | `elasticloadbalancing/latest/application/load-balancer-limits.html` |
| If WAF does not answer the balancer returns 500 unless fail-open is enabled; accept only CloudFront by its prefix list | Integrations for your Application Load Balancer | `elasticloadbalancing/latest/application/load-balancer-integrations.html` |
| A WebSocket becomes a persistent connection after the upgrade | Listeners for your Application Load Balancers | `elasticloadbalancing/latest/application/load-balancer-listeners.html` |
| $0.0225 an hour; $0.008 a capacity-unit hour; rule evaluations = request rate times (rules processed minus 10); only the largest dimension is charged | Elastic Load Balancing pricing | `https://aws.amazon.com/elasticloadbalancing/pricing/` |

### Identity provider (Cognito)

| Fact used | Page title | Address |
|---|---|---|
| Revoking a refresh token ends the tokens it issued; revoked tokens "will still be valid if they are verified using any JWT library" | Ending user sessions with token revocation | `cognito/latest/developerguide/token-revocation.html` |
| "Other requests might be valid until your user's token expires. This operation doesn't clear the managed login session cookie." | AdminUserGlobalSignOut | `cognito-user-identity-pools/latest/APIReference/API_AdminUserGlobalSignOut.html` |
| `prompt=login` "requires users to re-authenticate even if they have an existing session" (managed login only); `acr_values` and `max_age` | The redirect and authorization endpoint | `cognito/latest/developerguide/authorization-endpoint.html` |
| Four authentication levels; requesting one needs the Essentials or Plus plan; "rolling out gradually"; the application must check the `acr` claim itself | Authentication levels with ACR and AMR claims | `cognito/latest/developerguide/cognito-user-pools-step-up-authentication.html` |
| Plan prices and free allowance | Amazon Cognito pricing | `https://aws.amazon.com/cognito/pricing/` |

### Network

| Fact used | Page title | Address |
|---|---|---|
| Network ACLs are stateless; rules in number order | Control subnet traffic with network access control lists | `vpc/latest/userguide/nacl-basics.html` |
| A security group change does not interrupt tracked connections; "Adding a network ACL that blocks traffic in either direction breaks existing connections" | Amazon EC2 security group connection tracking | `AWSEC2/latest/UserGuide/security-group-connection-tracking.html` |
| 20 rules per network ACL per direction by default, 40 at most | Amazon VPC quotas | `vpc/latest/userguide/amazon-vpc-limits.html` |
| Reject drops and sends a TCP reset; TCP only | Defining rule actions in AWS Network Firewall | `network-firewall/latest/developerguide/rule-action.html` |
| "Changes to stateful rules are applied only to new traffic flows." | Updating a stateful rule group | `network-firewall/latest/developerguide/rule-group-stateful-updating.html` |
| A flow flush forces existing flows to be judged again; it cannot be cancelled | Using flow flush operations in Network Firewall | `network-firewall/latest/developerguide/flow-operations-flush.html` |
| $0.395 an endpoint-hour and $0.065 a gigabyte | AWS Network Firewall pricing | `https://aws.amazon.com/network-firewall/pricing/` |

### CloudFront

| Fact used | Page title | Address |
|---|---|---|
| The origin can be chosen in a viewer-request CloudFront Function (`selectRequestOriginById`, `updateRequestOrigin`) | Helper methods for origin modification | `AmazonCloudFront/latest/DeveloperGuide/helper-functions-origin-modification.html` |
| "The Lambda@Edge viewer request is executed after any AWS WAF rules are applied." | How Lambda@Edge works with requests and responses | `AmazonCloudFront/latest/DeveloperGuide/lambda-edge-event-request-response.html` |
| `CloudFront-Viewer-JA3-Fingerprint` and `-JA4-Fingerprint`, by an origin request policy | Add CloudFront request headers | `AmazonCloudFront/latest/DeveloperGuide/adding-cloudfront-headers.html` |
| Letting a balancer accept only CloudFront: a secret origin header, the prefix list, or a VPC origin | Restrict access to Application Load Balancers | `AmazonCloudFront/latest/DeveloperGuide/restrict-access-to-load-balancer.html` |

### Policy

| Fact used | Page title | Address |
|---|---|---|
| Which tests need no approval and which need a form; abuse reports are forwarded to the customer; decoys are not mentioned | Penetration Testing | `https://aws.amazon.com/security/penetration-testing/` |

---

## 14. Where AWS's documentation contradicts the outline

| The outline said | AWS says | What the design does |
|---|---|---|
| Kill the session at the identity provider "so the next request must sign in" | the balancer keeps its own session cookie and asks the provider again only when the access token expires; a revoked Cognito token stays valid for other checks until it expires; the global sign-out does not clear the provider's own browser session | not a rung (3.2); rung 3 uses its own cookie name and `prompt=login` |
| Step-up "must sign in again with MFA" | the authenticate action tests only for its cookie; it cannot demand a factor. That is the provider's setting, or with Cognito an `acr_values` request on a paid plan that is still rolling out | said plainly on the install page (6.3) |
| Cut the connection, "since a WAF block only refuses the next request" | WAF judges every request on an open connection. Only a WebSocket or a transfer in progress outlives a block | rung 7 is narrowed to that case (3.3) |
| "a Network Firewall reject" cuts it | stateful rule changes reach only new flows; a flow flush is a separate, uncancellable operation | not a rung |
| Key on session, WAF token or cookie | a custom rule cannot match a token; the session label needs paid managed rule groups | fingerprint subjects (4.4) |
| The inserted header as the marker | correct, but a client may send the same prefix and WAF passes it unless a rule blocks it | the guard, the secret values, the one-way rule (6.1) |
| Challenge or CAPTCHA as a gentle first rung | neither runs on POST or other non-GET requests or for clients that do not accept HTML; a non-browser client is simply refused; Challenge cannot be re-tested more often than every 300 seconds | rung 1's cost is stated as "refuses non-browser clients", and subjects are restricted (2, 4.2) |
| Fingerprints, everywhere | JA3 and JA4 exist only on CloudFront and ALB web ACLs (and Envoy-proxy load balancers) | section 3.1 |
| (not in the outline) | overriding a group to Count does not stop a Count rule inserting its header | the manual stop is removing the group (7.3) |
| (not in the outline) | WAF's prices change on 2027-02-01 | both given (10.2) |

Confirmed as the outline had it: WAF can mark with an inserted header; a listener rule can route on a header to an authenticate action or another target group; a network ACL change breaks established connections and a security group change does not.

---

## 15. To prove in a test account

By the operator, in an account that holds nothing else. None of these is settled by a page read here. The first is a gate: 0.6.0 is not built until it passes.

1. **A header WAF inserts on an ALB web ACL is seen by that ALB's listener rules**, for forward and for authenticate. (Stated only in an AWS blog post.)
2. With the step-up rule: the provider's redirect back to `/oauth2/idpresponse` is handled when the mark is the rule's only condition; `prompt=login` really asks again; what the visitor gets if his placement expires halfway through signing in; the error codes when the provider is down.
3. A client that sends `x-amzn-waf-reflex-rung` itself: blocked by the guard; and, with the guard taken out, overwritten when a marker rule matches and passed through when none does.
4. Two marker rules matching one request: the later one's value arrives.
5. The Count override: the marker header is still inserted (the trap of 7.3).
6. Challenge on a subject: a browser passes and continues; a script gets 202; a page already open recovers on reload; the log's `challengeResponse` shows the solve time and the failure reason as the scorer expects; the same for CAPTCHA, and what counts as a charged "attempt".
7. JA4 exact match with the fallback "no match": a request with no fingerprint is not matched; HTTP/2 and HTTP/3 clients.
8. CheckCapacity for the ladder group's real rules against section 10.1.
9. How long WAF takes to apply a rule group update (the ladder writes rules, not address sets).
10. Install B: the inserted header reaches the origin without an origin request policy naming it; a decoy response is not cached for others; Challenge with the token domain list.
11. Install C: what JA4 the web ACL on the balancer sees; whether a visitor can send `CloudFront-Viewer-JA4-Fingerprint` and have it reach the origin.
12. Whether `requestHeadersInserted` can be redacted in the log.
13. Whether WAF on an ALB sees anything of a WebSocket after its upgrade request; that a network ACL entry ends one.
14. The balancer's access-log field that names the target group and the authenticate action.
15. Whether the describe calls the routing check needs can be limited to named resources in IAM.
16. Every time in the example history: from the behaviour to rung 1 (expected 2 to 6 minutes, the risk design's budget for WAF-log signals plus WAF's propagation).

---

## 16. Questions only the owner can answer

**F** marks the few that shape the first release (0.5.0).

| # | | Question | Recommendation |
|---|---|---|---|
| 1 | **F** | May a risk score place a subject on rung 1 with no person? This changes "a risk score only proposes". | **Yes, for rungs 1 and 2 only**, never a block, never a diversion; `enforce` refused until a baseline is approved; off by default. It is the reason the ladder exists: something cheap enough to be wrong about |
| 2 | **F** | May a fingerprint combination be challenged automatically, given that a challenge refuses a non-browser client? | **Yes, with the 4.2 tests** (rare, no established client, few other addresses) and the caps. Without it the first release has only address subjects, which the owner's own caution rules out |
| 3 | **F** | A third rule group of 150 WCU, leaving 150 of 1500 for the installer's own rules? | **Yes**, created only with `Ladder=true`; say the squeeze plainly at install, and that an installer who needs room lowers the other two groups at a fresh install. Revisit when AWS's 2,500 included arrives |
| 4 | **F** | Should Challenge cover every request from a subject, or page loads only as AWS advises? | **Every request.** Page-loads-only lets a script through by asking for JSON. The price is a broken open page until reload, stated on the install page |
| 5 | **F** | First release: rung 1 alone, or rungs 1 and 2 together? | **Rung 1 alone**, then rung 2 after rung 1 has run in observe on real traffic. CAPTCHA is the rung an attacker can run the bill up on |
| 6 | **F** | May "never" be an expiry on the ladder, as it may for a block? | **No.** A forgotten diversion is worse than a forgotten block. Every placement has a recorded expiry; the operator chooses its length |
| 7 | | The automatic ceiling: 2 (puzzle) or 3 (step-up)? The outline said step-up may be automatic. | **Default 2; the installer may set 3; never higher.** Step-up closes the anonymous parts of a site to that visitor and depends on the installer's provider behaving; that is the installer's call per site |
| 8 | | The order of enclave and decoy: the outline had the decoy lower. | **Enclave below decoy.** A real person in the enclave still has the real application |
| 9 | | Session revocation: a rung, or a prepared command for the operator? | **A prepared command only.** REFLEX does not know the user and should not hold a permission on the identity provider |
| 10 | | Network Firewall as a "cut" rung? | **No.** It does not cut established flows without a flow flush, and costs about $288 a month per endpoint |
| 11 | | May a person jump a subject several rungs in one approval? | **Yes.** The one-rung rule is for the agent. The approval names the rung and the expiry and is bound to them by hash |
| 12 | | A rung a person approved: renew automatically at expiry? | **No.** It steps down; a second term needs a second approval |
| 13 | | Should REFLEX's template create the listener rules, or only print them for the installer to create? | **Create them**, behind `LadderRouting=true`, on the listener and at the priorities the installer names. A rule made by hand drifts; the routing check then has nothing fixed to compare with |
| 14 | | A read-only role that inspects the installer's load balancer, target groups and instances (the routing check)? | **Yes**, read-only, separate, only with routing installed. Without it a broken rule silently sends a diverted visitor to the real application |
| 15 | | The acknowledgement before rungs 4 and 5 (`ladder.diversion_acknowledged`)? | **Yes.** It is the installer's decision and should be on record as theirs |
| 16 | | Origin selection at CloudFront as a second way to divert? | **Later**, as an installer's choice, after the listener-rule way has run on a real account |
| 17 | | Subjects from WAF's session label where the installer already runs the managed bot groups? | **Later.** It is the best subject AWS offers, and it needs a product REFLEX must not depend on |
| 18 | | Should the deploy guide gain the precaution of a note to AWS Support before a decoy is opened? | **Yes**, with the ladder's install page; it was not found in the guide at this commit |
