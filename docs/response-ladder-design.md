# REFLEX: the response ladder (design for the next release)

**A proposal, not yet approved.** Written 2026-12-12 at the owner's request, on version 0.4.2. **Revised 2026-12-13 to the owner's decision that every rung is placed automatically** (section 2 gives his words and what they reverse), **and again that day to his two answers: fully automatic including Cut, easily reversible by people (section 17), and one first release with every rung, after the proofs in a test account (section 12).** **A design only: nothing here is built, no template or product code is changed, and nothing was run against any AWS account.** Every address, account id, fingerprint and name is invented (`203.0.113.0/24`, `111122223333`).

The owner's question: "Is there a way to divert anomalies for aws agentic detection? Like trigger to kill connection once and pass to a forced MFA or to a honeypot or dmz enclave or to some other elevated level of protection?" The answer in outline was yes. This document is the full answer: what AWS really allows, what it does not, and a design that fits REFLEX's existing rules.

**How sure this is.** Every AWS fact used here was read on AWS's own current pages on 2026-12-12; section 13 lists each with its page title and address. Where a page does not settle a point the text says **to prove in a test account**, and section 15 collects those. Prices are list prices for US East and are "about". **Every threshold, time and cap is a starting value, uncalibrated.** This document adds to `docs/design.md` and `docs/risk-design.md`; section 2 lists the places where it changes a rule of theirs, and nothing else is taken away.

A drawing of the ladder and one visitor's history is in `docs/mockups/response-ladder.html`.

---

## The rungs

Weakest to strongest. **Every rung is placed automatically; none waits for a person** (the owner's decision of 2026-12-13). "Cost if wrong" is what a real person suffers when REFLEX has misjudged them; it no longer decides who may place a visitor there. It decides **how much evidence the rung asks for** (5.2).

| Rung | Name | What the visitor meets | Done by | Needs from the installer | Evidence asked (5.2) | Cost if wrong | Release |
|---|---|---|---|---|---|---|---|
| 0 | **Watch** | nothing; requests are counted | WAF Count (today) | nothing | none | none | built |
| 1 | **Challenge** | a silent browser test; a browser passes in about a second, a script gets HTTP 202 and nothing else | WAF Challenge action | a web ACL on CloudFront or an ALB, HTTPS | an open episode | a short pause; **a legitimate non-browser client is refused** | 0.5.0, after the proofs |
| 2 | **Puzzle** | a CAPTCHA puzzle (HTTP 405 until solved) | WAF CAPTCHA action | the same | escalated, two independent signals, passed rung 1 and went on | a puzzle; a non-browser client is refused | 0.5.0, after the proofs |
| 3 | **Step-up sign-in** | the installer's sign-in page, again, with its second factor | WAF marks the request; an ALB listener rule runs the balancer's authenticate action | an ALB with an HTTPS listener, an identity provider (Cognito or OIDC), an application for signed-in users | two signals in two tactics, passed rung 2 and went on | must sign in again; anonymous parts of the site are closed to them | 0.5.0, after the proofs |
| 4 | **Guarded enclave** | the real application, from separate machines, behind tighter limits and full logging | the mark; a listener rule forwards to another target group | an ALB; an enclave target group the installer supplies | three signals; went on | slower, more closely logged, rate limited | 0.5.0, after the proofs |
| 5 | **Decoy** | not the real application | the mark; a listener rule forwards to another target group | an ALB; a decoy target group the installer supplies | three signals, one of them strong; went on | a real person is shown a fake and is recorded there | 0.5.0, after the proofs |
| 6 | **Block** | HTTP 403 | WAF Block, by a rule of the ladder group | nothing new | three signals with one strong, or four across three tactics; or a named signal (a jump) | refused | 0.5.0, after the proofs |
| 7 | **Cut** | an open connection stops | a network ACL entry (the existing optional module) | an ALB reached directly (no CloudFront), the NACL module | on rung 6 and still sending | every machine behind that address loses the site; uses one of very few rule slots | 0.5.0, after the proofs |

Three things in the outline the owner saw are different here, each for a reason given below: **session kill at the identity provider is not a rung** (3.2); **the enclave sits below the decoy**, because a real person wrongly sent to the enclave still gets the real application; and **Network Firewall is not a way to cut a connection** (3.3).

---

## 0. The short answer

- **Yes, AWS can do this, with WAF and a load balancer alone.** WAF can test a client (Challenge, CAPTCHA), refuse it, and mark a request with a header it inserts; an Application Load Balancer can route on that header to a sign-in step or to another target group. No function sits in the traffic path.
- **Every rung is automatic. No rung waits for a person.** The owner's reason: an automated attacker moves faster than a person can answer, even one watching all day. The installer may set a ceiling above which a person must approve (`ladder.person_above`); **the default is no ceiling.**
- **What replaces the approval is seven safeguards in fixed code** (5.4): evidence asked per rung, in independent signals and not one score; one rung at a time with a 30-second dwell, and a direct jump only for four named signals; caps per rung and a breaker that drops everything to rung 1; a never-touch list inside every WAF rule; a recorded expiry on every placement; the wide fingerprint subject stops at rung 2; the kill switch.
- **People decide afterwards, and the person always wins.** Every automatic move goes out as an alert at once. A person can overrule any placement at any time, up or down; the overrule is recorded, takes effect in one write, and the function may not undo it. Everything done above rung 2 sits in a review queue.
- **The agent still only writes WAF rules.** A third rule group (`<prefix>-ladder`) holds one small rule per subject. The routing (three listener rules) is created once by the template. **No REFLEX role ever gets a load balancer, identity provider, CloudFront or routing permission.**
- **The mark cannot be forged or removed by the visitor, for four separate reasons** (section 6): WAF overwrites a header of the same name; a guard rule AWS itself recommends blocks any request that arrives already carrying a header of WAF's prefix; the mark's value is a random secret per install and per destination; and a mark only ever sends a request somewhere more restricted.
- **What a rung is applied to is a fingerprint combination** (the JA4 TLS fingerprint with the exact user agent). Above rung 2 it is also bound to the addresses the behaviour came from. **The honest limit: a client that changes its fingerprint is a new visitor at rung 0** until the risk scorer joins it to the same actor again.
- **How fast, honestly.** A named signal (a decoy hit, a planted credential used) reaches Block in the fast lane's own time, expected 2 to 15 seconds plus WAF's propagation. A climb by score takes the scorer's first run (minutes) to rung 1 and then about a minute a rung. All of these are **to prove in a test account**.
- **Easily reversible by people** is a requirement of its own (section 17): undo one placement, undo everything, or lift a hold, each in one step from the alert, the command line or the console, in effect in one WAF write (expected under a minute, **to prove**), each recorded and each tested.
- **One first release, with every rung, after the proofs.** The owner chose to wait for the diversion proof. So 0.5.0 holds rungs 1 to 7, all automatic, and is not cut until the operator has run the proofs of section 15 in a test account, the marker reaching the balancer's rules first (section 12). The repository's own tests make no AWS call.
- **Honest about what a challenge proves.** It proves a browser that runs scripts. An attacker driving a real browser passes. The cheap rungs sort scripts from browsers at once, and what happens next (solved, not solved, carried on regardless) is evidence the scorer did not have.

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

**The owner's decision, 2026-12-13, in his words:** "I feel like reflex needs another rung up before it requires human or it can't even do the most basic of auto screening and honestly I think it should go all the way to top. Agentic moves at speeds that can't wait for humans. Even if we were watching 24/7 it wouldn't be fast enough."

That decision reverses two things, and this section says so plainly.

1. **It reverses this document's first draft,** which let the function place rungs 1 and 2 and required the approval record for rungs 3 to 5. Now every rung is automatic by default. The approval record is kept only for an installer who sets a ceiling (`ladder.person_above`).
2. **It reverses the 0.4.2 rule that a risk score only proposes.** `docs/risk-design.md` says "a risk score only proposes" and "never blocks by itself". With the ladder in `enforce`, a score, joined by the independent signals of 5.2, places a subject on any rung up to Block and Cut with no person. Outside the ladder that rule stands as written: the scorer's other proposals still wait.
3. **It reverses the NACL module's "always a person", for rung 7.** `docs/design.md` says a network ACL entry always needs a person. The owner confirmed on 2026-12-13 that Cut is automatic like the rest ("it needs to be fully automatic and easily reversible by humans"). So where the NACL module is installed the ladder may ask for an entry with no person, under 3.3's safeguards: only after Block was placed and the address is still sending, at most 4 entries, 60 minutes each. Every other use of that module still needs a person.
4. **A fingerprint may now be acted on without a person, to rung 2.** `docs/design.md` (question 9) says the product never blocks on a fingerprint alone. That rule is **kept for Block**: above rung 2 a subject must also name the addresses the behaviour came from (5.4, safeguard 6), so a ladder block is "this fingerprint and user agent from these addresses", narrower than today's address block. But a Challenge **is a block for a client that cannot run scripts**, and rungs 1 and 2 take a fingerprint subject with no address, so they take it only when it is rare (4.2) and matched no established client.
5. **A third rule group.** The enforce group's self-check accepts Block and nothing else; that fence stays. Challenge, CAPTCHA, the marker and the ladder's own Block live in their own group, which the installer can remove from the web ACL without touching the other two.

Unchanged: the never-block list inside every rule; snapshots and the lock token; the kill switch; approvals in their own table, which no product role can write; outbound only; the model never in the traffic path and never near this. **No model takes any part in the ladder**: placements come from scores, signals and tests that fixed code computed. **And the family rule stands: a person can always overrule, and the person's decision wins** (5.5).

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

So rung 7 is the existing NACL module and nothing new in AWS: one address, 8 reserved slots per direction of the default 20 per ACL. **What is new is that the ladder may ask for it without a person** (section 2, point 3). The ladder role gets no network permission: it writes a rung-7 placement, and the existing `nacl-apply` function, which today acts only on an approval record, also accepts a placement record that its own validator has recomputed from the risk table. **It keys on an address**, against the ladder's own rule, which is why it stays last and is hedged: the subject must already be on rung 6 and still sending (5.2); the entity must be one address; an address on the proxy list or marked shared is refused; at most 4 of the 8 slots are the ladder's (the rest stay for people); the term is 60 minutes. Behind CloudFront it does not exist. **The existing design's own warning still holds**: IAM can name only the whole ACL, so this is the one place where an automatic write touches something that is not REFLEX's own object. Whether WAF on an ALB sees anything of a WebSocket after the upgrade request is not stated on the pages read (**to prove**).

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
| `fp_ua` (wide) | the JA4 fingerprint exactly **and** the User-Agent header exactly | **rungs 1 and 2 only** (`ladder.wide_subject_max_rung`) | follows the client to any address. Both values are in the WAF log REFLEX already reads |
| `fp_ua_addr` (bound) | the same **and** the address in that rung's address set | rungs 1 to 6 | **the only kind above rung 2.** The set holds the addresses the entity's scored behaviour came from; the function adds an address when the scorer joins it to the entity |
| `addr` | the address in the ladder's address set | **rung 1 only** | the last resort, and the only kind on fronts with no fingerprint. Never for a proxy-list or shared address |

An entity above rung 2 therefore has two rules: the bound one on its rung, and the wide one left on rung 2, so that the same client from a new address meets a puzzle at once and the higher rung as soon as that address has behaviour of its own. Rung 7 is the address of a bound subject, handed to the NACL module (3.3).

Each subject is one rule in the ladder group, in the existing form "the condition AND NOT in the never-block set", with action Count and one label (`reflex:ladder:1` to `reflex:ladder:6`). The actions hang on the labels (6.2). **So a never-block address never carries a ladder label**, whatever its fingerprint, and that is enforced by WAF, not by REFLEX's code.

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
- **Change address.** The wide subject still catches him at rung 2. The bound subject does not, until the scorer sees behaviour from the new address and the function adds it (the next run). **That gap is the price of safeguard 6** (5.4): binding the strong rungs to addresses is what stops an attacker turning the ladder on someone who merely shares a fingerprint. An `addr` subject is lost at once, which is why it stops at rung 1.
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

### 5.1 The function, and how soon it runs

One new function, `ladder`, with its own role (9.3). It is the only writer of the ladder group. It has no model, reads no raw log, and decides by the tables below. Everything it reads to decide is in the risk table and the ledger, so a reviewer can redo the decision by hand. It runs on three occasions:

| Occasion | What it brings | How soon |
|---|---|---|
| **The fast path** (needs `FastLane=true`) | the fast lane's three triggers (the named signals of 5.3), and the ladder's own test results: a record carrying a `reflex:ladder:` label with a solved or failed challenge or puzzle | seconds: one more subscription filter on the fast lane's log group, matching those labels, calls the function. AWS allows 5 subscription filters on a log group; the fast lane uses 2. Expected 2 to 15 seconds from the request, as the fast lane expects for itself (**to prove**) |
| **The risk function's call** | an episode opened, escalated, updated or closed | on each scoring run (minutes) |
| **A timer, every minute** | dwell passed, expiry, the breaker's measures | within a minute |

Without the fast lane the ladder still works, at the scorer's pace. **The honest sum:** a named signal reaches Block in the fast path's seconds plus WAF's propagation. A climb by score cannot start before the scorer's first run, and each further rung asks for new evidence, some of which only the scorer produces. Nothing in either path waits for a person.

### 5.2 What each rung asks for

`open` and `escalate` are the episode thresholds of the approved risk baseline. **A score alone never carries a subject past rung 1.** Each higher rung asks for a number of **independent signals**, counted by fixed code from the episode's receipt:

- each **tactic** that holds at least 8 points after caps (the scorer's own "stage") counts one;
- a **strong** observation counts one: class `deception` or `heavy` in the risk design's terms, or a High inbound GuardDuty finding;
- the ladder's own test counts one: **the subject passed the challenge or the puzzle and went on.**

Two observations in one tactic count once. An unsolved test counts nothing. "Went on" means scored observations dated after the current placement's write was done.

| To rung | Score | Independent signals (default) | Also needs |
|---|---|---|---|
| 1 Challenge | `open` in any window, or an "alone" signal | 1 | a subject that passes 4.2 |
| 2 Puzzle | `escalate` | 2 | solved the challenge and went on |
| 3 Step-up | `escalate` | 2, in two different tactics | solved the puzzle and went on; a bound subject |
| 4 Enclave | `escalate` | 3 | went on; the routing check green (7.3) |
| 5 Decoy | `escalate` | 3, **one of them strong** | went on; the routing and isolation checks green; the installer's acknowledgement (section 11) |
| 6 Block | `escalate` | 3 with one strong, **or** 4 across three tactics | went on |
| 7 Cut | as rung 6 | as rung 6 | already on rung 6, and at least 20 refused requests from the one address in 60 seconds after the block took effect; the conditions of 3.3 |

Each number is a setting (`ladder.evidence`). A rung the install does not have is skipped, and the subject must then meet the evidence of the rung it lands on. **An established client** (the risk design's term) is asked for one more signal at every rung, and one strong one from rung 3 up.

**Why "solved, and went on" gates the two cheap rungs.** A client that cannot pass rung 1 is already refused everything; moving it higher changes nothing for it. The higher rungs are for the client that passes and continues. An unsolved challenge keeps a subject where it is and adds an observation (`challenge_unsolved`, a few points, normal class). **One consequence to know:** a plain script never climbs to the decoy by this road, because it never passes rung 1. Only a jump takes it there (`ladder.jump_to`, below).

### 5.3 The rules of movement

1. **No rung waits for a person.** With the default `ladder.person_above: none` the function writes every move itself. If the installer sets it to a rung (1 to 6), moves above that rung become proposals of the closed kind `ladder_move` and need a record in the approvals table with the matching content hash, as in 0.4.2: the ladder role reads that table and cannot write it, and no product role can approve.
2. **One rung at a time, after a short dwell.** A move goes from rung n to the next installed rung, and only when the subject has been on rung n for `ladder.dwell_seconds` (default **30**), counted from the moment the write was done. Thirty seconds is longer than WAF's challenge takes a browser and short enough that a fast attacker is climbing within the minute. It never skips, whatever the score.
3. **A direct jump, for named signals only.** Four signals, and no others, move a subject in one step to `ladder.jump_to` (default **6, Block**; the installer may name 5 where a decoy is installed, or any lower rung): a request for a hint path (`hint_follow`); a decoy path hit that passes the existing non-browser check; a planted credential (honeytoken) used; a High inbound GuardDuty finding. These are the fast lane's own triggers, each something no honest client does, and the first three are already allowed to block an address by themselves in `enforce`. The jump places the **bound** subject (this fingerprint and user agent from this address); the wide subject goes to rung 1 only. The list is closed in code: a policy cannot add a score, a count or a pattern to it.
4. **Hysteresis.** A rung is entered at its mark and held at 80% of it (`ladder.hold_share`). Between the two nothing moves.
5. **Everything expires, at its own recorded time.** A placement is written with `placed_at` and `expires_at`; the term comes from the policy at the moment of writing (defaults: rungs 1 and 2, 60 minutes; rungs 3, 4 and 5, 4 hours; rung 6, 24 hours; rung 7, 60 minutes). **"Never" is refused on the ladder**, unlike an approved block, because nobody chose this placement. **Nothing about a placement changes at any time other than its own recorded expiry, a new decision by these rules, an overrule, or a release.** There is no calendar rule, no "at midnight", no global sweep.
6. **At expiry, re-read the evidence.** A placement is renewed, with a new recorded expiry, only if there are scored observations since it was last written and the episode still holds the rung. Above rung 2 at most `ladder.renewals` (3) times; then it steps down one rung and must earn the way back. With no new evidence it steps down to the highest rung the evidence still holds. If the episode has closed, the subject goes to rung 0.
7. **Stepping down never needs anyone.** Expiry, the review (7.2), the routing check (7.3), the breaker, the kill switch and any person with the operator role may all lower a rung. Every one is recorded.
8. **Observe first.** `ladder.mode` is `off` (default), `observe` or `enforce`. In `observe` nothing is written to WAF; each decision is a ledger row, "would have placed fp 3f1a…/example-client on rung 1 at 14:01:25, score 52". **`enforce` by score is refused until a risk baseline is approved**, since without one the thresholds are untested numbers. That is one decision by a person at install, not a wait on any placement. The four named signals need no baseline, as in the risk design.

### 5.4 The safeguards that stand in place of the approval

Each is fixed code or a WAF rule, not a judgement. "Trips" says what happens the moment it is breached.

| # | Safeguard | What it measures | Default | When it trips |
|---|---|---|---|---|
| 1 | **Evidence per rung** | independent signals in the episode's receipt, recounted by the validator from the risk table (it trusts no number handed to it) | the table in 5.2 | the move is not made; a ledger row says which signal was missing |
| 2 | **One rung, dwell; closed list of jumps** | seconds on the current rung since the write was done; whether the trigger is one of the four named signals | 30 s; jump to rung 6 | the move waits for the next timer run; a jump on any other trigger is refused by the self-check |
| 3 | **Caps per rung** | live subjects on each rung, counted in the function that writes | 16 in all; puzzle 8; step-up 4; enclave 2; decoy 2; block 8; cut 4 | no new placement on that rung; one event says which cap. A fuller rung never pushes a subject higher. A new subject with a strong signal may displace the weakest rung-1 placement, recorded |
| 4 | **The breaker** (a runaway) | (a) upward moves in any 10 minutes; (b) the share of distinct client addresses seen in the last 10 minutes that match any subject; (c) placements undone as wrong (a review `release` or a person's overrule downwards) in 60 minutes; and the existing circuit breaker's share of refused requests, which now counts the ladder's refusals too | (a) 20; (b) 1%; (c) 2; the existing 5% over 10 minutes | **every subject above rung 1 drops to rung 1 in one write, and no upward move is made** until the trip's own recorded expiry (30 minutes; doubled for each further trip inside 24 hours, to at most 8 hours). A High alert goes out. A person may re-arm sooner or hold it longer |
| 5 | **Never-touch** | the request's address against the existing never-block set, inside every subject rule in WAF ("AND NOT in the set"); and, before any write, against the known-good and proxy lists | the installer's own addresses, his outside monitors and health checkers, his named partners: the install page asks for each by name | **WAF itself does not label the request**, whatever REFLEX's code believes. A subject overlapping the set is never written |
| 6 | **Bound above rung 2** | the subject kind | `ladder.wide_subject_max_rung: 2` | a wide subject is refused above rung 2 by the self-check; the rule written is "fingerprint and user agent **and** these addresses" |
| 7 | **Recorded expiry** | the clock against each placement's own `expires_at` | terms in 5.3 | step-down or renewal by rule 6. Honest limit: if the ladder function is down, a placement outlives its expiry until it runs again (7.3) |
| 8 | **The kill switch** | a person's one command or console action, or the existing alarm | off | the ladder group is written back to its template rules: every subject at rung 0 (7.4) |

**Why the breaker drops to rung 1 and not to 0.** Rung 1 costs a browser a second, so if the ladder was wrong about many people it has stopped hurting them; and a script stays refused, so if the ladder was right the attacker has gained little. **The breaker measures clients, not requests, on purpose**: an attacker on the ladder can send as many requests as he likes, and a breaker counting requests would let him trip it and free himself.

### 5.5 The person, afterwards

**The person can always overrule. Any placement, any time, in either direction, and the overrule wins.** This is the rule of the whole family of products and the ladder does not weaken it.

- **Seen at once.** Every upward move is one outbound event at the moment of the write (9.2), with the subject, the rung, the signals counted, the expiry and the exact overrule command as text. From rung 3 up, a jump, and every trip of the breaker are High and go to people.
- **The overrule.** `reflex ladder overrule <placement> --to <rung> --for <time> --reason "<text>"`, through the existing approve function, which stays the only writer of the approvals table: the operator role may call it for a move down, the approver role for a move up. It is recorded in that table (which no product role can write) and in the placement's ledger item: who, when, from, to, the reason, and the hold's own expiry. It takes effect in one write. **For as long as the hold lasts the function may not move that entity off the person's rung**: not by a new score, not by a jump, not by the breaker. A hold downwards may be "until I lift it"; a hold upwards must carry a term. When the hold's recorded time comes the entity is an ordinary visitor again. Only the kill switch, which is also a person, clears a hold.
- **What an overrule teaches.** A pair a person released is treated by 4.2 as an established client for 30 days, and the alert suggests adding the address to the never-touch list. Two overrules downwards in an hour trip the breaker (safeguard 4c).
- **The review queue.** Every automatic placement above rung 2, every jump and every trip enters a queue (`reflex ladder review`, and a list in the weekly report): what was done, on what signals, what the slow lane's review said (7.2), and whether it still stands. A person marks each `confirmed` or overrules it. **The queue never holds anything up and nothing changes because an item is old**; the report only says how many are unread.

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
| f | block | label `reflex:ladder:6` | Block | the template |

- **The ladder function writes only rows 2….** WAF replaces a rule group's rules as a whole, so the function reads the group, keeps rule 1 and rules a to f byte for byte, and its self-check refuses any write in which they differ from the hash the template stored. It never learns the secrets as values; they are just part of rules it must not alter.
- **Marks are Count, so evaluation goes on** to anything after the group; and they are ordered weakest to strongest so that, if a request ever carried two labels, the strongest header is the one inserted.
- **The challenge covers every request from the subject, not only page loads.** AWS's best-practice page advises putting Challenge on `GET` requests for HTML only, because other requests cannot run the script. For a suspect that advice is the wrong way round: a rule scoped to HTML page loads would let a script through untouched by asking for JSON. So the subject is refused everything until its browser has passed on a page load. **What a real person sees:** a moment's pause on the next page load; but a page already open whose scripts call the server gets HTTP 202 answers until the page is reloaded. That is stated on the install page.
- **Rungs 1, 2 and 6 need no mark** and so no load balancer rule. An install with no balancer rules still has those three.
- **The function still writes no Block itself.** Its self-check accepts Count with a ladder label for the rows it writes and nothing else; the Block is the template's rule f acting on label 6, and safeguard 6 means that label is only ever on a bound subject.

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

**To prove in a test account before any of 6.3 is built:** that a header WAF inserts on an ALB web ACL is visible to that ALB's listener rules. AWS's security blog says a load balancer "can read the headers and route"; the load balancer's own guide does not mention it. Rungs 3, 4 and 5 rest on this, and it is the first proof before the first release (section 12).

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
| 3 | the sign-in page; one more sign-in | the same, and the High alert every placement from rung 3 up sends at once | overrule: one command, effective in WAF's propagation time (seconds to about a minute, **check**) |
| 4 | the real application, slower and rate limited | the same | the same |
| 5 | **a fake.** REFLEX cannot show them a notice without telling an attacker the same thing | the alert, the review, the queue | the same; and the installer decides what a wrongly diverted person is told afterwards |
| 6 | HTTP 403 | the same; their complaint | the same; expiry in 24 hours at most without new evidence |
| 7 | nothing loads, for everyone behind their address | the same | the NACL entry is removed at its 60-minute expiry or by overrule |

No person stands in front of these any more. What stands there is 5.4: the evidence asked rises with the cost in this table, the strong rungs are bound to addresses, and each placement expires. Section 7.6 ranks what is left.

### 7.2 The review

On every score run the slow lane judges each live placement with the same four proxies it uses for a fast-lane block, over the 96-hour history, plus the 4.2 tests again. It writes `kept` or `release` with reasons (the subject now matches an established client; it matched a known-good address; it has grown past the client limit). The ladder function releases a `release` row in every mode, **except against a person's hold** (5.5): there it only writes its finding into the queue. Two releases in an hour trip the breaker. The weekly report lists placements, moves, jumps, solves, releases, overrules, trips, and the queue's unread items.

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

### 7.4 The breaker and the kill switch

Two different stops.

- **The breaker** is automatic (5.4, safeguard 4). It drops every subject above rung 1 to rung 1, leaves a person's holds alone, stops upward moves, and re-arms at its own recorded expiry.
- **The kill switch** is a person's (or the existing alarm's). The kill function gains one resource: it may update the ladder group, and it writes it back to the guard and rules a to f with no subject rules. Every subject is then at rung 0, holds included. It reads no secret and touches no listener. The ladder's network ACL entries are removed by the NACL module's own existing stop.

### 7.5 What the agent can never do

- Create, change or delete a listener rule, a target group, a load balancer, a distribution, a function at the edge, or anything at the identity provider. **No REFLEX role has any such permission.** The template creates the routing once; CloudFormation, run by the installer, is the only thing that changes it.
- Write the guard, the marker rules or the Block rule differently, or read a marker secret as a value.
- Move a subject against a person's hold, or write, change or remove an overrule: those are in the approvals table, which no product role can write.
- Place a subject above the installer's ceiling without the approval record, where a ceiling is set; or change the ceiling, the evidence table, the caps or the list of named signals: the settings are in the policy, which no product role can write, and the list is in code.
- Place a wide subject above rung 2, or jump on anything but a named signal.
- Put a never-touch address on any rung.
- Re-arm the breaker early.

### 7.6 What can go wrong now that nothing waits, ranked

Ranked by how likely it is times how much it hurts. "Costs" is what the safeguard takes away from the defence.

| # | What goes wrong | How it happens | What stops it | What that costs | What is left |
|---|---|---|---|---|---|
| 1 | **A real person is wrongly diverted or refused** | a rare but honest client (a new partner's integration, a tester, an unusual browser) behaves oddly: fast, many errors, touches a decoy path | the evidence table (three independent signals, one strong, before a decoy or a block); established clients asked for more; never-touch inside the WAF rule; 4.2's rarity tests; expiry; the breaker's "undone as wrong" count; the alert and the overrule | an attacker who stays inside two tactics and touches nothing planted stops at step-up; a new honest client that is not listed can still meet rungs 1 and 2 | **a real, unlisted, non-browser client that trips a named signal is blocked for up to 24 hours unless a person overrules.** That is the residue the owner accepts by this decision; the never-touch list is the answer to it |
| 2 | **An attacker steers the ladder against a victim** | (a) he copies a partner's rare fingerprint and user agent and misbehaves, so that the rule catches the partner too; (b) he makes a victim's browser request decoy or attack-looking paths from a page he controls; (c) he misbehaves from behind an address the victim shares | (a) **safeguard 6**: above rung 2 the rule names the addresses the behaviour came from, which are his, not the partner's; an established pair is refused as a wide subject at all (4.2); named partners are never-touch. (b) a popular browser's fingerprint fails the rarity test, so there is no fingerprint subject; the existing non-browser check discards a browser's decoy hit; an address subject stops at rung 1, which a browser passes unseen. (c) proxy-list and shared addresses are refused for cut and for address subjects; a bound subject still needs his fingerprint and user agent, not the victim's | binding to addresses means a real attacker who hops address falls back to the puzzle until the scorer has behaviour from the new address | **a new partner with a rare client, no history and no listing can be made to meet a challenge or a puzzle** (rungs 1 and 2, for up to an hour at a time, which refuses a non-browser client). And (c) still catches a victim who shares both the address **and** the exact client build with the attacker |
| 3 | **The decoy or the enclave is used as a stepping stone** | the attacker, now placed there automatically and in numbers, uses the machine to reach inward or to attack others | the isolation the installer builds (8.1) and the checks REFLEX can see: no shared targets, no public address, inbound only from the balancer, no instance role; **a rung whose check is not green takes no placement**; caps of 2 and 2; a separate marker secret per destination; the acknowledgement; the enclave's rate limit | rungs 4 and 5 exist only for installers who build and keep that isolation; with small caps most attackers are blocked instead of studied | **REFLEX cannot see what is on the decoy's disk, what its routes really allow, or whether its outbound is closed** (8.1's last column). An automatic decoy is only as safe as the installer made it; nothing REFLEX does can make up for a careless one |
| 4 | **The breaker is tripped on purpose** | to drop himself from Block to Challenge, an attacker makes the ladder look runaway: many rare clients from many addresses | the breaker counts clients and moves, not requests; a script is still refused at rung 1; the fast lane's own address blocks are not ladder placements and are untouched; the trip is a High alert | for the trip's term (30 minutes at first) nothing climbs, for anyone | an attacker with a headless browser and many addresses gets back to "challenged" for that term. A flood from many addresses is a rate-rule problem, not the ladder's |
| 5 | **The ladder is filled** | 16 cheap subjects are made to occupy every place so that the real one finds no room | a strong signal displaces the weakest rung-1 placement; jumps use the block cap, not the total; the cap event | capacity is small by design (150 WCU) | a patient attacker can keep the cheap rungs busy; Block by named signal still has room |
| 6 | **The installer's money** | CAPTCHA attempts at $0.40 per thousand | the puzzle cap of 8, the 60-minute term, the solve gate | none | bounded, not zero (10.2) |

---

## 8. Isolation of the decoy and the enclave (question 6)

Both are target groups the installer builds and supplies. REFLEX routes to them and builds neither. **Now that placements there are automatic, the checks below are a gate, not a report**: while any visible requirement fails, that rung takes no placement and its subjects are stepped down (7.3).

### 8.1 The decoy

What the install page requires, and what the routing check can and cannot see:

| Requirement | REFLEX checks at install and on a timer | Cannot check |
|---|---|---|
| reachable only through the listener rule: its own target group, no public address, inbound only from the balancer's security group | the target group is not the application's and shares no target with it; targets have no public address; the targets' security groups admit only the balancer's (these need read-only EC2 describe calls: **check** that they can be limited usefully) | another path the installer built by hand (a second balancer, a peering) |
| its own subnets, with no route to the application's or the data's | the targets' subnets differ from the application's | what the route tables and other accounts allow in practice |
| no credentials: no instance role, or an empty one; nothing real on disk | whether an instance profile is attached | what is on the disk; what the role can really do |
| outbound closed, or only to its own log destination | whether the targets' security groups carry any outbound rule beyond the one the installer names (**check**) | routes, endpoints, and what the named destination lets through |
| its own logs, kept where the decoy cannot write over them | no | all of it |
| nothing in it claims to be a real third party; nothing in it is a working secret | no | all of it |

The decoy receives the marker header with its own secret. That is why each destination has a different secret: **a taken-over decoy learns only how to reach the decoy.**

### 8.2 The enclave

The enclave serves the real application, so it must hold real access to real data. Isolation here means limits, not emptiness:

- separate machines in separate subnets, so that load or a crash caused by the suspect does not touch other visitors;
- the least access the application can run with (the installer's choice: for example read-only);
- **a rate limit inside WAF**: the enclave mark rule adds a label, and one rate rule counts all requests carrying it (AWS documents "count all" with a scope-down on a label);
- full logging: the balancer's access log, the application's own, flow logs on the enclave subnets;
- **for hours, not days**: each placement there has its own recorded expiry (4 hours), at most 2 subjects at once, and is in the review queue from the first minute.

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
| `trigger` | one of `score`, `solved_and_continued`, `jump`, `overrule`, `expiry`, `renewal`, `review`, `routing_check`, `breaker`, `kill`, `release` |
| `signals` | the independent signals counted for this move, each with the observation it came from; for a jump, which named signal |
| `receipt` | the hash of the episode's score receipt at that moment (the receipt itself is in the risk table: every observation, its points, the caps, the threshold and the baseline hash) |
| `overrule` | the key of the record in the approvals table, who, from, to, the reason, the hold's expiry |
| `approval` | only where the installer set a ceiling: the key of the record in the approvals table, the content hash, and who |
| `queue` | unread, `confirmed` or overruled, by whom and when |
| `placed_at`, `expires_at`, `renewals` | recorded when made |
| `request_time`, `seen`, `write_done` | the three times the fast lane already records |
| `hash_before`, `hash_after`, `snapshot_key` | of the ladder group, as for every write |
| `review` | each `kept` or `release` with its reasons |
| `mode` | `observe` rows say "would have" |

### 9.2 What goes out

Each move is one outbound event (the existing entity-management class, the placement as the entity, rung before and after, trigger, expiry, the code-rendered rule). **It goes out at the moment of the write, not with a report**, and carries the signals counted and the overrule command as text. A move to rung 3 or above, a jump, an overrule and a trip of the breaker are High and go to people. A cap reached, a routing check failed and a refused write are findings of category "self". Where a ceiling is set, approval requests go out as today. **Nothing new listens for anything.** The marker secrets are never in an event.

### 9.3 Roles

| Role | May | May not |
|---|---|---|
| **ladder** (new) | read and update **only the ladder rule group and the ladder's own address sets** (one for rung 1's `addr` subjects, one for each rung that takes bound subjects); read the never-block set; read the risk table and the established-client list; read (`GetItem`) the approvals table, for overrules and for approvals where a ceiling is set; write its own rung-7 placement rows, which `nacl-apply` reads; write snapshots and its own `l-*` ledger rows and findings | any other WAF object; any load balancer, EC2, identity or CloudFront action; any secret; a model; the approve function; the policy |
| **ladder-check** (new, with routing) | describe listeners, rules, target groups, target health, and the instances and security groups behind them | any write anywhere but its own findings |
| **risk** (changed) | also invoke the ladder function | unchanged |
| **kill** (changed) | also update the ladder group | unchanged |
| **nacl-apply** (changed) | also act on a rung-7 placement row that its validator has recomputed | unchanged: still the one ACL the installer names |
| **fast** (changed) | its log group gains one subscription filter that calls the ladder function | unchanged |

The existing template test that fails the build when a role gains a forbidden action is extended to these.

### 9.4 How a reviewer reconstructs it later

Start from the subject or the visitor's request id. The ledger gives the placement and every event in order. Each event names the episode; the risk table's receipt shows the sum behind the score. An automatic move lists the signals that were counted and the observation behind each. A person's overrule names its record in the approvals table. The WAF log proves what was done to each request: the label `reflex:ladder:n`, the `challengeResponse` or `captchaResponse` with its solve time or failure reason, and `requestHeadersInserted`. The balancer's access log shows which target group answered (**check** the field). The snapshot shows the ladder group before and after every write.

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
| six label rules (a to f) | 6 |
| the enclave rate rule | 3 |
| **16 subjects and the rest** | **about 96** |

REFLEX's own estimator adds one unit per logical statement and would say about 130. **Default `LadderCapacity`: 150; WAF's CheckCapacity is the authority, as today.** With the existing 650 and 550 that reserves **1350 of the web ACL's included 1500, leaving 150** for the installer's own rules. That is tight: AWS's core rule set alone is 700. An installer who needs room lowers the other two at a fresh install, or accepts the charge below. A bound subject costs 6 and an entity above rung 2 has two rules, so 16 entities all above rung 2 would need about 190: **the cap of 16 counts rules, not entities**, and the function refuses a write CheckCapacity would refuse. The capacity is set once, for all the rungs.

### 10.2 What it costs

"Small" is the existing cost notes' size: one site, 5 million requests a month. **The other three sizes are this document's own**, ten times each, because the existing notes define only "small". Assumptions, all to be replaced by measurement: 0.5% of requests come from subjects on rung 1 that never solve; 0.01% are puzzle attempts; the listener already has ten or more rules. List prices, US East, **through 2027-01-31**.

| | Small, 5 M | Medium, 50 M | Large, 500 M | Very large, 5,000 M |
|---|---|---|---|---|
| The ladder group and its rules ($1 a group, $1 a rule, **check** the per-rule charge inside a group; 25 rules at the caps) | up to about $26 | the same | the same | the same |
| Challenge responses served, $0.40 per million | about $0.01 | $0.10 | $1 | $10 |
| CAPTCHA attempts, $0.40 per thousand | about $0.20 | $2 | $20 | $200 |
| Each 500 WCU the web ACL goes past 1500, $0.20 per million requests | $1 | $10 | $100 | $1,000 |
| Three more listener rules (counted only past the first 10, 1,000 evaluations a second per capacity unit at $0.008 an hour, and only if rule evaluations are the balancer's largest dimension) | under $0.05 | about $0.35 | about $3.50 | about $35 |
| Functions, table rows, snapshots | cents | cents | cents | a few dollars |
| **The ladder's own total, every row but the WCU one** | **about $26** | **about $28** | **about $51** | **about $271** |

Not REFLEX's costs, but the installer must see them: the decoy's and the enclave's machines; Cognito at about $0.015 per monthly active user past the first 10,000 on the Essentials plan (which the `acr_values` request needs), plus the message charge for an SMS code; an ALB at about $16 a month before traffic if there is none.

**Two things that change the model.**

- **CAPTCHA is the one rung an attacker can spend the installer's money on**, at $0.40 per thousand attempts. The cap on puzzle subjects and the short expiry bound it; the estimate above is not a ceiling. The fast path adds function calls only for records that carry a ladder label: cents.
- **AWS has announced new WAF prices from 2027-02-01**: no charge per web ACL, rule or rule group; $0.01 an hour per protected resource; the same $0.60 per million requests; **CAPTCHA and Challenge included; up to 2,500 WCU included.** From that date the first four rows above fall to nothing (against about $7 a month per protected resource, which replaces the web ACL's own $5) and the 1500 line moves to 2500. The design does not depend on it; the install page should give both.

---

## 11. Legal and policy cautions (question 9)

**REFLEX decides none of these. The installer does, before switching on rung 4 or 5, and the install page asks them to confirm in the policy document that they have (`ladder.diversion_acknowledged`, a date and a name they write).** This is one decision at install, not a wait on any placement; without it rungs 4 and 5 are simply not installed and the ladder goes from step-up to Block. REFLEX gives no legal advice.

- **Nobody looks before a visitor is diverted.** With automatic placement the installer is choosing, once and in advance, that fixed rules may send a visitor to a decoy or refuse him. Whether a decision about a person made with no person involved is allowed, and what the person must be told, depends on the installer's law and contracts. The record (9.1), the review queue and the overrule are what the installer has to show for each case.

- **Sending a person to a decoy is deceiving them.** If REFLEX is wrong, that person is a customer. Whether and how the installer may do it depends on their law, their contracts and their own terms of use.
- **Recording what a visitor does on a decoy or in an enclave is collecting data about them**, possibly personal data, possibly credentials they type. The installer decides what is kept, for how long, who may read it, and whether their privacy notice covers it. REFLEX itself records only what 9.1 lists.
- **A decoy must not pretend to be someone else's service or hold anything that works** elsewhere.
- **Step-up sends the visitor to the identity provider**, which records the sign-in. That is the installer's provider and its terms.
- **Telling the hosting provider.** The deploy guide's test site is already described as a honeypot (its sections 5.0 and 5.7). A decoy invites attack traffic on purpose, and AWS's testing policy says abuse reports that follow from testing are forwarded to the customer to answer. **As a precaution, before opening a decoy to the internet, send AWS Support a short note** saying what it is, in which account, and who to contact. AWS's policy page does not require it and does not mention decoys; it does require prior approval for some kinds of simulated attack, which a decoy is not. (This note is written into the ladder's install page. A matching sentence was not found in `docs/deploy-first-test.md` at this commit, and should be added there when that guide is next touched.)
- **REFLEX never attacks back, never sends anything to the visitor's address, and never plants anything on a visitor's machine.**

---

## 12. Releases (question 10)

**The owner's answer, 2026-12-13: "We can wait for diversion proof."** So there is one first release, it holds every rung, and it is not cut until the proofs have been run. Off by default; observe before enforce; every rung automatic.

**Two kinds of evidence, kept apart.** The repository's tests make **no AWS call**, ever: they prove REFLEX's own logic against stand-ins (12.2). What AWS really does is proved **by the operator, by hand, in a test account** (12.1), and written into the release notes with the date. Neither replaces the other.

| Step | What | Who |
|---|---|---|
| **1. Build, proved offline** | everything in the row below, with the tests of 12.2 green | the build; no AWS call |
| **2. The proofs** | 12.1, in order. Proof 1 first: if it fails, stop, because rungs 3 to 5 as designed do not exist (the fallback is origin selection at CloudFront, 3.4, a different design) | the operator, in the test account |
| **3. Release 0.5.0** | cut only when proofs 1 to 9 passed, or the document was changed to what they showed | |
| **4. Observe, then enforce** | on the real install: `observe` for a week (proof 11 reads it), then `enforce` | the installer |

| Release | What | Needs from the installer |
|---|---|---|
| **0.5.0 The whole ladder, rungs 1 to 7** | the third rule group with the guard and rules a to f; the secrets; the three listener rules; the `ladder` section of the policy; the ladder function and role; the routing and isolation checks as gates; subjects wide, bound and `addr`; Challenge, CAPTCHA, step-up, enclave, decoy, Block, Cut through `nacl-apply`; the evidence table; dwell; the four jumps; caps; the breaker; never-touch; expiry and renewal; the fast path; the alert on every move with its undo; the three undos of section 17; the review queue; observe and enforce; the review; kill switch; report lines | `Ladder=true`; a web ACL on CloudFront or an ALB; an approved risk baseline before `enforce` by score; `FastLane=true` for the fast path; the never-touch addresses. **Each further rung only if its part is there**: an HTTPS listener and an identity provider (3); the enclave and decoy target groups and the acknowledgement (4, 5); the NACL module and a balancer reached directly (7). A rung whose part is missing is skipped |
| **later** | origin selection at CloudFront; per-route step-up rules; a token-keyed rate rule; subjects from the token label for installs that run the managed bot groups | |

**Said plainly: this is a large first release**, against the habit of small ones. It is the owner's choice, and the mitigation is the order inside it: the build can still be made rung by rung behind the offline tests, and `observe` on real traffic comes before any rung acts.

### 12.1 The proofs, in the order to run them

Each line names the items of section 15 it covers. A proof passes when what the operator saw matches the design, or the design was changed to match.

| # | Proof | Section 15 items | If it fails |
|---|---|---|---|
| 1 | **The marker reaches the balancer's listener rules**, for a forward and for an authenticate action | 1 | **stop.** Rungs 3 to 5 need another design |
| 2 | The mark cannot be forged: the guard blocks a client's own header; two marker rules; the Count override still inserts | 3, 4, 5 | the guard or the manual stop is reworked |
| 3 | Challenge, CAPTCHA and the ladder's Block on a fingerprint subject; the JA4 exact match; what the log shows for a solve | 6, 7, 18 | the "solved and went on" gate is reworked |
| 4 | Capacity, and how long WAF takes to apply a rule group write; the 30-second dwell against it | 8, 9, 16 | `LadderCapacity` or the dwell changes |
| 5 | The fast path: the third subscription filter, and its seconds | 17 | the ladder runs at the scorer's pace and says so |
| 6 | Step-up with a real provider: the redirect back, `prompt=login`, expiry halfway, the provider down | 2 | rung 3's install page changes, or rung 3 is held back |
| 7 | Enclave and decoy: the forwards, no healthy target, the access-log field, the describe permissions | 14, 15 | the checks or 7.3's table change |
| 8 | Cut: a network ACL entry from a placement ends an open WebSocket and nothing else; removal restores it | 13, 19 | rung 7 is held back |
| 9 | **The three undos, timed** (section 17): from the command to the visitor's next request reaching the application | 21 | the times in section 17 are corrected before release |
| 10 | Only for those install shapes: CloudFront in front (B and C); log redaction of the inserted header | 10, 11, 12 | that shape is not offered |
| 11 | The breaker's measures over a quiet week in `observe`, on the real install | 20 | **not a gate for the release; a gate for `enforce`** |

**What the operator needs for the test account.**

- **An account that holds nothing else**, with a billing alarm; one Region. No real data, no real users, no link to any other network.
- **A balancer that can do all of it:** an Application Load Balancer with an HTTPS listener (so a certificate for a name the operator controls), reached directly, in a VPC of its own with the one network ACL the NACL module is given.
- **Three target groups, each answering with its own name** ("application", "enclave", "decoy"), so that which one answered is plain in the response. The application one must also hold a WebSocket open for proof 8.
- **An identity provider:** a Cognito user pool with one test user and a second factor switched on.
- **A web ACL on the balancer with logging**, and the REFLEX stack with `Ladder`, `FastLane`, `LadderRouting` and the NACL module on, in `enforce`, with a baseline approved for the test.
- **Clients:** a browser, a command-line client with a fingerprint of its own, something that can hold a WebSocket, and a second address to play "another client".
- **A stopwatch and the WAF log**: most proofs are "send this, see which target answered, read the log record".
- **Cost:** balancer hours (about $0.54 a day at list price), the WAF charges of 10.2 pro rata, and three small targets. Delete the stack and the account's resources when done.

REFLEX's rule that it is never run against an account by the build stands: the operator runs these, by hand, and nothing in the repository calls AWS.

### 12.2 Proved offline (the repository's tests make no AWS call)

These are run by the build. They never reach AWS and never will; what AWS itself does is 12.1.

| Test | Holds |
|---|---|
| the rule builder | a wide subject rule is exactly "JA4 exact AND user agent exact AND NOT never-block", a bound one adds the address set; Count, one ladder label; nothing else passes the self-check |
| the group write | rule 1 and rules a to f are carried byte for byte; a write that would alter them is refused |
| never-touch | no subject overlapping the list is written; and the rule holds the exemption |
| rarity and replay | a popular fingerprint, an established client's pair, a pair over the client limit: each refused, with the reason |
| evidence | for every rung: one signal short, no move; two observations in one tactic count once; an unsolved test counts nothing; no strong signal, no decoy and no three-signal block; an established client is asked for one more; the validator recounts and ignores any number handed to it |
| one rung and dwell | from any state and any score, one decision moves at most one installed rung, and not before the dwell; a fixed clock |
| jumps | each of the four named signals jumps the bound subject to `jump_to` and the wide one to rung 1; any other trigger asking for a jump is refused; the list cannot be extended from the policy |
| bound above 2 | a wide subject on rung 3 or higher is refused by the self-check |
| steering | a second address showing the same fingerprint and user agent with no scored behaviour of its own is not on the bound rung; a browser-fingerprint decoy hit places nothing above rung 1 |
| caps | at each cap the function stops and says so; a thousand episodes opening at once place at most the cap; displacement only by a strong signal |
| the breaker | each of its measures trips it; all subjects above rung 1 go to rung 1 in one write; nothing climbs before the trip's recorded expiry; the term doubles; a flood of requests from one placed subject does not trip it |
| hysteresis | a score between hold and entry moves nothing, in both directions |
| expiry | a fixed clock: nothing changes before `expires_at`; at it, renewal only with new observations, else step-down or release; no placement accepts "never" |
| overrule | an overrule takes effect in one write; while its hold lasts, no score, jump, review or breaker moves the entity; a hold upwards without a term is refused; a ledger row marked overruled with no record in the approvals table is ignored (the 0.4.2 test, extended) |
| the ceiling | with `person_above` set, a move above it does nothing without a matching approval record; with `none`, no move writes a proposal |
| the queue | every placement above rung 2, jump and trip appears; an unread item changes nothing at any age |
| IAM, from the template | the ladder role names one rule group and its address sets; no role has a load balancer, identity, CloudFront or secret action; the ladder role cannot write the approvals table or any network ACL |
| observe | no WAF write; one "would have" row per decision |
| kill | the group returns to guard and label rules only, holds included |
| undo one | from each rung: one call puts the subject at rung 0 in one write, with a hold; the record, the ledger event and the outbound event exist; the function does not place it again while the hold lasts; the event lists what the visitor met |
| undo everything | one call empties the group and asks for the ladder's network ACL entries to be removed; it works with the ladder function switched off; the ladder stays in `observe` until a person resumes it |
| lift a hold | one call ends the hold; the entity can be moved again at the next run and not before; lifting a hold that does not exist changes nothing and says so |
| the alert carries its undo | every upward move's event holds the placement id and the exact undo command; with the approval link on, a link that undoes that placement and nothing else |
| the lab | the existing loopback stand-in for WAF learns Challenge (202 until a token), CAPTCHA, the label and the ladder's Block; the harmless actors (browser, monitor, crawler, backup job, command-line client) are never placed, **and the test states which of them a wrong rung 1 would refuse**; a scripted attacker that takes a hint path is blocked in one step |
| cut | no rung-7 row for a proxy or shared address, for an entity of several addresses, or before the "still sending" count; never more than 4 |
| routing | the template's listener rules, read as text: conditions, action order, cookie name, priorities; the routing check against a fake describe answer for each failure in 7.3; a rung whose check is red takes no placement |

### 12.3 Out, explicitly

Session revocation at the identity provider by REFLEX. Network Firewall as a rung. Any placement the function cannot expire. Any jump on a score. A wide fingerprint subject above rung 2. Any release before the proofs of 12.1. A placement that cannot be undone in one step. Building, supplying or naming a decoy. Anything on API Gateway, AppSync or App Runner beyond address subjects at rung 1. Subjects keyed on a cookie. A model anywhere in the decision. Per-visitor notices on a decoy. IPv6 for `addr` subjects in the first release (fingerprint subjects do not care which protocol carried them).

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

### Logs (read 2026-12-13)

| Fact | Page | Address |
|---|---|---|
| "Subscription filters per log group": 5 in each supported Region, not adjustable | CloudWatch Logs quotas | `AmazonCloudWatch/latest/logs/cloudwatch_limits_cwl.html` |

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

**The revision of 2026-12-13 rests on no AWS fact the first draft did not already use, except one**: the number of subscription filters a log group may carry (5), which the fast path needs. That every rung may be automatic is the owner's decision about REFLEX's own rules, not something AWS's documentation speaks to.

Confirmed as the outline had it: WAF can mark with an inserted header; a listener rule can route on a header to an authenticate action or another target group; a network ACL change breaks established connections and a security group change does not.

---

## 15. To prove in a test account

By the operator, in an account that holds nothing else. None of these is settled by a page read here. **They are the gate for the first release** (the owner, 2026-12-13: "We can wait for diversion proof"); section 12.1 gives the order to run them in and what the test account needs. The first, the marker reaching the listener rules, comes first because rungs 3 to 5 do not exist without it.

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
16. Every time in the example history: from the behaviour to rung 1 by score (expected 2 to 6 minutes, the risk design's budget for WAF-log signals plus WAF's propagation); from a named signal to Block by the fast path (expected 2 to 15 seconds plus propagation); and whether a 30-second dwell is longer than WAF takes to apply the previous write (item 9), since a dwell shorter than propagation would be a dwell on a rung not yet in force.
17. The fast path: a third subscription filter on the fast lane's log group matching the ladder's labels; that a record's `challengeResponse` or `captchaResponse` arrives in it soon enough to count as "solved".
18. The ladder's Block: a label-matched Block in the ladder group refuses the request when the group sits where the install page puts it, and the existing circuit breaker's metric can count it.
19. Rung 7: a network ACL entry made from a placement row ends an open WebSocket from that address and nothing else; removal at expiry restores it.
20. The breaker's measures on real traffic in `observe`: how often each would have tripped in a quiet week. The defaults are guesses until then.
21. The three undos of section 17, timed from the command to the visitor's next request reaching the application: undo one from each rung; undo everything; lift a hold. And for Cut: how long after the entry is removed the address can connect again.

---

## 16. Questions only the owner can answer

**Answered 2026-12-13, first:** "I feel like reflex needs another rung up before it requires human ... I think it should go all the way to top." Every rung is automatic; no ceiling by default; anyone may overrule to any rung.

**Answered 2026-12-13, second:** "I think it needs to be fully automatic and easily reversible by humans. We can wait for diversion proof." This settles two questions that were open here and they are removed from the list:

- **Cut with no person? Yes.** Rung 7 is automatic like the rest, with its safeguards (section 2, point 3; 3.3). It also adds a requirement, section 17.
- **First release up to Block now, or wait for the proof? Wait.** One first release with every rung, after the proofs (section 12).

Recommendations of the first draft that nothing has changed are kept as decided unless the owner says otherwise: enclave below decoy; session revocation as a prepared command only; no Network Firewall rung; the template creates the listener rules; the read-only routing check; origin selection and token-label subjects later; the note to AWS Support in the deploy guide.

What remains. All of it shapes the first release, since there is now one.

| # | Question | Recommendation |
|---|---|---|
| 1 | The evidence asked per rung (5.2): two signals for the puzzle and step-up, three for the enclave, three with one strong for decoy and Block (or four across three tactics). Too strict, too loose? | **Start there, in `observe` on real traffic for a week**, and move the numbers from what would have happened. They are settings |
| 2 | A jump goes to Block by default. Should it go to the decoy where one is installed, so that a scripted attacker (who never passes rung 1) can be studied? | **Block by default; `jump_to: 5` as the installer's choice** where a decoy is installed. A decoy by jump is the most automatic deception on the ladder |
| 3 | The breaker drops everything to rung 1 and re-arms by itself after its recorded term (30 minutes, doubling). Should a second trip instead stay down until a person re-arms? | **Re-arm by itself.** Staying down would make a person the bottleneck again, and an attacker could arrange it. Every trip is a High alert and a person may hold it |
| 4 | May a fingerprint combination be challenged and puzzled automatically with no address (the wide subject), given that a challenge refuses a non-browser client? | **Yes, to rung 2 only, with the 4.2 tests.** Without it a client that hops address starts from nothing each time |
| 5 | Bound above rung 2: an attacker who changes address falls back to the puzzle until the scorer has behaviour from the new address. Accept that, to stop the ladder being turned on a victim who shares a fingerprint? | **Yes.** It is the main defence against steering now that no person checks |
| 6 | Should an established client ever be blocked or diverted automatically? | **Yes, on one more signal and a strong one** (5.2). A taken-over partner machine is a real case; the never-touch list is for those who must never be touched |
| 7 | The terms: 60 minutes for rungs 1, 2 and 7; 4 hours for 3 to 5; 24 hours for Block; "never" refused on the ladder. | **Yes.** Nobody chose these placements, so each should end by itself; renewal needs new evidence |
| 8 | A hold by overrule: may a hold downwards be "until I lift it"? | **Yes downwards, never upwards.** A person who says "leave this one alone" should not have to say it again; the alert suggests the never-touch list instead |
| 9 | A third rule group of 150 WCU, leaving 150 of 1500 for the installer's own rules; and with bound subjects the 16 places are rules, not entities. | **Yes**, created only with `Ladder=true`; say the squeeze plainly at install. Revisit when AWS's 2,500 included arrives |
| 10 | Should Challenge cover every request from a subject, or page loads only as AWS advises? | **Every request.** Page-loads-only lets a script through by asking for JSON. The price is a broken open page until reload |
| 11 | The fast path needs the fast lane installed. Should `Ladder=true` require `FastLane=true`? | **No, but say what is lost**: without it only the scorer's pace, minutes. The owner's reason for this revision is speed, so the install page should recommend both |
| 12 | The acknowledgement before rungs 4 and 5 (`ladder.diversion_acknowledged`), now that nobody looks before a visitor is diverted? | **Yes, and worded for that**: the installer confirms, once, that fixed rules may divert a visitor with no person involved |
| 13 | Undo from the alert: a link that undoes one placement in one click needs the optional approval link, which is an inbound door. Without it the alert carries the command as text. Is the command enough by default? | **Yes by default; the link where the installer already has the approval link on.** Do not open a door only for this |
| 14 | After "undo everything", the ladder stays in `observe` until a person resumes it. Or should it resume by itself after a recorded term, like the breaker? | **Stay in `observe`.** A person who pulled everything back meant it; the breaker is the automatic one |

---

## 17. Undo: easily reversible by people

**The owner's requirement, 2026-12-13: "fully automatic and easily reversible by humans."** The ladder acts with no person; so a person must be able to take any of it back in one step, from wherever they already are, without knowing how the ladder works. This section is that requirement. It adds no new power: each undo is the overrule of 5.5 or the kill switch of 7.4, given a short name and put where the person is.

### 17.1 The three undos

| Undo | One step, from each place a person already is | What it does | In effect after | What is recorded |
|---|---|---|---|---|
| **One placement** | **The alert**: every upward move's event carries the placement id and the exact command; with the approval link on, also a link that undoes that placement and nothing else. **The command line**: `reflex ladder undo <placement>`. **The console**: the approve function, called with the placement id (the existing mode A) | the entity goes to rung 0 in one WAF write, both its rules removed, and is held there (24 hours unless the person says otherwise, or "until I lift it") | the call (seconds) plus WAF's time to apply a rule group write: expected under a minute, **to prove** (section 15, items 9 and 21). For rung 7 also the removal of the network ACL entry by `nacl-apply`, expected at once (**to prove**) | a record in the approvals table (who, when, from which rung, the reason if given, the hold's expiry); a ledger event on the placement; an outbound event, so the undo is as visible as the placement was |
| **Everything** | **The alert**: every High event carries this command too. **The command line**: `reflex ladder undo --all`. **The console**: the existing kill action | the ladder group is written back to its template rules (every subject at rung 0, holds cleared), the ladder's network ACL entries are removed, and `ladder.mode` goes to `observe`: decisions are still recorded as "would have", nothing is placed until a person resumes | the same single WAF write; the NACL removals beside it | who and when; the group's hash before and after and the snapshot; one High outbound event; the list of placements that were live |
| **Lift a hold** | **The alert** that announced the overrule carries it. **The command line**: `reflex ladder lift <placement>`. **The console**: the approve function | ends a person's hold now instead of at its recorded time. Nothing is written to WAF: the entity is simply an ordinary visitor again, and is placed again only if the evidence asks | at once for the record; the function sees it on its next run, within a minute | the record is closed in the approvals table with who and when; a ledger event; an outbound event |

Rules that hold for all three:

- **One person, one step, no second approval.** Undoing is always toward less restriction, so it never needs the wide-action rule.
- **Undo everything does not depend on the ladder function.** It is the kill function, which is separate. If the ladder function is down, undoing one placement is not available and the alert says "use undo --all". With no product at all, the manual stop of 7.3 stands: remove the ladder group's reference from the web ACL.
- **An undo is itself reversible.** It is an overrule; lifting its hold, or an overrule back up through the approve function, takes it back. `reflex ladder resume` puts the mode back after undo --all.
- **The function cannot undo an undo.** While the hold lasts no score, jump or breaker moves the entity (5.5).
- **Undoing teaches.** The pair is treated as an established client for 30 days, the alert suggests the never-touch list, and two undos in an hour trip the breaker (5.4).

### 17.2 What cannot be taken back, and how that is shown

Undo stops what happens next. It does not change what already happened.

| Already happened | Why it cannot be undone | How it is shown |
|---|---|---|
| **He saw the decoy**, and whatever he typed there was received by it | the responses were sent; the decoy's own logs are the installer's | the undo's event and the queue entry say **"met the decoy: N requests, first at, last at"**, counted from the WAF log's labels, so the installer can decide what he is told and what is deleted |
| **Requests were refused** (202, 405, 403) and whatever they would have done did not happen | WAF does not replay a request | the same event: refused N, by rung. A page left open stays broken until reloaded |
| **He was made to sign in again**, and the provider recorded it | the sign-in happened at the provider | "step-up: from, to". The extra session cookie simply stops being asked for |
| **A connection was cut** | removing the network ACL entry lets him connect again; it does not restore the connection | "cut: from, to", and that others behind the address were cut too |
| **Requests in the gap** between the command and WAF applying it | propagation | the event gives both times: asked, and write done |
| **CAPTCHA attempts were charged** | AWS's charge | in the weekly report's cost line |
| **A person waited** while nobody had yet read the alert | the ladder does not wait for people, in either direction | the queue shows how long each placement stood before a person looked |

### 17.3 How it is proved

Offline, by the build (12.2: "undo one", "undo everything", "lift a hold", "the alert carries its undo"). In the test account, by the operator, with a stopwatch (12.1, proof 9; section 15, item 21): from each rung, undo, and time until the visitor's next request reaches the application; undo everything with twelve subjects placed; lift a hold and see the next placement happen. **The times in 17.1 are expectations until then.**
