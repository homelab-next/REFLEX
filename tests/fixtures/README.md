# Sample inputs

Everything here is invented. Accounts are AWS's documentation account `111122223333`; addresses are from the reserved example ranges `203.0.113.0/24`, `198.51.100.0/24` and `192.0.2.0/24`, plus `10.0.0.0/8` for machines inside the test VPC. `make_fixtures.py` regenerates the `waf_*` and `flow_*` files deterministically; `guardduty_finding.json` and `examples/` are written by hand.

| File | What it is |
|---|---|
| `waf_normal.jsonl` (+ `.gz`) | 60 ordinary requests from six clients |
| `waf_empty.jsonl` | an empty window |
| `waf_hostile.jsonl` | injection-looking text in the path, query, user agent, junk lines, invalid addresses, huge values |
| `waf_decoy_probe.jsonl` | a decoy hit, a scanner (40 distinct paths) and a loud address (400 requests) among normal traffic |
| `waf_rotating.jsonl` | one TLS fingerprint across 12 addresses and 12 user agents, same path order, mutated paths. An older, evenly timed sample: "rotating actor" fires, "path mutation" does not (a word-list rhythm) |
| `waf_automated_attacker.jsonl`, `waf_attacker_norotation.jsonl` | step 10: one fingerprint on 12 addresses and 12 user agents, the same path order, mutated paths, jittered gaps, and one decoy touch; and the same traffic from one address and one user agent |
| `waf_history.jsonl` | four earlier days of the same honest clients, for "established client" scoring |
| `waf_after_shadow.jsonl` | traffic half an hour later, for the shadow score |
| `flow_*.log` | VPC Flow Logs in the custom format, header line first |
| `sensors/` | step 18: invented Suricata `eve.json` and Zeek `conn` (tab-separated and JSON), `dns`, `http`, `ssl`, `notice` logs, plus a hostile `eve-hostile.json`; `make_sensor_fixtures.py` regenerates them. Field names are from memory of the Suricata and Zeek documentation (**check**) |
| `access/` | step 20: an invented ALB access log (a feedback prober, a word-list scanner, an address failing logins, ten stuffing addresses, honest browsing), a CloudFront standard log and a hostile file of each; `make_access_fixtures.py` regenerates them. ALB field order and the CloudFront `#Fields:` names are from memory of the AWS documentation (**check**) |
| `guardduty_finding.json`, `guardduty_inbound.json`, `guardduty_unusual_port.json` | EventBridge-delivered GuardDuty findings, written by hand: outbound SSH brute force from the test instance, an INBOUND SSH brute force from `203.0.113.50`, and an unusual-port finding (`Behavior:EC2/NetworkPortUnusual`) for the same instance. Read by step 15 |

## Field names I could not verify

These were written from memory of AWS's documentation, with no access to AWS or its documentation from the build. Treat each as **check** against a real delivery before trusting it.

- **WAF logs:** the top-level names `ja3Fingerprint` and `ja4Fingerprint` (and whether they appear at all on a given front: ALB, CloudFront, API Gateway); the exact shape of `nonTerminatingMatchingRules` entries (`ruleId`, `action`); `terminatingRuleMatchDetails`; `responseCodeSent`; that `timestamp` is an integer in milliseconds; that S3 delivery is gzip-compressed JSON lines under `AWSLogs/<account>/WAFLogs/<region>/<web ACL>/...`.
- **VPC Flow Logs:** the names `flow-direction`, `tcp-flags`, `instance-id`, `pkt-srcaddr`, `pkt-dstaddr` in the custom format; that the S3 file begins with a header line of field names; the path `AWSLogs/<account>/vpcflowlogs/<region>/...`; and above all **whether TCP flags can mark the side that opened a connection**. Flags are the OR of every packet in the aggregation interval, so an opener's record and a server's reply can both show SYN and ACK. Since v0.1.1 a lone SYN (no ACK) is the only record taken as an opener from any source port; a SYN-and-ACK record counts only from an ephemeral source port (32768 or more) to a non-ephemeral destination, and never from a port the machine was seen accepting connections on in the same window. Still **check**: what real flow logs show for the opener's own record.
- **GuardDuty:** the finding type names `UnauthorizedAccess:EC2/SSHBruteForce` and `Behavior:EC2/NetworkPortUnusual`, the layout of `service.action.networkConnectionAction`, that `connectionDirection` is `INBOUND` when the remote side attacks the machine, and that `resource.instanceDetails.instanceId` names the machine.
- **OCSF:** class numbers 2004 and 3004, category numbers, activity numbers and the pinned version `1.3.0`.
