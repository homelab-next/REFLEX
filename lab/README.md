# The local test lab

Everything here runs on one machine, on loopback, with moto standing in for AWS. **No real AWS is touched** (fake credentials, `AWS_EC2_METADATA_DISABLED=true`, no config files read). It tests REFLEX's own code and its parsers; it cannot test AWS.

```
PYTHONPATH=src python -m lab.runner --out OUTDIR [--end 7200]      # the scenario in observe, then enforce; report.json and report.html
PYTHONPATH=src python -m lab.load --lines 120000 --profile heavy|moderate --report FILE.json
PYTHONPATH=src python -m lab.memory --dir WORKDIR --profile moderate|heavy|flood|fat --report FILE.json   # each real stage alone in a child process: peak memory and CPU
PYTHONPATH=src python -m lab.sensors_real --out DIR --report FILE.json   # real Suricata and Zeek in Docker (needs the images; see the module)
```

The tests (`tests/test_lab*.py`) are small and fast. The runs above are long and are not part of the suite.

## What is in it

- `waf.py`: a stand-in for AWS WAF that evaluates the rule JSON REFLEX writes to (moto) WAF: IP sets, And/Or/Not, byte match, labels, rate-based rules (per address), Count, Block with a custom response.
- `target.py`: a small HTTP server on 127.0.0.1 behind the stand-in. It writes WAF logs and ALB access logs in AWS's format.
- `logs.py`: simulated delivery: WAF and ALB files every 5 minutes, VPC Flow Logs aggregated per minute and published later, under AWS's key layout; all delays are parameters.
- `actors.py`: the scripted attacker (probe, `artex` and `norma/0.4` user agents, decoy, honeytoken, exploit lookalike text, callback to its own listener, fan-out to loopback, transfer of generated zero bytes) and six harmless actors. In local mode it refuses any destination that is not loopback. It sends nothing that works on anything.
- `runner.py`, `report.py`, `expectations.json`: the run, the report, and the expectations as data (below).
- `load.py`: 100,000+ lines with garbage, huge, nested and duplicate lines, plus hostile fast-lane payloads.
- `sensors_real.py`: real Suricata and Zeek over MIT-licensed sample captures, then REFLEX's sensor parser over the real output.

## Expectations are data

`expectations.json` lists, per phase, the detectors expected and the REFLEX version that is meant to have each. A detector newer than the installed version reports **not built yet**, never a pass. When 0.4.0 is installed the same file is read as detected or missed; correct the detector ids to the ones 0.4.0 emits (the report's `detections` list shows every id a run produced).

## What the lab does NOT reproduce, plainly

- **AWS timing.** Every delay (WAF and flow log delivery, CloudWatch Logs and subscription delivery, Lambda cold start, WAF applying an IP set update) is an assumption, set in `Delays` in `logs.py` and written into the report. Real values are the "check" items of `docs/timing.md`.
- **WAF itself.** No managed rule groups, no SQLi/XSS/regex/size/geo statements, no body inspection, no Captcha/Challenge, no JA3/JA4, no IPv6, no WCU limits. A rate rule counts exactly over a sliding window; real WAF counts approximately.
- **Log formats are written from AWS's documentation, by us.** They match the format REFLEX expects because the same person wrote both; only a real sample (`docs/deploy-first-test.md`, section 7c) can show whether AWS writes something else. The VPC flow log shows the load balancer's address as the instance's client, as AWS does, so the instance's flow log never names the real client.
- **The "implant" traffic is the script's own record, not a compromised host.** Callback, fan-out and transfer are real loopback connections made by the script; the flow log lines for them are written from the script's journal.
- **No real attacker, no AI attacker.** The script is fixed. How a model-driven attacker behaves on a real network is not tested.
- **moto is not AWS.** IAM, resource policies, quotas, eventual consistency, throttling and region behaviour are not tested. CloudFormation, the Firehose tap and the subscription filter pattern are not exercised at all.
- **Memory figures** are the whole process's peak (moto holds the objects too): an upper bound for REFLEX, not its own footprint.

## What the real-sensor run found (Suricata 8.0.8, Zeek 9.0.2, 10 MIT-licensed sample captures)

Images, pinned by digest: `jasonish/suricata@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3`, `zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366`. About 5,100 real lines (Suricata 2,385; Zeek conn 924, http 1,790, dns 22, ssl 14). Two parser mismatches, both fixed in `src/reflex/sensor.py` (Suricata's DNS `queries[]` and `request` type; `tls.ja4`). Two gaps that are the sensors' defaults, not bugs: no SNI in Suricata's TLS events here, no JA3 or JA4 in Zeek's default `ssl.log`. Only `behaviors/suricata/behaviors.rules` was loaded (22 alerts); the repository's other rule files and all `.zeek` scripts were not run.

## Memory (`lab.memory`), after the 0.3.1 fixes: peak MB of the real stage alone, at 512 MB

| profile | summarise (all sources) | access | sensor | breaker | score |
|---|---|---|---|---|---|
| moderate (120k lines) | 99 | 45 | 42 | 44 | 156 |
| heavy hostile (120k) | 99 | 45 | 42 | 41 | 61 |
| flood (700k, all distinct) | 138 | 54 | 42 | 55 | 217 |
| padded (120k, fields at their limits) | 138 | 45 | 42 | 49 | 188 |

Before: flood summarise 810, flood breaker 178, padded summarise 233, padded score 410. CPU time at 512 MB is estimated from the child's CPU time scaled by Lambda's share of a vCPU (about 0.29; a **check**): the flood run is the only one near the 120 s timeout, which is why the four summarise sources now share a 100 s time budget.
