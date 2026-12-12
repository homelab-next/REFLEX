# The local test lab

Everything here runs on one machine, on loopback, with moto standing in for AWS. **No real AWS is touched** (fake credentials, `AWS_EC2_METADATA_DISABLED=true`, no config files read). It tests REFLEX's own code and its parsers; it cannot test AWS.

```
PYTHONPATH=src python -m lab.runner --out OUTDIR [--end 7200]      # the scenario in observe, then enforce; report.json and report.html
PYTHONPATH=src python -m lab.load --lines 120000 --profile heavy|moderate --report FILE.json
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
