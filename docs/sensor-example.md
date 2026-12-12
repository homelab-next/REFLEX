# Example: a Traffic Mirroring session and a sensor (documentation only)

REFLEX does not create, run or manage a sensor. This page describes one way a customer can build one, so that REFLEX can read its logs (design section 2, option ii). There is no template resource for any of it: the sensor is yours, its patching and sizing are yours, and if it fails nothing in the traffic path changes (it only receives a copy).

All ids, names and addresses below are invented (`111122223333` and the `203.0.113.0/24` and `198.51.100.0/24` ranges are reserved for examples). Everything costs money while it runs, so run it for a few hours first and delete it (design section 12).

## What you build

```
 machine to watch (ENI eni-0aaa1111bbbb2222c)
        |  a full copy of its packets (VXLAN, UDP 4789)
        v
 mirror session --> mirror target: the sensor's network interface
                                          |
                      EC2 sensor (a Nitro-based instance in the same VPC) running Suricata and/or Zeek
                                          |  logs written to disk, shipped by any log shipper
                                          v
                      s3://aws-waf-logs-example-fw-111122223333/sensors/...      (the REFLEX log bucket)
```

## 1. The sensor

- A Nitro-based EC2 instance (most current instance types; **check** the list) in a subnet that the mirrored machines can reach. Give the sensor interface a security group that allows UDP 4789 from the mirrored interface and nothing else inbound.
- Install Suricata and/or Zeek from their own packages, and their rules and scripts from their own sources. REFLEX does not ship or update either.
- Suricata: in `suricata.yaml` switch on the `eve-log` output to a file such as `/var/log/suricata/eve.json`, with the types `alert`, `flow`, `dns`, `http` and `tls`.
- Zeek: write JSON logs (`@load policy/tuning/json-logs` or set `LogAscii::use_json = T`); the default tab-separated logs are also read. REFLEX reads `conn`, `dns`, `http`, `ssl` and `notice`.
- Zeek's `ssl.log` carries `ja3` and `ja4` fields only when the matching Zeek packages are loaded; they are optional.

## 2. The mirror session

```
SENSOR_ENI=eni-0ddd3333eeee4444f
WATCHED_ENI=eni-0aaa1111bbbb2222c

aws ec2 create-traffic-mirror-target --network-interface-id $SENSOR_ENI --description "reflex sensor"
aws ec2 create-traffic-mirror-filter --description "all traffic"
# the two filter rules (accept all ingress, accept all egress) are created with create-traffic-mirror-filter-rule
aws ec2 create-traffic-mirror-session --network-interface-id $WATCHED_ENI \
  --traffic-mirror-target-id tmt-0123456789abcdef0 --traffic-mirror-filter-id tmf-0123456789abcdef0 --session-number 1
```

The two ids printed by the first two commands go into the third. A mirrored interface must be on a Nitro-based instance; mirrored traffic counts against the source's bandwidth and is dropped first under load (design section 2). About $0.015 an hour per mirrored interface (**check**), plus the sensor.

## 3. Shipping the logs to REFLEX

Any shipper that can write to S3 will do (the AWS CLI on a timer is enough). Write to the **`sensors/`** prefix of REFLEX's log bucket (`aws-waf-logs-example-fw-111122223333` with the default prefix). REFLEX decides what each object is from its **name**:

| Object name (anywhere under `sensors/`) | Read as |
|---|---|
| `eve.json`, `eve.json.gz`, anything starting `eve` and containing `.json` | Suricata eve |
| `conn.log`, `conn.<anything>.log`, `.log.gz` | Zeek conn |
| `dns.*.log`, `http.*.log`, `ssl.*.log`, `notice.*.log` | Zeek dns, http, ssl, notice |
| anything else | skipped |

Upload each file after it is closed (Zeek rotates hourly; Suricata's file is best rotated every few minutes), compressed or not:

```
aws s3 cp /var/log/suricata/eve.json.1 s3://aws-waf-logs-example-fw-111122223333/sensors/suricata/eve.json
```

The shipper's own credential needs `s3:PutObject` on that prefix only; REFLEX never writes there, and the bucket policy of the stack does not grant the shipper anything. Switch the module on in the policy:

```
{"version": 1, "mode": "observe", "sensors": {"enabled": true}}
```

## What REFLEX does with them

- Zeek conn records, and Suricata flow records whose first packet was a SYN, become the same "outbound connection opened from inside" rows that VPC Flow Logs give, so the first-seen detections (SSH first, a new port, a new country, a rare destination) work on them. Zeek names the originator itself and `history` (upper case: the originator's packets) says who sent the SYN, so the opener is known for sure, which flow logs cannot tell. A machine seen by both sources is two different sources to the first-seen table (`sensor-10.0.1.5` and its instance id).
- Suricata alerts and Zeek notices become findings (alert only) for the SIEM and for people. Alerts are never rules and never reach a model.
- DNS names, HTTP hosts and paths, TLS server names and fingerprints are counted into a bounded summary (`summaries/sensor/`).
- Every value is treated as hostile: addresses are parsed, numbers range-checked, text cut and stripped, a line that does not fit is counted and dropped.
- If the sensor stops sending, the 15-minute watchdog says so once a day (design section 10), when the module is on and the prefix has ever held logs.
