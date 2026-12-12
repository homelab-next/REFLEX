# The forwarder: events to a SIEM on a private network

A Lambda function has no fixed address and cannot reach into your office or data-centre network, and REFLEX never opens a door inward to solve that (design section 7). If your SIEM is on a private network, run this small program on any machine inside it. It makes **outbound calls only**: HTTPS to the archive bucket with read-only credentials, then either a local file for a Wazuh agent or syslog with CEF lines over TLS. Nothing listens.

It is one file of standard-library Python, [`src/reflex/forwarder.py`](../src/reflex/forwarder.py), that imports nothing else of REFLEX and no AWS library, so you can copy it to the machine and read all of it before you run it.

## 1. Read-only credentials

The stack creates a managed policy, `example-fw-forwarder-read` (output `ForwarderReadPolicyArn`): `s3:ListBucket` on the archive bucket for the `events/` prefix and `s3:GetObject` on `events/*`, and nothing else. It is attached to nothing. Create an IAM user (or use a role of your own) for the forwarder, attach the policy, and give the program the keys in its environment:

```
export AWS_ACCESS_KEY_ID=...        # the forwarder's own, never an administrator's
export AWS_SECRET_ACCESS_KEY=...
export AWS_SESSION_TOKEN=...        # only if you use temporary credentials
```

## 2. The configuration

`forwarder.json`:

```
{"bucket": "example-fw-archive-111122223333", "region": "us-east-1",
 "state_file": "/var/lib/reflex-forwarder/state.json", "interval_s": 60,
 "output": {"type": "wazuh_file", "path": "/var/log/reflex/events.json"}}
```

or, for syslog with CEF over TLS:

```
 "output": {"type": "syslog", "host": "siem.example.test", "port": 6514, "ca_file": "/etc/ssl/siem-ca.pem"}
```

Run it with `python3 forwarder.py forwarder.json` (a service unit or a container is yours to write). It checks the bucket every `interval_s` seconds (at least 15), hands each new archive object to the output whole and then remembers it in `state_file` (by name, for the last two days of the archive's date folders `events/YYYY/MM/DD/`, not as "the last key in order": a run can write into an earlier day's folder, and a key that sorts last must not hide later events; an object written more than two days late into an old folder is not seen). An object that cannot be read (not gzip, or more than 64 MB when unpacked) is skipped with one error line on stderr and is not retried; a line that is not an event an output can format is skipped and counted. An older `state_file` (with only `last_key`) is honoured: everything up to that key is treated as done. If the output fails, the run stops at that object and the next run starts at it again, so nothing is skipped. A crash can repeat one object: every event has a stable id (`metadata.uid`), which the SIEM can use to drop repeats.

## 3. The Wazuh file

The `wazuh_file` output appends one JSON line per event to the file. Add it to the Wazuh agent's `ossec.conf`:

```
<localfile>
  <log_format>json</log_format>
  <location>/var/log/reflex/events.json</location>
</localfile>
```

and a short rules file on the Wazuh server, for example `/var/ossec/etc/rules/reflex_rules.xml`:

```
<group name="reflex,">
  <rule id="100900" level="3">
    <decoded_as>json</decoded_as>
    <field name="metadata.product.name">^REFLEX$</field>
    <description>REFLEX event</description>
  </rule>
  <rule id="100901" level="10">
    <if_sid>100900</if_sid>
    <field name="severity_id">^4$|^5$|^6$</field>
    <description>REFLEX event, High or above</description>
  </rule>
</group>
```

The ids are in Wazuh's custom range; change them if you already use them. Rotate the file with your usual log rotation (the forwarder opens it for each batch, so rotation by rename is safe).

## 4. Syslog with CEF

The `syslog` output sends each event as an RFC 5424 syslog message whose body is one CEF line, framed as RFC 5425 requires (a byte count, a space, the message), over **TLS only**: the certificate and host name are verified and TLS 1.2 or later is required; there is no plain-text option. `ca_file` is the certificate authority that signed your SIEM's certificate (the system's own list is used if it is left out).

CEF fields: the header is `CEF:0|REFLEX|REFLEX|version|signature|name|severity` (signature is the finding type or the rule state, name the finding's title, severity 0 to 10 mapped from the event's 0 to 6); the extension carries `rt` (the event time in milliseconds), `msg`, `externalId` (the stable id), `cat` (the OCSF class), and labelled custom strings: `ruleKind`, `state`, `ruleText` (the rule as fixed code renders it), `reasonBy`, `account` and `region`. Values are cleaned and escaped as CEF requires (backslash, bar in the header; backslash and equals sign in the extension; no line breaks), so a value cannot end the header early or start another field.

## What it does not do

It does not start a mirror session, a sensor or a SIEM; it does not write anything back to AWS; it does not decrypt, filter or rewrite events beyond the escaping above. It reads the archive, which holds everything REFLEX sent to any connector.
