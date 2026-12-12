"""The one file that calls AWS. Everything else is plain Python that runs anywhere.
Tests run this file against moto (an in-memory imitation); nothing here is ever run
against a real account by the test suite."""
import gzip
import json
from datetime import datetime, timezone
from decimal import Decimal

import boto3
from boto3.dynamodb.types import TypeDeserializer, TypeSerializer
from botocore.exceptions import ClientError

_SER, _DE = TypeSerializer(), TypeDeserializer()


def _to_ddb(v):
    if isinstance(v, float):
        return Decimal(str(v))
    if isinstance(v, dict):
        return {k: _to_ddb(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_to_ddb(x) for x in v]
    return v


def _from_ddb(v):
    if isinstance(v, Decimal):
        return int(v) if v == v.to_integral_value() else float(v)
    if isinstance(v, dict):
        return {k: _from_ddb(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_from_ddb(x) for x in v]
    return v


def item_to_ddb(item):
    return {k: _SER.serialize(_to_ddb(v)) for k, v in item.items()}


def item_from_ddb(item):
    return {k: _from_ddb(_DE.deserialize(v)) for k, v in item.items()}


def parse_waf_arn(arn):
    """arn:aws:wafv2:<region>:<acct>:<regional|global>/<type>/<name>/<id> -> parts."""
    res = arn.split(":", 5)[5]
    scope, typ, name, _id = res.split("/")
    return {"scope": "CLOUDFRONT" if scope == "global" else "REGIONAL", "type": typ, "name": name, "id": _id}


class LockTokenMismatch(Exception):
    """The resource changed since it was read (someone edited it by hand)."""


class Aws:
    def __init__(self, region=None, session=None):
        self._s = session or boto3.session.Session(region_name=region)
        self._c = {}

    def c(self, name):
        if name not in self._c:
            self._c[name] = self._s.client(name)
        return self._c[name]

    @property
    def region(self):
        return self._s.region_name

    # ---- WAF (read and update only the ARNs the caller names) -------------
    def get_rule_group(self, arn):
        r = self.c("wafv2").get_rule_group(ARN=arn)
        return r["RuleGroup"], r["LockToken"]

    def update_rule_group(self, arn, group, rules, lock_token, bodies=None):
        """`bodies` are the group's custom response bodies; None keeps the ones it has."""
        p = parse_waf_arn(arn)
        bodies = group.get("CustomResponseBodies") if bodies is None else bodies
        extra = {"CustomResponseBodies": bodies} if bodies else {}
        try:
            self.c("wafv2").update_rule_group(
                Name=p["name"], Scope=p["scope"], Id=p["id"], Rules=rules,
                VisibilityConfig=group["VisibilityConfig"], LockToken=lock_token, **extra)
        except ClientError as e:
            if e.response["Error"]["Code"] == "WAFOptimisticLockException":
                raise LockTokenMismatch(arn) from e
            raise

    def get_ip_set(self, arn):
        p = parse_waf_arn(arn)
        r = self.c("wafv2").get_ip_set(Name=p["name"], Scope=p["scope"], Id=p["id"])
        return r["IPSet"], r["LockToken"]

    def update_ip_set(self, arn, addresses, lock_token):
        p = parse_waf_arn(arn)
        try:
            self.c("wafv2").update_ip_set(Name=p["name"], Scope=p["scope"], Id=p["id"],
                                          Addresses=addresses, LockToken=lock_token)
        except ClientError as e:
            if e.response["Error"]["Code"] == "WAFOptimisticLockException":
                raise LockTokenMismatch(arn) from e
            raise

    def list_web_acls(self, scope):
        """Read only: the web ACLs of this scope, so the product can tell whether its groups are connected."""
        out, marker = [], None
        while True:
            r = self.c("wafv2").list_web_acls(Scope=scope, Limit=100, **({"NextMarker": marker} if marker else {}))
            out += r.get("WebACLs", [])
            marker = r.get("NextMarker")
            if not marker or len(out) >= 500:
                return out

    def get_web_acl(self, name, scope, acl_id):
        return self.c("wafv2").get_web_acl(Name=name, Scope=scope, Id=acl_id)["WebACL"]

    def check_capacity(self, scope, rules):
        return self.c("wafv2").check_capacity(Scope=scope, Rules=rules)["Capacity"]

    # ---- EC2: the optional NACL module (read the one ACL; add and remove entries in it) ----------------
    def describe_nacl_entries(self, nacl_id):
        """Every entry of one network ACL, as plain dicts (the implicit last rule, number 32767, included)."""
        r = self.c("ec2").describe_network_acls(NetworkAclIds=[nacl_id])
        return [dict(e) for a in r["NetworkAcls"] for e in a["Entries"]]

    def create_nacl_deny(self, nacl_id, number, egress, cidr, port):
        """One TCP deny entry. Create only: it fails if the number is already taken, so it can never replace a customer's entry."""
        self.c("ec2").create_network_acl_entry(NetworkAclId=nacl_id, RuleNumber=number, Protocol="6", RuleAction="deny",
                                               Egress=bool(egress), CidrBlock=cidr, PortRange={"From": port, "To": port})

    def delete_nacl_entry(self, nacl_id, number, egress):
        self.c("ec2").delete_network_acl_entry(NetworkAclId=nacl_id, RuleNumber=number, Egress=bool(egress))

    # ---- Network Firewall: the product's own two stateful rule groups (optional module) ----------------
    def nfw_get_group(self, name):
        """(rules text, update token, capacity) of one stateful Suricata rule group."""
        r = self.c("network-firewall").describe_rule_group(RuleGroupName=name, Type="STATEFUL")
        rules = r.get("RuleGroup", {}).get("RulesSource", {}).get("RulesString", "")
        return rules, r["UpdateToken"], int(r["RuleGroupResponse"].get("Capacity", 0))

    def nfw_update_group(self, name, rules_text, token):
        try:
            self.c("network-firewall").update_rule_group(RuleGroupName=name, Type="STATEFUL", UpdateToken=token,
                                                         RuleGroup={"RulesSource": {"RulesString": rules_text}})
        except ClientError as e:
            if e.response["Error"]["Code"] == "InvalidTokenException":
                raise LockTokenMismatch(name) from e
            raise

    # ---- S3 ---------------------------------------------------------------
    def put_object(self, bucket, key, body, content_type="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.c("s3").put_object(Bucket=bucket, Key=key, Body=body, ContentType=content_type)

    def get_text(self, bucket, key):
        data = self.c("s3").get_object(Bucket=bucket, Key=key)["Body"].read()
        if data[:2] == b"\x1f\x8b":
            data = gzip.decompress(data)
        return data.decode("utf-8", errors="replace")

    def stream_lines(self, bucket, key, max_line=1_000_000, chunk=65536):
        """The lines of one object (gzip is detected), read in chunks: memory is one chunk plus one line, never the object. A line
        longer than `max_line` bytes is cut there (the rest of it is read and dropped)."""
        body = self.c("s3").get_object(Bucket=bucket, Key=key)["Body"]
        head = body.read(2)

        class _Joined:
            def __init__(self):
                self.pre = head

            def read(self, n=-1):
                if self.pre:
                    out, self.pre = self.pre, b""
                    return out + (body.read(n - len(out)) if n and n > 0 else body.read())
                return body.read(n) if n and n > 0 else body.read()
        f = gzip.GzipFile(fileobj=_Joined(), mode="rb") if head == b"\x1f\x8b" else _Joined()
        buf, over = bytearray(), False
        try:
            while True:
                data = f.read(chunk)
                if not data:
                    break
                start = 0
                while True:
                    i = data.find(b"\n", start)
                    part = data[start:] if i < 0 else data[start:i]
                    if not over:
                        buf += part
                        if len(buf) > max_line:
                            del buf[max_line:]
                            over = True
                    if i < 0:
                        break
                    yield bytes(buf).rstrip(b"\r").decode("utf-8", errors="replace")
                    buf, over, start = bytearray(), False, i + 1
            if buf:
                yield bytes(buf).rstrip(b"\r").decode("utf-8", errors="replace")
        finally:
            body.close()

    def get_json(self, bucket, key):
        return json.loads(self.get_text(bucket, key))

    def list_keys(self, bucket, prefix, since=None, limit=500):
        """Keys under prefix modified at or after `since` (a datetime), oldest first, capped."""
        out = []
        pager = self.c("s3").get_paginator("list_objects_v2")
        for page in pager.paginate(Bucket=bucket, Prefix=prefix):
            for o in page.get("Contents", []):
                if since is None or o["LastModified"] >= since:
                    out.append((o["LastModified"], o["Key"], o["Size"]))
        out.sort()
        return [(k, s) for _, k, s in out[-limit:]]

    def object_time(self, bucket, key):
        """The LastModified of one object as an ISO string (UTC, seconds)."""
        return self.c("s3").head_object(Bucket=bucket, Key=key)["LastModified"].astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def has_key(self, bucket, prefix):
        """Is there any object at all under this prefix? (one cheap call)"""
        return bool(self.c("s3").list_objects_v2(Bucket=bucket, Prefix=prefix, MaxKeys=1).get("KeyCount"))

    def object_exists(self, bucket, key):
        try:
            self.c("s3").head_object(Bucket=bucket, Key=key)
            return True
        except ClientError as e:
            if e.response["Error"]["Code"] in ("404", "NoSuchKey", "NotFound"):
                return False
            raise

    # ---- DynamoDB: the ledger and the first-seen table ----------------------
    def put_item(self, table, item, if_absent=False):
        """Returns True if written, False if the condition failed."""
        kw = {"ConditionExpression": "attribute_not_exists(pk)"} if if_absent else {}
        if item.get("sk") == "STATE" and "state" in item:   # sparse index: only current-state rows
            item = dict(item, gsi_state=item["state"])
        try:
            self.c("dynamodb").put_item(TableName=table, Item=item_to_ddb(item), **kw)
            return True
        except ClientError as e:
            if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
                return False
            raise

    def put_items_locked(self, table, lock, items, extra=()):
        """ONE transaction: the `lock` item (written only if no item with its key exists) and every item of `items`, all or none. `extra` is a list of
        (table, item) pairs for another table (the approval record), in the same transaction. Returns True if
        written, False if the lock was already there (nothing at all was written). Any other failure raises and nothing was written."""
        def put(item, cond=False, tbl=table):
            if item.get("sk") == "STATE" and "state" in item:
                item = dict(item, gsi_state=item["state"])
            p = {"TableName": tbl, "Item": item_to_ddb(item)}
            if cond:
                p["ConditionExpression"] = "attribute_not_exists(pk)"
            return {"Put": p}
        try:
            self.c("dynamodb").transact_write_items(TransactItems=[put(lock, True)] + [put(i) for i in items] + [put(i, tbl=t) for t, i in extra])
            return True
        except ClientError as e:
            if e.response["Error"]["Code"] == "TransactionCanceledException" and \
                    (e.response.get("CancellationReasons") or [{}])[0].get("Code") == "ConditionalCheckFailed":
                return False
            raise

    def get_item(self, table, pk, sk):
        r = self.c("dynamodb").get_item(TableName=table, Key=item_to_ddb({"pk": pk, "sk": sk}))
        return item_from_ddb(r["Item"]) if "Item" in r else None

    def query_pk(self, table, pk):
        r = self.c("dynamodb").query(TableName=table, KeyConditionExpression="pk = :p",
                                     ExpressionAttributeValues=item_to_ddb({":p": pk}))
        return [item_from_ddb(i) for i in r["Items"]]

    def count_pk(self, table, pk, limit=10):
        """How many items share this partition key, counting no more than `limit`."""
        r = self.c("dynamodb").query(TableName=table, KeyConditionExpression="pk = :p", Select="COUNT", Limit=limit,
                                     ExpressionAttributeValues=item_to_ddb({":p": pk}))
        return int(r["Count"])

    def query_state(self, table, state, since=None, limit=100):
        """Up to `limit` current-state rows in this state (oldest `updated` first), following DynamoDB's pages."""
        cond, vals = "gsi_state = :s", {":s": state}
        if since:
            cond, vals[":u"] = "gsi_state = :s AND updated >= :u", since
        out, start = [], None
        while len(out) < limit:
            kw = {"ExclusiveStartKey": start} if start else {}
            r = self.c("dynamodb").query(
                TableName=table, IndexName="state-index", KeyConditionExpression=cond,
                ExpressionAttributeValues=item_to_ddb(vals), Limit=limit - len(out), **kw)
            out += [item_from_ddb(i) for i in r["Items"]]
            start = r.get("LastEvaluatedKey")
            if not start:
                break
        return out

    def update_item(self, table, pk, sk, update, names=None, values=None, condition=None):
        """One UpdateItem. Returns True if applied, False if the condition failed (the risk store's conditional writes). Values may be
        Python sets (string sets) and None; numbers go through Decimal."""
        kw = {}
        if names:
            kw["ExpressionAttributeNames"] = names
        if values:
            kw["ExpressionAttributeValues"] = item_to_ddb(values)
        if condition:
            kw["ConditionExpression"] = condition
        try:
            self.c("dynamodb").update_item(TableName=table, Key=item_to_ddb({"pk": pk, "sk": sk}), UpdateExpression=update, **kw)
            return True
        except ClientError as e:
            if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
                return False
            raise

    def query_sk_prefix(self, table, pk, sk_prefix, limit=2000):
        """Items of one partition whose sort key starts with `sk_prefix`, following DynamoDB's pages, at most `limit`."""
        out, start = [], None
        while len(out) < limit:
            kw = {"ExclusiveStartKey": start} if start else {}
            r = self.c("dynamodb").query(TableName=table, KeyConditionExpression="pk = :p AND begins_with(sk, :s)",
                                         ExpressionAttributeValues=item_to_ddb({":p": pk, ":s": sk_prefix}), **kw)
            out += [item_from_ddb(i) for i in r["Items"]]
            start = r.get("LastEvaluatedKey")
            if not start:
                break
        return out[:limit]

    def query_index(self, table, index, hash_attr, hash_value, limit=500):
        """Up to `limit` items of a sparse index with this hash value (the open episodes), following pages."""
        out, start = [], None
        while len(out) < limit:
            kw = {"ExclusiveStartKey": start} if start else {}
            r = self.c("dynamodb").query(TableName=table, IndexName=index, KeyConditionExpression="#h = :v",
                                         ExpressionAttributeNames={"#h": hash_attr}, ExpressionAttributeValues=item_to_ddb({":v": hash_value}), **kw)
            out += [item_from_ddb(i) for i in r["Items"]]
            start = r.get("LastEvaluatedKey")
            if not start:
                break
        return out[:limit]

    def scan_table(self, table, limit=100000):
        """Every item of a table (the baseline function and the tests only; the risk function's role cannot scan)."""
        out, start = [], None
        while len(out) < limit:
            kw = {"ExclusiveStartKey": start} if start else {}
            r = self.c("dynamodb").scan(TableName=table, **kw)
            out += [item_from_ddb(i) for i in r["Items"]]
            start = r.get("LastEvaluatedKey")
            if not start:
                break
        return out

    def touch_first_seen(self, table, pk, sk, now_iso, ttl):
        self.c("dynamodb").update_item(
            TableName=table, Key=item_to_ddb({"pk": pk, "sk": sk}),
            UpdateExpression="SET last_seen = :n, #c = #c + :one, #t = :t",
            ExpressionAttributeNames={"#c": "count", "#t": "ttl"},
            ExpressionAttributeValues=item_to_ddb({":n": now_iso, ":one": 1, ":t": ttl}))

    # ---- Parameter Store, Secrets Manager, SNS -------------------------------
    def get_parameter(self, name):
        return self.c("ssm").get_parameter(Name=name)["Parameter"]["Value"]

    def get_parameter_or_none(self, name):
        try:
            return self.get_parameter(name)
        except ClientError as e:
            if e.response["Error"]["Code"] == "ParameterNotFound":
                return None
            raise

    def put_parameter(self, name, value):
        self.c("ssm").put_parameter(Name=name, Value=value, Type="String", Overwrite=True)

    def invoke_event(self, name, payload):
        """Asynchronous call of one function by name or ARN: returns at once, the caller never waits for the answer (the risk function wakes normalise)."""
        self.c("lambda").invoke(FunctionName=name, InvocationType="Event", Payload=json.dumps(payload).encode())

    def invoke_function(self, name, payload):
        """Synchronous call of one function by name or ARN (the circuit breaker pulls the kill switch)."""
        r = self.c("lambda").invoke(FunctionName=name, InvocationType="RequestResponse", Payload=json.dumps(payload).encode())
        return json.loads(r["Payload"].read() or b"null")

    def get_secret(self, arn):
        return self.c("secretsmanager").get_secret_value(SecretId=arn)["SecretString"]

    def publish(self, topic_arn, message, attributes=None, subject=None):
        extra = {"Subject": subject} if subject else {}
        self.c("sns").publish(TopicArn=topic_arn, Message=message, MessageAttributes=attributes or {}, **extra)


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
