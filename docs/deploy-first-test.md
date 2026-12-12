# Deploying REFLEX for a first test, in observe mode, into an account that already runs other things

This is the guide for version 0.4.2, checked name by name against `template.yaml` of that release (parameters, outputs, policy keys). It described 0.3.1 before. It is written for someone who does not know AWS well. **The commands are written for bash** (if your shell is zsh, type `bash` first; the prompts use `printf` and `read -r`, which work in both, but the rest was only written with bash in mind). It tells you what to type, what each step does and how to undo it. **REFLEX has never run in a real account.** That is the reason for this test, and the reason the test is built so that it cannot block anything and touches nothing it did not create, with one exception that is named in section 5 and undone in section 9.

How long it takes: about an hour to set up, then 7 days of watching (a few minutes a day), then half an hour to remove everything. About what it costs: REFLEX itself is about $20 to $30 a month (the risk scorer and the fast lane add a little, see section 3.2), so about $5 to $8 for a week; the load balancer in section 5 is about $0.55 to $0.75 a day; WAF's own charges are a few dollars. Call it **$10 to $20 for the week** (a little more with the fast lane of section 7b), on top of what your instance already costs. These are list prices as I know them and they differ by region. Read every figure as "about".

## 1. Before you deploy anything

**1.1 A billing alarm, first.** If something is left running by mistake, this is what tells you. AWS only keeps the bill estimate in `us-east-1`. In the console: Billing and Cost Management, Billing preferences, tick "Receive CloudWatch billing alerts". Then, in a terminal:

```
printf 'Your email address: '; read -r ME
TOPIC=$(aws sns create-topic --region us-east-1 --name billing-alarm --query TopicArn --output text)
aws sns subscribe --region us-east-1 --topic-arn "$TOPIC" --protocol email --notification-endpoint "$ME"
aws cloudwatch put-metric-alarm --region us-east-1 --alarm-name bill-over-50-usd \
  --namespace AWS/Billing --metric-name EstimatedCharges --dimensions Name=Currency,Value=USD \
  --statistic Maximum --period 21600 --evaluation-periods 1 --threshold 50 \
  --comparison-operator GreaterThanThreshold --alarm-actions "$TOPIC"
```

Click the confirmation link AWS emails you. Pick a threshold that is a bit above what the account costs now (50 dollars here is only an example). The alarm counts the whole account.

**1.2 Credentials: use the strong ones once.** Deploying creates IAM roles, so it needs administrator-level rights. Use them only for the deploy (section 3) and the clean-up (section 9). Everything in between, including approving a proposal, uses the narrow role REFLEX creates, `$PREFIX-approver`. Do not leave the strong keys in your shell afterwards: close the terminal, or run `unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN`.

To act as the approver (not needed in observe mode, where nothing waits for a person), assume the role from your ordinary identity. **Its trust names the account root, which means any identity in this account that has been allowed `sts:AssumeRole` on it** (an administrator can, and so can anyone you give that permission): the trust does not name you, and it is the permission you hold that decides. Give the session a name that says who you are, because CloudTrail records it:

```
CREDS=$(aws sts assume-role --role-arn "arn:aws:iam::$ACCOUNT:role/$PREFIX-approver" --role-session-name "approver-$(whoami)" \
  --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)
export AWS_ACCESS_KEY_ID=$(echo "$CREDS" | cut -f1) AWS_SECRET_ACCESS_KEY=$(echo "$CREDS" | cut -f2) AWS_SESSION_TOKEN=$(echo "$CREDS" | cut -f3)
aws sts get-caller-identity --query Arn --output text
```

The last line must name `assumed-role/$PREFIX-approver`. The session lasts an hour by default; `unset` the three variables when you are done. With it, `aws lambda invoke --function-name $PREFIX-approve ...` (the command in each approval alert) works, and the role can read the ledger and the approval records and do nothing else. Only the approve function (and the signed link, if you turned it on) can write an approval record; no other REFLEX role can.

**1.3 Tools.** The AWS CLI v2, the AWS SAM CLI, and either Python 3.13 or Docker. Check:

```
aws --version
sam --version
python3 --version
aws sts get-caller-identity
```

The last line must print the account you mean to use. If it is the wrong account, stop.

**1.4 Pick the region and a name prefix.** WAF in front of an ALB lives in the ALB's region, so use the region your instance is in. The prefix puts a recognisable name on everything REFLEX makes; `rfx-test` is used below (the README uses `example-fw`).

```
export AWS_REGION=us-east-1
export PREFIX=rfx-test
export STACK=reflex-test
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
echo "$ACCOUNT"
```

**1.5 Check the account has room for REFLEX's functions.** REFLEX reserves one concurrent execution for each of its functions (about 15) so that none can run away. **That comes out of the account's shared pool, which your other functions also use.** AWS insists that at least 10 stay unreserved.

```
aws lambda get-account-settings --query AccountLimit.[ConcurrentExecutions,UnreservedConcurrentExecutions]
```

The second number must be at least 30. If it is not, ask for an increase (Service Quotas, Lambda, "Concurrent executions") before you go on.

**1.6 Take a "before" picture**, so that at the end you can prove nothing else changed:

```
mkdir -p ~/reflex-test && cd ~/reflex-test
snap() {
  {
    aws wafv2 list-web-acls --scope REGIONAL --query 'WebACLs[].Name' --output text
    aws wafv2 list-rule-groups --scope REGIONAL --query 'RuleGroups[].Name' --output text
    aws wafv2 list-ip-sets --scope REGIONAL --query 'IPSets[].Name' --output text
    aws s3api list-buckets --query 'Buckets[].Name' --output text
    aws lambda list-functions --query 'Functions[].FunctionName' --output text
    aws iam list-roles --query 'Roles[].RoleName' --output text
    aws ec2 describe-security-groups --query 'SecurityGroups[].[GroupId,GroupName]' --output text
    aws elbv2 describe-load-balancers --query 'LoadBalancers[].LoadBalancerName' --output text
    aws sns list-topics --query 'Topics[].TopicArn' --output text
    aws sqs list-queues --output text
  } | tr '\t' '\n' | sort
}
snap > before.txt
wc -l before.txt
```

## 2. Get REFLEX and check it

Put the four release files (`reflex-0.4.2-source.tar.gz`, `reflex-0.4.2-lambda.zip`, `reflex-0.4.2-template.yaml` and `SHA256SUMS`) in one folder and run `sha256sum -c SHA256SUMS`. Every line must say `OK`. **What each file is for:** the source archive is the only one you deploy from (`sam build` and `sam deploy` below read the unpacked source folder, not the other two); `reflex-0.4.2-template.yaml` is the same `template.yaml`, there so you can read it before you unpack anything (and `diff` it with the one in the source folder); `reflex-0.4.2-lambda.zip` is the function code alone, for anyone who wants to read or hash it. `sam build` makes its own package, so its bytes will not equal that zip. Then unpack the source and read `template.yaml` (it is the only thing that creates anything; the roles section says what each function may do):

```
tar xzf reflex-0.4.2-source.tar.gz
cd reflex-0.4.2
export SRC_DIR="$PWD"        # later sections come back here (section 7c, and `sam deploy` always runs here)
```

## 3. Deploy

**3.1 Set the rule group capacity now: it cannot be changed later.** AWS WAF fixes a rule group's capacity (WCU) when the group is created. To change it you must make the stack again, and the groups lose their rules. REFLEX has two groups, and both count against the web ACL's capacity (1500 WCU included) **even while empty**:

| parameter | default | holds (an estimate, **check** against WAF's own CheckCapacity) |
|---|---|---|
| `ShadowCapacity` | 650 | the watch rule, 20 decoys, 20 honeytokens, the site-wide rate rule, 5 rate proposals, and up to 10 of your attack-tool tokens (about 400 without tokens) |
| `EnforceCapacity` | 550 | the block rule, an answering rule for each of 20 decoys, the site-wide rate rule, 5 promoted rate rules and 10 tokens as blocks (about 300 without tokens) |

The two defaults reserve **1200 of the web ACL's 1500 WCU, leaving 300** for your own rules and AWS managed rule groups (the AWS core rule set alone is 700). Past 1500, a web ACL is charged $0.20 per million requests for each further 500 WCU, up to 5000 (**check** the current price). For this test the test web ACL holds only REFLEX's groups, so the defaults fit. If you will attach REFLEX's groups to an ACL that already holds managed rule groups, work out the room first, and if you use no tokens and few decoys, set the two lower (400 and 300). If a group is too small, REFLEX writes decoys and honeytokens first, then the rest as they fit, and sends an alert (`standing_capacity`, or `enforce_capacity` for a promotion) naming what did not fit; nothing is lost silently.

**3.2 Turn on the risk scorer and the fast lane now, in observe.** Both are off by default and cost a little (the risk scorer: a function, a table and a queue, a few dollars a month at test volumes; the fast lane: CloudWatch Logs and Firehose per gigabyte, **check**). Neither can block anything in the policy below. Turning them on in the first deploy means the core signals run from the first request.

```
printf 'Email for alerts (or press Enter for none): '; read -r ALERT_EMAIL
sam build
sam deploy --stack-name "$STACK" --resolve-s3 --capabilities CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND \
  --parameter-overrides Prefix="$PREFIX" Scope=REGIONAL CreateTestWebAcl=true UseGuardDuty=false AlertEmail="$ALERT_EMAIL" \
  ShadowCapacity=650 EnforceCapacity=550 Risk=true FastLane=true
```

What the parameters mean here:

- `CreateTestWebAcl=true` makes a **new** web ACL named `$PREFIX-test` that already contains REFLEX's two rule groups, with both forced to Count, and with its logs going to REFLEX's own bucket (to the fast lane's log group once `FastLane=true`). It is attached to nothing yet. This is why you do not need to edit any of your existing web ACLs.
- **What the logs keep.** WAF logs every request header, names and values, unless told to redact them (it does not skip Cookie or Authorization on its own). The test web ACL's logging therefore redacts the `cookie` header and, with the default `RedactAuthorizationHeader=true`, the `authorization` header: the header's name is still logged, its value becomes `REDACTED` (**check** on a real log line, section 7c). REFLEX reads header names, user agents, paths and the query's parameter names; it never reads a cookie's value. The one thing it reads from an Authorization value is four weak markers for an unsigned `alg:none` token; with the redaction on they match only in the URL. Pass `RedactAuthorizationHeader=false` to keep them (the log bucket then holds the credentials your clients send). If you log a web ACL of your own, add the same redaction there by hand.
- `UseGuardDuty=false` for the first test. If GuardDuty is already switched on in the account, `true` is harmless (REFLEX adds a rule that copies findings into a queue). Do not switch GuardDuty on just for this.
- `Risk=true` creates the `risk` function, its table and its queue. It does nothing until the policy says `risk.mode: observe` (3.3). It **observes only**: it proposes nothing and blocks nothing in this version.
- `FastLane=true` creates the `$PREFIX-fast` function, its log group, subscription filters and a Firehose stream. It acts only if the policy says `fast_lane.mode`, below in `observe`.
- The policy starts at its default, `{"version":1,"mode":"observe","model":"off"}`: **observe** means REFLEX proposes and counts and cannot block, and **off** means no AI model is used. Section 3.3 adds to it.

`sam deploy` shows a list of changes and asks you to confirm. Read it: every name starts with `rfx-test`, or is the stack's own bookkeeping. If you gave an email address, AWS sends a confirmation link. Click it.

**Check it.**

```
aws cloudformation describe-stacks --stack-name "$STACK" --query 'Stacks[0].StackStatus' --output text
aws ssm get-parameter --name "/$PREFIX/policy" --query Parameter.Value --output text
aws lambda invoke --function-name "$PREFIX-heartbeat" --cli-binary-format raw-in-base64-out --payload '{"task":"heartbeat"}' out.json && cat out.json
```

The first must print `CREATE_COMPLETE`, the second must show `"mode":"observe"`, and the third writes the first heartbeat (the next run of the whole chain starts within 15 minutes).

**3.3 The policy for this test: risk in observe, the fast lane in observe, one decoy, one honeytoken, tool tokens on count, and the asset map.** Replace the `ASSET`, instance id and paths with your own (a honeytoken path nothing on your site uses; do not copy this one):

```
printf 'Instance id of your HTTP server (starts with i-): '; read -r INSTANCE_ID
cat > policy.json <<JSON
{"version": 1, "mode": "observe", "model": "off",
 "decoy_paths": {"confirmed": ["/.env"]},
 "fast_lane": {"mode": "observe", "honeytokens": [{"path": "/internal/ledger-7f3a"}]},
 "inline": {"tool_tokens": [{"token": "mytool", "match": "word", "case": "insensitive", "action": "count", "source": "mine", "observed": "$(date +%F)"}]},
 "risk": {"mode": "observe",
          "assets": [{"name": "test-site", "path_prefixes": ["/"], "instances": ["$INSTANCE_ID"]}]}}
JSON
aws ssm put-parameter --name "/$PREFIX/policy" --type String --overwrite --value file://policy.json
```

What each part does and where to read it:

- **The asset map** (`risk.assets`) tells the scorer which instance a request reached, so an inbound attacker and the instance it reached can be joined into one incident. Without it the inbound side and the instance side are scored separately. Up to 50 entries, each with a name, hosts or path prefixes, and instances.
- **Tool tokens** (`inline.tool_tokens`, at most 10, `match` of `exact`, `starts_with`, `contains` or `word`, `action` of `off`, `count` or `block`) are YOUR attack-tool names. On `count`, a matching request is counted by a WAF rule and scored; it is never blocked. Keep `count` for the whole test. `block` only works while the risk scorer is on and is stopped by REFLEX's brake if it would catch an established client. The shipped tool list is scored from the logs and is not written as WAF rules.
- **The risk scorer** writes findings to the same destinations as everything else (section 8): look for events whose type starts with `risk`. Its state is in the `$PREFIX-risk` table; its function log is `/aws/lambda/$PREFIX-risk`.
- **Every score, threshold and time is uncalibrated.** They are starting values no real traffic has tuned. Read a risk finding as "this looked like X, for these stated reasons", not as a verdict. Section 10 says what to collect to calibrate them.

**Put your strong keys away now** (section 1.2). From here on, use a role that can only do what the next sections need, or the `$PREFIX-approver` role for REFLEX's own functions.

## 4. VPC Flow Logs, for the first-time-outbound-connection findings

Flow logs record which machine opened a connection to where; REFLEX uses them to notice a machine connecting somewhere new (SSH first). They are optional for the older findings but **the risk scorer's instance-side signals (a callback, bulk egress, a new destination) read them, so keep them on.** They cost a little: a delivery charge per gigabyte, about a dollar or two for a small VPC at 10-minute aggregation. **One-minute aggregation is recommended and is what the stack sets** (`MaxAggregationInterval: 60`): it dates a callback to the minute, so the instance-side alert comes about 6 minutes sooner, at the price of more records, up to roughly several times the bytes (**check**; measure it in section 10).

Find the VPC of your instance, then give it to the stack. This **adds** a flow log; it changes nothing in the VPC:

```
printf 'Instance id of your HTTP server (starts with i-): '; read -r INSTANCE_ID
VPC_ID=$(aws ec2 describe-instances --instance-ids "$INSTANCE_ID" --query 'Reservations[0].Instances[0].VpcId' --output text)
echo "$VPC_ID"
sam deploy --stack-name "$STACK" --resolve-s3 --capabilities CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND \
  --parameter-overrides Prefix="$PREFIX" Scope=REGIONAL CreateTestWebAcl=true UseGuardDuty=false AlertEmail="$ALERT_EMAIL" TestVpcId="$VPC_ID" \
  ShadowCapacity=650 EnforceCapacity=550 Risk=true FastLane=true
```

(Use your strong credentials for this deploy, then put them away again.) The stack asks for a particular **custom format** that includes the direction of each flow and the TCP flags, and delivers into REFLEX's log bucket. A flow log that uses AWS's default format would not work, which is why REFLEX makes its own. If the VPC already has flow logs for another purpose, yours is an extra one and does not disturb it. The flow log covers **the whole VPC**, including your other workloads; section 7 explains what that means for the first week.

If you would rather make the flow log by hand, with the same format:

```
aws ec2 create-flow-logs --resource-type VPC --resource-ids "$VPC_ID" --traffic-type ALL \
  --log-destination-type s3 --log-destination "arn:aws:s3:::aws-waf-logs-$PREFIX-$ACCOUNT" \
  --max-aggregation-interval 60 \
  --log-format '${version} ${account-id} ${interface-id} ${srcaddr} ${dstaddr} ${srcport} ${dstport} ${protocol} ${packets} ${bytes} ${start} ${end} ${action} ${log-status} ${instance-id} ${flow-direction} ${tcp-flags} ${pkt-srcaddr} ${pkt-dstaddr}'
```

Remove that one in section 9 with `aws ec2 delete-flow-logs`.

## 5. Something for WAF to protect: an ALB in front of your HTTP service

**AWS WAF attaches only to a fixed set of fronts: CloudFront, an Application Load Balancer (ALB), API Gateway, and a few other managed services (AppSync, Cognito user pools, App Runner). It does not attach to an EC2 instance directly.** If your HTTP service runs on an EC2 instance, put an ALB in front of it for the test. The ALB is the one thing here that costs by the hour (about $0.0225 an hour, so about $16 a month or about 55 cents a day, plus a few cents of traffic charges), so remove it as soon as the test ends.

**This section makes one change to something that already exists:** one inbound rule on your instance's security group, saying "accept the app port from the ALB's security group". It is the narrowest rule that works, and section 9 removes it. Everything else in this section is new and named with your prefix. If your instance already accepts traffic from the whole subnet on its app port, skip step 4 and note that you skipped it.

**5.0 What this section builds, in two stages.** *Stage one:* the ALB admits only your own address, so you can see your own traffic arrive in the logs and in REFLEX before anyone else can. No attacker can reach it in this stage, so **it proves the plumbing and nothing about attacks.** *Stage two (5.7):* after you have seen your own traffic arrive, you open the ALB to the internet so that real scanners find it. Do stage two only on a machine that is a honeypot: it holds nothing of value, it is reachable **only from the ALB** (no other inbound rule, no public address of its own), and it has **no outbound route it does not need** (no route to the internet if the service does not need one, and a security group that allows outbound only to what it must reach). The risk scorer's instance-side findings (callbacks, bulk egress) need the instance's outbound traffic to be visible, and a locked-down outbound route is also what keeps a compromised honeypot from hurting anything else.

**5.1 The facts.**

```
printf 'The port your service listens on (an ordinary web port such as 80 or 8080, or 8787 for a container that publishes its service there): '; read -r APP_PORT
INSTANCE_SG=$(aws ec2 describe-instances --instance-ids "$INSTANCE_ID" --query 'Reservations[0].Instances[0].SecurityGroups[0].GroupId' --output text)
aws ec2 describe-subnets --filters "Name=vpc-id,Values=$VPC_ID" --query 'Subnets[].[SubnetId,AvailabilityZone,MapPublicIpOnLaunch]' --output table
```

**A container target.** If the service is a container on this instance that publishes port 8787 (or any other port) on the instance, nothing changes: the target group's port is the published port on the instance (`APP_PORT=8787`) and the health check path must be one the container answers with a 200 (set `--health-check-path` in 5.3 if `/` does not). The ALB's own listener stays on 80 or 443; only the instance's security group rule in 5.4 uses `APP_PORT`. With a container, the instance-side signals describe the instance's network, not the container's.

An internet-facing ALB needs two **public** subnets in **different** availability zones (the table shows the zones; a public subnet is one whose route table sends 0.0.0.0/0 to an internet gateway; `MapPublicIpOnLaunch` of True is a good hint). Choose two:

```
printf 'First public subnet id: '; read -r SUBNET_A
printf 'Second public subnet id, in a different zone: '; read -r SUBNET_B
```

**5.2 A security group for the ALB that admits only you.** The test site should be reachable from your address, not the world. The traffic script in section 6 runs from a machine you choose; use that machine's public address (and yours, if different):

```
MYIP=$(curl -s https://checkip.amazonaws.com)
ALB_SG=$(aws ec2 create-security-group --group-name "$PREFIX-alb" --description "REFLEX test ALB" --vpc-id "$VPC_ID" --query GroupId --output text)
aws ec2 authorize-security-group-ingress --group-id "$ALB_SG" --protocol tcp --port 80 --cidr "$MYIP/32"
```

**5.3 The target group, with your instance in it.**

```
TG=$(aws elbv2 create-target-group --name "$PREFIX-tg" --protocol HTTP --port "$APP_PORT" --vpc-id "$VPC_ID" --target-type instance \
  --health-check-path / --query 'TargetGroups[0].TargetGroupArn' --output text)
aws elbv2 register-targets --target-group-arn "$TG" --targets "Id=$INSTANCE_ID"
```

**5.4 The one change to an existing thing.**

```
aws ec2 authorize-security-group-ingress --group-id "$INSTANCE_SG" --protocol tcp --port "$APP_PORT" --source-group "$ALB_SG"
```

**5.5 The load balancer and its listener (plain HTTP, stage one).**

```
ALB=$(aws elbv2 create-load-balancer --name "$PREFIX-alb" --subnets "$SUBNET_A" "$SUBNET_B" --security-groups "$ALB_SG" \
  --scheme internet-facing --type application --query 'LoadBalancers[0].LoadBalancerArn' --output text)
aws elbv2 create-listener --load-balancer-arn "$ALB" --protocol HTTP --port 80 --default-actions "Type=forward,TargetGroupArn=$TG"
aws elbv2 wait load-balancer-available --load-balancer-arns "$ALB"
ALB_DNS=$(aws elbv2 describe-load-balancers --load-balancer-arns "$ALB" --query 'LoadBalancers[0].DNSName' --output text)
curl -i "http://$ALB_DNS/"
```

You should see your service's page. If you get a 502 or 504, the instance's security group or the health check path is the usual cause: `aws elbv2 describe-target-health --target-group-arn "$TG"` says which. This stage uses plain HTTP, so **do not send real passwords or personal data through it**. Plain HTTP has a cost for REFLEX too: **the TLS fingerprints (JA3 and JA4) exist only for requests that arrive over TLS**, so without section 5.8 the fingerprint signals (a script's client fingerprint, a rare fingerprint from many addresses, clustering of rotating addresses by fingerprint) have nothing to read, and REFLEX is left with user agents, paths, headers and behaviour.

**5.6 Attach the test web ACL to the new ALB (only).** WAF and the ALB must be in the same region.

```
ACL_ARN=$(aws wafv2 list-web-acls --scope REGIONAL --query "WebACLs[?Name=='$PREFIX-test'].ARN" --output text)
aws wafv2 associate-web-acl --web-acl-arn "$ACL_ARN" --resource-arn "$ALB"
aws wafv2 get-web-acl-for-resource --resource-arn "$ALB" --query WebACL.Name --output text
```

The last line must print `rfx-test-test`. REFLEX never does this step itself: it has no permission to associate or edit any web ACL. The test ACL forces both of REFLEX's rule groups to Count, so nothing can be blocked whatever the policy says.

**5.7 Stage two: open the ALB to the internet.** Do this only when (a) your own traffic from section 6 has appeared in the WAF log objects, in REFLEX's findings or summary, and in the risk function's log, (b) the instance is the honeypot described in 5.0, and (c) you are watching the billing alarm of section 1.1. Then:

```
aws ec2 authorize-security-group-ingress --group-id "$ALB_SG" --protocol tcp --port 80 --cidr 0.0.0.0/0
aws ec2 revoke-security-group-ingress --group-id "$ALB_SG" --protocol tcp --port 80 --cidr "$MYIP/32"
```

The instance's own security group still admits `APP_PORT` only from `$ALB_SG`, so the instance is reachable only through the ALB, where WAF counts. Check that the instance has no public address and no other inbound rule (`aws ec2 describe-security-groups --group-ids "$INSTANCE_SG"`), and that its outbound rules and route table allow only what the service needs. The test web ACL forces both REFLEX groups to Count, so **opening the ALB lets scanners in; REFLEX still blocks nothing.** Expect traffic within minutes (mostly scanners looking for common paths) and read section 7. To close it again, authorise your own address and revoke `0.0.0.0/0` the same way.

**5.8 An HTTPS listener (needs a domain).** An ACM certificate needs a domain name you control. Request one in the ALB's region, validate it by DNS, point a name at `$ALB_DNS`, then add a second listener (and open port 443 on `$ALB_SG` the same way as 5.7):

```
printf 'ACM certificate ARN: '; read -r CERT_ARN
aws ec2 authorize-security-group-ingress --group-id "$ALB_SG" --protocol tcp --port 443 --cidr "$MYIP/32"
aws elbv2 create-listener --load-balancer-arn "$ALB" --protocol HTTPS --port 443 --certificates "CertificateArn=$CERT_ARN" \
  --ssl-policy ELBSecurityPolicy-TLS13-1-2-2021-06 --default-actions "Type=forward,TargetGroupArn=$TG"
```

(Policy name **check** against the current list for your region.) With HTTPS, WAF logs carry JA3 and JA4 for each request, and REFLEX's fingerprint signals work. Without it, as 5.5 says, they do not. Do stage two on the HTTPS listener if you can, and do not send real passwords on port 80.

### Attaching REFLEX's rule groups to a web ACL by hand (for later, to your own ACL)

You do not need this for the test. When you later want REFLEX in front of an ACL you already have: open the WAF console, Web ACLs, choose the ACL and the region, Rules, Add rules, Add my own rules and rule groups, Rule group. Choose `$PREFIX-shadow`, name the rule `reflex-shadow-group`, **tick "Override rule group action to Count"**, and place it after your own rules. Do the same with `$PREFIX-enforce`, named `reflex-enforce-group`, **with the Count override ticked**; untick it only on the day you set the policy mode to `enforce`. Then turn on logging for that ACL with the bucket `aws-waf-logs-$PREFIX-$ACCOUNT` as the destination (an ACL has one logging destination, so if it already logs elsewhere you must choose). REFLEX looks every 15 minutes at whether both groups are referenced and says so if not.

## 6. A known-good baseline: browse the site like a normal visitor

REFLEX judges a rule by asking "would this have hit ordinary visitors?". With no ordinary visitors in the logs it has nothing to judge against. `tools/normal_traffic.py` browses your site slowly, like a person, so there is something to judge against. It does nothing but GET a fixed list of ordinary pages, never faster than one request per 5 seconds, and it will not run unless you give the site's address and tell it you own it. Run it from the machine whose address you allowed in section 5.2:

```
python3 tools/normal_traffic.py --url "http://$ALB_DNS" --i-own-this-target --minutes 480 --max-requests 6000
```

To stop it at once from another terminal in the same folder: `touch normal_traffic.stop` (remove the file before the next run). Run it for a few hours a day for the first days. Your pages will not all exist (the list is generic); an error page is still ordinary traffic. **Do not put this machine's address on the never-block list**: the list exempts an address from every rule, and then it could not serve as a baseline. REFLEX is in `observe` mode, so it cannot block it anyway.

## 7. What to watch in the first 7 days

**Every 15 minutes** the chain runs: summarise the logs, look for new outbound connections, propose, validate, replay, write counting rules, score, make events. Nothing is promoted in `observe` mode, ever.

**Day 0, after an hour.** Look at the logs REFLEX writes about itself and the ledger (its record of every proposal):

```
aws logs tail "/aws/lambda/$PREFIX-summarise" --since 1h
aws dynamodb query --table-name "$PREFIX-ledger" --index-name state-index \
  --key-condition-expression 'gsi_state = :s' --expression-attribute-values '{":s":{"S":"shadow"}}' --query 'Items[].[pk.S,kind.S,detail.S]' --output text
```

With only ordinary traffic you should see few or no proposals. That is the correct answer. In the console, CloudWatch, Alarms, nothing should be in the ALARM state; the "no run in 30 minutes" alarm can be in ALARM for the first half hour.

**Make it do something, harmlessly.** Tell REFLEX that `/.env` is a decoy (nothing in a real site asks for it), then ask for it once:

```
cat > policy.json <<'JSON'
{"version": 1, "mode": "observe", "model": "off",
 "decoy_paths": {"confirmed": ["/.env"]}}
JSON
aws ssm put-parameter --name "/$PREFIX/policy" --type String --overwrite --value file://policy.json
curl -s -o /dev/null -w '%{http_code}\n' "http://$ALB_DNS/.env"
```

(A later `sam deploy` does not touch what you put here as long as the `PolicyDocument` it passes, or its default, is the same as in the deploy before: CloudFormation changes only properties that changed. It does overwrite the policy when you pass a different `PolicyDocument`, or when a new release changes the default. Read it back with `aws ssm get-parameter` after every deploy. **Check** this on your own stack the first time.) Within two or three cycles the request appears as a **decoy hit**, the address goes into the watch set (counting only), and a counting rule appears in the shadow group:

```
aws wafv2 get-rule-group --scope REGIONAL --name "$PREFIX-shadow" --id "$(aws wafv2 list-rule-groups --scope REGIONAL --query "RuleGroups[?Name=='$PREFIX-shadow'].Id" --output text)" --query 'RuleGroup.Rules[].Name' --output text
```

**The learning period (7 days) and your own known connections.** REFLEX keeps a table of who has connected out to where. For the first 7 days it only learns and says nothing, **except for SSH (port 22), which it reports from the first day**. Because flow logs cover the whole VPC, **every outbound connection your other workloads normally make will look like a first-time connection**, and after day 7 any destination the table has not yet seen alerts. That is the table working, not an attack. To see what it has learned:

```
aws dynamodb scan --table-name "$PREFIX-first-seen" --query 'Items[?starts_with(sk.S, `port#`)==`false`].[pk.S,sk.S]' --output text | head -50
```

For each connection you recognise (a package mirror, a payment API, your own backup job), mark it **known** in the policy so it stays silent. An entry is `"cidr"` (any port) or `"cidr|port"`:

```
cat > policy.json <<'JSON'
{"version": 1, "mode": "observe", "model": "off",
 "decoy_paths": {"confirmed": ["/.env"]},
 "first_seen": {"known": ["203.0.113.0/24", "198.51.100.7/32|8443"]}}
JSON
aws ssm put-parameter --name "/$PREFIX/policy" --type String --overwrite --value file://policy.json
```

(Those two addresses are examples from a range set aside for documentation. Use your real ones.) A finding about SSH that you recognise gets the same treatment. One that you do not recognise is the thing REFLEX exists for: look at that instance.

**Where you hear things.** Email (if you gave an address) gets alerts of High severity and above, every approval request and every kill-switch event, plus a heartbeat each day at about 06:30 UTC and a weekly report on Monday at about 08:00 UTC. Everything REFLEX knows, including the quiet events, is also written to the archive bucket (next section). In `observe` mode nothing waits for approval.

**Day 3 and after.** REFLEX considers a visitor "established" once it has been seen on at least 3 earlier days. From day 4 your baseline traffic counts as established, and any counting rule that would have hit it fails its score and is discarded (removed from the shadow group; the ledger keeps the record). That is the scoring working.

**Day 7.** Read the weekly report. Look at what was proposed, shadowed, scored and discarded (`aws dynamodb query ... "discarded"` and `"scored"` the same way as above, with the state changed). Do not change the mode to `enforce` on this test.

## 7b. The fast lane, in observe mode (version 0.3.0 and later)

The fast lane is a second, quick reaction beside the chain above: one decoy hit, a honeytoken or a High GuardDuty finding, and it would block one address within seconds. **In `observe` it blocks nothing.** It writes one ledger row per address, trigger kind and hour that says "would have blocked 203.0.113.9/32 (decoy), 4.2 seconds after the request", which is the first real measurement of REFLEX's own reaction time (`docs/timing.md`, steps 1 to 4; every figure there marked **check** is still an estimate). Section 3 already deployed it with `FastLane=true` and put `fast_lane.mode: observe` in the policy (3.3), so the first two steps below are done; do the checks after sections 3 to 7 work. A `put-parameter` of a policy REPLACES the whole policy: when you write one later (sections 7 and 7b show smaller ones), include the risk, asset and tool-token parts of 3.3 again.

**What changes in the account.** `FastLane=true` creates the `$PREFIX-fast` function, a CloudWatch Logs group `aws-waf-logs-$PREFIX-fast`, two subscription filters on it and a Firehose stream that keeps the slow lane's log bucket fed. A web ACL has **one** logging destination, so the test web ACL now logs to that group instead of straight to S3; this is a change of the stack's own web ACL only. Extra cost: CloudWatch Logs and Firehose charges per gigabyte (about $0.53 per GB against about $0.25 for the S3 route, **check**): nothing at test volumes. If you did not pass `FastLane=true` in section 3, deploy with the strong credentials again (from the source folder), then put them away:

```
cd "$SRC_DIR"
sam deploy --stack-name "$STACK" --resolve-s3 --capabilities CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND \
  --parameter-overrides Prefix="$PREFIX" Scope=REGIONAL CreateTestWebAcl=true UseGuardDuty=false AlertEmail="$ALERT_EMAIL" TestVpcId="$VPC_ID" ShadowCapacity=650 EnforceCapacity=550 Risk=true FastLane=true
```

The policy of 3.3 already switches the lane on in observe mode, with a decoy and one honeytoken of your own; if you are starting from a smaller policy, write (a path nothing on your site uses; pick your own, not this one):

```
cat > policy.json <<'JSON'
{"version": 1, "mode": "observe", "model": "off",
 "decoy_paths": {"confirmed": ["/.env"]},
 "fast_lane": {"mode": "observe", "honeytokens": [{"path": "/internal/ledger-7f3a"}]}}
JSON
aws ssm put-parameter --name "/$PREFIX/policy" --type String --overwrite --value file://policy.json
```

**Wait for the standing rules.** The labels the lane listens for come from Count rules the apply stage writes (within 15 minutes, at the `:05` run). A decoy request sent before they exist is seen only by the slow lane. Check they exist:

```
aws wafv2 get-rule-group --scope REGIONAL --name "$PREFIX-shadow" --id "$(aws wafv2 list-rule-groups --scope REGIONAL --query "RuleGroups[?Name=='$PREFIX-shadow'].Id" --output text)" --query 'RuleGroup.Rules[].Name' --output text
```

You should see `reflex-decoy-...` and `reflex-honey-...` names. Then, from the machine whose address you allowed in section 5.2 (and **not** one on your never-block list, or the lane will rightly refuse it), ask for the decoy once:

```
curl -s -o /dev/null -w '%{http_code}\n' "http://$ALB_DNS/.env"
```

Within seconds, read the ledger for `fast_observed` rows, and the function's own log:

```
aws dynamodb query --table-name "$PREFIX-ledger" --index-name state-index \
  --key-condition-expression 'gsi_state = :s' --expression-attribute-values '{":s":{"S":"fast_observed"}}' --query 'Items[].[pk.S,detail.S]' --output text
aws logs tail "/aws/lambda/$PREFIX-fast" --since 10m
```

What to expect: one row, "would have blocked YOUR-ADDRESS/32 (decoy), N seconds after the request" with N roughly 2 to 15. One row is written per address, trigger kind (decoy, honeytoken, GuardDuty) and hour, so at most three per address and hour: a second request of the same kind in the same hour adds nothing (that is what bounds a flood), and a different kind from the same address adds its own row (version 0.3.0 wrote one row per address per hour, which hid the second kind; the lab found it). If no row appears, check in this order: the standing rules exist; the web ACL logs to the `aws-waf-logs-$PREFIX-fast` group (`aws wafv2 get-logging-configuration --resource-arn "$ACL_ARN"`); the group receives records (`aws logs describe-log-streams --log-group-name aws-waf-logs-$PREFIX-fast`); the subscription filter's pattern matches the label names WAF really wrote (the "check" in design section 19); and `fast_lane.mode` is `observe`. Repeat from a few addresses over a day and read the median and worst in the weekly report. Do **not** set `enforce` on this test.

To switch the lane off again, set `"fast_lane": {"mode": "off"}` (or remove the section); `FastLane=true` can stay deployed, and section 9 removes it with the stack.

## 7c. Collect a small, redacted sample of real log lines, to compare with REFLEX's fixtures

Everything REFLEX has been tested on is invented: the sample logs in `tests/fixtures/` were written from AWS's documentation. The most valuable thing the first test can give back is a few **real** lines, so the parsers and fixtures can be checked against what AWS really writes. Collect a handful (10 to 30 lines of each kind is plenty), redact them, and compare. Do not send or publish a real line before you have read the redacted file yourself.

```
export SAMPLE_DIR=~/reflex-test/sample
mkdir -p "$SAMPLE_DIR" && cd "$SAMPLE_DIR"
# WAF log files (S3 route) or the Firehose-fed copy: take the two newest objects of each kind
for KIND in WAFLogs vpcflowlogs; do
  for K in $(aws s3api list-objects-v2 --bucket "aws-waf-logs-$PREFIX-$ACCOUNT" --prefix "AWSLogs/$ACCOUNT/$KIND/" --query 'sort_by(Contents,&LastModified)[-2:].Key' --output text); do
    aws s3 cp "s3://aws-waf-logs-$PREFIX-$ACCOUNT/$K" - | gunzip -c | head -30 >> "raw-$KIND.txt"
  done
done
# if the ALB has access logging switched on to a bucket of yours, add the same for elasticloadbalancing/ (optional)
```

Redact with a small script, which keeps every field **name** and the shape of every value, and replaces what identifies you: public addresses become documentation addresses (the same address always becomes the same replacement), your account id becomes `111122223333`, the ALB, web ACL and instance names and host names become invented ones, the User-Agent and the query string of a WAF line are cut to their first 12 characters, and the `cookie` and `authorization` headers are dropped from it altogether (the test web ACL already redacts them, 3.2; this makes sure of lines from a web ACL that does not).

```
export ACCOUNT
python3 - <<'PY'
import ipaddress, json, re, itertools, os
acct = os.environ["ACCOUNT"]
seen, pool = {}, itertools.cycle(f"203.0.113.{i}" for i in range(1, 250))
DROP = {"cookie", "authorization"}
def ip(m):
    s = m.group(0)
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return s
    if a.is_private:
        return s                      # keep private addresses: their shape matters, and they are not yours alone
    return seen.setdefault(s, next(pool))
def waf_line(line):
    """Cut the user agent and the query string to 12 characters and drop the cookie and authorization headers. A line that is not JSON is kept as it is."""
    try:
        d = json.loads(line)
        req = d["httpRequest"]
    except (ValueError, KeyError, TypeError):
        return line
    keep = []
    for h in req.get("headers") or []:
        n = str(h.get("name", "")).lower()
        if n in DROP:
            continue
        if n == "user-agent":
            h = dict(h, value=str(h.get("value", ""))[:12])
        keep.append(h)
    req["headers"] = keep
    if isinstance(req.get("args"), str):
        req["args"] = req["args"][:12]
    return json.dumps(d, separators=(",", ":"))
for kind in ("WAFLogs", "vpcflowlogs"):
    lines = open(f"raw-{kind}.txt").read().splitlines()
    t = "\n".join(waf_line(l) for l in lines) if kind == "WAFLogs" else "\n".join(lines)
    t = t.replace(acct, "111122223333")
    t = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", ip, t)
    t = re.sub(r"(i|eni|vpc|sg|subnet)-[0-9a-f]{8,17}", lambda m: m.group(1) + "-0123456789abcdef0", t)
    t = re.sub(r'("(?:Host|host)","value":")[^"]*', r"\1www.example.com", t)
    open(f"redacted-{kind}.txt", "w").write(t + "\n")
PY
```

Read both `redacted-*.txt` files with your own eyes. Look for anything that still names you: a host name in a header (the script drops the cookie and authorization headers and cuts the user agent and query string, but it cannot know what else names you: WAF logs every other header, so look at the rest), a path with a customer id in it, a query string with a token. Delete those lines. Then compare with REFLEX's own reading of them (run from the unpacked source folder, so `cd` back to it first; this only reads the files and prints counts):

```
cd "$SRC_DIR"       # the unpacked source folder of section 2
PYTHONPATH=src python3 - <<'PY'
import json, collections, os
from reflex.waf_summary import parse_waf_line
from reflex.flow import parse_flow_lines
w = open(os.environ["SAMPLE_DIR"] + "/redacted-WAFLogs.txt").read().splitlines()
ok = [parse_waf_line(l) for l in w]
print("WAF lines", len(w), "parsed", sum(1 for r in ok if r), "unparsed", sum(1 for r in ok if not r))
keys = collections.Counter(k for l in w for k in json.loads(l) if l.startswith("{"))
print("WAF top-level fields seen:", sorted(keys))
f = open(os.environ["SAMPLE_DIR"] + "/redacted-vpcflowlogs.txt").read().splitlines()
good = [r for r in parse_flow_lines(f) if r]
print("flow lines", len(f), "parsed", len(good))
PY
```

Compare the printed field list with the top-level fields in `tests/fixtures/waf_decoy_probe.jsonl` (`python3 -c "import json;print(sorted(json.loads(open('tests/fixtures/waf_decoy_probe.jsonl').readline())))"`) and the flow header with `docs/design.md` section 3. **Every difference is the result you came for**: a field with a different name or shape, a `labels` entry that does not look like `awswaf:ACCOUNT:rulegroup:GROUP:reflex:decoy`, a record the parser refuses. Write the differences down (the field, what the fixture has, what AWS wrote) and keep the redacted files: the fixtures and parsers are corrected from them.

## 8. How to read the events (the webhook, and the archive without one)

Every event is one line of JSON in a small pinned profile of OCSF (a vendor-neutral security event format). REFLEX writes all of them to the archive bucket whether or not you configure a webhook, which is the easiest way to look at them during the test (a webhook needs a public HTTPS address that AWS can reach, which your laptop is not):

```
aws s3 ls "s3://$PREFIX-archive-$ACCOUNT/events/" --recursive | tail
aws s3 cp "s3://$PREFIX-archive-$ACCOUNT/events/2026/12/12/20261212T102500Z.jsonl" - | head -3 | python3 -m json.tool
```

(Use a name from the listing.) The fields to read:

- `class_name`: **Detection Finding** (2004) means REFLEX noticed something; **Entity Management** (3004) means a rule or address was proposed, shadowed, scored, discarded and so on.
- `severity` and `severity_id` (0 to 6; 4 is High).
- `message`: one cleaned sentence. Every string that came from a log has been cut, stripped of links and control characters, and is data, not instructions.
- `finding_info.title`, `finding_info.types` (which heuristic).
- `unmapped.reflex`: `kind` and `rule_text` (the rule **as fixed code renders it**, never as a model described it), `state`, `reason` and `reason_by` (`heuristic:...`, or `model:... (model-written)`), `score` (the verdict and the four proxies), `hash_before` and `hash_after` of the firewall object that changed, and `actor`.
- `metadata.uid`: stable for the same event, so a repeat can be recognised; `cloud.account.uid` and `cloud.region`.

When you later set `WebhookSecretArn`, each event arrives as one HTTPS POST with the headers `X-Reflex-Timestamp` and `X-Reflex-Signature` (`v1=` and the hex HMAC-SHA256 of `timestamp + "." + body`, keyed with the secret you stored). To check one on the receiving side:

```
python3 - <<'PY'
import hashlib, hmac
secret, timestamp, body = b"the-secret-you-stored", b"1797069600", b'{"the":"body"}'
print("v1=" + hmac.new(secret, timestamp + b"." + body, hashlib.sha256).hexdigest())
PY
```

and compare with the header, rejecting a timestamp that is old.

## 9. Remove everything

Do these in this order, with your strong credentials again. The order matters: **a bucket that something is still writing to cannot be emptied for good**, and a stack whose bucket is not empty cannot be deleted. So first the things you made by hand, then everything that delivers into the buckets, then (just before the deletion) the buckets.

```
# 1. detach and delete the things you made by hand in section 5
aws wafv2 disassociate-web-acl --resource-arn "$ALB"
for LISTENER in $(aws elbv2 describe-listeners --load-balancer-arn "$ALB" --query 'Listeners[].ListenerArn' --output text); do
  aws elbv2 delete-listener --listener-arn "$LISTENER"          # both, if you made the HTTPS listener of 5.8
done
aws elbv2 delete-load-balancer --load-balancer-arn "$ALB"
aws elbv2 wait load-balancers-deleted --load-balancer-arns "$ALB"
aws elbv2 delete-target-group --target-group-arn "$TG"
aws ec2 revoke-security-group-ingress --group-id "$INSTANCE_SG" --protocol tcp --port "$APP_PORT" --source-group "$ALB_SG"
aws ec2 delete-security-group --group-id "$ALB_SG"
```

If `delete-security-group` says the group is in use, wait a few minutes (the ALB's network interfaces take a little while to go) and run it again. Disassociating the web ACL (the first line) already stops the requests from being logged.

```
# 2. stop what delivers into the buckets, so nothing refills them (the stack would remove these itself; they are stopped first so that the buckets stay empty)
#    the flow log (the stack's own, or the one you made by hand in section 4)
FL=$(aws ec2 describe-flow-logs --filter Name=resource-id,Values="$VPC_ID" --query "FlowLogs[?LogDestination=='arn:aws:s3:::aws-waf-logs-$PREFIX-$ACCOUNT'].FlowLogId" --output text)
[ -n "$FL" ] && aws ec2 delete-flow-logs --flow-log-ids $FL
#    the test web ACL's logging (the stack's, so it is created again, empty, on a redeploy)
aws wafv2 delete-logging-configuration --resource-arn "$ACL_ARN"
#    the fast lane's tap into the log bucket: the subscription filters on its log group (their names are made by CloudFormation)
for F in $(aws logs describe-subscription-filters --log-group-name "aws-waf-logs-$PREFIX-fast" --query 'subscriptionFilters[].filterName' --output text); do
  aws logs delete-subscription-filter --log-group-name "aws-waf-logs-$PREFIX-fast" --filter-name "$F"
done
```

The last block does nothing if you did not turn the fast lane on (the log group is not there; ignore that error). The functions on their 15-minute timers also write into the work and archive buckets, so do step 3 and step 4 **one right after the other**; a run that lands between them is why step 3 can be repeated.

```
# 3. empty REFLEX's four buckets, right before the deletion. Two of them keep old versions, so those go too.
#    The loop is bounded (at most 200 rounds of 500 versions each) and shows errors instead of hiding them.
empty_bucket() {
  B="$1"
  aws s3 rm "s3://$B" --recursive --only-show-errors || echo "WARNING: could not remove the current objects of $B" >&2
  for KIND in Versions DeleteMarkers; do
    for ROUND in $(seq 1 200); do
      KEYS=$(aws s3api list-object-versions --bucket "$B" --max-items 500 --query "{Objects: $KIND[].{Key:Key,VersionId:VersionId}}" --output json) \
        || { echo "ERROR: cannot list $KIND of $B" >&2; return 1; }
      case "$KEYS" in *'"Key"'*) ;; *) break ;; esac
      aws s3api delete-objects --bucket "$B" --delete "$KEYS" --output text > /dev/null \
        || { echo "ERROR: delete-objects failed on $B ($KIND, round $ROUND)" >&2; return 1; }
    done
  done
}
for B in "aws-waf-logs-$PREFIX-$ACCOUNT" "$PREFIX-work-$ACCOUNT" "$PREFIX-snapshots-$ACCOUNT" "$PREFIX-archive-$ACCOUNT"; do empty_bucket "$B" || echo "$B is NOT empty"; done
```

```
# 4. delete the stack at once (this removes the test web ACL, both rule groups, the IP sets, the functions, roles, queues, tables, alarms and the flow log if the stack made it)
sam delete --stack-name "$STACK" --region "$AWS_REGION"
```

`sam delete` asks you to confirm. It also asks whether to delete the files it uploaded for this stack (answer yes; they are in the bucket `sam deploy --resolve-s3` made for you, a stack called `aws-sam-cli-managed-default`). **That managed bucket and its stack are shared by every SAM application you deploy in this region: `sam delete` keeps them. Delete that stack only if nothing else of yours uses it** (empty its bucket first; it is versioned, so the loop above works on it too), otherwise leave it: it costs next to nothing. `--no-prompts` answers yes to all of it, including the shared items it offers, so do not use it.

**Things the stack does not own.** The kill switch creates the parameter `/$PREFIX/halt` by itself when it is pulled (and a test of it does too), outside the stack, so CloudFormation never deletes it. Remove it: `aws ssm delete-parameter --name "/$PREFIX/halt"` (`ParameterNotFound` means it was never made). The billing topic and alarm you made in section 1.1 stay until you delete them.

**If `sam delete` ends in `DELETE_FAILED`.** The stack is not gone; read what stopped it and repeat the deletion:

```
aws cloudformation describe-stack-events --stack-name "$STACK" --query "StackEvents[?ResourceStatus=='DELETE_FAILED'].[LogicalResourceId,ResourceStatusReason]" --output text
```

- *"The bucket you tried to delete is not empty"* (or a bucket with versions): something wrote into it after step 3. Check that step 2 really stopped the deliveries, run step 3 again, and then `aws cloudformation delete-stack --stack-name "$STACK"` and `aws cloudformation wait stack-delete-complete --stack-name "$STACK"`.
- *A rule group "is being used"*: a web ACL that is not the test one still refers to it. Remove that reference first (CloudFormation will not delete a rule group that is in use, which is better than a silent gap), then delete the stack again.
- *A role or other item is "in use" or "cannot be deleted"*: read the reason, fix that one thing, delete the stack again. Deleting the stack again retries only what is left. If one resource keeps failing and you accept leaving it, `aws cloudformation delete-stack --stack-name "$STACK" --retain-resources LogicalId` finishes the rest (it leaves that one item in your account, named with your prefix, for you to remove by hand).

Finally, prove nothing else changed:

```
snap > after.txt
diff before.txt after.txt && echo "identical to before"
```

The one difference you can expect is the billing-alarm topic from section 1.1, if you made it in the same region. Anything else in the diff, look at before you go on.

## 10. After a week: what to collect to calibrate

Every number in REFLEX's risk scorer (points, thresholds, windows, caps, the brake) and every cost figure in this guide is a starting estimate. After a week of real traffic, collect these, with no personal data (addresses of your own, people and secrets removed or replaced first):

1. **Real log bytes per request**, to replace the cost estimates. For each log source, take the object count and total size over the week from the log bucket (`aws s3 ls --recursive --summarize s3://aws-waf-logs-$PREFIX-$ACCOUNT/AWSLogs/`, then separate WAF, flow and ALB prefixes) and divide by the request or flow-record count from the same week (the WAF metric `AllowedRequests` plus `CountedRequests`, summed). Write down bytes per request for WAF, bytes per flow record at 1-minute aggregation, and the same for ALB access logs if on. Compare with the guide's cost lines and with `docs/risk-design.md` section 10.3.
2. **Alert times:** from the weekly report and the findings, the time from a request to its finding for each of the three routes (fast lane, slow lane, risk scorer); the median and the worst.
3. **What the risk scorer said:** every risk finding with its points and reasons, the episodes that opened, and for each whether it was a real scanner, your own testing, or noise; and which of your own requests scored anything at all.
4. **Capacity:** `aws wafv2 get-rule-group` for both groups: the capacity set, and the capacity the rules actually used (`aws wafv2 check-capacity` for the rule set) against the estimates in 3.1. Note any `standing_capacity` or `enforce_capacity` alert.
5. **The scorer's own limits:** the run statistics in the risk function's log (`/aws/lambda/$PREFIX-risk`): objects read, lines dropped, `collector_clients_dropped`, `episodes_evicted`, run seconds against the timeout, and the age of the oldest queued message.
6. **TLS fingerprints:** whether JA3 and JA4 appeared in the WAF logs at all (they should with 5.8, and not without it).

Send the numbers, not the logs. Anything you cannot measure, mark "check" and say why.
