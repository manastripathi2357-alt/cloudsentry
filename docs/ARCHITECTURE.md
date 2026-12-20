# CloudSentry Architecture

CloudSentry audits infrastructure-as-code for IAM risk and cost drift. A deterministic Python engine does everything that must be exact: parsing, rule evaluation, scoring and pricing. Amazon Bedrock is used only to explain those findings and to draft least-privilege IAM rewrites, and the same rule engine then re-checks those rewrites.

Everything runs in one AWS Region (**ap-southeast-2**, Sydney), with no VPC, NAT Gateway, EC2 or RDS.

## Diagram

```mermaid
flowchart LR
    user([Judge / developer<br/>browser]) -->|HTTPS| amp[AWS Amplify Hosting<br/>React + Vite SPA<br/>managed firewall]
    user -->|fetch, CORS allow-list| api[Amazon API Gateway<br/>HTTP API<br/>10 rps / burst 20]
    api --> fn[AWS Lambda<br/>Python 3.13, arm64<br/>512 MB, 30 s]

    subgraph fn_inside [Inside the Lambda function]
        direction TB
        p[parser.py<br/>CFN/SAM, scoped Terraform, PR diff] --> r[rules.py<br/>12 deterministic rules<br/>score + grade]
        r --> c[pricing.py<br/>Price List API rates<br/>no LLM math]
        c --> b[bedrock_client.py<br/>strict JSON + guardrails<br/>fallback on any error]
        b --> rep[report_builder.py<br/>JSON + Markdown]
    end
    fn --- fn_inside

    b -->|Converse, temperature 0| br[Amazon Bedrock<br/>Amazon Nova Lite<br/>in-Region on-demand]
    rep -->|PutObject SSE-S3| s3[(Amazon S3<br/>private reports bucket<br/>7-day expiry)]
    fn -->|PutItem / Query GSI| ddb[(Amazon DynamoDB<br/>on-demand, PITR, TTL 30 d)]
    fn -->|presigned GET 15 min| user
    fn --> cw[Amazon CloudWatch Logs<br/>7-day retention]
```

## Request flow: `POST /audit`

1. **Parse** (`parser.py`): the input format is detected automatically.
   - **CloudFormation / SAM (YAML or JSON):** a `SafeLoader` subclass handles `!Ref`, `!Sub`, `!GetAtt`, `!Join`, `!If`, `!Select`, `!Split`, `!FindInMap` and `!ImportValue`, and resolves `Ref`s to parameter defaults. Implicit timestamps are turned off, so `Version: 2012-10-17` stays a string.
   - **Terraform (scoped):** a brace-aware reader for `resource` blocks and `data "aws_iam_policy_document"` blocks only. `dynamic`, `for_each`, `module` and unresolved expressions produce structured warnings instead of guesses.
   - **PR diff:** only the added (`+`) lines are audited, one file at a time, with the parser chosen from the file extension.
2. **Rules** (`rules.py`): 12 rules, each producing `rule_id`, `severity`, `resource_name`, `pillar`, `evidence`, `remediation_summary` and `score_deduction`. Findings for the same rule and resource merge into one. The score starts at 100, and the deductions are CRITICAL −25, HIGH −15, MEDIUM −8 and LOW −3, with a floor of 0. Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, otherwise F.
3. **Pricing** (`pricing.py`): this is a pure function. The Sydney On-Demand rates were pulled from the **AWS Price List API** on 2026-12-17. Every usage assumption is stated in the response, and instance types missing from the rate table are reported as *unpriced* rather than guessed.
4. **Bedrock** (`bedrock_client.py`): see the guardrails section below.
5. **Persist:** the JSON and Markdown reports go to S3 under `reports/<audit_id>/` with SSE-S3, the summary row goes to DynamoDB, and the response carries presigned download URLs that are valid for 15 minutes.

The other routes:
- `GET /history`: a single Query on the `RecentIndex` GSI (`gsi_pk = "AUDIT"`, sorted by `created_at`, newest 20).
- `GET /history/{auditId}`: validates the ID format (to prevent path injection into the S3 key), then reloads the full audit from S3 with fresh URLs.
- `GET /health`: reports service status and the active rule count.

## Rules

| ID | Pillar | What it catches | Severity |
|---|---|---|---|
| IAM-001 | Security | `Action: "*"`, `service:*`, Allow + `NotAction`, `AdministratorAccess` / `*FullAccess` | CRITICAL / HIGH |
| IAM-002 | Security | `Resource: "*"` with write or admin actions (actions that AWS requires on `*`, such as `xray:PutTraceSegments`, are exempt) | HIGH |
| IAM-003 | Security | `Principal: "*"` with no `Condition` (trust and resource policies, `Lambda::Permission`) | CRITICAL |
| IAM-004 | Security | `iam:PassRole` / `sts:AssumeRole` on `*`, plus policy-mutation actions | HIGH |
| S3-001 | Security | Public ACL, missing or partial Block Public Access | CRITICAL / HIGH / MEDIUM |
| S3-002 | Security | No explicit `BucketEncryption` (LOW, because S3 has applied SSE-S3 by default since January 2023) | LOW |
| NET-001 | Security | `0.0.0.0/0` or `::/0` ingress on 22, 3389, 5432, 3306, 6379, 1433, 27017, 9200 or all ports | CRITICAL |
| DDB-001 | Reliability / Security | No point-in-time recovery (MEDIUM), no explicit `SSESpecification` (LOW) | MEDIUM / LOW |
| COST-001 | Cost Optimization | Any NAT Gateway, with its estimated monthly cost | HIGH |
| COST-002 | Cost Optimization | EC2 or RDS class of `large` or bigger, unless tagged `CostJustification` | MEDIUM / HIGH |
| COST-003 | Cost Optimization | Multi-AZ RDS, with Multi-AZ and Single-AZ cost side by side | MEDIUM |
| COST-004 | Cost Optimization | DynamoDB `PROVISIONED` above 25 RCU or WCU | MEDIUM / HIGH |

## LLM guardrails (enforced in code, not only in the prompt)

| Guardrail | How it is enforced |
|---|---|
| Grounding | The model receives only the deterministic findings and the flagged policies, never the raw template. Dollar amounts in the evidence are redacted before the prompt is built |
| Strict output | The reply must parse as one JSON object that matches the schema. Anything else uses the fallback |
| No LLM pricing | Any currency figure in the model's text (`$12`, `40 USD`, `€`, `£`) is replaced with the deterministic summary and logged as a guardrail event |
| Verified rewrites | Each rewritten policy is re-run through `rules.py`. A rewrite that still triggers a CRITICAL or HIGH IAM rule is rejected, and the template-based rewrite is used instead |
| No 500s | A Bedrock exception, timeout (connect 3 s, read 18 s, 1 attempt) or invalid output produces the deterministic summary and template rewrites, marked `"source": "fallback"` with the reason |

**Current live status:** the Bedrock integration is implemented and unit-tested with mocked model responses. The live deployment currently runs in deterministic fallback mode, because the new AWS account is under an automated verification hold: every Bedrock call in `ap-southeast-2` returns HTTP 400 `ValidationException: Operation not allowed`. The "No 500s" row above is what serves those requests today.

## Security posture of CloudSentry itself

- **Lambda execution role:** no `Action: "*"` and no `Resource: "*"`. Permissions:
  - `logs:CreateLogStream` / `logs:PutLogEvents` on its own log group only
  - `dynamodb:PutItem` / `GetItem` / `Query` on the table and its `RecentIndex`
  - `s3:PutObject` / `GetObject` on `<bucket>/reports/*`
  - `bedrock:InvokeModel` on the single foundation-model ARN
- **Explicit role instead of SAM's auto-role:** SAM's auto-role would attach `AWSLambdaBasicExecutionRole`, which grants its `logs` actions on `Resource: "*"`.
- **S3:** all four Block Public Access settings on, `BucketOwnerEnforced`, SSE-S3, a bucket policy that denies non-TLS access, and 7-day expiry. Reports are reachable only through presigned URLs.
- **DynamoDB:** point-in-time recovery, explicit SSE, and a 30-day TTL on audit rows.
- **API:** CORS is limited to the Amplify production and preview origins, and requests are throttled at 10 per second with a burst of 20. The API is public by design ("no login wall"), so **the throttle, not CORS, is the abuse control**.
- **Privacy:** the raw input template is never stored. Only the findings, the cost lines and the IAM policies that were flagged are saved.
- **Self-audit:** CloudSentry's own `template.yaml` scores **A, 100/100, with zero findings**. See `docs/self_audit_result.json`.

## Deployment

```powershell
sam build
sam deploy                                         # backend (samconfig.toml: ap-southeast-2, stack "cloudsentry")
python scripts/smoke_test.py <ApiEndpoint>         # 12 live checks
aws amplifygen3 deploy -e production               # frontend (amplify.jsonc at repo root)
```

To run the unit tests:

```powershell
python -m pytest backend/tests/test_engine.py -q
```

All 24 tests pass, and they need no AWS credentials or network access.
