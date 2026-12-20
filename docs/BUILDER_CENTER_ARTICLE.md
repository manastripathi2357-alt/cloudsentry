# CloudSentry: Catching IAM Wildcards and Cost Drift Before They Ship, Without Letting the LLM Do the Math

*AWS Winter League 2026 · Serverless AWS IAM & Cost Drift Auditor*
*By: Manas*

**Live demo:** https://cloudsentry.amplify.app (no login: click a sample and press **Run Security Audit**)
**API:** https://uk4cuz2vb0.execute-api.ap-southeast-2.amazonaws.com/health
**Source code:** https://github.com/manastripathi2357-alt/AWS-Winter-League

---

## 1. The problem

Two kinds of mistakes slip through infrastructure-as-code reviews more than any others:

1. **Over-broad IAM.** `Action: "*"`, `Resource: "*"`, `Principal: "*"`, or `iam:PassRole` on everything. Each one looks harmless in a 300-line template, and each one is a privilege-escalation path in production.
2. **Cost drift.** A NAT Gateway nobody budgeted for, a Multi-AZ `db.m5.xlarge` copied over from production into a dev stack, or DynamoDB left on `PROVISIONED` at 200 RCU. None of these fail a deploy. They show up on the invoice.

LLMs are good at *explaining* these problems. But if you ask a model "what will this stack cost?", it will confidently give you a number it made up. If you ask it to "find the security issues", it will sometimes invent findings or miss obvious ones. For a review tool, that's not acceptable.

**CloudSentry's design rule:** everything that must be exact is deterministic Python, and the LLM only explains and drafts, under guardrails that are enforced in code.

## 2. Architecture

```mermaid
flowchart LR
    user([Browser]) -->|HTTPS| amp[AWS Amplify Hosting<br/>React + Vite SPA]
    user -->|CORS allow-list| api[API Gateway HTTP API<br/>throttled 10 rps]
    api --> fn[AWS Lambda<br/>Python 3.13 arm64]
    fn --> p[Parser] --> r[12-rule engine] --> c[Pricing table<br/>Price List API]
    c --> b[Bedrock client<br/>guardrails + fallback]
    b -->|Converse| br[Amazon Bedrock<br/>Nova Lite]
    fn --> s3[(S3 reports<br/>presigned, 7 days)]
    fn --> ddb[(DynamoDB history<br/>on-demand, TTL)]
```

The whole system is a single Lambda function behind an HTTP API, with no VPC, NAT, EC2 or RDS, deployed with AWS SAM in **ap-southeast-2**. The frontend is a static React + TypeScript + Tailwind SPA on AWS Amplify Hosting. Full details are in [ARCHITECTURE.md](ARCHITECTURE.md).

**What a judge sees in under 10 seconds:**
- Four one-click presets (wildcard IAM, cost drift, public S3 with open SSH, and CloudSentry's own template)
- A risk grade
- Findings that filter by severity and pillar
- A before-and-after least-privilege policy diff
- A per-resource cost chart with every assumption listed
- An executive summary that says whether AI or deterministic checks wrote it
- Downloadable JSON and Markdown reports, plus a history drawer backed by DynamoDB

## 3. AWS services used

| Service | Role in CloudSentry | Why this choice |
|---|---|---|
| **AWS Lambda** (Python 3.13, arm64) | Parser, rules, pricing, Bedrock client, reports | Graviton costs about 20% less per GB-second. On-demand scales to zero between demos |
| **Amazon API Gateway** (HTTP API) | `POST /audit`, `GET /history`, `GET /history/{id}`, `GET /health` | About 70% cheaper per request than a REST API. CORS and throttling are built in |
| **Amazon Bedrock** (Amazon Nova Lite) | Executive summary and least-privilege rewrites | Called in-Region and on-demand: no cross-Region inference profile, low latency, low cost |
| **Amazon DynamoDB** | Audit history (newest 20 through a GSI Query) | On-demand, so it costs nothing when idle. A 30-day TTL cleans up rows |
| **Amazon S3** | JSON and Markdown reports | Private bucket, SSE-S3, TLS required, 7-day lifecycle, presigned 15-minute downloads |
| **AWS Amplify Hosting** | SPA hosting with HTTPS and a managed firewall | One command (`aws amplifygen3 deploy`), and it fits the free plan |
| **AWS SAM / CloudFormation** | Infrastructure as code | `sam validate --lint`, then `sam build` and `sam deploy` |
| **AWS Price List API** | The source of every rate in `pricing.py` | Rates are *verified*, not remembered |
| **Amazon CloudWatch Logs** | Structured audit logs with per-stage timings | 7-day retention |

## 4. How deterministic guardrails prevent LLM hallucinations

**Findings are never AI-generated.** Twelve rules in `rules.py` produce every finding before Bedrock is called. Each finding carries a `rule_id`, `severity`, `resource_name`, `pillar`, `evidence`, `remediation_summary` and `score_deduction`. The model can explain a finding, but it can't add one or remove one.

**Dollar figures are never AI-generated.** `pricing.py` holds Sydney On-Demand rates pulled from the AWS Price List API, for example a NAT Gateway at $0.059/hr plus $0.059 per GB, or `db.m5.xlarge` PostgreSQL at $0.494/hr. The rest of the design follows from that:
- The response lists every usage assumption, such as 730 hours per month or 50 GB of NAT processing.
- Unknown instance types are reported as **unpriced** rather than guessed.
- Dollar amounts are **redacted from the evidence before it reaches the prompt**.
- If the model's reply still contains a currency figure, that text is thrown away and replaced with the deterministic summary.

**Rewrites are re-verified by the rule engine.** Every least-privilege policy Bedrock proposes is run back through the same IAM rules. A rewrite that still contains `Action: "*"`, a `service:*` wildcard, a `Resource: "*"` on write actions, or an unconditioned public principal is rejected, and a deterministic template rewrite is used in its place. The UI states under each rewrite whether Amazon Bedrock drafted it and the rule engine re-checked it, or whether it came from a fixed template.

**Strict JSON or nothing.** The model must return one JSON object matching the schema, at `temperature: 0`. Missing fields, prose, an access-denied error or a timeout all degrade to the deterministic fallback with a stated reason. Unit tests cover each of these cases, and the API never returns HTTP 500 because of Bedrock.

**The parser fails safely.** The Terraform parser is deliberately scoped to `resource` blocks and `aws_iam_policy_document` data blocks. A `dynamic` block, `for_each`, a `module` or a policy built from an expression returns a structured warning such as `TF_DYNAMIC` or `TF_UNRESOLVED_POLICY`, instead of a hallucinated resource.

> **Bedrock status of the live demo.** The Bedrock integration is fully implemented and unit-tested with mocked model responses: a valid rewrite is accepted, an over-broad rewrite is rejected, invalid JSON falls back, and an invented dollar figure is stripped. The live deployment currently runs in **deterministic fallback mode**, because the new AWS account hosting it is under an automated account verification hold: every Bedrock call in `ap-southeast-2` returns HTTP 400 `ValidationException: Operation not allowed`. CloudSentry handles that exactly as designed. The audit still returns HTTP 200, the Executive Summary tab says that deterministic checks wrote it and explains why, and the policy rewrites are deterministic templates. Once the hold is lifted, the AI path turns on with no code change or redeploy.

## 5. Self-audit proof

A security auditor that fails its own audit isn't credible, so CloudSentry runs its own `template.yaml` through the live API:

| Metric | Result |
|---|---|
| Grade | **A** |
| Risk score | **100 / 100** |
| Findings | **0** critical, **0** high, **0** medium, **0** low |
| Resources analyzed | 7 (Lambda function, IAM role, HTTP API, DynamoDB table, S3 bucket, bucket policy, log group) |

How the template earns that score:
- The Lambda role uses an **explicit, hand-written policy**: logs on its own log group, three DynamoDB actions on one table and its index, S3 Get and Put on `reports/*`, and `bedrock:InvokeModel` on one model ARN. It has no `*` anywhere.
- The bucket blocks all public access, enforces TLS, encrypts with SSE-S3 and expires objects after 7 days.
- The table has point-in-time recovery, explicit SSE and TTL.

The raw result is saved in [`docs/self_audit_result.json`](self_audit_result.json), and anyone can reproduce it by clicking **CloudSentry Self-Audit** on the live site.

For contrast, the three vulnerable presets:

| Preset | Grade | Highlights |
|---|---|---|
| Wildcard Lambda IAM | F (0/100) | 2 CRITICAL (`Action: "*"`, `Principal: "*"` trust policy) and 4 HIGH (`s3:*` on `*`, `iam:PassRole` + `iam:AttachRolePolicy` on `*`, `AmazonS3FullAccess`) |
| Unbudgeted RDS + NAT Gateway | F (24/100) | **$1,221.94/mo** estimated: Multi-AZ `db.m5.xlarge` $748.84, `m5.2xlarge` $351.17, 200/100 provisioned RCU/WCU $75.91, NAT Gateway $46.02 |
| Public S3 + Open SSH SG | F (14/100) | `PublicRead` bucket, `Principal: "*"` bucket policy, SSH 22 and MySQL 3306 open to `0.0.0.0/0` |

## 6. Free tier and cost breakdown

CloudSentry is built to cost almost nothing when idle and very little under demo traffic.

| Resource | Billing model | Idle cost | Notes |
|---|---|---|---|
| Lambda (512 MB, arm64) | Per request and GB-second | $0 | Warm audits take about 150–220 ms; a cold start is about 2 s |
| API Gateway HTTP API | Per request | $0 | Throttled at 10 rps / burst 20 to protect the credit |
| DynamoDB | On-demand | about $0 | Bytes of data; point-in-time recovery is billed per GB |
| S3 (reports) | Per GB-month | about $0 | About 0.2 MB stored; expires after 7 days |
| S3 (SAM deployment artifacts) | Per GB-month | about $0 | A few MB of deployment packages |
| CloudWatch Logs | Per GB ingested and stored | about $0 | 7-day retention on the Lambda logs |
| Amplify Hosting | Free plan | $0 | Managed firewall included; no custom WAF Web ACL |
| Bedrock (Nova Lite) | Per token | $0 when unused | About 2k tokens per audit when enabled; skipped when there are zero findings |

**No NAT Gateway, no VPC-attached Lambda, no EC2, no RDS, no provisioned capacity.**

When CloudSentry prices its *own* template under its standard usage assumptions (1M DynamoDB reads plus 1M writes, 100k Lambda invocations, 10 GB in S3, free tier not subtracted), it estimates **$1.58/month**. That's a deliberately pessimistic number. The actual idle bill is effectively zero.

## 7. Live URL and next steps

- **App:** https://cloudsentry.amplify.app
- **Health:** https://uk4cuz2vb0.execute-api.ap-southeast-2.amazonaws.com/health
- **Source code:** https://github.com/manastripathi2357-alt/AWS-Winter-League
- **Re-run the 12 live checks:**
  ```powershell
  python scripts/smoke_test.py https://uk4cuz2vb0.execute-api.ap-southeast-2.amazonaws.com
  ```

**Next steps:**
1. **Switch on live Bedrock** once the account verification hold is lifted. The executive summary and rewrites then move from fallback to Amazon Nova Lite with no redeploy.
2. **GitHub Action:** run CloudSentry on every pull request's diff and post the findings as a PR comment. The PR-diff parser already exists.
3. **Broader Terraform coverage:** resolve `locals` and simple variables before rule evaluation.
4. **More rules:** Lambda Function URLs with `AuthType: NONE`, KMS key policies, CloudTrail and GuardDuty presence, and gp2-to-gp3 volume savings.
5. **Pricing refresh job:** regenerate `pricing.py` from the Price List API on a schedule, with a diff in the PR, so the rates never drift silently.

---

*Built with AWS SAM, Lambda, API Gateway, DynamoDB, S3, Amazon Bedrock and AWS Amplify for AWS Winter League 2026.*
