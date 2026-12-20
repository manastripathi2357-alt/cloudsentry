# CloudSentry: Serverless AWS IAM & Cost Drift Auditor

CloudSentry audits infrastructure-as-code (**CloudFormation / SAM**, **scoped Terraform** and **GitHub PR diffs**) for IAM risk and cost drift. A deterministic Python rule engine produces every finding, score and dollar figure. Amazon Bedrock only explains the findings and drafts least-privilege IAM rewrites, and the same rules re-verify those rewrites.

Built for **AWS Winter League 2026**.

| | |
|---|---|
| **Live app** | https://cloudsentry.amplify.app (no login: pick a sample and press **Run Security Audit**) |
| **API endpoint** | https://uk4cuz2vb0.execute-api.ap-southeast-2.amazonaws.com (`GET /health`) |
| **Source code** | https://github.com/manastripathi2357-alt/cloudsentry |
| **Region** | `ap-southeast-2` (Sydney) |
| **Article** | [docs/BUILDER_CENTER_ARTICLE.md](docs/BUILDER_CENTER_ARTICLE.md) |
| **Architecture** | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |

## Architecture summary

```
Browser ──► AWS Amplify Hosting (React + TypeScript + Vite + Tailwind)
   │
   └──► API Gateway HTTP API (CORS allow-list, 10 rps / burst 20)
            └──► Lambda (Python 3.13, arm64, 512 MB)
                   parser.py ─► rules.py (12 rules) ─► pricing.py ─► bedrock_client.py ─► report_builder.py
                      │                                                  │
                      ├──► DynamoDB (audit history, on-demand, PITR, 30-day TTL)
                      ├──► S3 (private JSON + Markdown reports, SSE-S3, 7-day expiry, presigned 15-min GETs)
                      └──► Amazon Bedrock: Amazon Nova Lite (in-Region, on-demand, strict JSON, deterministic fallback)
```

| Route | Purpose |
|---|---|
| `POST /audit` | Parse, run the rules, price the stack, run Bedrock (with fallback), persist, and return the audit plus presigned report URLs |
| `GET /history` | Last 20 audits (metadata only, newest first, through a GSI Query) |
| `GET /history/{auditId}` | Full stored audit plus fresh presigned URLs |
| `GET /health` | Service health, Region, active rule count |

**Guardrails:**
- No LLM pricing: currency figures in model output are rejected.
- Model output must be strict JSON or the fallback is used.
- AI policy rewrites are re-checked by the rule engine.
- Any Bedrock failure uses the deterministic fallback and never causes HTTP 500.

**Bedrock status:** the Bedrock integration is implemented and unit-tested with mocked model responses. The live deployment currently runs in **deterministic fallback mode**, because the new AWS account is under an automated verification hold: Bedrock calls in `ap-southeast-2` return HTTP 400 `ValidationException: Operation not allowed`. Audits still succeed, and the Executive Summary tab states that it was written by deterministic checks, not AI. AI output turns on with no redeploy once the hold is lifted.

**Least privilege:** the Lambda role has no `Action: "*"` and no `Resource: "*"`.

## Results

| Check | Result |
|---|---|
| Unit tests (`backend/tests/test_engine.py`) | **24 / 24 passed** |
| Live smoke test (`scripts/smoke_test.py`) | **12 / 12 passed** |
| Self-audit of `template.yaml` | **Grade A, 100 / 100, 0 findings** ([docs/self_audit_result.json](docs/self_audit_result.json)) |
| `sam validate --lint` | Valid |
| Frontend `npm run build` | 0 TypeScript / Vite errors |

## Repository layout

```
template.yaml          SAM template (Lambda, HTTP API, DynamoDB, S3, IAM role, log group)
samconfig.toml         Deploy settings (stack "cloudsentry", ap-southeast-2)
amplify.jsonc          Amplify Hosting build config (builds frontend/)
backend/               Lambda code: app, parser, rules, pricing, bedrock_client, report_builder + tests
frontend/              React + TypeScript + Vite + Tailwind dashboard
samples/               Three intentionally vulnerable templates used by the presets
scripts/               smoke_test.py (live API checks), bedrock_check_event.json
docs/                  Architecture, Builder Center article, saved self-audit result
```

## Run locally

Prerequisites: Python 3.13, Node.js 22 or later, AWS SAM CLI, AWS CLI v2.

**Backend unit tests.** These need no AWS credentials:

```powershell
python -m pip install pyyaml pytest boto3
python -m pytest backend/tests/test_engine.py -q
```

**Run the rule engine against any template:**

```powershell
cd backend
python rules.py ../samples/01_wildcard_lambda_iam.yaml
```

**Frontend against the live API.** The API URL is built into `src/api.ts`. Set `VITE_API_URL` to point at another API:

```powershell
cd frontend
npm ci
npm run dev
```

> CORS on the deployed API only allows the two Amplify URLs. For local UI work against the live API, deploy with `AllowedOriginPreview=http://localhost:5173`, or use your own stack.

**Deploy your own copy:**

```powershell
sam build
sam deploy
python scripts/smoke_test.py <ApiEndpoint>
aws amplifygen3 deploy -e production
```

The second command creates the `cloudsentry` stack in `ap-southeast-2`. The live smoke test should report 12/12. Set the frontend's API URL before the Amplify deploy.

## Cost

Every resource is billed per request or kept in the free tier: no NAT Gateway, VPC, EC2 or RDS. **Idle cost is about $0/month.** See the cost section of the [article](docs/BUILDER_CENTER_ARTICLE.md#6-free-tier-and-cost-breakdown).

**Cleanup**, after judging:

```powershell
sam delete --stack-name cloudsentry --region ap-southeast-2
aws amplifygen3 app delete --app cloudsentry --region ap-southeast-2
```
