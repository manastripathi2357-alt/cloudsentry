"""Amazon Bedrock narrative + least-privilege rewrite, with strict validation and a deterministic fallback.

Guardrails enforced in code (not just in the prompt):
  * Input to the model is only the deterministic findings and the flagged policies.
  * Output must be a JSON object matching the expected schema.
  * Any dollar/currency figure in model text is rejected (pricing comes only from pricing.py).
  * Every rewritten policy is re-checked by the deterministic IAM rules; rewrites that still
    trigger CRITICAL/HIGH findings are discarded.
  * Any error, timeout or invalid output falls back to template-based remediation. Never raises.
"""
from __future__ import annotations

import copy
import json
import os
import re
import time
from typing import Any

import rules

MODEL_ID = os.environ.get("BEDROCK_MODEL_ID", "amazon.nova-lite-v1:0")
MAX_FINDINGS_IN_PROMPT = 25
MAX_POLICIES = 3
MONEY_PATTERN = re.compile(r"(\$\s?\d|\bUSD\s?\d|\d[\d,.]*\s?(?:usd|dollars?)\b|€\s?\d|£\s?\d)", re.IGNORECASE)

SYSTEM_PROMPT = """You are CloudSentry, an AWS security reviewer.
You receive findings produced by a deterministic rule engine and the IAM policies it flagged.
Rules:
1. Ground every statement strictly in the provided findings. Do not invent findings, resources or services.
2. Never state, estimate or compute dollar amounts, prices or percentages of cost. Refer to cost only qualitatively.
3. For each flagged policy, return a least-privilege rewrite: no Action "*", no "service:*", no Resource "*" on write actions,
   no Principal "*" without a Condition. Use specific ARNs with ${AWS::Region} and ${AWS::AccountId} placeholders.
4. Respond with ONE JSON object and nothing else, matching exactly:
{"executive_summary": "<= 90 words", "key_risks": ["<= 5 short strings"],
 "policy_rewrites": [{"resource_name": "...", "location": "...", "policy": {"Version": "2012-10-17", "Statement": [...]}, "notes": "<= 40 words"}]}"""

SAFE_SERVICE_ACTIONS = {
    "s3": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
    "dynamodb": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Query"],
    "sqs": ["sqs:SendMessage", "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
    "sns": ["sns:Publish"],
    "lambda": ["lambda:InvokeFunction"],
    "logs": ["logs:CreateLogStream", "logs:PutLogEvents"],
    "secretsmanager": ["secretsmanager:GetSecretValue"],
    "kms": ["kms:Decrypt"],
    "ec2": ["ec2:DescribeInstances"],
    "iam": ["iam:GetRole"],
    "sts": ["sts:GetCallerIdentity"],
}

_client = None


def _bedrock():
    global _client
    if _client is None:
        import boto3
        from botocore.config import Config

        _client = boto3.client(
            "bedrock-runtime",
            region_name=os.environ.get("AWS_REGION", "ap-southeast-2"),
            config=Config(connect_timeout=3, read_timeout=18, retries={"max_attempts": 1, "mode": "standard"}),
        )
    return _client


# --------------------------------------------------------------------------- #
# deterministic fallback
# --------------------------------------------------------------------------- #
def _placeholder_arn(service: str) -> str:
    if service == "s3":
        return "arn:aws:s3:::REPLACE-WITH-BUCKET-NAME/*"
    if service == "iam":
        return "arn:aws:iam::${AWS::AccountId}:role/REPLACE-WITH-ROLE-NAME"
    return f"arn:aws:{service}:${{AWS::Region}}:${{AWS::AccountId}}:REPLACE-WITH-RESOURCE"


def template_rewrite(policy: dict) -> tuple[dict, list[str]]:
    """Deterministic least-privilege rewrite: narrows wildcards to placeholders the author must fill in."""
    doc = copy.deepcopy(policy) if isinstance(policy, dict) else {}
    notes: list[str] = []
    new_statements = []
    for st in rules._statements(doc):
        if str(st.get("Effect", "Allow")) != "Allow":
            new_statements.append(st)
            continue
        st = dict(st)
        actions = rules._as_list(st.get("Action"))
        if "NotAction" in st:
            st.pop("NotAction")
            notes.append("Replaced Allow+NotAction with an explicit allow-list.")
            actions = actions or ["REPLACE:WithRequiredAction"]
        if "*" in actions:
            notes.append("Replaced Action '*' with a skeleton: list only the API actions your code calls, on their exact ARNs.")
            actions = [a for a in actions if a != "*"]
            if not actions:
                skeleton = {k: v for k, v in st.items() if k not in ("Action", "Resource")}
                skeleton["Action"] = ["REPLACE-WITH-SERVICE:REPLACE-WITH-ACTION"]
                skeleton["Resource"] = [_placeholder_arn("REPLACE-WITH-SERVICE")]
                new_statements.append(skeleton)
                continue
        narrowed = []
        services = set()
        for a in actions:
            if isinstance(a, str) and a.endswith(":*"):
                svc = a.split(":", 1)[0]
                narrowed += SAFE_SERVICE_ACTIONS.get(svc, [f"{svc}:Get*", f"{svc}:List*", f"{svc}:Describe*"])
                notes.append(f"Narrowed {a} to common least-privilege actions; adjust to your code paths.")
            elif isinstance(a, str) and a.lower() in rules.ESCALATION_ANY_RESOURCE:
                notes.append(f"Removed privilege-escalation action {a}.")
                continue
            else:
                narrowed.append(a)
            if isinstance(a, str) and ":" in a:
                services.add(a.split(":", 1)[0])
        if not narrowed:
            continue
        st["Action"] = sorted(set(narrowed), key=narrowed.index) if len(narrowed) > 1 else narrowed[0]
        if "Resource" in st and "*" in rules._as_list(st.get("Resource")):
            st["Resource"] = [_placeholder_arn(s) for s in sorted(services)] or [_placeholder_arn("service")]
            notes.append("Scoped Resource '*' to explicit ARN placeholders.")
        if "Principal" in st and rules._is_public_principal(st["Principal"]) and not st.get("Condition"):
            st["Principal"] = {"AWS": "arn:aws:iam::${AWS::AccountId}:root"}
            notes.append("Replaced Principal '*' with this account; add aws:SourceArn conditions for service callers.")
        new_statements.append(st)
    doc["Version"] = "2012-10-17"
    doc["Statement"] = new_statements
    return doc, sorted(set(notes), key=notes.index)


def fallback_summary(rule_result: dict, reason: str) -> dict[str, Any]:
    counts = rule_result["severity_counts"]
    top = rule_result["findings"][:3]
    if top:
        risks = [f"{f['rule_id']} {f['title']} on {f['resource_name']}" for f in top]
        summary = (f"Deterministic audit graded this template {rule_result['grade']} "
                   f"({rule_result['risk_score']}/100) with {rule_result['total_findings']} finding(s): "
                   f"{counts['CRITICAL']} critical, {counts['HIGH']} high, {counts['MEDIUM']} medium, {counts['LOW']} low. "
                   f"Fix first: {'; '.join(risks)}.")
    else:
        risks = []
        summary = (f"Deterministic audit graded this template {rule_result['grade']} "
                   f"({rule_result['risk_score']}/100). No rule violations were detected across "
                   f"{rule_result['rules_evaluated']} IAM, data-protection, network and cost rules.")
    return {"executive_summary": summary, "key_risks": risks, "reason": reason}


def _fallback(rule_result: dict, reason: str, started: float) -> dict[str, Any]:
    fb = fallback_summary(rule_result, reason)
    rewrites = []
    for fp in rule_result["flagged_policies"][:MAX_POLICIES]:
        doc, notes = template_rewrite(fp["policy"])
        rewrites.append({"resource_name": fp["resource_name"], "location": fp["location"],
                         "original": fp["policy"], "rewritten": doc, "notes": " ".join(notes), "source": "template"})
    return {
        "source": "fallback",
        "ai_generated": False,
        "model_id": None,
        "fallback_reason": reason,
        "executive_summary": fb["executive_summary"],
        "key_risks": fb["key_risks"],
        "policy_rewrites": rewrites,
        "guardrail_events": [],
        "latency_ms": int((time.time() - started) * 1000),
    }


# --------------------------------------------------------------------------- #
# validation
# --------------------------------------------------------------------------- #
def extract_json(text: str) -> dict:
    t = text.strip()
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", t)
    start, end = t.find("{"), t.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("no JSON object in model output")
    obj = json.loads(t[start:end + 1])
    if not isinstance(obj, dict):
        raise ValueError("model output is not a JSON object")
    return obj


def _valid_policy_shape(p: Any) -> bool:
    if not isinstance(p, dict) or not isinstance(p.get("Statement"), list) or not p["Statement"]:
        return False
    for st in p["Statement"]:
        if not isinstance(st, dict) or st.get("Effect") not in ("Allow", "Deny"):
            return False
        if "Action" not in st and "NotAction" not in st:
            return False
    return True


def validate_model_output(obj: dict, rule_result: dict) -> tuple[dict[str, Any], list[str]]:
    """Return (clean_output, guardrail_events). Raises ValueError when the core schema is wrong."""
    events: list[str] = []
    summary = obj.get("executive_summary")
    risks = obj.get("key_risks", [])
    if not isinstance(summary, str) or not summary.strip():
        raise ValueError("executive_summary missing")
    if not isinstance(risks, list) or not all(isinstance(r, str) for r in risks):
        raise ValueError("key_risks must be a list of strings")

    fb = fallback_summary(rule_result, "guardrail")
    if MONEY_PATTERN.search(summary) or any(MONEY_PATTERN.search(r) for r in risks):
        events.append("Model text contained a currency figure; replaced with deterministic summary (pricing comes only from pricing.py).")
        summary, risks = fb["executive_summary"], fb["key_risks"]
    summary = " ".join(summary.split()[:120])
    risks = [r.strip()[:200] for r in risks[:5]]

    flagged = {(p["resource_name"], p["location"]): p for p in rule_result["flagged_policies"][:MAX_POLICIES]}
    by_name = {p["resource_name"]: p for p in flagged.values()}
    model_rewrites = obj.get("policy_rewrites", [])
    if not isinstance(model_rewrites, list):
        model_rewrites = []
    rewrites: list[dict[str, Any]] = []
    used: set[tuple[str, str]] = set()
    for rw in model_rewrites:
        if not isinstance(rw, dict):
            continue
        key = (rw.get("resource_name"), rw.get("location"))
        src = flagged.get(key) or by_name.get(rw.get("resource_name"))
        if src is None:
            events.append(f"Dropped rewrite for unknown resource {rw.get('resource_name')!r}.")
            continue
        key = (src["resource_name"], src["location"])
        if key in used:
            continue
        policy = rw.get("policy")
        notes = rw.get("notes") if isinstance(rw.get("notes"), str) else ""
        problems = []
        if not _valid_policy_shape(policy):
            problems.append("invalid policy JSON shape")
        else:
            residual = [f for f in rules.check_policy_document(policy) if f["severity"] in ("CRITICAL", "HIGH")]
            if residual:
                problems.append("still violates " + ", ".join(sorted({f["rule_id"] for f in residual})))
        if MONEY_PATTERN.search(notes):
            notes = ""
            events.append("Removed currency figure from rewrite notes.")
        if problems:
            doc, tnotes = template_rewrite(src["policy"])
            events.append(f"Rejected AI rewrite for {src['resource_name']} ({'; '.join(problems)}); used template rewrite.")
            rewrites.append({"resource_name": src["resource_name"], "location": src["location"], "original": src["policy"],
                             "rewritten": doc, "notes": " ".join(tnotes), "source": "template"})
        else:
            rewrites.append({"resource_name": src["resource_name"], "location": src["location"], "original": src["policy"],
                             "rewritten": policy, "notes": notes[:300], "source": "bedrock"})
        used.add(key)
    for key, src in flagged.items():
        if key not in used:
            doc, tnotes = template_rewrite(src["policy"])
            rewrites.append({"resource_name": src["resource_name"], "location": src["location"], "original": src["policy"],
                             "rewritten": doc, "notes": " ".join(tnotes), "source": "template"})
    return {"executive_summary": summary, "key_risks": risks, "policy_rewrites": rewrites}, events


# --------------------------------------------------------------------------- #
# entry point
# --------------------------------------------------------------------------- #
def _prompt_payload(rule_result: dict) -> str:
    findings = [{k: f[k] for k in ("rule_id", "severity", "resource_name", "resource_type", "pillar", "title", "evidence")}
                for f in rule_result["findings"][:MAX_FINDINGS_IN_PROMPT]]
    # strip currency figures from evidence before it reaches the model
    for f in findings:
        f["evidence"] = MONEY_PATTERN.sub("[cost-redacted]", f["evidence"])
    payload = {
        "grade": rule_result["grade"],
        "risk_score": rule_result["risk_score"],
        "severity_counts": rule_result["severity_counts"],
        "findings": findings,
        "flagged_policies": [{"resource_name": p["resource_name"], "location": p["location"], "policy": p["policy"]}
                             for p in rule_result["flagged_policies"][:MAX_POLICIES]],
    }
    return json.dumps(payload, default=str)[:24000]


def generate(rule_result: dict, *, enabled: bool | None = None, client=None) -> dict[str, Any]:
    started = time.time()
    if enabled is None:
        enabled = os.environ.get("BEDROCK_ENABLED", "true").lower() == "true"
    if not enabled:
        return _fallback(rule_result, "Bedrock disabled by configuration", started)
    if rule_result["total_findings"] == 0:
        return _fallback(rule_result, "No findings to explain; Bedrock call skipped", started)
    try:
        bedrock = client or _bedrock()
        resp = bedrock.converse(
            modelId=MODEL_ID,
            system=[{"text": SYSTEM_PROMPT}],
            messages=[{"role": "user", "content": [{"text": _prompt_payload(rule_result)}]}],
            inferenceConfig={"maxTokens": 1800, "temperature": 0},
        )
        text = "".join(part.get("text", "") for part in resp["output"]["message"]["content"])
        obj = extract_json(text)
        clean, events = validate_model_output(obj, rule_result)
    except Exception as exc:  # noqa: BLE001 - any failure degrades gracefully
        name = type(exc).__name__
        code = getattr(exc, "response", {}).get("Error", {}).get("Code") if hasattr(exc, "response") else None
        return _fallback(rule_result, f"Bedrock unavailable ({code or name}): {str(exc)[:160]}", started)
    return {
        "source": "bedrock",
        "ai_generated": True,
        "model_id": MODEL_ID,
        "fallback_reason": None,
        **clean,
        "guardrail_events": events,
        "latency_ms": int((time.time() - started) * 1000),
    }
