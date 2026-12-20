"""CloudSentry Lambda handler: routing, CORS, persistence and error handling.

Routes (API Gateway HTTP API, payload format 2.0):
  POST /audit               run an audit, persist it, return results + presigned report URLs
  GET  /history             last 20 audits (metadata only, newest first)
  GET  /history/{auditId}   full stored audit + fresh presigned URLs
  GET  /health              service health
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
import traceback
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

import bedrock_client
import parser as cfn_parser
import pricing
import report_builder
import rules

VERSION = "1.0.0"
REGION = os.environ.get("AWS_REGION", "ap-southeast-2")
TABLE_NAME = os.environ.get("TABLE_NAME", "")
BUCKET_NAME = os.environ.get("BUCKET_NAME", "")
ALLOWED_ORIGINS = [o.strip() for o in os.environ.get("ALLOWED_ORIGIN", "*").split(",") if o.strip()]
MAX_INPUT_CHARS = 200_000
URL_EXPIRY_SECONDS = 900
TTL_DAYS = 30
GSI_NAME = "RecentIndex"
AUDIT_ID_RE = re.compile(r"^\d{14}-[0-9a-f]{8}$")

_ddb = None
_s3 = None


def _table():
    global _ddb
    if _ddb is None:
        import boto3
        _ddb = boto3.resource("dynamodb", region_name=REGION).Table(TABLE_NAME)
    return _ddb


def _s3c():
    global _s3
    if _s3 is None:
        import boto3
        from botocore.config import Config
        _s3 = boto3.client("s3", region_name=REGION,
                           config=Config(signature_version="s3v4", s3={"addressing_style": "virtual"}))
    return _s3


# --------------------------------------------------------------------------- #
# HTTP helpers
# --------------------------------------------------------------------------- #
CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*" if "*" in ALLOWED_ORIGINS else ALLOWED_ORIGINS[0],
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "content-type",
    "Access-Control-Max-Age": "600",
    "Vary": "Origin",
}


def cors_for(event: dict) -> dict[str, str]:
    """Echo the caller's Origin only if it is allow-listed (browsers accept a single origin value)."""
    origin = (event.get("headers") or {}).get("origin", "")
    if "*" not in ALLOWED_ORIGINS and origin in ALLOWED_ORIGINS:
        return {**CORS_HEADERS, "Access-Control-Allow-Origin": origin}
    return CORS_HEADERS


def _json_default(o: Any) -> Any:
    if isinstance(o, Decimal):
        return int(o) if o == o.to_integral_value() else float(o)
    return str(o)


def respond(status: int, body: Any) -> dict[str, Any]:
    return {
        "statusCode": status,
        "headers": {"Content-Type": "application/json", **CORS_HEADERS},
        "body": json.dumps(body, default=_json_default),
    }


def _log(level: str, msg: str, **kw: Any) -> None:
    print(json.dumps({"level": level, "msg": msg, **kw}, default=str))


# --------------------------------------------------------------------------- #
# core audit (pure apart from the optional Bedrock call)
# --------------------------------------------------------------------------- #
def run_audit(text: str, *, use_ai: bool | None = None, bedrock=None) -> dict[str, Any]:
    t0 = time.time()
    parsed = cfn_parser.parse(text)
    t1 = time.time()
    rule_result = rules.evaluate(parsed.resources)
    cost = pricing.estimate(parsed.resources)
    t2 = time.time()
    ai = bedrock_client.generate(rule_result, enabled=use_ai, client=bedrock)
    t3 = time.time()

    now = datetime.now(timezone.utc)
    audit_id = f"{now:%Y%m%d%H%M%S}-{uuid.uuid4().hex[:8]}"
    return {
        "audit_id": audit_id,
        "created_at": now.isoformat(timespec="seconds"),
        "version": VERSION,
        "input": {
            "format": parsed.format,
            "format_label": parsed.format_label,
            "resource_count": len(parsed.resources),
            "resource_types": sorted({r.type for r in parsed.resources}),
            "char_count": len(text),
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        },
        "risk_score": rule_result["risk_score"],
        "grade": rule_result["grade"],
        "severity_counts": rule_result["severity_counts"],
        "total_findings": rule_result["total_findings"],
        "rules_evaluated": rule_result["rules_evaluated"],
        "findings": rule_result["findings"],
        "cost": cost,
        "ai": ai,
        "warnings": parsed.warnings,
        "timings_ms": {
            "parse": int((t1 - t0) * 1000),
            "rules_and_pricing": int((t2 - t1) * 1000),
            "bedrock": int((t3 - t2) * 1000),
        },
    }


# --------------------------------------------------------------------------- #
# persistence
# --------------------------------------------------------------------------- #
def _keys(audit_id: str) -> dict[str, str]:
    return {"json": f"reports/{audit_id}/audit.json", "md": f"reports/{audit_id}/report.md"}


def presign(audit_id: str) -> dict[str, Any]:
    k = _keys(audit_id)
    s3 = _s3c()

    def url(key: str, filename: str, ctype: str) -> str:
        return s3.generate_presigned_url("get_object", ExpiresIn=URL_EXPIRY_SECONDS, Params={
            "Bucket": BUCKET_NAME, "Key": key,
            "ResponseContentDisposition": f'attachment; filename="{filename}"',
            "ResponseContentType": ctype,
        })

    return {
        "json_url": url(k["json"], f"cloudsentry-{audit_id}.json", "application/json"),
        "markdown_url": url(k["md"], f"cloudsentry-{audit_id}.md", "text/markdown"),
        "expires_in_seconds": URL_EXPIRY_SECONDS,
    }


def persist(audit: dict[str, Any]) -> None:
    k = _keys(audit["audit_id"])
    s3 = _s3c()
    s3.put_object(Bucket=BUCKET_NAME, Key=k["json"], Body=report_builder.build_json(audit).encode("utf-8"),
                  ContentType="application/json", ServerSideEncryption="AES256")
    s3.put_object(Bucket=BUCKET_NAME, Key=k["md"], Body=report_builder.build_markdown(audit).encode("utf-8"),
                  ContentType="text/markdown", ServerSideEncryption="AES256")
    created = datetime.fromisoformat(audit["created_at"])
    _table().put_item(Item={
        "audit_id": audit["audit_id"],
        "gsi_pk": "AUDIT",
        "created_at": audit["created_at"],
        "format": audit["input"]["format"],
        "format_label": audit["input"]["format_label"],
        "resource_count": audit["input"]["resource_count"],
        "risk_score": audit["risk_score"],
        "grade": audit["grade"],
        "total_findings": audit["total_findings"],
        "severity_counts": audit["severity_counts"],
        "monthly_cost_usd": Decimal(str(audit["cost"]["total_monthly_usd"])),
        "ai_source": audit["ai"]["source"],
        "s3_json_key": k["json"],
        "s3_md_key": k["md"],
        "expires_at": int((created + timedelta(days=TTL_DAYS)).timestamp()),
    })


# --------------------------------------------------------------------------- #
# routes
# --------------------------------------------------------------------------- #
def _body(event: dict) -> dict[str, Any]:
    raw = event.get("body") or ""
    if event.get("isBase64Encoded"):
        raw = base64.b64decode(raw).decode("utf-8", errors="replace")
    if not raw:
        return {}
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Body must be a JSON object.")
    return data


def post_audit(event: dict) -> dict[str, Any]:
    try:
        body = _body(event)
    except (ValueError, json.JSONDecodeError):
        return respond(400, {"error": "BAD_REQUEST", "message": "Body must be JSON: {\"template\": \"...\"}"})
    text = body.get("template")
    if not isinstance(text, str) or not text.strip():
        return respond(400, {"error": "BAD_REQUEST", "message": "Field 'template' (string) is required."})
    if len(text) > MAX_INPUT_CHARS:
        return respond(413, {"error": "TOO_LARGE", "message": f"Template exceeds {MAX_INPUT_CHARS} characters."})
    try:
        audit = run_audit(text)
    except cfn_parser.ParseError as exc:
        return respond(400, {"error": "PARSE_ERROR", "message": str(exc)})

    try:
        persist(audit)
        audit["persistence"] = {"saved": True}
        audit["reports"] = presign(audit["audit_id"])
    except Exception as exc:  # noqa: BLE001 - results are still useful without persistence
        _log("ERROR", "persistence failed", error=str(exc), audit_id=audit["audit_id"])
        audit["persistence"] = {"saved": False, "error": type(exc).__name__}
        audit["reports"] = None
    _log("INFO", "audit complete", audit_id=audit["audit_id"], grade=audit["grade"],
         findings=audit["total_findings"], ai_source=audit["ai"]["source"], timings=audit["timings_ms"])
    return respond(200, audit)


def get_history() -> dict[str, Any]:
    from boto3.dynamodb.conditions import Key

    resp = _table().query(IndexName=GSI_NAME, KeyConditionExpression=Key("gsi_pk").eq("AUDIT"),
                          ScanIndexForward=False, Limit=20)
    items = [{k: v for k, v in item.items() if k not in ("gsi_pk", "s3_json_key", "s3_md_key")}
             for item in resp.get("Items", [])]
    return respond(200, {"items": items, "count": len(items)})


def get_audit(audit_id: str) -> dict[str, Any]:
    if not AUDIT_ID_RE.match(audit_id or ""):
        return respond(400, {"error": "BAD_REQUEST", "message": "Invalid audit id."})
    item = _table().get_item(Key={"audit_id": audit_id}).get("Item")
    if not item:
        return respond(404, {"error": "NOT_FOUND", "message": "Audit not found or expired."})
    try:
        obj = _s3c().get_object(Bucket=BUCKET_NAME, Key=item["s3_json_key"])
        audit = json.loads(obj["Body"].read())
    except Exception as exc:  # noqa: BLE001 - S3 lifecycle (7 days) may have expired the report
        _log("WARN", "report object missing", audit_id=audit_id, error=type(exc).__name__)
        return respond(410, {"error": "REPORT_EXPIRED", "message": "Report files expired (7-day retention).",
                             "summary": {k: v for k, v in item.items() if k not in ("gsi_pk",)}})
    audit["persistence"] = {"saved": True}
    audit["reports"] = presign(audit_id)
    return respond(200, audit)


def health() -> dict[str, Any]:
    return respond(200, {
        "status": "ok",
        "service": "CloudSentry",
        "version": VERSION,
        "region": REGION,
        "rules_active": len(rules.RULE_CATALOG),
        "rules": rules.RULE_CATALOG,
        "bedrock_model_id": bedrock_client.MODEL_ID,
        "bedrock_enabled": os.environ.get("BEDROCK_ENABLED", "true").lower() == "true",
        "pricing_source": pricing.PRICING_SOURCE,
    })


def handler(event: dict, context: Any = None) -> dict[str, Any]:
    resp = _route(event)
    resp["headers"] = {**resp.get("headers", {}), **cors_for(event)}
    return resp


def _route(event: dict) -> dict[str, Any]:
    http = (event.get("requestContext") or {}).get("http") or {}
    method = (http.get("method") or event.get("httpMethod") or "GET").upper()
    path = event.get("rawPath") or event.get("path") or "/"
    try:
        if method == "OPTIONS":
            return {"statusCode": 204, "headers": CORS_HEADERS, "body": ""}
        if path == "/health" and method == "GET":
            return health()
        if path == "/audit" and method == "POST":
            return post_audit(event)
        if path == "/history" and method == "GET":
            return get_history()
        if path.startswith("/history/") and method == "GET":
            audit_id = (event.get("pathParameters") or {}).get("auditId") or path.rsplit("/", 1)[-1]
            return get_audit(audit_id)
        return respond(404, {"error": "NOT_FOUND", "message": f"No route for {method} {path}"})
    except Exception as exc:  # noqa: BLE001
        _log("ERROR", "unhandled", error=str(exc), trace=traceback.format_exc()[-2000:])
        return respond(500, {"error": "INTERNAL", "message": "Unexpected error; see CloudWatch logs."})
