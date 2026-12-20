"""Live smoke test for a deployed CloudSentry API.

Usage: python scripts/smoke_test.py https://<api-id>.execute-api.ap-southeast-2.amazonaws.com
Writes the self-audit result to docs/self_audit_result.json.
"""
from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
API = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else ""
results: list[tuple[str, bool, str]] = []


def call(method: str, path: str, body: dict | None = None, url: str | None = None, origin: str | None = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url or API + path, data=data, method=method,
                                 headers={"content-type": "application/json", **({"Origin": origin} if origin else {})})
    t = time.time()
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            return r.status, r.read(), dict(r.headers), int((time.time() - t) * 1000)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers), int((time.time() - t) * 1000)


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")


def main() -> int:
    if not API:
        print(__doc__)
        return 2
    s, b, h, ms = call("GET", "/health", origin="https://example.com")
    health = json.loads(b) if s == 200 else {}
    check("GET /health", s == 200 and health.get("rules_active", 0) >= 12,
          f"{s} {ms}ms rules={health.get('rules_active')} cors={h.get('access-control-allow-origin') or h.get('Access-Control-Allow-Origin')}")

    cases = {
        "01_wildcard_lambda_iam.yaml": {"IAM-001", "IAM-002", "IAM-003", "IAM-004"},
        "02_unbudgeted_vpc_rds_nat.yaml": {"COST-001", "COST-002", "COST-003", "COST-004"},
        "03_public_s3_open_sg.yaml": {"S3-001", "S3-002", "IAM-003", "NET-001"},
    }
    audit_ids = []
    for name, expected in cases.items():
        text = (ROOT / "samples" / name).read_text(encoding="utf-8")
        s, b, _, ms = call("POST", "/audit", {"template": text})
        body = json.loads(b) if b else {}
        got = {f["rule_id"] for f in body.get("findings", [])}
        check(f"POST /audit {name}", s == 200 and expected <= got and body.get("persistence", {}).get("saved") is True,
              f"{s} {ms}ms grade={body.get('grade')} score={body.get('risk_score')} cost=${body.get('cost', {}).get('total_monthly_usd')} "
              f"ai={body.get('ai', {}).get('source')}")
        if s == 200:
            audit_ids.append(body["audit_id"])
            if body.get("ai", {}).get("fallback_reason"):
                print(f"      ai fallback: {body['ai']['fallback_reason'][:140]}")

    text = (ROOT / "template.yaml").read_text(encoding="utf-8")
    s, b, _, ms = call("POST", "/audit", {"template": text})
    self_audit = json.loads(b) if b else {}
    hi = self_audit.get("severity_counts", {})
    check("POST /audit template.yaml (self-audit)", s == 200 and hi.get("CRITICAL") == 0 and hi.get("HIGH") == 0,
          f"{s} {ms}ms grade={self_audit.get('grade')} score={self_audit.get('risk_score')}")
    if s == 200:
        audit_ids.append(self_audit["audit_id"])
        out = ROOT / "docs" / "self_audit_result.json"
        out.parent.mkdir(exist_ok=True)
        out.write_text(json.dumps({k: v for k, v in self_audit.items() if k != "reports"}, indent=2), encoding="utf-8")

    s, b, _, _ = call("POST", "/audit", {"template": "not: [valid"})
    check("POST /audit invalid input -> 400", s == 400, str(s))

    s, b, _, ms = call("GET", "/history")
    items = json.loads(b).get("items", []) if s == 200 else []
    listed = {i["audit_id"] for i in items}
    check("GET /history persists audits", s == 200 and set(audit_ids) <= listed, f"{s} {ms}ms count={len(items)}")
    newest_first = [i["created_at"] for i in items] == sorted((i["created_at"] for i in items), reverse=True)
    check("GET /history newest first", newest_first)

    if audit_ids:
        s, b, _, ms = call("GET", f"/history/{audit_ids[0]}")
        full = json.loads(b) if s == 200 else {}
        check("GET /history/{id}", s == 200 and full.get("audit_id") == audit_ids[0] and full.get("findings"), f"{s} {ms}ms")
        reports = full.get("reports") or {}
        for kind in ("json_url", "markdown_url"):
            if not reports.get(kind):
                check(f"presigned {kind}", False, "missing")
                continue
            s, b, h, ms = call("GET", "", url=reports[kind])
            content_ok = (kind == "json_url" and json.loads(b).get("audit_id") == audit_ids[0]) or \
                         (kind == "markdown_url" and b.startswith(b"# CloudSentry Audit Report"))
            check(f"presigned {kind} download", s == 200 and content_ok,
                  f"{s} {ms}ms {len(b)} bytes {h.get('Content-Disposition') or h.get('content-disposition')}")

    s, _, _, _ = call("GET", "/history/not-an-id")
    check("GET /history/{bad id} -> 400", s == 400, str(s))

    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
