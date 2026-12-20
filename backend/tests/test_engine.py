"""CloudSentry engine tests: parser, rules, pricing, Bedrock fallback and handler.

Run from the repo root:  python -m pytest backend/tests/test_engine.py -q
No AWS credentials or network access are needed.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
os.environ.setdefault("BEDROCK_ENABLED", "false")

import app  # noqa: E402
import bedrock_client  # noqa: E402
import parser as cfn_parser  # noqa: E402
import pricing  # noqa: E402
import rules  # noqa: E402

SAMPLES = ROOT / "samples"


def audit_file(name: str) -> dict:
    parsed = cfn_parser.parse((SAMPLES / name).read_text(encoding="utf-8"))
    return rules.evaluate(parsed.resources)


def ids(result: dict) -> set[str]:
    return {f["rule_id"] for f in result["findings"]}


# --------------------------------------------------------------------------- parser
def test_cfn_short_tags_parse_without_constructor_error():
    text = """
Parameters:
  Env: {Type: String, Default: prod}
Resources:
  Fn:
    Type: AWS::Lambda::Function
    Properties:
      Role: !GetAtt Role.Arn
      FunctionName: !Sub "${AWS::StackName}-fn"
      Description: !Join ["-", [a, !Ref Env]]
      Handler: !If [IsProd, a.handler, b.handler]
      Runtime: !Select [0, !Split [",", "python3.13,python3.12"]]
      Code: {ZipFile: !FindInMap [M, !Ref "AWS::Region", Code]}
      KmsKeyArn: !ImportValue shared-key
  Role:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: 2012-10-17
        Statement: [{Effect: Allow, Principal: {Service: lambda.amazonaws.com}, Action: sts:AssumeRole}]
"""
    parsed = cfn_parser.parse(text)
    assert parsed.format == "cloudformation"
    fn = next(r for r in parsed.resources if r.name == "Fn")
    assert fn.properties["Role"] == {"Fn::GetAtt": ["Role", "Arn"]}
    assert fn.properties["FunctionName"] == {"Fn::Sub": "${AWS::StackName}-fn"}
    assert fn.properties["Description"] == {"Fn::Join": ["-", ["a", "prod"]]}  # Ref to parameter resolved
    assert "Fn::If" in fn.properties["Handler"]
    assert "Fn::Select" in fn.properties["Runtime"]
    assert "Fn::ImportValue" in fn.properties["KmsKeyArn"]
    role = next(r for r in parsed.resources if r.name == "Role")
    assert role.properties["AssumeRolePolicyDocument"]["Version"] == "2012-10-17"  # not a datetime.date
    json.dumps([r.properties for r in parsed.resources])  # serializable


def test_json_template_and_parse_errors():
    parsed = cfn_parser.parse(json.dumps({"Resources": {"B": {"Type": "AWS::S3::Bucket"}}}))
    assert parsed.resources[0].type == "AWS::S3::Bucket"
    with pytest.raises(cfn_parser.ParseError):
        cfn_parser.parse("just: [unbalanced")
    with pytest.raises(cfn_parser.ParseError):
        cfn_parser.parse("foo: bar")
    with pytest.raises(cfn_parser.ParseError):
        cfn_parser.parse("   ")


def test_terraform_scoped_parsing_and_warnings():
    tf = '''
resource "aws_iam_policy" "admin" {
  name   = "admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["iam:PassRole"]
    resources = ["*"]
  }
}

resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  dynamic "egress" {
    for_each = var.rules
    content {}
  }
}

resource "aws_nat_gateway" "nat" {
  subnet_id = aws_subnet.public.id
}

resource "aws_kinesis_stream" "s" {
  name = "x"
}
'''
    parsed = cfn_parser.parse(tf)
    assert parsed.format == "terraform"
    result = rules.evaluate(parsed.resources)
    assert {"IAM-001", "IAM-004", "NET-001", "COST-001"} <= ids(result)
    codes = {w["code"] for w in parsed.warnings}
    assert "TF_DYNAMIC" in codes and "TF_NOT_ANALYZED" in codes


def test_terraform_dynamic_policy_warns_not_crash():
    tf = 'resource "aws_iam_policy" "p" {\n  policy = local.policy_json\n}\n'
    parsed = cfn_parser.parse(tf)
    assert any(w["code"] == "TF_UNRESOLVED_POLICY" for w in parsed.warnings)
    assert rules.evaluate(parsed.resources)["total_findings"] == 0


def test_pr_diff_extracts_added_lines_only():
    diff = """diff --git a/infra/template.yaml b/infra/template.yaml
index 1..2 100644
--- a/infra/template.yaml
+++ b/infra/template.yaml
@@ -1,3 +1,12 @@
 Resources:
-  Old:
-    Type: AWS::S3::Bucket
+  Nat:
+    Type: AWS::EC2::NatGateway
+    Properties:
+      SubnetId: subnet-123
+  Open:
+    Type: AWS::EC2::SecurityGroup
+    Properties:
+      SecurityGroupIngress:
+        - {IpProtocol: tcp, FromPort: 3389, ToPort: 3389, CidrIp: 0.0.0.0/0}
"""
    parsed = cfn_parser.parse(diff)
    assert parsed.format == "pr_diff"
    names = {r.name for r in parsed.resources}
    assert names == {"Nat", "Open"}  # removed "Old" bucket is ignored
    assert {"COST-001", "NET-001"} <= ids(rules.evaluate(parsed.resources))


# --------------------------------------------------------------------------- rules
def test_sample_01_wildcard_iam():
    r = audit_file("01_wildcard_lambda_iam.yaml")
    assert {"IAM-001", "IAM-002", "IAM-003", "IAM-004"} <= ids(r)
    crit = [f for f in r["findings"] if f["rule_id"] == "IAM-001" and f["resource_name"] == "OrdersFunction"]
    assert crit and crit[0]["severity"] == "CRITICAL"
    assert r["flagged_policies"], "flagged IAM policies must be passed to the rewrite step"
    assert r["grade"] == "F"


def test_sample_02_cost_drift():
    r = audit_file("02_unbudgeted_vpc_rds_nat.yaml")
    assert {"COST-001", "COST-002", "COST-003", "COST-004", "DDB-001"} <= ids(r)


def test_sample_03_public_s3_and_open_sg():
    r = audit_file("03_public_s3_open_sg.yaml")
    assert {"S3-001", "S3-002", "IAM-003", "NET-001", "DDB-001"} <= ids(r)
    s3 = next(f for f in r["findings"] if f["rule_id"] == "S3-001")
    assert s3["severity"] == "CRITICAL"
    net = next(f for f in r["findings"] if f["rule_id"] == "NET-001")
    assert "22 (SSH)" in net["evidence"] and "3306 (MySQL)" in net["evidence"] and "443" not in net["evidence"]


def test_every_finding_has_required_fields_and_score_math():
    for name in ("01_wildcard_lambda_iam.yaml", "02_unbudgeted_vpc_rds_nat.yaml", "03_public_s3_open_sg.yaml"):
        r = audit_file(name)
        for f in r["findings"]:
            for key in ("rule_id", "severity", "resource_name", "pillar", "evidence", "remediation_summary", "score_deduction"):
                assert f[key] not in (None, ""), (name, key)
            assert f["severity"] in rules.SEVERITY_DEDUCTION
            assert f["pillar"] in ("Security", "Cost Optimization", "Reliability")
        assert r["risk_score"] == max(0, 100 - sum(f["score_deduction"] for f in r["findings"]))
        assert 0 <= r["risk_score"] <= 100


def test_at_least_twelve_rules():
    assert len(rules.RULE_CATALOG) >= 12


def test_deny_statements_and_exempt_actions_not_flagged():
    doc = {"Statement": [
        {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*"},
        {"Effect": "Allow", "Action": ["xray:PutTraceSegments", "cloudwatch:PutMetricData"], "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
    ]}
    assert rules.check_policy_document(doc) == []


def test_self_audit_has_no_critical_or_high():
    parsed = cfn_parser.parse((ROOT / "template.yaml").read_text(encoding="utf-8"))
    r = rules.evaluate(parsed.resources)
    bad = [f for f in r["findings"] if f["severity"] in ("CRITICAL", "HIGH")]
    assert bad == [], bad
    assert r["grade"] == "A"


# --------------------------------------------------------------------------- pricing
def test_pricing_deterministic_and_nonzero():
    parsed = cfn_parser.parse((SAMPLES / "02_unbudgeted_vpc_rds_nat.yaml").read_text(encoding="utf-8"))
    a = pricing.estimate(parsed.resources)
    b = pricing.estimate(parsed.resources)
    assert a == b
    assert a["total_monthly_usd"] > 0
    items = {li["resource_name"]: li for li in a["line_items"]}
    assert items["NatGateway"]["monthly_usd"] == round(0.059 * 730 + 50 * 0.059, 2)  # 46.02
    # db.m5.xlarge Multi-AZ: (0.494*730 + 100*0.138) * 2
    assert items["AppDatabase"]["monthly_usd"] == round((0.494 * 730 + 100 * 0.138) * 2, 2)
    assert items["ReportingServer"]["monthly_usd"] == round(0.48 * 730 + 8 * 0.096, 2)
    assert a["assumptions"] and "Price List API" in a["source"]


def test_unknown_instance_is_unpriced_not_guessed():
    res = cfn_parser.Resource("X", "AWS::EC2::Instance", {"InstanceType": "z9.mega"})
    est = pricing.estimate([res])
    assert est["line_items"][0]["monthly_usd"] is None and est["unpriced_count"] == 1


# --------------------------------------------------------------------------- bedrock + fallback
class _FailingClient:
    def converse(self, **_):
        from botocore.exceptions import ClientError
        raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "nope"}}, "Converse")


class _TextClient:
    def __init__(self, text: str):
        self.text = text

    def converse(self, **_):
        return {"output": {"message": {"content": [{"text": self.text}]}}}


def _sample01():
    return audit_file("01_wildcard_lambda_iam.yaml")


def test_bedrock_failure_falls_back_cleanly():
    out = bedrock_client.generate(_sample01(), enabled=True, client=_FailingClient())
    assert out["source"] == "fallback" and out["ai_generated"] is False
    assert "AccessDeniedException" in out["fallback_reason"]
    assert out["executive_summary"] and "$" not in out["executive_summary"]
    assert out["policy_rewrites"] and all(rw["source"] == "template" for rw in out["policy_rewrites"])
    for rw in out["policy_rewrites"]:
        residual = [f for f in rules.check_policy_document(rw["rewritten"]) if f["severity"] in ("CRITICAL", "HIGH")]
        assert residual == [], (rw["resource_name"], residual)


def test_action_star_rewrite_is_a_skeleton_not_empty():
    doc, notes = bedrock_client.template_rewrite({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    assert len(doc["Statement"]) == 1
    assert doc["Statement"][0]["Action"] == ["REPLACE-WITH-SERVICE:REPLACE-WITH-ACTION"]
    assert rules.check_policy_document(doc) == []
    assert notes


def test_invalid_json_falls_back():
    out = bedrock_client.generate(_sample01(), enabled=True, client=_TextClient("Sure! Here is my analysis..."))
    assert out["source"] == "fallback"


def test_money_in_model_text_is_rejected():
    model = {"executive_summary": "Fixing this saves $4,200 per month.", "key_risks": ["x"], "policy_rewrites": []}
    out = bedrock_client.generate(_sample01(), enabled=True, client=_TextClient(json.dumps(model)))
    assert out["source"] == "bedrock"
    assert "$" not in out["executive_summary"]
    assert any("currency" in e for e in out["guardrail_events"])


def test_overbroad_ai_rewrite_is_rejected():
    r = _sample01()
    fp = r["flagged_policies"][0]
    model = {"executive_summary": "Wildcard IAM grants full account access.", "key_risks": ["Wildcard IAM"],
             "policy_rewrites": [{"resource_name": fp["resource_name"], "location": fp["location"],
                                  "policy": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
                                  "notes": "same"}]}
    out = bedrock_client.generate(r, enabled=True, client=_TextClient("```json\n" + json.dumps(model) + "\n```"))
    rw = next(x for x in out["policy_rewrites"] if x["resource_name"] == fp["resource_name"] and x["location"] == fp["location"])
    assert rw["source"] == "template"
    assert any("Rejected AI rewrite" in e for e in out["guardrail_events"])


def test_good_ai_rewrite_is_kept():
    r = _sample01()
    fp = r["flagged_policies"][0]
    good = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["dynamodb:PutItem"],
            "Resource": "arn:aws:dynamodb:${AWS::Region}:${AWS::AccountId}:table/Orders"}]}
    model = {"executive_summary": "Wildcard IAM lets the function call any API.", "key_risks": ["Wildcard IAM"],
             "policy_rewrites": [{"resource_name": fp["resource_name"], "location": fp["location"], "policy": good, "notes": "ok"}]}
    out = bedrock_client.generate(r, enabled=True, client=_TextClient(json.dumps(model)))
    rw = next(x for x in out["policy_rewrites"] if x["location"] == fp["location"] and x["resource_name"] == fp["resource_name"])
    assert rw["source"] == "bedrock" and rw["rewritten"] == good


# --------------------------------------------------------------------------- handler
def _event(method: str, path: str, body: dict | None = None, path_params: dict | None = None) -> dict:
    return {"rawPath": path, "requestContext": {"http": {"method": method}},
            "body": json.dumps(body) if body is not None else None, "pathParameters": path_params}


def test_handler_audit_never_500_when_bedrock_and_storage_fail(monkeypatch):
    monkeypatch.setattr(bedrock_client, "_bedrock", lambda: _FailingClient())
    monkeypatch.setenv("BEDROCK_ENABLED", "true")

    def boom(_):
        raise RuntimeError("no aws here")
    monkeypatch.setattr(app, "persist", boom)
    text = (SAMPLES / "01_wildcard_lambda_iam.yaml").read_text(encoding="utf-8")
    resp = app.handler(_event("POST", "/audit", {"template": text}))
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["ai"]["source"] == "fallback" and body["persistence"]["saved"] is False
    assert resp["headers"]["Access-Control-Allow-Origin"]


def test_handler_validation_and_routes():
    assert app.handler(_event("POST", "/audit", {"template": ""}))["statusCode"] == 400
    assert app.handler(_event("POST", "/audit", {"template": "foo: bar"}))["statusCode"] == 400
    assert app.handler(_event("OPTIONS", "/audit"))["statusCode"] == 204
    assert app.handler(_event("GET", "/nope"))["statusCode"] == 404
    assert app.handler(_event("GET", "/history/../../etc", path_params={"auditId": "../../etc"}))["statusCode"] == 400
    health = json.loads(app.handler(_event("GET", "/health"))["body"])
    assert health["status"] == "ok" and health["rules_active"] >= 12


def test_cors_echoes_only_allowlisted_origin(monkeypatch):
    monkeypatch.setattr(app, "ALLOWED_ORIGINS", ["https://cloudsentry.amplify.app", "https://preview-x--cloudsentry.amplify.app"])
    ev = _event("GET", "/health")
    ev["headers"] = {"origin": "https://preview-x--cloudsentry.amplify.app"}
    assert app.handler(ev)["headers"]["Access-Control-Allow-Origin"] == "https://preview-x--cloudsentry.amplify.app"
    ev["headers"] = {"origin": "https://evil.example"}
    assert app.handler(ev)["headers"]["Access-Control-Allow-Origin"] != "https://evil.example"


def test_reports_render():
    import report_builder

    audit = app.run_audit((SAMPLES / "02_unbudgeted_vpc_rds_nat.yaml").read_text(encoding="utf-8"), use_ai=False)
    md = report_builder.build_markdown(audit)
    assert "# CloudSentry Audit Report" in md and "COST-001" in md and "Assumptions" in md
    assert json.loads(report_builder.build_json(audit))["audit_id"] == audit["audit_id"]
