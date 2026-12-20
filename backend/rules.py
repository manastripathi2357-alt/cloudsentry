"""Deterministic IAM & cost-drift rule engine.

Runs before Amazon Bedrock. Every finding is produced here from the parsed
template, so the LLM can explain findings but never create or remove them.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Iterator

import pricing

SEVERITY_DEDUCTION = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

RULE_CATALOG = {
    "IAM-001": "Wildcard IAM action",
    "IAM-002": "Wildcard resource on write/admin actions",
    "IAM-003": "Public or wildcard principal without condition",
    "IAM-004": "Privilege-escalation IAM actions",
    "S3-001": "S3 bucket public access not fully blocked",
    "S3-002": "S3 bucket without explicit server-side encryption",
    "NET-001": "Security group open to the internet on sensitive ports",
    "DDB-001": "DynamoDB table missing PITR or explicit SSE",
    "COST-001": "Unbudgeted NAT Gateway",
    "COST-002": "Oversized EC2/RDS instance class",
    "COST-003": "Multi-AZ RDS doubles baseline spend",
    "COST-004": "DynamoDB provisioned capacity instead of on-demand",
}

WRITE_VERBS = (
    "Put", "Delete", "Create", "Update", "Attach", "Detach", "Modify", "Terminate", "Run", "Start", "Stop",
    "Reboot", "Remove", "Add", "Set", "Replace", "Restore", "Associate", "Disassociate", "Invoke", "Publish",
    "Send", "Write", "Batch", "Pass", "Tag", "Untag", "Upload", "Copy", "Import", "Export", "Enable", "Disable",
    "Revoke", "Authorize", "Change", "Reset", "Execute", "Admin", "Assume", "Purge", "Rotate", "Restore",
)
# Actions that do not support resource-level permissions, so Resource "*" is required by AWS.
RESOURCE_STAR_EXEMPT = {
    "xray:puttracesegments", "xray:puttelemetryrecords", "cloudwatch:putmetricdata",
    "ec2:createnetworkinterface", "ec2:deletenetworkinterface", "ec2:describenetworkinterfaces",
    "ec2:assignprivateipaddresses", "ec2:unassignprivateipaddresses",
}
ESCALATION_ANY_RESOURCE = {
    "iam:putrolepolicy", "iam:attachrolepolicy", "iam:createpolicyversion", "iam:setdefaultpolicyversion",
    "iam:updateassumerolepolicy", "iam:createaccesskey", "iam:attachuserpolicy", "iam:putuserpolicy",
    "iam:createloginprofile", "iam:updateloginprofile", "iam:addusertogroup", "iam:*",
}
ESCALATION_STAR_RESOURCE = {"iam:passrole", "sts:assumerole"}
SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 5432: "PostgreSQL", 3306: "MySQL", 6379: "Redis",
                   1433: "SQL Server", 27017: "MongoDB", 9200: "Elasticsearch"}
OPEN_CIDRS = {"0.0.0.0/0", "::/0"}


@dataclass
class Finding:
    rule_id: str
    severity: str
    resource_name: str
    resource_type: str
    pillar: str
    title: str
    evidence: list[str]
    remediation_summary: str
    score_deduction: int = 0
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["evidence"] = "; ".join(self.evidence)
        return d


class _Collector:
    def __init__(self) -> None:
        self.by_key: dict[tuple[str, str], Finding] = {}
        self.flagged_policies: dict[tuple[str, str], dict[str, Any]] = {}

    def add(self, rule_id: str, severity: str, res, pillar: str, evidence: str, remediation: str) -> None:
        key = (rule_id, res.name)
        f = self.by_key.get(key)
        if f is None:
            self.by_key[key] = Finding(rule_id, severity, res.name, res.type, pillar, RULE_CATALOG[rule_id],
                                       [evidence], remediation, SEVERITY_DEDUCTION[severity])
            return
        if evidence not in f.evidence:
            f.evidence.append(evidence)
        if SEVERITY_ORDER[severity] < SEVERITY_ORDER[f.severity]:
            f.severity = severity
            f.score_deduction = SEVERITY_DEDUCTION[severity]

    def flag_policy(self, res, location: str, doc: dict) -> None:
        self.flagged_policies.setdefault((res.name, location), {
            "resource_name": res.name, "resource_type": res.type, "location": location, "policy": doc})


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _as_list(v: Any) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _truthy(v: Any) -> bool:
    return v is True or str(v).strip().lower() == "true"


def _statements(doc: Any) -> list[dict]:
    if not isinstance(doc, dict):
        return []
    return [s for s in _as_list(doc.get("Statement")) if isinstance(s, dict)]


def _str_items(values: list) -> list[str]:
    """String entries only: intrinsic functions (dicts) are treated as specific, non-wildcard values."""
    return [v for v in values if isinstance(v, str)]


def _is_write(action: str) -> bool:
    if action == "*":
        return True
    svc, _, verb = action.partition(":")
    if verb == "*" or verb == "":
        return True
    return verb.startswith(WRITE_VERBS) or (verb.endswith("*") and any(w.startswith(verb[:-1]) for w in WRITE_VERBS))


def _is_public_principal(p: Any) -> bool:
    if p == "*":
        return True
    if isinstance(p, dict):
        return any("*" in _str_items(_as_list(v)) for v in p.values())
    return False


def iter_policy_docs(res) -> Iterator[tuple[str, dict]]:
    """Yield (location, policy_document) pairs for every IAM-style policy attached to a resource."""
    p = res.properties
    t = res.type
    if t == "AWS::IAM::Role":
        if isinstance(p.get("AssumeRolePolicyDocument"), dict):
            yield "AssumeRolePolicyDocument", p["AssumeRolePolicyDocument"]
        for i, pol in enumerate(_as_list(p.get("Policies"))):
            if isinstance(pol, dict) and isinstance(pol.get("PolicyDocument"), dict):
                yield f"Policies[{i}].PolicyDocument", pol["PolicyDocument"]
    elif t in ("AWS::IAM::Policy", "AWS::IAM::ManagedPolicy", "AWS::S3::BucketPolicy",
               "AWS::SQS::QueuePolicy", "AWS::SNS::TopicPolicy"):
        if isinstance(p.get("PolicyDocument"), dict):
            yield "PolicyDocument", p["PolicyDocument"]
    elif t == "AWS::KMS::Key":
        if isinstance(p.get("KeyPolicy"), dict):
            yield "KeyPolicy", p["KeyPolicy"]
    elif t in ("AWS::Serverless::Function", "AWS::Serverless::StateMachine"):
        pols = p.get("Policies")
        if isinstance(pols, dict) and "Statement" in pols:
            yield "Policies", pols
        else:
            for i, pol in enumerate(_as_list(pols)):
                if isinstance(pol, dict) and "Statement" in pol:
                    yield f"Policies[{i}]", pol


def _managed_policy_names(res) -> list[tuple[str, str]]:
    out = []
    for i, arn in enumerate(_as_list(res.properties.get("ManagedPolicyArns"))):
        if isinstance(arn, str):
            out.append((f"ManagedPolicyArns[{i}]", arn.rsplit("/", 1)[-1]))
    if res.type in ("AWS::Serverless::Function", "AWS::Serverless::StateMachine"):
        for i, pol in enumerate(_as_list(res.properties.get("Policies"))):
            if isinstance(pol, str):
                out.append((f"Policies[{i}]", pol.rsplit("/", 1)[-1]))
    return out


# --------------------------------------------------------------------------- #
# IAM rules
# --------------------------------------------------------------------------- #
def _check_iam(res, c: _Collector) -> None:
    for location, name in _managed_policy_names(res):
        if name in ("AdministratorAccess",):
            c.add("IAM-001", "CRITICAL", res, "Security", f"{location}: AWS managed policy {name} grants Action '*' on '*'",
                  "Replace AdministratorAccess with a customer-managed policy listing only required actions and ARNs.")
        elif name in ("PowerUserAccess", "IAMFullAccess"):
            c.add("IAM-004", "HIGH", res, "Security", f"{location}: AWS managed policy {name} enables privilege escalation",
                  "Remove broad IAM managed policies; grant specific actions on specific role ARNs.")
        elif name.endswith("FullAccess"):
            c.add("IAM-001", "HIGH", res, "Security", f"{location}: AWS managed policy {name} grants service:* access",
                  "Replace *FullAccess managed policies with scoped statements for the exact actions used.")

    for location, doc in iter_policy_docs(res):
        flagged = False
        for si, st in enumerate(_statements(doc)):
            if str(st.get("Effect", "Allow")) != "Allow":
                continue
            where = f"{location}.Statement[{si}]"
            actions = _str_items(_as_list(st.get("Action")))
            not_actions = _str_items(_as_list(st.get("NotAction")))
            resources = _str_items(_as_list(st.get("Resource")))
            lower = [a.lower() for a in actions]
            full_wildcard = "*" in actions

            # IAM-001
            if full_wildcard:
                c.add("IAM-001", "CRITICAL", res, "Security", f"{where}: Action '*'",
                      "List the exact API actions the workload calls (for example dynamodb:GetItem) instead of '*'.")
                flagged = True
            svc_wild = [a for a in actions if a != "*" and a.endswith(":*")]
            if svc_wild:
                c.add("IAM-001", "HIGH", res, "Security", f"{where}: service wildcard {', '.join(svc_wild)}",
                      "Replace service:* with the specific actions required.")
                flagged = True
            if not_actions:
                c.add("IAM-001", "HIGH", res, "Security", f"{where}: Allow with NotAction {', '.join(not_actions)} grants everything else",
                      "Use an explicit Action allow-list instead of Allow + NotAction.")
                flagged = True

            # IAM-002
            if "*" in resources and not full_wildcard:
                risky = [a for a in actions if _is_write(a) and a.lower() not in RESOURCE_STAR_EXEMPT]
                if risky:
                    c.add("IAM-002", "HIGH", res, "Security",
                          f"{where}: Resource '*' with write/admin actions {', '.join(risky[:6])}{'...' if len(risky) > 6 else ''}",
                          "Scope Resource to exact ARNs (table, bucket/prefix, function) instead of '*'.")
                    flagged = True

            # IAM-003 (resource / trust policies)
            if "Principal" in st and _is_public_principal(st["Principal"]) and not st.get("Condition"):
                c.add("IAM-003", "CRITICAL", res, "Security", f"{where}: Principal '*' with no Condition",
                      "Restrict Principal to specific accounts/services, or add conditions such as aws:SourceArn / aws:PrincipalOrgID.")
                flagged = True

            # IAM-004
            if not full_wildcard:
                esc = [a for a, lo in zip(actions, lower) if lo in ESCALATION_ANY_RESOURCE]
                if "*" in resources:
                    esc += [a for a, lo in zip(actions, lower) if lo in ESCALATION_STAR_RESOURCE]
                if esc:
                    c.add("IAM-004", "HIGH", res, "Security", f"{where}: privilege-escalation actions {', '.join(sorted(set(esc)))}",
                          "Limit iam:PassRole / sts:AssumeRole to specific role ARNs and remove policy-mutation actions from workloads.")
                    flagged = True
        if flagged:
            c.flag_policy(res, location, doc)

    if res.type == "AWS::Lambda::Permission":
        p = res.properties
        if p.get("Principal") == "*" and not p.get("SourceArn") and not p.get("SourceAccount"):
            c.add("IAM-003", "CRITICAL", res, "Security", "Principal '*' can invoke the function (no SourceArn/SourceAccount)",
                  "Set Principal to the calling service and add SourceArn/SourceAccount.")


# --------------------------------------------------------------------------- #
# Data / network rules
# --------------------------------------------------------------------------- #
def _check_s3(res, c: _Collector) -> None:
    p = res.properties
    acl = p.get("AccessControl")
    pab = p.get("PublicAccessBlockConfiguration")
    flags = ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets")
    if acl in ("PublicRead", "PublicReadWrite"):
        c.add("S3-001", "CRITICAL", res, "Security", f"AccessControl: {acl}",
              "Remove the public ACL, set OwnershipControls to BucketOwnerEnforced and enable all four Block Public Access settings.")
    if not isinstance(pab, dict):
        c.add("S3-001", "HIGH", res, "Security", "PublicAccessBlockConfiguration is not set",
              "Add PublicAccessBlockConfiguration with BlockPublicAcls, BlockPublicPolicy, IgnorePublicAcls and RestrictPublicBuckets set to true.")
    else:
        off = [f for f in flags if not _truthy(pab.get(f))]
        if off:
            c.add("S3-001", "MEDIUM", res, "Security", f"Block Public Access disabled for: {', '.join(off)}",
                  "Set all four Block Public Access settings to true.")
    if not p.get("BucketEncryption"):
        c.add("S3-002", "LOW", res, "Security",
              "BucketEncryption not declared (S3 applies SSE-S3 by default since Jan 2023, but the template does not enforce it)",
              "Declare BucketEncryption explicitly (AES256, or aws:kms with a customer-managed key for regulated data).")


def _port(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _ingress_rules(res) -> list[dict]:
    if res.type == "AWS::EC2::SecurityGroup":
        return [r for r in _as_list(res.properties.get("SecurityGroupIngress")) if isinstance(r, dict)]
    if res.type == "AWS::EC2::SecurityGroupIngress":
        p = res.properties
        cidrs = _as_list(p.get("AllCidrs")) or [p.get("CidrIp")]
        rules = [{**p, "CidrIp": c} for c in cidrs]
        if p.get("CidrIpv6"):
            rules.append({**p, "CidrIp": None})
        return rules
    return []


def _check_network(res, c: _Collector) -> None:
    for i, rule in enumerate(_ingress_rules(res)):
        cidr = rule.get("CidrIp") if rule.get("CidrIp") in OPEN_CIDRS else rule.get("CidrIpv6")
        if cidr not in OPEN_CIDRS:
            continue
        proto = str(rule.get("IpProtocol", "tcp")).lower()
        lo, hi = _port(rule.get("FromPort")), _port(rule.get("ToPort"))
        if proto in ("-1", "all") or (lo in (None, -1) and hi in (None, -1)) or (lo == 0 and hi == 65535):
            c.add("NET-001", "CRITICAL", res, "Security", f"Ingress[{i}]: all ports open to {cidr}",
                  "Restrict ingress to required ports and known CIDR ranges or security-group sources.")
            continue
        if lo is None or hi is None:
            continue
        exposed = [f"{port} ({name})" for port, name in SENSITIVE_PORTS.items() if lo <= port <= hi]
        if exposed:
            c.add("NET-001", "CRITICAL", res, "Security", f"Ingress[{i}]: {', '.join(exposed)} open to {cidr}",
                  "Close admin/database ports to the internet; use SSM Session Manager or a bastion with a fixed CIDR.")


def _check_dynamodb(res, c: _Collector) -> None:
    p = res.properties
    pitr = _truthy((p.get("PointInTimeRecoverySpecification") or {}).get("PointInTimeRecoveryEnabled"))
    sse = isinstance(p.get("SSESpecification"), dict)
    if not pitr:
        c.add("DDB-001", "MEDIUM", res, "Reliability", "PointInTimeRecoveryEnabled is not true",
              "Enable PointInTimeRecoverySpecification for 35-day continuous backups.")
    if not sse:
        c.add("DDB-001", "LOW", res, "Security",
              "SSESpecification not declared (DynamoDB encrypts at rest with an AWS owned key by default)",
              "Declare SSESpecification to make the encryption choice explicit (KMS for audit trails).")
    mode = str(p.get("BillingMode", "PROVISIONED")).upper()
    if mode != "PAY_PER_REQUEST":
        pt = p.get("ProvisionedThroughput") or {}
        rcu, wcu = _port(pt.get("ReadCapacityUnits")) or 0, _port(pt.get("WriteCapacityUnits")) or 0
        if rcu > 25 or wcu > 25:
            est = pricing.estimate_resource(res.type, p)
            sev = "HIGH" if max(rcu, wcu) >= 100 else "MEDIUM"
            c.add("COST-004", sev, res, "Cost Optimization",
                  f"PROVISIONED {rcu} RCU / {wcu} WCU billed 24x7 (~${est['monthly_usd']:.2f}/mo)",
                  "Switch BillingMode to PAY_PER_REQUEST for spiky or low traffic, or add auto scaling.")


# --------------------------------------------------------------------------- #
# Cost rules
# --------------------------------------------------------------------------- #
def _justified(res) -> bool:
    if "CostJustification" in (res.metadata or {}):
        return True
    tags = _as_list(res.properties.get("Tags"))
    return any(isinstance(t, dict) and t.get("Key") == "CostJustification" for t in tags)


def _size_rank(instance_type: str) -> int:
    size = instance_type.rsplit(".", 1)[-1]
    if size == "large":
        return 1
    if size == "metal":
        return 5
    if size.endswith("xlarge"):
        mult = size[:-6]
        return 2 + (0 if mult == "" else min(int(mult) if mult.isdigit() else 1, 32).bit_length())
    return 0


def _money(res) -> str:
    est = pricing.estimate_resource(res.type, res.properties)
    if est and est["monthly_usd"] is not None:
        return f"~${est['monthly_usd']:.2f}/mo ({est['basis']})"
    return "unpriced"


def _check_cost(res, c: _Collector) -> None:
    p = res.properties
    if res.type == "AWS::EC2::NatGateway":
        c.add("COST-001", "HIGH", res, "Cost Optimization", f"NAT Gateway billed hourly + per GB: {_money(res)}",
              "Use VPC endpoints (S3/DynamoDB gateway endpoints are free), run Lambdas outside the VPC, or share one NAT per VPC with a budget alarm.")
    if res.type in ("AWS::EC2::Instance", "AWS::RDS::DBInstance"):
        key = "InstanceType" if res.type == "AWS::EC2::Instance" else "DBInstanceClass"
        it = p.get(key)
        if isinstance(it, str) and _size_rank(it) >= 1 and not _justified(res):
            sev = "HIGH" if _size_rank(it) >= 2 else "MEDIUM"
            c.add("COST-002", sev, res, "Cost Optimization", f"{key} {it} with no CostJustification: {_money(res)}",
                  "Right-size to a burstable/Graviton class (t4g/m7g) or add a CostJustification tag or metadata entry.")
    if res.type == "AWS::RDS::DBInstance" and _truthy(p.get("MultiAZ")):
        single = pricing.estimate_resource(res.type, {**p, "MultiAZ": False})
        multi = pricing.estimate_resource(res.type, p)
        detail = (f"Multi-AZ ~${multi['monthly_usd']:.2f}/mo vs Single-AZ ~${single['monthly_usd']:.2f}/mo"
                  if single and single["monthly_usd"] is not None else "Multi-AZ doubles instance and storage cost")
        c.add("COST-003", "MEDIUM", res, "Cost Optimization", detail,
              "Keep Multi-AZ for production SLAs only; use Single-AZ for dev/test environments.")


# --------------------------------------------------------------------------- #
# entry point
# --------------------------------------------------------------------------- #
def grade_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def evaluate(resources: list) -> dict[str, Any]:
    c = _Collector()
    for res in resources:
        _check_iam(res, c)
        if res.type == "AWS::S3::Bucket":
            _check_s3(res, c)
        _check_network(res, c)
        if res.type == "AWS::DynamoDB::Table":
            _check_dynamodb(res, c)
        _check_cost(res, c)

    findings = sorted(c.by_key.values(), key=lambda f: (SEVERITY_ORDER[f.severity], f.rule_id, f.resource_name))
    score = max(0, 100 - sum(f.score_deduction for f in findings))
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITY_ORDER}
    return {
        "findings": [f.to_dict() for f in findings],
        "risk_score": score,
        "grade": grade_for(score),
        "severity_counts": counts,
        "total_findings": len(findings),
        "rules_evaluated": len(RULE_CATALOG),
        "flagged_policies": list(c.flagged_policies.values()),
    }


def check_policy_document(doc: dict) -> list[dict[str, Any]]:
    """Run the IAM rules against a single policy document (used to verify LLM rewrites)."""
    from parser import Resource  # local import to avoid a cycle at module load

    probe = Resource("rewrite", "AWS::IAM::ManagedPolicy", {"PolicyDocument": doc})
    c = _Collector()
    _check_iam(probe, c)
    return [f.to_dict() for f in c.by_key.values()]


if __name__ == "__main__":  # python rules.py path/to/template.yaml
    import json
    import sys

    import parser as cfn_parser

    with open(sys.argv[1] if len(sys.argv) > 1 else "../template.yaml", encoding="utf-8") as fh:
        parsed = cfn_parser.parse(fh.read())
    out = evaluate(parsed.resources)
    out.pop("flagged_policies")
    print(json.dumps(out, indent=2))
