"""Deterministic ap-southeast-2 (Sydney) monthly cost estimator.

Every dollar figure CloudSentry shows comes from this module. Amazon Bedrock is
never asked to calculate, invent or adjust prices.

Rates: AWS Price List API (service codes AmazonEC2, AmazonRDS, AWSELB, AWSLambda,
AmazonDynamoDB, AmazonS3, AmazonCloudFront), location "Asia Pacific (Sydney)",
On-Demand terms, fetched 2026-12-17. Free tier allowances are NOT subtracted.
"""
from __future__ import annotations

from typing import Any

PRICING_SOURCE = "AWS Price List API, Asia Pacific (Sydney) On-Demand, fetched 2026-12-17"
HOURS_PER_MONTH = 730

# USD per instance-hour, Linux, shared tenancy.
EC2_HOURLY = {
    "t3.micro": 0.0132, "t3.small": 0.0264, "t3.medium": 0.0528, "t3.large": 0.1056,
    "t3.xlarge": 0.2112, "t3.2xlarge": 0.4224,
    "t4g.micro": 0.0106, "t4g.small": 0.0212, "t4g.medium": 0.0424, "t4g.large": 0.0848,
    "m5.large": 0.12, "m5.xlarge": 0.24, "m5.2xlarge": 0.48, "m5.4xlarge": 0.96,
    "m6i.large": 0.12, "m6i.xlarge": 0.24, "m6i.2xlarge": 0.48,
    "m7g.large": 0.102, "m7g.xlarge": 0.204,
    "c5.large": 0.111, "c5.xlarge": 0.222, "c5.2xlarge": 0.444,
    "r5.large": 0.151, "r5.xlarge": 0.302, "r5.2xlarge": 0.604,
}

# USD per instance-hour, PostgreSQL, Single-AZ. Multi-AZ is modelled as 2x.
RDS_HOURLY = {
    "db.t3.micro": 0.028, "db.t3.small": 0.056, "db.t3.medium": 0.112, "db.t3.large": 0.224,
    "db.t3.xlarge": 0.448, "db.t3.2xlarge": 0.896,
    "db.t4g.micro": 0.025, "db.t4g.small": 0.051, "db.t4g.medium": 0.102, "db.t4g.large": 0.203,
    "db.m5.large": 0.247, "db.m5.xlarge": 0.494, "db.m5.2xlarge": 0.988, "db.m5.4xlarge": 1.976,
    "db.m6g.large": 0.221, "db.m6g.xlarge": 0.441,
    "db.r5.large": 0.30, "db.r5.xlarge": 0.60, "db.r5.2xlarge": 1.20, "db.r6g.large": 0.27,
}

RATES = {
    "nat_hour": 0.059,            # per NAT Gateway hour
    "nat_gb": 0.059,              # per GB processed
    "alb_hour": 0.0252,           # per ALB hour
    "alb_lcu_hour": 0.008,        # per LCU-hour
    "ebs_gp3_gb_month": 0.096,
    "ebs_gp2_gb_month": 0.12,
    "rds_gp2_gb_month": 0.138,    # Single-AZ; Multi-AZ modelled as 2x
    "lambda_gb_second": 0.0000166667,
    "lambda_request": 0.0000002,
    "ddb_write_request_unit": 0.00000071,
    "ddb_read_request_unit": 0.0000001425,
    "ddb_wcu_hour": 0.00074,
    "ddb_rcu_hour": 0.000148,
    "ddb_storage_gb_month": 0.285,
    "s3_standard_gb_month": 0.025,
    "cloudfront_au_gb": 0.114,
}

# Usage assumptions for usage-billed services. Stated in every response.
ASSUMPTIONS = {
    "hours_per_month": HOURS_PER_MONTH,
    "nat_gateway_gb_processed": 50,
    "alb_average_lcu": 1,
    "ec2_root_volume_gb_gp3": 8,
    "rds_default_storage_gb": 20,
    "lambda_invocations": 100_000,
    "lambda_avg_duration_ms": 200,
    "lambda_default_memory_mb": 128,
    "dynamodb_on_demand_writes": 1_000_000,
    "dynamodb_on_demand_reads": 1_000_000,
    "dynamodb_storage_gb": 1,
    "s3_storage_gb": 10,
    "cloudfront_transfer_gb": 10,
}

ASSUMPTION_NOTES = [
    f"Rates: {PRICING_SOURCE}.",
    "730 hours per month; always-on resources run 24x7.",
    "AWS Free Tier allowances are NOT subtracted (worst case for a new project).",
    "RDS prices use the PostgreSQL engine; Multi-AZ doubles instance and storage cost.",
    "NAT Gateway includes 50 GB/month processed; ALB assumes 1 LCU average.",
    "Lambda assumes 100k invocations x 200 ms per function; DynamoDB on-demand assumes 1M reads + 1M writes.",
    "S3 assumes 10 GB Standard storage; CloudFront assumes 10 GB to Australian viewers.",
    "Instance types missing from the rate table are reported as unpriced instead of guessed.",
]


def _r(x: float) -> float:
    return round(x + 1e-12, 2)


def _num(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def estimate_resource(res_type: str, props: dict[str, Any]) -> dict[str, Any] | None:
    """Return {'monthly_usd', 'basis', 'priced'} for a normalized resource, or None if not billable here."""
    a = ASSUMPTIONS
    if res_type == "AWS::EC2::Instance":
        it = props.get("InstanceType")
        if it is None:
            return {"monthly_usd": None, "priced": False, "basis": "InstanceType not set; cannot price"}
        if not isinstance(it, str):
            return {"monthly_usd": None, "priced": False, "basis": "InstanceType is dynamic; cannot price"}
        rate = EC2_HOURLY.get(it)
        if rate is None:
            return {"monthly_usd": None, "priced": False, "basis": f"{it} not in rate table"}
        compute = rate * HOURS_PER_MONTH
        disk = a["ec2_root_volume_gb_gp3"] * RATES["ebs_gp3_gb_month"]
        return {"monthly_usd": _r(compute + disk), "priced": True,
                "basis": f"{it} ${rate}/hr x 730 + {a['ec2_root_volume_gb_gp3']} GB gp3 root"}

    if res_type == "AWS::RDS::DBInstance":
        cls = props.get("DBInstanceClass")
        if not isinstance(cls, str):
            return {"monthly_usd": None, "priced": False, "basis": "DBInstanceClass is dynamic; cannot price"}
        rate = RDS_HOURLY.get(cls)
        if rate is None:
            return {"monthly_usd": None, "priced": False, "basis": f"{cls} not in rate table"}
        multi = _truthy(props.get("MultiAZ"))
        factor = 2 if multi else 1
        storage_gb = _num(props.get("AllocatedStorage"), a["rds_default_storage_gb"])
        total = rate * HOURS_PER_MONTH * factor + storage_gb * RATES["rds_gp2_gb_month"] * factor
        return {"monthly_usd": _r(total), "priced": True,
                "basis": f"{cls} ${rate}/hr x 730{' x2 (Multi-AZ)' if multi else ''} + {storage_gb:g} GB gp2"}

    if res_type == "AWS::EC2::NatGateway":
        total = RATES["nat_hour"] * HOURS_PER_MONTH + a["nat_gateway_gb_processed"] * RATES["nat_gb"]
        return {"monthly_usd": _r(total), "priced": True,
                "basis": f"${RATES['nat_hour']}/hr x 730 + {a['nat_gateway_gb_processed']} GB x ${RATES['nat_gb']}/GB"}

    if res_type == "AWS::ElasticLoadBalancingV2::LoadBalancer":
        if str(props.get("Type", "application")).lower() != "application":
            return {"monthly_usd": None, "priced": False, "basis": "Only Application Load Balancers are priced"}
        total = (RATES["alb_hour"] + a["alb_average_lcu"] * RATES["alb_lcu_hour"]) * HOURS_PER_MONTH
        return {"monthly_usd": _r(total), "priced": True,
                "basis": f"(${RATES['alb_hour']}/hr + 1 LCU x ${RATES['alb_lcu_hour']}) x 730"}

    if res_type == "AWS::EC2::Volume":
        size = _num(props.get("Size"), 8)
        vtype = str(props.get("VolumeType", "gp2"))
        rate = RATES["ebs_gp3_gb_month"] if vtype == "gp3" else RATES["ebs_gp2_gb_month"]
        return {"monthly_usd": _r(size * rate), "priced": True, "basis": f"{size:g} GB {vtype} x ${rate}/GB-month"}

    if res_type in ("AWS::Lambda::Function", "AWS::Serverless::Function"):
        mem = _num(props.get("MemorySize"), a["lambda_default_memory_mb"])
        gb_s = a["lambda_invocations"] * (a["lambda_avg_duration_ms"] / 1000) * (mem / 1024)
        total = gb_s * RATES["lambda_gb_second"] + a["lambda_invocations"] * RATES["lambda_request"]
        return {"monthly_usd": _r(total), "priced": True,
                "basis": f"100k invocations x 200 ms @ {mem:g} MB"}

    if res_type == "AWS::DynamoDB::Table":
        mode = str(props.get("BillingMode", "PROVISIONED")).upper()
        storage = a["dynamodb_storage_gb"] * RATES["ddb_storage_gb_month"]
        if mode == "PAY_PER_REQUEST":
            total = (a["dynamodb_on_demand_writes"] * RATES["ddb_write_request_unit"]
                     + a["dynamodb_on_demand_reads"] * RATES["ddb_read_request_unit"] + storage)
            return {"monthly_usd": _r(total), "priced": True, "basis": "On-demand: 1M writes + 1M reads + 1 GB"}
        pt = props.get("ProvisionedThroughput") or {}
        rcu = _num(pt.get("ReadCapacityUnits"), 5)
        wcu = _num(pt.get("WriteCapacityUnits"), 5)
        total = (rcu * RATES["ddb_rcu_hour"] + wcu * RATES["ddb_wcu_hour"]) * HOURS_PER_MONTH + storage
        return {"monthly_usd": _r(total), "priced": True,
                "basis": f"Provisioned {rcu:g} RCU + {wcu:g} WCU x 730 hr + 1 GB"}

    if res_type == "AWS::S3::Bucket":
        total = a["s3_storage_gb"] * RATES["s3_standard_gb_month"]
        return {"monthly_usd": _r(total), "priced": True, "basis": "10 GB S3 Standard"}

    if res_type == "AWS::CloudFront::Distribution":
        total = a["cloudfront_transfer_gb"] * RATES["cloudfront_au_gb"]
        return {"monthly_usd": _r(total), "priced": True, "basis": "10 GB transfer out (Australia)"}

    return None


def _truthy(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() == "true"


def estimate(resources: list) -> dict[str, Any]:
    """Price a list of parser.Resource objects. Pure function: same input, same output."""
    lines = []
    for res in resources:
        est = estimate_resource(res.type, res.properties)
        if est is None:
            continue
        lines.append({"resource_name": res.name, "resource_type": res.type, **est})
    lines.sort(key=lambda x: -(x["monthly_usd"] or 0))
    total = _r(sum(x["monthly_usd"] or 0 for x in lines))
    return {
        "currency": "USD",
        "region": "ap-southeast-2",
        "total_monthly_usd": total,
        "line_items": lines,
        "unpriced_count": sum(1 for x in lines if not x["priced"]),
        "assumptions": ASSUMPTION_NOTES,
        "assumption_values": ASSUMPTIONS,
        "source": PRICING_SOURCE,
    }
