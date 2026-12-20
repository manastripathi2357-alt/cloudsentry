"""Input parsing for CloudSentry.

Primary format (deterministic): AWS CloudFormation / SAM in YAML or JSON.
Secondary format (best effort, scoped): Terraform HCL `resource` blocks and
`data "aws_iam_policy_document"` blocks only. Anything else produces a
structured warning; the parser never invents resources.
Also accepts a unified GitHub PR diff and audits the added (+) lines.

Every resource is normalized to a CloudFormation-style Resource(name, type,
properties) so a single rule engine covers all formats.
"""
from __future__ import annotations

import json
import re
import textwrap
from dataclasses import dataclass, field
from typing import Any

import yaml

FORMAT_LABELS = {
    "cloudformation": "SAM / CloudFormation",
    "terraform": "Terraform (Scoped)",
    "pr_diff": "PR Diff",
}


class ParseError(ValueError):
    """Raised when the input cannot be parsed at all (returned to the client as HTTP 400)."""


@dataclass
class Resource:
    name: str
    type: str
    properties: dict[str, Any]
    metadata: dict[str, Any] = field(default_factory=dict)
    source_type: str | None = None  # original Terraform type, when applicable


@dataclass
class ParseResult:
    format: str
    resources: list[Resource]
    warnings: list[dict[str, str]]
    parameters: dict[str, Any] = field(default_factory=dict)

    @property
    def format_label(self) -> str:
        return FORMAT_LABELS[self.format]


def _warn(code: str, message: str) -> dict[str, str]:
    return {"code": code, "message": message}


# --------------------------------------------------------------------------- #
# CloudFormation / SAM
# --------------------------------------------------------------------------- #
class CfnLoader(yaml.SafeLoader):
    """SafeLoader that understands CloudFormation short-form intrinsic tags."""


# Keep ISO dates such as `Version: 2012-10-17` as strings.
CfnLoader.yaml_implicit_resolvers = {
    key: [r for r in resolvers if r[0] != "tag:yaml.org,2002:timestamp"]
    for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def _cfn_tag(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> dict[str, Any]:
    if isinstance(node, yaml.ScalarNode):
        value: Any = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)
    if suffix == "Ref":
        return {"Ref": value}
    if suffix == "Condition":
        return {"Condition": value}
    if suffix == "GetAtt" and isinstance(value, str):
        value = value.split(".", 1)
    return {f"Fn::{suffix}": value}


CfnLoader.add_multi_constructor("!", _cfn_tag)


def _resolve_param_refs(obj: Any, params: dict[str, Any]) -> Any:
    """Replace {"Ref": Param} with the parameter's Default so rules can see real values."""
    if isinstance(obj, dict):
        if set(obj) == {"Ref"} and isinstance(obj["Ref"], str) and obj["Ref"] in params:
            default = params[obj["Ref"]]
            return default if default is not None else obj
        return {k: _resolve_param_refs(v, params) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_resolve_param_refs(v, params) for v in obj]
    return obj


def _looks_like_resources(d: dict) -> bool:
    return bool(d) and all(isinstance(v, dict) and isinstance(v.get("Type"), str) for v in d.values())


def parse_cloudformation(text: str, *, lenient: bool = False) -> ParseResult:
    stripped = text.strip()
    if not stripped:
        raise ParseError("Input is empty.")
    try:
        if stripped.startswith("{"):
            doc = json.loads(stripped)
        else:
            doc = yaml.load(stripped, Loader=CfnLoader)  # noqa: S506 - SafeLoader subclass
    except (yaml.YAMLError, json.JSONDecodeError) as exc:
        if lenient:
            try:
                doc = yaml.load(textwrap.dedent(text), Loader=CfnLoader)  # noqa: S506
            except yaml.YAMLError:
                raise ParseError(f"Could not parse YAML/JSON: {str(exc).splitlines()[0]}") from exc
        else:
            raise ParseError(f"Could not parse YAML/JSON: {str(exc).splitlines()[0]}") from exc

    if not isinstance(doc, dict):
        raise ParseError("Template must be a YAML/JSON object with a Resources section.")

    warnings: list[dict[str, str]] = []
    resources_block = doc.get("Resources")
    if not isinstance(resources_block, dict):
        if _looks_like_resources(doc):
            resources_block = doc
            warnings.append(_warn("FRAGMENT", "No Resources section; treated top-level keys as resources."))
        else:
            raise ParseError("No 'Resources' section found. Paste a CloudFormation/SAM template, "
                             "Terraform resource blocks, or a PR diff.")

    params: dict[str, Any] = {}
    for pname, pbody in (doc.get("Parameters") or {}).items():
        if isinstance(pbody, dict):
            params[pname] = pbody.get("Default")

    resources: list[Resource] = []
    for name, body in resources_block.items():
        if not isinstance(body, dict) or not isinstance(body.get("Type"), str):
            warnings.append(_warn("SKIPPED_RESOURCE", f"Resource '{name}' has no Type and was skipped."))
            continue
        props = body.get("Properties") or {}
        if not isinstance(props, dict):
            props = {}
        resources.append(Resource(
            name=str(name),
            type=body["Type"],
            properties=_resolve_param_refs(props, params),
            metadata=body.get("Metadata") or {},
        ))
    if not resources:
        warnings.append(_warn("NO_RESOURCES", "The template contains no resources to audit."))
    return ParseResult("cloudformation", resources, warnings, params)


# --------------------------------------------------------------------------- #
# Terraform (scoped)
# --------------------------------------------------------------------------- #
_TF_BLOCK = re.compile(r'^[ \t]*(resource|data)[ \t]+"([\w-]+)"[ \t]+"([\w-]+)"[ \t]*\{', re.MULTILINE)
_IDENT = re.compile(r"[A-Za-z_][\w-]*")


def _match_brace(s: str, open_idx: int) -> int:
    """Index of the brace closing s[open_idx]; ignores braces inside strings and comments."""
    depth, i, n = 0, open_idx, len(s)
    while i < n:
        c = s[i]
        if c == '"':
            i += 1
            while i < n and s[i] != '"':
                i += 2 if s[i] == "\\" else 1
        elif c == "#" or s.startswith("//", i):
            while i < n and s[i] != "\n":
                i += 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ParseError("Unbalanced braces in Terraform input.")


def _read_value(s: str, i: int) -> tuple[str, int]:
    """Read an attribute value starting at s[i] until end of line at bracket depth 0."""
    heredoc = re.match(r"<<-?(\w+)[ \t]*\n", s[i:])
    if heredoc:
        term = heredoc.group(1)
        start = i + heredoc.end()
        end_m = re.compile(rf"^[ \t]*{re.escape(term)}[ \t]*$", re.MULTILINE).search(s, start)
        if not end_m:
            raise ParseError(f"Unterminated heredoc <<{term}.")
        return "<<HEREDOC>>" + s[start:end_m.start()], end_m.end()
    depth, j, n = 0, i, len(s)
    while j < n:
        c = s[j]
        if c == '"':
            j += 1
            while j < n and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "\n" and depth <= 0:
            break
        j += 1
    return s[i:j].strip(), j


def _hcl_to_json(src: str) -> Any:
    """Best-effort conversion of an HCL object/list literal to Python. Raises ValueError on failure."""
    s = re.sub(r"(?m)#.*$|//.*$", "", src)
    s = re.sub(r'(?m)(^|[{,\s])([A-Za-z_][\w-]*)\s*=(?!=)\s*', r'\1"\2": ', s)
    s = re.sub(r'"\s*=(?!=)\s*', '": ', s)
    # quote bare references like aws_s3_bucket.b.arn
    s = re.sub(r'(?<=[\[:,\s])([A-Za-z_][\w-]*(?:\.[\w\-\*\[\]]+)+)(?=\s*[,\]\}\n])', r'"${\1}"', s)
    s = re.sub(r'([\]\}"\d]|true|false|null)[ \t]*\n(\s*["\{\[])', r"\1,\n\2", s)
    s = re.sub(r",\s*([}\]])", r"\1", s)
    return json.loads(s)


def _hcl_value(raw: str) -> Any:
    if raw.startswith("<<HEREDOC>>"):
        body = raw[len("<<HEREDOC>>"):]
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            return body
    if re.fullmatch(r'"(?:[^"\\]|\\.)*"', raw):
        inner = raw[1:-1]
        if "${" in inner:
            return {"__expr__": raw}
        return json.loads(raw)
    if re.fullmatch(r"-?\d+(\.\d+)?", raw):
        return float(raw) if "." in raw else int(raw)
    if raw in ("true", "false"):
        return raw == "true"
    if raw == "null":
        return None
    if raw.startswith("jsonencode(") and raw.endswith(")"):
        try:
            return _hcl_to_json(raw[len("jsonencode("):-1])
        except ValueError:
            return {"__expr__": raw}
    if raw[:1] in "[{":
        try:
            return _hcl_to_json(raw)
        except ValueError:
            return {"__expr__": raw}
    return {"__expr__": raw}


def _parse_hcl_body(s: str, warnings: list, ctx: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c.isspace():
            i += 1
            continue
        if c == "#" or s.startswith("//", i):
            while i < n and s[i] != "\n":
                i += 1
            continue
        if s.startswith("/*", i):
            end = s.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        m = _IDENT.match(s, i)
        if not m:
            i += 1
            continue
        key = m.group(0)
        i = m.end()
        while i < n and s[i] in " \t":
            i += 1
        if i < n and s[i] == "=" and not s.startswith("==", i):
            i += 1
            while i < n and s[i] in " \t":
                i += 1
            raw, i = _read_value(s, i)
            if key in ("for_each", "count"):
                warnings.append(_warn("TF_DYNAMIC", f"{ctx}: '{key}' meta-argument found; analyzed as a single instance."))
            out[key] = _hcl_value(raw)
            continue
        # nested block, possibly with labels: name "label" {
        brace = s.find("{", i)
        if brace < 0:
            break
        labels = s[i:brace].strip()
        if "\n" in labels:  # not a block header; skip the line
            i = s.find("\n", i) + 1 or n
            continue
        close = _match_brace(s, brace)
        if key == "dynamic":
            warnings.append(_warn("TF_DYNAMIC", f"{ctx}: 'dynamic {labels}' block cannot be evaluated statically and was skipped."))
        else:
            out.setdefault(key, []).append(_parse_hcl_body(s[brace + 1:close], warnings, ctx))
        i = close + 1
    return out


def _first(block: dict, key: str) -> dict:
    v = block.get(key)
    return v[0] if isinstance(v, list) and v and isinstance(v[0], dict) else {}


def _as_list(v: Any) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _policy_value(v: Any, ctx: str, warnings: list) -> Any:
    if isinstance(v, dict) and "__expr__" not in v:
        return v
    if isinstance(v, dict) and "__expr__" in v:
        expr = v["__expr__"]
        if ".json" in expr and "aws_iam_policy_document" in expr:
            return None  # analyzed via the data block itself
        warnings.append(_warn("TF_UNRESOLVED_POLICY", f"{ctx}: policy is a dynamic expression and was not analyzed."))
        return None
    if isinstance(v, str):
        try:
            return json.loads(v)
        except json.JSONDecodeError:
            warnings.append(_warn("TF_UNRESOLVED_POLICY", f"{ctx}: policy string is not valid JSON."))
    return None


def _policy_document_from_data(block: dict) -> dict:
    statements = []
    for st in block.get("statement", []):
        stmt: dict[str, Any] = {"Effect": st.get("effect", "Allow")}
        if "actions" in st:
            stmt["Action"] = st["actions"]
        if "not_actions" in st:
            stmt["NotAction"] = st["not_actions"]
        if "resources" in st:
            stmt["Resource"] = st["resources"]
        principals = st.get("principals", [])
        if principals:
            p: dict[str, Any] = {}
            for pr in principals:
                ptype = pr.get("type", "AWS")
                ids = _as_list(pr.get("identifiers"))
                p[ptype] = ids if len(ids) != 1 else ids[0]
            stmt["Principal"] = "*" if p == {"AWS": "*"} or p == {"*": "*"} else p
        if st.get("condition"):
            stmt["Condition"] = {c.get("test", "?"): {c.get("variable", "?"): c.get("values")} for c in st["condition"]}
        statements.append(stmt)
    return {"Version": "2012-10-17", "Statement": statements}


def _tf_resource(kind: str, rtype: str, name: str, b: dict, warnings: list) -> Resource | None:
    full = f"{rtype}.{name}" if kind == "resource" else f"data.{rtype}.{name}"
    ctx = full

    def R(cfn_type: str, props: dict) -> Resource:
        return Resource(full, cfn_type, props, source_type=rtype)

    if kind == "data":
        if rtype == "aws_iam_policy_document":
            return R("AWS::IAM::ManagedPolicy", {"PolicyDocument": _policy_document_from_data(b)})
        return None
    if rtype == "aws_iam_role":
        props: dict[str, Any] = {}
        trust = _policy_value(b.get("assume_role_policy"), ctx, warnings)
        if trust:
            props["AssumeRolePolicyDocument"] = trust
        inline = []
        for ip in b.get("inline_policy", []):
            doc = _policy_value(ip.get("policy"), ctx, warnings)
            if doc:
                inline.append({"PolicyName": ip.get("name", "inline"), "PolicyDocument": doc})
        if inline:
            props["Policies"] = inline
        if isinstance(b.get("managed_policy_arns"), list):
            props["ManagedPolicyArns"] = b["managed_policy_arns"]
        return R("AWS::IAM::Role", props)
    if rtype in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"):
        doc = _policy_value(b.get("policy"), ctx, warnings)
        return R("AWS::IAM::Policy", {"PolicyDocument": doc} if doc else {})
    if rtype in ("aws_iam_role_policy_attachment", "aws_iam_policy_attachment", "aws_iam_user_policy_attachment"):
        arn = b.get("policy_arn")
        return R("Terraform::IAM::PolicyAttachment", {"ManagedPolicyArns": [arn] if isinstance(arn, str) else []})
    if rtype == "aws_s3_bucket":
        props = {}
        acl = b.get("acl")
        if isinstance(acl, str):
            props["AccessControl"] = {"public-read": "PublicRead", "public-read-write": "PublicReadWrite"}.get(acl, acl)
        if b.get("server_side_encryption_configuration"):
            props["BucketEncryption"] = {"source": "inline"}
        return R("AWS::S3::Bucket", props)
    if rtype == "aws_s3_bucket_policy":
        doc = _policy_value(b.get("policy"), ctx, warnings)
        return R("AWS::S3::BucketPolicy", {"PolicyDocument": doc} if doc else {})
    if rtype == "aws_security_group":
        rules = []
        for ing in b.get("ingress", []):
            base = {"IpProtocol": str(ing.get("protocol", "tcp")), "FromPort": ing.get("from_port"), "ToPort": ing.get("to_port")}
            for cidr in _as_list(ing.get("cidr_blocks")):
                rules.append({**base, "CidrIp": cidr})
            for cidr in _as_list(ing.get("ipv6_cidr_blocks")):
                rules.append({**base, "CidrIpv6": cidr})
        return R("AWS::EC2::SecurityGroup", {"SecurityGroupIngress": rules})
    if rtype == "aws_security_group_rule":
        if b.get("type") != "ingress":
            return None
        cidrs = _as_list(b.get("cidr_blocks"))
        return R("AWS::EC2::SecurityGroupIngress", {
            "IpProtocol": str(b.get("protocol", "tcp")), "FromPort": b.get("from_port"), "ToPort": b.get("to_port"),
            "CidrIp": cidrs[0] if cidrs else None, "AllCidrs": cidrs})
    if rtype == "aws_vpc_security_group_ingress_rule":
        return R("AWS::EC2::SecurityGroupIngress", {
            "IpProtocol": str(b.get("ip_protocol", "tcp")), "FromPort": b.get("from_port"), "ToPort": b.get("to_port"),
            "CidrIp": b.get("cidr_ipv4"), "CidrIpv6": b.get("cidr_ipv6")})
    if rtype == "aws_instance":
        return R("AWS::EC2::Instance", {"InstanceType": b.get("instance_type")})
    if rtype == "aws_db_instance":
        return R("AWS::RDS::DBInstance", {
            "DBInstanceClass": b.get("instance_class"), "MultiAZ": b.get("multi_az", False),
            "AllocatedStorage": b.get("allocated_storage"), "Engine": b.get("engine")})
    if rtype == "aws_nat_gateway":
        return R("AWS::EC2::NatGateway", {})
    if rtype in ("aws_lb", "aws_alb"):
        return R("AWS::ElasticLoadBalancingV2::LoadBalancer", {"Type": b.get("load_balancer_type", "application")})
    if rtype == "aws_dynamodb_table":
        props = {"BillingMode": b.get("billing_mode", "PROVISIONED")}
        if "read_capacity" in b or "write_capacity" in b:
            props["ProvisionedThroughput"] = {"ReadCapacityUnits": b.get("read_capacity", 0),
                                              "WriteCapacityUnits": b.get("write_capacity", 0)}
        pitr = _first(b, "point_in_time_recovery")
        if pitr:
            props["PointInTimeRecoverySpecification"] = {"PointInTimeRecoveryEnabled": pitr.get("enabled", False)}
        sse = _first(b, "server_side_encryption")
        if sse:
            props["SSESpecification"] = {"SSEEnabled": sse.get("enabled", False)}
        return R("AWS::DynamoDB::Table", props)
    if rtype == "aws_lambda_function":
        return R("AWS::Lambda::Function", {"MemorySize": b.get("memory_size", 128)})
    if rtype == "aws_lambda_permission":
        return R("AWS::Lambda::Permission", {"Principal": b.get("principal"), "SourceArn": b.get("source_arn"),
                                             "SourceAccount": b.get("source_account")})
    if rtype == "aws_ebs_volume":
        return R("AWS::EC2::Volume", {"Size": b.get("size"), "VolumeType": b.get("type", "gp2")})
    if rtype == "aws_cloudfront_distribution":
        return R("AWS::CloudFront::Distribution", {})
    return None


_TF_SIDECARS = {
    "aws_s3_bucket_public_access_block": "PublicAccessBlockConfiguration",
    "aws_s3_bucket_server_side_encryption_configuration": "BucketEncryption",
}


def parse_terraform(text: str) -> ParseResult:
    warnings: list[dict[str, str]] = []
    resources: list[Resource] = []
    sidecars: list[tuple[str, dict]] = []
    unsupported: set[str] = set()

    for kw in ("module", "locals"):
        if re.search(rf'^\s*{kw}\b', text, re.MULTILINE):
            warnings.append(_warn("TF_UNSUPPORTED", f"'{kw}' blocks are outside the scoped Terraform parser and were ignored."))

    for m in _TF_BLOCK.finditer(text):
        kind, rtype, name = m.groups()
        open_idx = m.end() - 1
        close = _match_brace(text, open_idx)
        ctx = f"{rtype}.{name}"
        try:
            body = _parse_hcl_body(text[open_idx + 1:close], warnings, ctx)
        except ParseError as exc:
            warnings.append(_warn("TF_PARSE", f"{ctx}: {exc}"))
            continue
        if kind == "resource" and rtype in _TF_SIDECARS:
            sidecars.append((rtype, body))
            continue
        res = _tf_resource(kind, rtype, name, body, warnings)
        if res is None:
            if kind == "resource":
                unsupported.add(rtype)
            continue
        resources.append(res)

    buckets = [r for r in resources if r.type == "AWS::S3::Bucket"]
    for rtype, body in sidecars:
        ref = str(body.get("bucket", {}).get("__expr__", "")) if isinstance(body.get("bucket"), dict) else str(body.get("bucket", ""))
        targets = [b for b in buckets if b.name.split(".", 1)[1] in ref.split(".")] or buckets
        for b in targets:
            if rtype == "aws_s3_bucket_public_access_block":
                b.properties["PublicAccessBlockConfiguration"] = {
                    "BlockPublicAcls": body.get("block_public_acls", False),
                    "BlockPublicPolicy": body.get("block_public_policy", False),
                    "IgnorePublicAcls": body.get("ignore_public_acls", False),
                    "RestrictPublicBuckets": body.get("restrict_public_buckets", False),
                }
            else:
                b.properties["BucketEncryption"] = {"source": rtype}

    if unsupported:
        warnings.append(_warn("TF_NOT_ANALYZED", "Resource types outside rule scope: " + ", ".join(sorted(unsupported))))
    if not resources:
        warnings.append(_warn("NO_RESOURCES", "No supported Terraform resource or aws_iam_policy_document blocks found."))
    return ParseResult("terraform", resources, warnings)


# --------------------------------------------------------------------------- #
# PR diffs
# --------------------------------------------------------------------------- #
def is_diff(text: str) -> bool:
    return bool(re.search(r"^diff --git ", text, re.MULTILINE) or re.search(r"^@@ .* @@", text, re.MULTILINE))


def extract_added_lines(diff: str) -> list[tuple[str, str]]:
    """Return [(filename, added_text)] for each file in a unified diff."""
    files: list[tuple[str, list[str]]] = []
    current = ("(unknown)", [])
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            m = re.search(r" b/(.+)$", line)
            current = (m.group(1) if m else "(unknown)", [])
            files.append(current)
        elif line.startswith("+++ "):
            m = re.match(r"\+\+\+ (?:b/)?(.+)$", line)
            if m and m.group(1) != "/dev/null":
                current = (m.group(1).strip(), current[1])
                if files:
                    files[-1] = current
                else:
                    files.append(current)
        elif line.startswith("+"):
            if not files:
                files.append(current)
            current[1].append(line[1:])
    return [(name, "\n".join(lines)) for name, lines in files if any(l.strip() for l in lines)]


def _guess_format(text: str, filename: str = "") -> str:
    if filename.endswith((".tf", ".tf.json")):
        return "terraform"
    if filename.endswith((".yaml", ".yml", ".json", ".template")):
        return "cloudformation"
    if re.search(r'^\s*(resource|data|provider|module|variable|terraform)\s+("|\{)', text, re.MULTILINE):
        return "terraform"
    return "cloudformation"


def detect_format(text: str) -> str:
    if is_diff(text):
        return "pr_diff"
    return _guess_format(text)


def parse_diff(text: str) -> ParseResult:
    files = extract_added_lines(text)
    if not files:
        raise ParseError("The diff has no added (+) lines to audit.")
    resources: list[Resource] = []
    warnings: list[dict[str, str]] = [_warn("PR_DIFF", f"Audited added lines from {len(files)} file(s); removed and context lines are ignored.")]
    for filename, added in files:
        fmt = _guess_format(added, filename)
        try:
            sub = parse_terraform(added) if fmt == "terraform" else parse_cloudformation(added, lenient=True)
        except ParseError as exc:
            warnings.append(_warn("PR_FILE_SKIPPED", f"{filename}: {exc}"))
            continue
        for r in sub.resources:
            r.metadata = {**r.metadata, "file": filename}
        resources.extend(sub.resources)
        warnings.extend({**w, "message": f"{filename}: {w['message']}"} for w in sub.warnings)
    return ParseResult("pr_diff", resources, warnings)


def parse(text: str) -> ParseResult:
    if not text or not text.strip():
        raise ParseError("Input is empty.")
    fmt = detect_format(text)
    if fmt == "pr_diff":
        return parse_diff(text)
    if fmt == "terraform":
        return parse_terraform(text)
    return parse_cloudformation(text)
