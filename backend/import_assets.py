"""
Turns uploaded IAM policies and Terraform into assets. Mirrors `/src/lib/engine/importer.ts`.

Rule: only what is in the file becomes an asset, permission or trust. Anything
that can't be read becomes a warning, never a guess.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from backend.models import CloudAsset, NodeType
from backend.terraform_hcl import Evaluator, HclError, is_unresolved, parse_hcl, unresolved


class ImportValidationError(Exception):
    """Raised when an uploaded configuration fails validation or security checks."""


@dataclass
class ParsedEnvironment:
    organization: str
    account_id: str
    region: str
    source_type: str
    assets: list[CloudAsset] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    unsupported_resources: list[str] = field(default_factory=list)


# Stand-in account: uploads don't say which AWS account they belong to.
ACCOUNT_ID = "492018472910"
REGION = "us-east-1"
ANY_PRINCIPAL_ID = "external:any-aws-principal"
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
_SENSITIVE_NAME = re.compile(r"vault|secret|pci|pii|prod|card|fin|confidential", re.IGNORECASE)


def _list(v: Any) -> list[Any]:
    return v if isinstance(v, list) else [] if v is None else [v]


def _dicts(v: Any) -> list[dict[str, Any]]:
    return [x for x in _list(v) if isinstance(x, dict)]


def _text(v: Any) -> str | None:
    return v if isinstance(v, str) and v and not is_unresolved(v) else None


def data_sensitivity(name: str, node_type: NodeType) -> str:
    """Data stores are ranked by name, because the file has no better signal."""
    if _SENSITIVE_NAME.search(name):
        return "critical"
    return "high" if node_type == NodeType.SENSITIVE_RESOURCE else "medium"


def principal_arn(p: str) -> str:
    """ "123456789012" and its root ARN are the same principal."""
    return f"arn:aws:iam::{p}:root" if re.fullmatch(r"[0-9]{12}", p) else p


def _asset(id: str, name: str, type: NodeType, service: str, **extra: Any) -> CloudAsset:
    return CloudAsset(
        **{
            "id": id,
            "name": name,
            "type": type,
            "service": service,
            "provider": "aws",
            "account_id": ACCOUNT_ID,
            "region": REGION,
            "sensitivity": "medium",
            **extra,
        }
    )


def read_policy(raw: Any, where: str, warnings: list[str]) -> dict[str, Any] | None:
    """Checks a policy document and returns it with `Statement` as a list, or None plus a warning."""

    def unreadable() -> None:
        warnings.append(
            f"The policy on {where} could not be read from this file, so its permissions were not analysed."
        )

    doc = raw
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except (ValueError, RecursionError):
            return unreadable()
    if not isinstance(doc, dict):
        return unreadable()
    statements = _list(doc.get("Statement"))
    if not statements or not all(isinstance(s, dict) for s in statements):
        return unreadable()
    unknown_resource = inverted = False
    for s in statements:
        principal = s.get("Principal")
        principals = [x for v in principal.values() for x in _list(v)] if isinstance(principal, dict) else _list(principal)
        if s.get("Effect") not in ("Allow", "Deny"):
            return unreadable()
        checked = [*_list(s.get("Action")), *_list(s.get("NotAction")), *principals]
        if any(not isinstance(v, str) or is_unresolved(v) for v in checked):
            return unreadable()
        if "Action" not in s and "NotAction" not in s:
            return unreadable()
        if any(is_unresolved(r) for r in _list(s.get("Resource"))):
            unknown_resource = True
        if any(k in s for k in ("NotAction", "NotResource", "NotPrincipal")):
            inverted = True
    if unknown_resource:
        warnings.append(
            f"The policy on {where} points at resources that aren't in this file, so access to them was not checked."
        )
    if inverted:
        warnings.append(
            f"The policy on {where} uses NotAction, NotResource or NotPrincipal, which CloudPath doesn't fully evaluate. Review it by hand."
        )
    return {**doc, "Statement": statements}


def _add_external_principals(assets: list[CloudAsset], warnings: list[str]) -> None:
    """Adds an asset for each outside principal that a role's trust policy names."""
    saw_account = False
    for role in [a for a in assets if a.type == NodeType.IAM_ROLE]:
        for s in _dicts((role.trust_policy or {}).get("Statement")):
            if s.get("Effect") != "Allow":
                continue
            principal = s.get("Principal")
            aws = _list(principal.get("AWS")) if isinstance(principal, dict) else _list(principal)
            for p in (principal_arn(str(v)) for v in aws):
                is_any = p == "*"
                pid = ANY_PRINCIPAL_ID if is_any else p
                if (not is_any and ACCOUNT_ID in p) or any(a.id == pid for a in assets):
                    continue
                saw_account = saw_account or not is_any
                parts = p.split(":")
                assets.append(
                    _asset(
                        pid,
                        "Any AWS principal (*)" if is_any else p,
                        NodeType.EXTERNAL_PRINCIPAL,
                        "sts",
                        is_public=is_any,
                        account_id="*" if is_any else (parts[4] if len(parts) > 4 else ""),
                    )
                )
    if saw_account:
        warnings.append(
            "This file doesn't say which AWS account it belongs to, so every account ID written in a trust policy is treated as external."
        )


def import_standalone_policy(data: dict[str, Any], format_hint: str | None) -> ParsedEnvironment:
    statements = _dicts(data.get("Statement"))
    has_principal = any("Principal" in s for s in statements)
    is_trust = format_hint == "iam_trust_policy_json" or (
        has_principal and all("Resource" not in s for s in statements)
    )
    warnings: list[str] = []
    doc = read_policy(data, "this upload", warnings)
    if not doc:
        raise ImportValidationError(
            "This IAM policy can't be read. Each statement needs an Effect (Allow or Deny) and an Action."
        )
    if is_trust and not has_principal:
        raise ImportValidationError(
            "This isn't a trust policy: no statement has a Principal. Import it as an IAM policy instead."
        )
    if is_trust:
        assets = [
            _asset(
                f"arn:aws:iam::{ACCOUNT_ID}:role/UploadedTrustPolicy",
                "UploadedTrustPolicy",
                NodeType.IAM_ROLE,
                "iam",
                trust_policy=doc,
                raw_evidence=data,
            )
        ]
    else:
        assets = [
            _asset(
                f"arn:aws:iam::{ACCOUNT_ID}:policy/UploadedIAMPolicy",
                _text(data.get("PolicyName")) or "UploadedIAMPolicy",
                NodeType.IAM_POLICY,
                "iam",
                document=doc,
                raw_evidence=data,
            )
        ]
    _add_external_principals(assets, warnings)
    warnings.append(
        "A trust policy only says who can use a role, not what the role can do, so no attack paths can be shown. Upload Terraform to see them."
        if is_trust
        else "A single policy doesn't say who has it or what data exists, so no attack paths can be shown. Upload Terraform to see them."
    )
    return ParsedEnvironment(
        organization="Standalone Trust Policy Analysis" if is_trust else "Standalone Policy Analysis",
        account_id=ACCOUNT_ID,
        region=REGION,
        source_type="iam_trust_policy_json" if is_trust else "iam_policy_json",
        assets=assets,
        warnings=warnings,
    )


# ---------------------------------------------------------------- Terraform


@dataclass
class _Resource:
    type: str
    label: str
    values: dict[str, Any]
    snippet: str | None = None
    root: bool = True


_IAM = f"arn:aws:iam::{ACCOUNT_ID}"
_EC2 = f"arn:aws:ec2:{REGION}:{ACCOUNT_ID}"
ASSET_TYPES: dict[str, tuple[NodeType, str, str]] = {
    "aws_iam_user": (NodeType.IAM_USER, "iam", _IAM + ":user{path}{name}"),
    "aws_iam_role": (NodeType.IAM_ROLE, "iam", _IAM + ":role{path}{name}"),
    "aws_iam_group": (NodeType.IAM_GROUP, "iam", _IAM + ":group{path}{name}"),
    "aws_iam_policy": (NodeType.IAM_POLICY, "iam", _IAM + ":policy{path}{name}"),
    "aws_s3_bucket": (NodeType.S3_BUCKET, "s3", "arn:aws:s3:::{name}"),
    "aws_instance": (NodeType.EC2_INSTANCE, "ec2", _EC2 + ":instance/{name}"),
    "aws_security_group": (NodeType.SECURITY_GROUP, "ec2", _EC2 + ":security-group/{name}"),
    "aws_vpc": (NodeType.VPC, "vpc", _EC2 + ":vpc/{name}"),
    "aws_secretsmanager_secret": (
        NodeType.SENSITIVE_RESOURCE,
        "secretsmanager",
        f"arn:aws:secretsmanager:{REGION}:{ACCOUNT_ID}:secret:" + "{name}",
    ),
    "aws_kms_key": (NodeType.SENSITIVE_RESOURCE, "kms", f"arn:aws:kms:{REGION}:{ACCOUNT_ID}:key/" + "{name}"),
}

# Resources that add detail to an asset instead of being one.
LINK_TYPES = {
    "aws_iam_role_policy",
    "aws_iam_user_policy",
    "aws_iam_group_policy",
    "aws_iam_role_policy_attachment",
    "aws_iam_user_policy_attachment",
    "aws_iam_group_policy_attachment",
    "aws_iam_policy_attachment",
    "aws_iam_group_membership",
    "aws_iam_user_group_membership",
    "aws_iam_instance_profile",
    "aws_s3_bucket_acl",
    "aws_s3_bucket_policy",
    "aws_s3_bucket_public_access_block",
    "aws_security_group_rule",
    "aws_vpc_security_group_ingress_rule",
}
_NAMED_BY_ID = {"aws_iam_user", "aws_iam_role", "aws_iam_group", "aws_s3_bucket", "aws_iam_instance_profile"}
_PUBLIC_ACLS = ("public-read", "public-read-write")
_OWNERS = {"role": NodeType.IAM_ROLE, "user": NodeType.IAM_USER, "group": NodeType.IAM_GROUP}


def _identify(tf_type: str, label: str, v: dict[str, Any]) -> tuple[str, str]:
    """Returns (id, name)."""
    by_label = tf_type in ("aws_instance", "aws_vpc")
    tags = v.get("tags")
    tag_name = _text(tags.get("Name")) if by_label and isinstance(tags, dict) else None
    name = _text(v.get("bucket" if tf_type == "aws_s3_bucket" else "name")) or tag_name or label
    # Tag names can repeat, so machines and networks are told apart by their Terraform label.
    key = label if by_label else name
    if _text(v.get("arn")):
        return v["arn"], name
    if tf_type not in ASSET_TYPES:
        return f"{tf_type}.{label}", name
    template = ASSET_TYPES[tf_type][2]
    return template.replace("{path}", _text(v.get("path")) or "/").replace("{name}", key), name


def _attribute_of(tf_type: str, who: tuple[str, str], attr: str) -> str | None:
    """What `aws_x.label.attr` means for something in the file."""
    if attr == "arn":
        return who[0]
    if attr == "id":
        return who[1] if tf_type in _NAMED_BY_ID else who[0]
    if attr == "name" or (attr == "bucket" and tf_type == "aws_s3_bucket"):
        return who[1]
    return None


def _document_from_data(v: dict[str, Any]) -> dict[str, Any]:
    """Converts a `data "aws_iam_policy_document"` block into policy JSON."""
    if any(k in v for k in ("source_policy_documents", "override_policy_documents", "dynamic")):
        return {}  # built from parts we can't see: reported as unreadable
    statements = []
    for s in _dicts(v.get("statement")):
        out: dict[str, Any] = {"Effect": s.get("effect") or "Allow"}
        for src, dst in (
            ("actions", "Action"),
            ("not_actions", "NotAction"),
            ("resources", "Resource"),
            ("not_resources", "NotResource"),
        ):
            if src in s:
                out[dst] = s[src]
        for src, dst in (("principals", "Principal"), ("not_principals", "NotPrincipal")):
            by_type: dict[str, list[Any]] = {}
            for b in _dicts(s.get(src)):
                by_type.setdefault(str(b.get("type")), []).extend(_list(b.get("identifiers")))
            if by_type:
                out[dst] = "*" if "*" in by_type else by_type
        if "condition" in s:
            cond: dict[str, dict[str, Any]] = {}
            for c in _dicts(s["condition"]):
                cond.setdefault(str(c.get("test")), {})[str(c.get("variable"))] = c.get("values")
            out["Condition"] = cond
        if "dynamic" in s:
            out["Effect"] = unresolved("dynamic block")
        statements.append(out)
    return {"Version": "2012-10-17", "Statement": statements}


def _resources_from_hcl(source: str, warnings: list[str]) -> list[_Resource]:
    root = parse_hcl(source)
    blocks = [b for b in root.blocks if b.type == "resource" and len(b.labels) == 2]
    if not blocks:
        raise HclError('No valid Terraform `resource "<type>" "<name>"` blocks found in HCL input.')
    local_values = {k: e for b in root.blocks if b.type == "locals" for k, e in b.body.attrs.items()}
    defaults = {
        b.labels[0]: b.body.attrs["default"]
        for b in root.blocks
        if b.type == "variable" and b.labels and "default" in b.body.attrs
    }
    by_address = {".".join([b.type, *b.labels]): b.body for b in root.blocks if b.type in ("resource", "data")}

    def external(path: list) -> Any:
        if path[0] == "data":
            _, tf_type, label, attr = ([str(p) for p in path] + [""] * 4)[:4]
            if tf_type == "aws_caller_identity" and attr == "account_id":
                return ACCOUNT_ID
            if tf_type == "aws_partition" and attr == "partition":
                return "aws"
            body = by_address.get(f"data.{tf_type}.{label}")
            if tf_type != "aws_iam_policy_document" or attr != "json" or body is None:
                return None
            return ev.guard(f"data.{label}", lambda: json.dumps(_document_from_data(ev.body(body))), None)
        parts = [p for p in path if isinstance(p, str) and p != "*"]
        if len(parts) != 3:
            return None
        tf_type, label, attr = parts
        body = by_address.get(f"resource.{tf_type}.{label}")
        if body is None:
            return None

        def resolve() -> Any:
            if attr in ("name", "bucket", "path", "tags") and attr in body.attrs:
                return ev.value(body.attrs[attr])
            naming = {k: ev.value(body.attrs[k]) for k in ("name", "bucket", "path", "tags") if k in body.attrs}
            known = _attribute_of(tf_type, _identify(tf_type, label, naming), attr)
            if known is not None:
                return known
            return ev.value(body.attrs[attr]) if attr in body.attrs else None

        return ev.guard(f"{tf_type}.{label}.{attr}", resolve, None)

    ev = Evaluator(local_values, defaults, external)
    out: list[_Resource] = []
    for b in blocks:
        tf_type, label = b.labels
        if tf_type not in ASSET_TYPES and tf_type not in LINK_TYPES:
            out.append(_Resource(tf_type, label, {}))
            continue
        values = ev.body(b.body)
        if "dynamic" in values:
            names = ", ".join(str(x) for x in _list(values["dynamic"]))
            warnings.append(f"{tf_type}.{label} uses dynamic blocks ({names}), which can't be read from the file alone.")
        if "count" in values or "for_each" in values:
            warnings.append(f"{tf_type}.{label} uses count or for_each and is shown as one item.")
        out.append(_Resource(tf_type, label, values, b.text))
    for b in root.blocks:
        if b.type == "module":
            name = b.labels[0] if b.labels else ""
            warnings.append(f'Module "{name}" is not in this file, so what it creates was not analysed.')
    for v in ev.defaults_used:
        warnings.append(f'Used the default value of variable "{v}". The real value may differ.')
    return out


def _resources_from_plan(plan: dict[str, Any]) -> list[_Resource]:
    found: list[tuple[dict[str, Any], bool]] = []

    def walk(module: Any, root: bool, depth: int) -> None:
        if not isinstance(module, dict) or depth > 50:
            return
        found.extend((raw, root) for raw in _dicts(module.get("resources")))
        for child in _dicts(module.get("child_modules")):
            walk(child, False, depth + 1)

    planned = plan.get("planned_values")
    if isinstance(planned, dict):
        walk(planned.get("root_module"), True, 0)
    if not found:
        for rc in _dicts(plan.get("resource_changes")):
            change = rc.get("change")
            after = change.get("after") if isinstance(change, dict) else None
            if isinstance(after, dict):
                found.append(({**rc, "values": after}, "module_address" not in rc))
    managed = [(raw, root) for raw, root in found if raw.get("mode") != "data"]
    if not managed:
        raise ImportValidationError("Terraform plan JSON contains no resources to analyse.")
    out = [
        _Resource(
            str(raw.get("type") or ""),
            str(raw.get("name") or "unnamed"),
            {k: v for k, v in raw["values"].items() if v is not None} if isinstance(raw.get("values"), dict) else {},
            root=root,
        )
        for raw, root in managed
    ]

    # Links to things that don't exist yet are blank in a plan; the configuration section names them.
    config = plan.get("configuration")
    config_root = config.get("root_module") if isinstance(config, dict) else None
    for c in _dicts(config_root.get("resources") if isinstance(config_root, dict) else None):
        expressions = c.get("expressions") if isinstance(c.get("expressions"), dict) else {}
        for res in [r for r in out if r.root and r.type == c.get("type") and r.label == c.get("name")]:
            for key, e in expressions.items():
                if key in res.values or not isinstance(e, dict) or key in ("policy", "assume_role_policy"):
                    continue
                vals = []
                for parts in (str(r).split(".") for r in _list(e.get("references"))):
                    if len(parts) != 3:
                        continue
                    tf_type, label, attr = parts[0], re.sub(r"\[.*$", "", parts[1]), parts[2]
                    t = next((r for r in out if r.root and r.type == tf_type and r.label == label), None)
                    if t:
                        known = _attribute_of(tf_type, _identify(tf_type, t.label, t.values), attr)
                        vals.append(known if known is not None else unresolved(f"{tf_type}.{label}"))
                if vals:
                    res.values[key] = vals[0] if len(vals) == 1 else vals
    return out


def _ingress_rules(v: dict[str, Any]) -> list[dict[str, Any]]:
    cidrs = [c for k in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6") for c in _list(v.get(k))]
    port = v.get("from_port")
    to_port = v.get("to_port")
    return [
        {
            "port": port,
            "to_port": port if to_port is None else to_port,
            "protocol": str(v.get("protocol") or v.get("ip_protocol") or "tcp"),
            "cidr": cidr,
        }
        for cidr in cidrs
    ]


def _is_anyone(s: dict[str, Any]) -> bool:
    p = s.get("Principal")
    open_principal = p == "*" or (isinstance(p, dict) and "*" in _list(p.get("AWS")))
    return s.get("Effect") == "Allow" and "Condition" not in s and open_principal


def _is_admin(doc: Any) -> bool:
    return isinstance(doc, dict) and any(
        s.get("Effect") == "Allow"
        and "*" in _list(s.get("Resource"))
        and any(a in ("*", "*:*", "iam:*") for a in _list(s.get("Action")))
        for s in _dicts(doc.get("Statement"))
    )


def _build_assets(resources: list[_Resource], env: ParsedEnvironment) -> None:
    assets, warnings = env.assets, env.warnings
    buckets: dict[str, dict[str, Any]] = {}

    for res in resources:
        v, where = res.values, f"{res.type}.{res.label}"
        if res.type not in ASSET_TYPES:
            if res.type not in LINK_TYPES:
                env.unsupported_resources.append(where)
                warnings.append(f"Unsupported Terraform resource type '{res.type}' ({res.label}) was skipped.")
            continue
        node_type, service, _ = ASSET_TYPES[res.type]
        asset_id, name = _identify(res.type, res.label, v)
        if any(a.id == asset_id for a in assets):
            warnings.append(f"{where} has the same name as another resource and was skipped.")
            continue
        evidence = {"terraform_type": res.type, "terraform_label": res.label}
        evidence.update({"hcl_snippet": res.snippet} if res.snippet else {"values": v})
        asset = _asset(asset_id, name, node_type, service, raw_evidence=evidence)
        if isinstance(v.get("tags"), dict):
            asset.tags = {k: str(t) for k, t in v["tags"].items()}
        if node_type in (NodeType.S3_BUCKET, NodeType.SENSITIVE_RESOURCE):
            asset.sensitivity = data_sensitivity(name, node_type)
        if node_type == NodeType.S3_BUCKET:
            buckets[asset_id] = {"acl": v.get("acl") in _PUBLIC_ACLS, "block": {}}
            if "policy" in v:
                asset.resource_policy = read_policy(v["policy"], where, warnings)
        elif node_type == NodeType.IAM_POLICY:
            asset.document = read_policy(v.get("policy"), where, warnings)
        elif node_type == NodeType.IAM_ROLE:
            asset.trust_policy = read_policy(v.get("assume_role_policy"), f"{where} (who can use it)", warnings)
            for p in _dicts(v.get("inline_policy")):
                document = read_policy(p["policy"], where, warnings) if p.get("policy") else None
                if document:
                    asset.inline_policies.append({"name": str(p.get("name") or "inline"), "document": document})
        elif node_type == NodeType.SECURITY_GROUP:
            asset.network_config = {
                "vpc_id": v.get("vpc_id"),
                "ingress_rules": [r for i in _dicts(v.get("ingress")) for r in _ingress_rules(i)],
            }
        elif node_type == NodeType.EC2_INSTANCE:
            options = _dicts(v.get("metadata_options"))
            asset.network_config = {
                "security_groups": [*_list(v.get("vpc_security_group_ids")), *_list(v.get("security_groups"))]
            }
            if options and options[0].get("http_tokens") == "optional":
                asset.network_config["imdsv1_enabled"] = True
        assets.append(asset)

    def find(node_type: NodeType, ref: Any, where: str) -> CloudAsset | None:
        hit = next((a for a in assets if a.type == node_type and ref in (a.id, a.name)), None)
        if hit is None:
            warnings.append(f"{where} refers to something that isn't in this file, so that link was not analysed.")
        return hit

    def attach(owner: CloudAsset | None, ref: Any, where: str) -> None:
        if owner is None:
            return
        if ref == ADMIN_POLICY_ARN and not any(a.id == ref for a in assets):
            assets.append(
                _asset(
                    ADMIN_POLICY_ARN,
                    "AdministratorAccess",
                    NodeType.IAM_POLICY,
                    "iam",
                    document={
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                    },
                    raw_evidence={"source": "AWS managed policy"},
                )
            )
        if isinstance(ref, str) and ref.startswith("arn:aws:iam::aws:policy/") and ref != ADMIN_POLICY_ARN:
            warnings.append(
                f"{owner.name} has the AWS managed policy {ref.split('/')[-1]}, whose permissions are not in this file and were not analysed."
            )
            return
        policy = find(NodeType.IAM_POLICY, ref, where)
        if policy and policy.id not in owner.attached_policies:
            owner.attached_policies.append(policy.id)

    def join(user: CloudAsset | None, group: CloudAsset | None) -> None:
        if user and group and group.id not in user.groups:
            user.groups.append(group.id)

    by_id = {a.id: a for a in assets}
    profiles: dict[str, Any] = {}

    for res in resources:
        v, where = res.values, f"{res.type}.{res.label}"
        owner = next((k for k in _OWNERS if res.type.startswith(f"aws_iam_{k}_policy")), None)
        if owner:
            target = find(_OWNERS[owner], v.get(owner), where)
            if res.type.endswith("_attachment"):
                attach(target, v.get("policy_arn"), where)
            else:
                document = read_policy(v.get("policy"), where, warnings)
                if target and document:
                    target.inline_policies.append({"name": _text(v.get("name")) or res.label, "document": document})
        elif res.type == "aws_iam_policy_attachment":
            for kind, node_type in _OWNERS.items():
                for ref in _list(v.get(f"{kind}s")):
                    attach(find(node_type, ref, where), v.get("policy_arn"), where)
        elif res.type == "aws_iam_group_membership":
            for u in _list(v.get("users")):
                join(find(NodeType.IAM_USER, u, where), find(NodeType.IAM_GROUP, v.get("group"), where))
        elif res.type == "aws_iam_user_group_membership":
            for g in _list(v.get("groups")):
                join(find(NodeType.IAM_USER, v.get("user"), where), find(NodeType.IAM_GROUP, g, where))
        elif res.type == "aws_iam_instance_profile":
            profiles[_identify(res.type, res.label, v)[1]] = v.get("role")
        elif res.type == "aws_iam_role":
            for arn in _list(v.get("managed_policy_arns")):
                attach(by_id.get(_identify(res.type, res.label, v)[0]), arn, where)
        elif res.type in ("aws_s3_bucket_acl", "aws_s3_bucket_policy", "aws_s3_bucket_public_access_block"):
            bucket = find(NodeType.S3_BUCKET, v.get("bucket"), where)
            if not bucket:
                continue
            if res.type == "aws_s3_bucket_acl":
                buckets[bucket.id]["acl"] = buckets[bucket.id]["acl"] or v.get("acl") in _PUBLIC_ACLS
            elif res.type == "aws_s3_bucket_policy":
                bucket.resource_policy = read_policy(v.get("policy"), where, warnings)
            else:
                buckets[bucket.id]["block"] = v
        elif res.type == "aws_vpc_security_group_ingress_rule" or (
            res.type == "aws_security_group_rule" and v.get("type") == "ingress"
        ):
            sg = find(NodeType.SECURITY_GROUP, v.get("security_group_id"), where)
            if sg:
                sg.network_config["ingress_rules"].extend(_ingress_rules(v))

    for res in resources:
        if res.type != "aws_instance" or "iam_instance_profile" not in res.values:
            continue
        role_ref = profiles.get(str(res.values["iam_instance_profile"]))
        role = find(NodeType.IAM_ROLE, role_ref, f"{res.type}.{res.label} (instance profile)")
        me = by_id.get(_identify(res.type, res.label, res.values)[0])
        if role and me:
            me.associated_identity = role.id

    documents = {a.id: a.document for a in assets}
    for a in assets:
        if a.type == NodeType.SECURITY_GROUP:
            a.is_public = any(r["cidr"] in ("0.0.0.0/0", "::/0") for r in a.network_config["ingress_rules"])
        elif a.type == NodeType.S3_BUCKET:
            state = buckets[a.id]
            block = state["block"]
            open_policy = any(_is_anyone(s) for s in _dicts((a.resource_policy or {}).get("Statement")))
            acl_blocked = block.get("block_public_acls") is True or block.get("ignore_public_acls") is True
            policy_blocked = block.get("block_public_policy") is True or block.get("restrict_public_buckets") is True
            a.is_public = (state["acl"] and not acl_blocked) or (open_policy and not policy_blocked)
        elif a.type == NodeType.IAM_ROLE:
            docs = [p["document"] for p in a.inline_policies] + [documents.get(i) for i in a.attached_policies]
            if any(_is_admin(d) for d in docs):
                a.sensitivity = "critical"


def import_terraform(source: str | dict[str, Any]) -> ParsedEnvironment:
    is_plan = isinstance(source, dict)
    env = ParsedEnvironment(
        organization="Terraform Plan Environment" if is_plan else "Imported Terraform Workspace",
        account_id=ACCOUNT_ID,
        region=REGION,
        source_type="terraform_plan_json" if is_plan else "terraform_hcl",
    )
    try:
        resources = _resources_from_plan(source) if is_plan else _resources_from_hcl(source, env.warnings)
    except HclError as exc:
        raise ImportValidationError(str(exc)) from exc
    _build_assets(resources, env)
    if not env.assets:
        raise ImportValidationError(
            f"This Terraform has no resources CloudPath can analyse. Supported types: {', '.join(ASSET_TYPES)}."
        )
    _add_external_principals(env.assets, env.warnings)
    env.warnings = list(dict.fromkeys(env.warnings))
    return env
