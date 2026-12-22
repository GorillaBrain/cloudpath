"""
Module A: Cloud Environment Importer for CloudPath.
Safely parses and normalizes:
1. Terraform configuration (.tf / HCL)
2. Terraform plan JSON
3. AWS IAM policy JSON
4. IAM trust policy JSON
5. AWS Config / CLI export JSON
6. Sample demonstration environment
7. Custom JSON cloud environment manifests

Security guarantees:
- Strict payload size limit (5 MB max)
- Zero execution of uploaded files (pure static regex/JSON parsing)
- Malformed input and script injection detection
- Explicit reporting of warnings and unsupported resource types
"""

from __future__ import annotations
import json
import re
from typing import Any

from backend.import_assets import (
    ImportValidationError,
    ParsedEnvironment,
    data_sensitivity,
    import_standalone_policy,
    import_terraform,
)
from backend.models import CloudAsset, NodeType


MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB strict ceiling


FORBIDDEN_SCRIPT_PATTERNS = [
    r"^#!/bin/(bash|sh|zsh|python|perl)",
    r"<script\b[^>]*>",
    r"__import__\s*\(",
    r"subprocess\.Popen",
]


def _validate_raw_string(raw: str) -> None:
    if not raw or not raw.strip():
        raise ImportValidationError("Uploaded configuration is empty.")
    byte_len = len(raw.encode("utf-8", errors="ignore"))
    if byte_len > MAX_UPLOAD_BYTES:
        raise ImportValidationError(
            f"Payload size ({byte_len} bytes) exceeds maximum allowed limit of {MAX_UPLOAD_BYTES} bytes (5 MB)."
        )
    for pat in FORBIDDEN_SCRIPT_PATTERNS:
        if re.search(pat, raw, flags=re.IGNORECASE | re.MULTILINE):
            raise ImportValidationError(
                "Security violation: Uploaded content contains executable script or HTML tags. Only declarative cloud configuration files are permitted."
            )


def _parse_json_object(data: dict[str, Any], format_hint: str | None) -> ParsedEnvironment:
    # Case 1: Terraform Plan JSON
    if "planned_values" in data or "resource_changes" in data or format_hint == "terraform_plan_json":
        return import_terraform(data)

    # Case 2: Standalone IAM Policy or Trust Policy JSON (`Statement` at top-level)
    if "Statement" in data:
        return import_standalone_policy(data, format_hint)

    # Case 3: AWS Config / IAM GetAccountAuthorizationDetails export (`UserDetailList`, `RoleDetailList`, `Policies`)
    if any(k in data for k in ("UserDetailList", "RoleDetailList", "Buckets", "configurationItems")):
        env = ParsedEnvironment(
            organization=data.get("organization", "AWS Config Export Environment"),
            account_id=data.get("account_id", "492018472910"),
            region=data.get("region", "us-east-1"),
            source_type="aws_config_export",
        )
        for u in data.get("UserDetailList", []):
            uid = u.get("Arn") or f"arn:aws:iam::492018472910:user/{u.get('UserName', 'user')}"
            attached = [p.get("PolicyArn") for p in u.get("AttachedManagedPolicies", []) if p.get("PolicyArn")]
            env.assets.append(
                CloudAsset(
                    id=uid,
                    name=u.get("UserName", "iam-user"),
                    type=NodeType.IAM_USER,
                    attached_policies=attached,
                    groups=u.get("GroupList", []),
                    inline_policies=u.get("UserPolicyList", []),
                    raw_evidence=u,
                )
            )
        for r in data.get("RoleDetailList", []):
            rid = r.get("Arn") or f"arn:aws:iam::492018472910:role/{r.get('RoleName', 'role')}"
            attached = [p.get("PolicyArn") for p in r.get("AttachedManagedPolicies", []) if p.get("PolicyArn")]
            env.assets.append(
                CloudAsset(
                    id=rid,
                    name=r.get("RoleName", "iam-role"),
                    type=NodeType.IAM_ROLE,
                    sensitivity="critical" if "admin" in r.get("RoleName", "").lower() else "high",
                    trust_policy=r.get("AssumeRolePolicyDocument"),
                    attached_policies=attached,
                    inline_policies=r.get("RolePolicyList", []),
                    raw_evidence=r,
                )
            )
        for p in data.get("Policies", []):
            pid = p.get("Arn") or f"arn:aws:iam::492018472910:policy/{p.get('PolicyName', 'policy')}"
            env.assets.append(
                CloudAsset(
                    id=pid,
                    name=p.get("PolicyName", "iam-policy"),
                    type=NodeType.IAM_POLICY,
                    document=p.get("Document"),
                    raw_evidence=p,
                )
            )
        for b in data.get("Buckets", []):
            bname = b.get("Name", "s3-bucket")
            env.assets.append(
                CloudAsset(
                    id=f"arn:aws:s3:::{bname}",
                    name=bname,
                    type=NodeType.S3_BUCKET,
                    service="s3",
                    is_public=bool(b.get("PublicAccess", False)),
                    sensitivity=b.get("Sensitivity") or data_sensitivity(bname, NodeType.S3_BUCKET),
                    raw_evidence=b,
                )
            )
        if not env.assets:
            raise ImportValidationError("AWS Config export contained no supported IAM or S3 entities.")
        return env

    # Case 4: Standard CloudPath JSON Environment (`assets` array)
    if "assets" in data and isinstance(data["assets"], list):
        env = ParsedEnvironment(
            organization=str(data.get("organization", "Custom Cloud Environment")),
            account_id=str(data.get("account_id", "492018472910")),
            region=str(data.get("region", "us-east-1")),
            source_type=format_hint or "custom_json",
        )
        valid_node_types = {t.value for t in NodeType}
        for raw_asset in data["assets"]:
            if not isinstance(raw_asset, dict):
                continue
            atype = str(raw_asset.get("type", ""))
            if atype not in valid_node_types:
                env.unsupported_resources.append(str(raw_asset.get("name", atype)))
                env.warnings.append(f"Unsupported asset type '{atype}' skipped.")
                continue
            asset = CloudAsset(
                id=str(raw_asset.get("id") or f"arn:aws:iam::492018472910:{atype.lower()}/{raw_asset.get('name', 'unnamed')}"),
                name=str(raw_asset.get("name", "unnamed")),
                type=NodeType(atype),
                provider=str(raw_asset.get("provider", "aws")),
                service=str(raw_asset.get("service", "iam")),
                account_id=str(raw_asset.get("account_id", env.account_id)),
                region=str(raw_asset.get("region", env.region)),
                is_public=bool(raw_asset.get("is_public", False)),
                sensitivity=str(raw_asset.get("sensitivity", "medium")),
                associated_identity=raw_asset.get("associated_identity"),
                attached_policies=list(raw_asset.get("attached_policies", [])),
                inline_policies=list(raw_asset.get("inline_policies", [])),
                groups=list(raw_asset.get("groups", [])),
                trust_policy=raw_asset.get("trust_policy"),
                resource_policy=raw_asset.get("resource_policy"),
                document=raw_asset.get("document"),
                network_config=dict(raw_asset.get("network_config", {})),
                tags=dict(raw_asset.get("tags", {})),
                raw_evidence=raw_asset,
            )
            env.assets.append(asset)
        if not env.assets:
            raise ImportValidationError("No supported cloud assets found in JSON environment.")
        return env

    raise ImportValidationError(
        "Unrecognized JSON schema. Expected Terraform Plan JSON, IAM Policy JSON, AWS Config Export, or CloudPath Environment JSON."
    )


def parse_cloud_input(
    content: str | dict[str, Any],
    format_hint: str | None = None,
    filename: str | None = None,
) -> ParsedEnvironment:
    """
    Validate and normalize an uploaded cloud configuration into a `ParsedEnvironment`.
    """
    if isinstance(content, dict):
        return _parse_json_object(content, format_hint=format_hint)

    _validate_raw_string(content)
    stripped = content.strip()

    is_hcl = not stripped.startswith("{") and bool(
        format_hint == "terraform_hcl"
        or (filename and filename.lower().endswith(".tf"))
        or 'resource "' in stripped
    )
    if is_hcl:
        return import_terraform(stripped)

    try:
        parsed_json = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise ImportValidationError(
            f"Malformed JSON configuration at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc

    if not isinstance(parsed_json, dict):
        raise ImportValidationError("Root of JSON configuration must be a JSON object.")

    return _parse_json_object(parsed_json, format_hint=format_hint)
