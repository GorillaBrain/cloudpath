"""Uploads are judged only on what the file contains. Cases are shared with the TypeScript engine."""

import json
from pathlib import Path

import pytest

from backend.analyzer import run_full_analysis
from backend.importer import ImportValidationError, parse_cloud_input

CASES = json.loads((Path(__file__).parents[1] / "fixtures" / "import_cases.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_import_case(case):
    res = run_full_analysis(
        case["content"],
        case["source_type"],
        "case",
        "00000000-0000-0000-0000-000000000001",
        filename=case["filename"],
    )
    assert sorted(a.name for a in res.assets) == case["assets"]
    assert sorted(f"{f.rule_id}:{f.affected_resource_name}" for f in res.findings) == case["findings"]
    assert len(res.attack_paths) >= case["min_paths"]
    if case["max_paths"] is not None:
        assert len(res.attack_paths) <= case["max_paths"]
    if case["warning"]:
        assert case["warning"] in "\n".join(res.warnings)


def test_broken_terraform_is_rejected():
    with pytest.raises(ImportValidationError, match="Terraform"):
        parse_cloud_input('resource "aws_iam_role" "x" {\n  name = "x"\n', format_hint="terraform_hcl")
