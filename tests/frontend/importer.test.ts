import { describe, expect, it } from "vitest";
import { DEMO_WORKSPACE_ID, runFullAnalysisTS } from "../../src/lib/engine/ts-analyzer";
import cases from "../fixtures/import_cases.json";

// The same cases run against the Python engine in tests/backend/test_importer.py.
describe("uploads are judged only on what the file contains", () => {
  it.each(cases)("$name", (c) => {
    const res = runFullAnalysisTS(
      c.content, c.source_type, "case", DEMO_WORKSPACE_ID, undefined, c.filename ?? undefined
    );
    expect(res.assets.map((a) => a.name).sort()).toEqual(c.assets);
    expect(res.findings.map((f) => `${f.rule_id}:${f.affected_resource_name}`).sort()).toEqual(c.findings);
    expect(res.attack_paths.length).toBeGreaterThanOrEqual(c.min_paths);
    if (c.max_paths !== null) expect(res.attack_paths.length).toBeLessThanOrEqual(c.max_paths);
    if (c.warning) expect(res.warnings.join("\n")).toContain(c.warning);
  });

  it("reports broken Terraform instead of analysing part of it", () => {
    expect(() =>
      runFullAnalysisTS('resource "aws_iam_role" "x" {\n  name = "x"\n', "terraform_hcl", "case", DEMO_WORKSPACE_ID)
    ).toThrow(/Terraform/);
  });
});
