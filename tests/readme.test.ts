import { describe, expect, it } from "vitest";
import fs from "fs";
import path from "path";

// D1/D3 regression: the README must not document features that do not ship.
// D7: engines must match the real minimum (commander 14 + ora 9 need Node 20).

const README = fs.readFileSync(path.resolve(process.cwd(), "readme.md"), "utf-8");
const PKG = JSON.parse(
  fs.readFileSync(path.resolve(process.cwd(), "package.json"), "utf-8")
) as { engines?: { node?: string }; dependencies?: Record<string, string> };

describe("readme accuracy (D1/D3)", () => {
  it("does not document --report as a usable feature (dropped, never implemented)", () => {
    // --report may ONLY appear in the "Not in this release" list, never
    // as a flag a user could run.
    expect(README).not.toContain("dep-inspector scan:all --report");
    expect(README.match(/--report/g)?.length).toBe(1);
    expect(README).toMatch(/Not in this release[\s\S]*HTML `--report`/);
  });

  it("documents the baseline flags (shipped in v2.3.0)", () => {
    expect(README).toContain("--update-baseline");
    expect(README).toContain("--baseline");
    expect(README).toContain("baselineSuppressed");
  });

  it("says baseline mode is new in v2.3.0", () => {
    expect(README).toMatch(/Baseline mode and SARIF output are new in v2\.3\.0/);
  });

  it("documents --fail-on for scan:all", () => {
    expect(README).toContain("scan:all --fail-on high");
  });

  it("documents --format sarif and the upload-sarif snippet", () => {
    expect(README).toContain("--format sarif");
    expect(README).toContain("github/codeql-action/upload-sarif");
  });

  it("states plainly what is not in this release", () => {
    expect(README).toContain("Not in this release");
    expect(README).toContain("MCP server");
    expect(README).toContain("HTML `--report`");
  });
});

describe("package.json (D7/D8)", () => {
  it("requires Node >= 20 (commander 14 and ora 9 need it)", () => {
    expect(PKG.engines?.node).toBe(">=20");
  });

  it("has a real test script (not the placeholder)", () => {
    const pkg = JSON.parse(
      fs.readFileSync(path.resolve(process.cwd(), "package.json"), "utf-8")
    ) as { scripts?: { test?: string } };
    expect(pkg.scripts?.test).toBe("vitest run");
  });

  it("declares the yaml dependency used by scan:ci", () => {
    expect(PKG.dependencies?.["yaml"]).toBeDefined();
  });
});