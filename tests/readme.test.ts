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
  it("does not document --report (dropped, never implemented)", () => {
    expect(README).not.toContain("--report");
  });

  it("does not document baseline flags (coming in v2.3.0)", () => {
    expect(README).not.toContain("--update-baseline");
    expect(README).not.toContain("--baseline");
    expect(README).not.toContain("baselineSuppressed");
  });

  it("says baseline mode is coming in v2.3.0, not shipped", () => {
    expect(README).toMatch(/Baseline mode is coming in v2\.3\.0/);
  });

  it("documents --fail-on for scan:all", () => {
    expect(README).toContain("scan:all --fail-on high");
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