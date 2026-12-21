import { describe, expect, it } from "vitest";
import { computeScore, scoreFindings, SCORE_FORMULA, SCORE_WEIGHTS } from "../src/core/score.js";
import { makeFinding, type Severity } from "../src/core/types.js";

function f(severity: Severity) {
  return makeFinding({ ruleId: "x", scanner: "docker", severity, message: "m", fix: "f" });
}

const CLEAN_PKG = JSON.stringify({ name: "clean", version: "1.0.0", dependencies: { chalk: "^5.0.0" } });

describe("scoreFindings (formula)", () => {
  it("is 100 with no findings", () => {
    const r = scoreFindings([]);
    expect(r.score).toBe(100);
    expect(r.totalDeduction).toBe(0);
    expect(r.formula).toBe(SCORE_FORMULA);
  });

  it("deducts 25 / 10 / 3 per HIGH / MEDIUM / LOW", () => {
    const r = scoreFindings([f("HIGH"), f("MEDIUM"), f("MEDIUM"), f("LOW")]);
    expect(r.breakdown.HIGH).toEqual({ count: 1, weight: 25, points: 25 });
    expect(r.breakdown.MEDIUM).toEqual({ count: 2, weight: 10, points: 20 });
    expect(r.breakdown.LOW).toEqual({ count: 1, weight: 3, points: 3 });
    expect(r.totalDeduction).toBe(48);
    expect(r.score).toBe(52);
  });

  it("never goes below 0", () => {
    const r = scoreFindings([f("HIGH"), f("HIGH"), f("HIGH"), f("HIGH"), f("HIGH")]);
    expect(r.totalDeduction).toBe(125);
    expect(r.score).toBe(0);
  });

  it("weights match the documented formula", () => {
    expect(SCORE_WEIGHTS).toEqual({ HIGH: 25, MEDIUM: 10, LOW: 3 });
  });
});

describe("computeScore (content mode)", () => {
  it("scores a clean package.json 100 and runs only supply + secrets", () => {
    const r = computeScore({ packageJsonContent: CLEAN_PKG });
    expect(r.score).toBe(100);
    expect(r.scannersRun).toEqual(["supply", "secrets"]);
    expect(r.byScanner).toEqual({ supply: 0, secrets: 0 });
    expect(r.notCovered).toContain("Dockerfile (not supplied)");
  });

  it("deducts for an install script (MEDIUM) and a secret in package.json (HIGH)", () => {
    const pkg = JSON.stringify({
      name: "bad",
      scripts: { postinstall: "node setup.js" },
      config: { key: "AKIAIOSFODNN7EXAMPLE" },
    });
    const r = computeScore({ packageJsonContent: pkg });
    expect(r.breakdown.MEDIUM.count).toBe(1);
    expect(r.breakdown.HIGH.count).toBe(1);
    expect(r.score).toBe(65);
    expect(r.byScanner).toEqual({ supply: 1, secrets: 1 });
    // evidence is redacted, never the raw key
    expect(JSON.stringify(r.findings)).not.toContain("AKIAIOSFODNN7EXAMPLE");
  });

  it("adds docker and ci findings when that content is supplied", () => {
    const r = computeScore({
      packageJsonContent: CLEAN_PKG,
      dockerfileContent: "FROM node:latest\nRUN npm install\n",
      workflowContent: "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
    });
    expect(r.scannersRun).toEqual(["supply", "secrets", "docker", "ci"]);
    expect(r.byScanner.docker).toBeGreaterThan(0);
    expect(r.byScanner.ci).toBeGreaterThan(0);
    expect(r.score).toBeLessThan(100);
    expect(r.score).toBe(Math.max(0, 100 - r.totalDeduction));
  });

  it("honours dockerignoreExists", () => {
    const docker = "FROM node:24\n";
    const without = computeScore({ packageJsonContent: CLEAN_PKG, dockerfileContent: docker });
    const withIgnore = computeScore({
      packageJsonContent: CLEAN_PKG,
      dockerfileContent: docker,
      dockerignoreExists: true,
    });
    const ids = (r: typeof without) => r.findings.map((x) => x.ruleId);
    expect(ids(without)).toContain("docker-no-dockerignore");
    expect(ids(withIgnore)).not.toContain("docker-no-dockerignore");
  });

  it("rejects invalid package.json content with a clear error", () => {
    expect(() => computeScore({ packageJsonContent: "{nope" })).toThrow("not valid JSON");
    expect(() => computeScore({ packageJsonContent: "[]" })).toThrow("must be a JSON object");
  });
});
