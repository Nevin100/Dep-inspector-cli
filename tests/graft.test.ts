import { describe, expect, it } from "vitest";
import { createRequire } from "module";

// The Graftcode service (graft/index.js, CommonJS) loads the compiled
// scanners from dist/ — `pretest` builds dist first. These tests call it
// exactly as the Gateway would: plain strings in, JSON out.

const require = createRequire(import.meta.url);
const { DepInspectorService: S } = require("../graft/index.js") as {
  DepInspectorService: Record<string, (...args: unknown[]) => any>;
};

const PKG = JSON.stringify({
  name: "demo",
  version: "1.2.3",
  license: "MIT",
  scripts: { postinstall: "node setup.js" },
  dependencies: { chalk: "^5.6.2", request: "2.88.2" },
});

// Methods return JSON TEXT (Graftcode Gateway 1.5.2 cannot carry plain
// objects over MCP). P calls a method, checks it returned a string, and
// parses it.
const P = new Proxy({} as Record<string, (...args: unknown[]) => any>, {
  get: (_t, name: string) => (...args: unknown[]) => {
    const out = S[name]!(...args);
    expect(typeof out).toBe("string");
    return JSON.parse(out as string);
  },
});

const roundTrips = (v: unknown) => expect(JSON.parse(JSON.stringify(v))).toEqual(v);

describe("graft DepInspectorService", () => {
  it("exposes exactly the seven documented static methods", () => {
    const names = Object.getOwnPropertyNames(S).filter((n) => typeof S[n] === "function").sort();
    expect(names).toEqual(
      ["evaluatePolicy", "generateSBOM", "scanCI", "scanDockerfile", "scanSecrets", "scanSupply", "score"].sort()
    );
  });

  it("scanSecrets", () => {
    const r = P.scanSecrets("token = 'ghp_" + "a".repeat(36) + "'\n");
    expect(r.summary.HIGH).toBe(1);
    expect(r.findings[0].ruleId).toBe("github-token");
    roundTrips(r);
  });

  it("scanSupply", () => {
    const r = P.scanSupply(PKG);
    expect(r.findings.map((f: any) => f.ruleId)).toEqual(["supply-root-install-script"]);
    expect(r.notCovered.length).toBe(1);
    roundTrips(r);
  });

  it("scanDockerfile", () => {
    const r = P.scanDockerfile("FROM node:latest\n");
    expect(r.findings.map((f: any) => f.ruleId)).toContain("docker-latest-tag");
    expect(P.scanDockerfile("FROM node:24\n", true).findings.map((f: any) => f.ruleId)).not.toContain(
      "docker-no-dockerignore"
    );
    roundTrips(r);
  });

  it("scanCI", () => {
    const r = P.scanCI("on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n");
    expect(r.scanner).toBe("ci");
    expect(r.summary.total).toBeGreaterThan(0);
    roundTrips(r);
  });

  it("generateSBOM", () => {
    const r = P.generateSBOM(PKG);
    expect(r.bomFormat).toBe("CycloneDX");
    expect(r.metadata.component.name).toBe("demo");
    expect(r.components.map((c: any) => c.purl)).toEqual(["pkg:npm/chalk", "pkg:npm/request@2.88.2"]);
    roundTrips(r);
  });

  it("evaluatePolicy", () => {
    const r = P.evaluatePolicy(PKG, JSON.stringify({ bannedPackages: ["request"], maxInstallScripts: 1 }));
    expect(r.passed).toBe(false);
    expect(r.summary).toEqual({ total: 2, passed: 1, failed: 1 });
    roundTrips(r);
  });

  it("score", () => {
    const r = P.score(PKG);
    expect(r.score).toBe(90); // one MEDIUM install script
    expect(r.formula).toBe("max(0, 100 - 25*HIGH - 10*MEDIUM - 3*LOW)");
    expect(P.score(PKG, "FROM node:latest\n").scannersRun).toContain("docker");
    roundTrips(r);
  });

  it("returns pretty-printed JSON text, not an object", () => {
    const out = S.scanSupply!(PKG);
    expect(typeof out).toBe("string");
    expect(out).toContain('\n  "scanner": "supply"');
  });

  it("rejects non-string input with a clear error", () => {
    expect(() => P.scanSecrets(42)).toThrow("content must be a string");
    expect(() => P.scanSupply("{")).toThrow("not valid JSON");
    expect(() => P.evaluatePolicy(PKG, undefined)).toThrow("policyJson must be a string");
  });
});
