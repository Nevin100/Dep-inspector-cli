import { describe, expect, it } from "vitest";
import { evaluatePolicy } from "../src/core/policy.js";

const PKG = JSON.stringify({
  name: "demo",
  version: "1.0.0",
  license: "MIT",
  description: "",
  scripts: { postinstall: "node x.js", preinstall: "node y.js" },
  dependencies: { request: "^2.88.0", chalk: "*" },
  devDependencies: { vitest: "latest", typescript: "^5.0.0" },
});

const run = (policy: unknown) => evaluatePolicy(PKG, JSON.stringify(policy));
const one = (policy: unknown) => run(policy).results[0]!;

describe("evaluatePolicy", () => {
  it("bannedPackages: fails with the offending package and field", () => {
    const r = one({ bannedPackages: ["request", "left-pad"] });
    expect(r.passed).toBe(false);
    expect(r.details).toEqual(["request (dependencies)"]);
    expect(one({ bannedPackages: ["left-pad"] }).passed).toBe(true);
  });

  it("requiredFields: empty strings count as missing", () => {
    const r = one({ requiredFields: ["license", "description", "repository"] });
    expect(r.passed).toBe(false);
    expect(r.details).toEqual(["description", "repository"]);
    expect(one({ requiredFields: ["name", "license"] }).passed).toBe(true);
  });

  it("maxInstallScripts: counts preinstall/install/postinstall", () => {
    const r = one({ maxInstallScripts: 1 });
    expect(r.passed).toBe(false);
    expect(r.reason).toBe("2 install script(s) found, limit 1");
    expect(one({ maxInstallScripts: 2 }).passed).toBe(true);
  });

  it("forbidWildcardVersions: flags * and latest in any dependency field", () => {
    const r = one({ forbidWildcardVersions: true });
    expect(r.passed).toBe(false);
    expect(r.details).toEqual(['chalk@"*" (dependencies)', 'vitest@"latest" (devDependencies)']);
    expect(one({ forbidWildcardVersions: false }).passed).toBe(true);
  });

  it("allowedLicenses: checks the license field", () => {
    expect(one({ allowedLicenses: ["MIT", "Apache-2.0"] }).passed).toBe(true);
    expect(one({ allowedLicenses: ["Apache-2.0"] }).passed).toBe(false);
    const noLicense = evaluatePolicy("{}", JSON.stringify({ allowedLicenses: ["MIT"] }));
    expect(noLicense.results[0]!.reason).toBe("package.json has no license field");
  });

  it("unknown rules and wrong value types FAIL (no silent skip)", () => {
    const r = run({ bannedPackage: ["request"], maxInstallScripts: "2", __proto__x: 1 });
    expect(r.passed).toBe(false);
    expect(r.results[0]!.reason).toMatch(/^Unknown rule/);
    expect(r.results[1]!.reason).toBe("Invalid value — expected a non-negative integer");
    expect(r.summary).toEqual({ total: 3, passed: 0, failed: 3 });
  });

  it("does not treat Object.prototype names as rules", () => {
    const r = evaluatePolicy(PKG, '{"toString": true, "__proto__": 1}');
    expect(r.results.every((x) => x.passed === false && x.reason.startsWith("Unknown rule"))).toBe(true);
  });

  it("aggregates pass/fail across rules", () => {
    const r = run({ requiredFields: ["name"], bannedPackages: ["request"] });
    expect(r.passed).toBe(false);
    expect(r.summary).toEqual({ total: 2, passed: 1, failed: 1 });
  });

  it("rejects invalid JSON input with clear errors", () => {
    expect(() => evaluatePolicy("{", "{}")).toThrow("packageJsonContent is not valid JSON");
    expect(() => evaluatePolicy(PKG, "nope")).toThrow("policyJson is not valid JSON");
    expect(() => evaluatePolicy(PKG, "[]")).toThrow("policyJson must be a JSON object");
  });
});
