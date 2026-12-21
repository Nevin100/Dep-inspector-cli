import { describe, expect, it } from "vitest";
import { scanContentForSecrets, MAX_LINE_CHARS } from "../src/core/scanners/secrets.js";
import { rootInstallScriptFindings } from "../src/core/scanners/supply.js";
import { directComponents, parseManifest } from "../src/core/manifest.js";
import { buildSbom, DECLARED_RANGE_PROPERTY } from "../src/core/sbom.js";

// Pure helpers extracted for content mode (Graftcode service). The disk
// scanners call the same functions, so their existing tests cover parity.

describe("scanContentForSecrets", () => {
  it("finds and redacts a secret with its line number", () => {
    const out = scanContentForSecrets("a = 1\nconst k = 'AKIAIOSFODNN7EXAMPLE'\n");
    expect(out).toHaveLength(1);
    expect(out[0]!.ruleId).toBe("aws-access-key");
    expect(out[0]!.line).toBe(2);
    expect(out[0]!.file).toBeUndefined();
    expect(out[0]!.evidence).not.toContain("AKIAIOSFODNN7EXAMPLE");
  });

  it("attaches the file label when given", () => {
    expect(scanContentForSecrets("AKIAIOSFODNN7EXAMPLE", "x.env")[0]!.file).toBe("x.env");
  });

  it("ignores a secret past the line cap (ReDoS guard kept)", () => {
    const line = "x".repeat(MAX_LINE_CHARS) + "AKIAIOSFODNN7EXAMPLE";
    expect(scanContentForSecrets(line)).toEqual([]);
  });
});

describe("rootInstallScriptFindings", () => {
  it("flags each install hook, ignores other scripts", () => {
    const out = rootInstallScriptFindings({
      name: "p",
      scripts: { preinstall: "a", postinstall: "b", build: "tsc" },
    });
    expect(out.map((f) => f.meta?.["script"])).toEqual(["preinstall", "postinstall"]);
    expect(out.every((f) => f.severity === "MEDIUM")).toBe(true);
  });
});

describe("directComponents + buildSbom", () => {
  const pkg = parseManifest(
    JSON.stringify({
      name: "app",
      dependencies: { chalk: "^5.6.2", semver: "7.7.4", "@types/x": "~1.0.0" },
      devDependencies: { vitest: "^4.0.0" },
    })
  );

  it("uses the version only for exact pins, keeps the declared range", () => {
    const comps = directComponents(pkg);
    expect(comps.map((c) => [c.name, c.version, c.declaredRange])).toEqual([
      ["chalk", "unknown", "^5.6.2"],
      ["semver", "7.7.4", "7.7.4"],
      ["@types/x", "unknown", "~1.0.0"],
    ]);
  });

  it("includes devDependencies only when asked", () => {
    expect(directComponents(pkg, { includeDev: true }).map((c) => c.name)).toContain("vitest");
  });

  it("emits the declared range as a CycloneDX property, purl without a fake version", () => {
    const doc = buildSbom({ toolVersion: "t", rootName: "app", rootVersion: "1", components: directComponents(pkg) });
    const chalk = doc.components.find((c) => c.name === "chalk")!;
    expect(chalk.purl).toBe("pkg:npm/chalk");
    expect(chalk.properties).toEqual([{ name: DECLARED_RANGE_PROPERTY, value: "^5.6.2" }]);
    expect(doc.components.find((c) => c.name === "semver")!.purl).toBe("pkg:npm/semver@7.7.4");
  });
});
