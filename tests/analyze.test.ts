import { describe, expect, it } from "vitest";
import {
  buildFixSuggestion,
  extractVulnerabilities,
  findDirectParent,
  findInstalledVersions,
} from "../src/commands/analyze.js";

// D9 regression: the vulnerability map was keyed by package name only, so
// two installed versions of one package collapsed; and fix suggestions told
// users to `npm install <transitive>@latest`, which can push a major bump
// past the parent's range.

const TREE = {
  name: "demo",
  version: "1.0.0",
  dependencies: {
    express: {
      version: "4.18.2",
      dependencies: {
        lodash: { version: "4.17.20" },
      },
    },
    lodash: { version: "4.17.21" },
    axios: { version: "1.6.0" },
  },
};

const AUDIT = {
  vulnerabilities: {
    lodash: { severity: "HIGH" },
    axios: { severity: "MEDIUM" },
  },
};

describe("findInstalledVersions", () => {
  it("collects every installed version of a package", () => {
    const versions = findInstalledVersions(TREE, "lodash").sort();
    expect(versions).toEqual(["4.17.20", "4.17.21"]);
  });

  it("returns an empty list for an absent package", () => {
    expect(findInstalledVersions(TREE, "nope")).toEqual([]);
  });
});

describe("extractVulnerabilities (D9)", () => {
  it("keys entries by name@version — two versions stay separate", () => {
    const map = extractVulnerabilities(AUDIT, TREE);
    expect(Object.keys(map).sort()).toEqual([
      "axios@1.6.0",
      "lodash@4.17.20",
      "lodash@4.17.21",
    ]);
    expect(map["lodash@4.17.20"]!.severity).toBe("HIGH");
    expect(map["lodash@4.17.21"]!.version).toBe("4.17.21");
  });

  it("falls back to 'unknown' when the tree has no version", () => {
    const map = extractVulnerabilities(AUDIT, { name: "empty", version: "1.0.0" });
    expect(map["lodash@unknown"]).toBeDefined();
    expect(map["axios@unknown"]).toBeDefined();
  });
});

describe("findDirectParent", () => {
  it("finds the direct parent of a transitive package", () => {
    // lodash 4.17.20 lives under express; the first match wins, so the
    // parent is express (direct dep).
    expect(findDirectParent(TREE, "lodash")).toBe("express");
  });

  it("returns null for a direct dependency", () => {
    expect(findDirectParent(TREE, "express")).toBeNull();
    expect(findDirectParent(TREE, "axios")).toBeNull();
  });

  it("returns null for an absent package", () => {
    expect(findDirectParent(TREE, "nope")).toBeNull();
  });
});

describe("buildFixSuggestion (D9)", () => {
  it("suggests a direct install only for direct dependencies", () => {
    expect(buildFixSuggestion("axios", true, null)).toBe("npm install axios@latest");
  });

  it("never suggests installing a transitive package directly", () => {
    const suggestion = buildFixSuggestion("lodash", false, "express");
    expect(suggestion).not.toContain("npm install lodash@latest");
    expect(suggestion).toContain("express");
  });

  it("falls back to npm audit fix when no parent is known", () => {
    expect(buildFixSuggestion("lodash", false, null)).toBe("npm audit fix");
  });
});