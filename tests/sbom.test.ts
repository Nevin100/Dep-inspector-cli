import { afterEach, describe, expect, it } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { buildSbom, CYCLONEDX_SPEC_VERSION, purlFor } from "../src/core/sbom.js";

// v2.4.0 Phase A: CycloneDX SBOM export. Unit tests cover the builder;
// CLI tests run the real binary on throwaway fixture copies.

const CLI = path.resolve(process.cwd(), "dist", "index.js");
const FIXTURE_CLEAN = path.resolve(process.cwd(), "tests/fixtures/clean-project");
const FIXTURE_PY = path.resolve(process.cwd(), "tests/fixtures/python-project");

const tmpDirs: string[] = [];
function mkTmp(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "dep-inspector-test-"));
  tmpDirs.push(d);
  return d;
}
function copyFixture(src: string): string {
  const d = mkTmp();
  fs.cpSync(src, d, { recursive: true });
  return d;
}
afterEach(() => {
  for (const d of tmpDirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

function runSbom(args: string[], cwd: string) {
  return spawnSync("node", [CLI, "sbom", ...args], {
    cwd,
    encoding: "utf-8",
    timeout: 120000,
    env: { ...process.env, GROQ_API_KEY: "" },
  });
}

describe("purlFor", () => {
  it("encodes the npm scope @ and omits the version when unknown", () => {
    expect(purlFor("npm", "lodash", "4.17.21")).toBe("pkg:npm/lodash@4.17.21");
    expect(purlFor("npm", "@types/node", "20.0.0")).toBe("pkg:npm/%40types/node@20.0.0");
    expect(purlFor("pypi", "django", "unknown")).toBe("pkg:pypi/django");
    expect(purlFor("pypi", "requests", "2.31.0")).toBe("pkg:pypi/requests@2.31.0");
  });
});

describe("buildSbom", () => {
  it("emits CycloneDX 1.6 with metadata, deduped components and optional vulns", () => {
    const doc = buildSbom({
      toolVersion: "2.4.0",
      rootName: "my-app",
      rootVersion: "1.0.0",
      components: [
        { name: "lodash", version: "4.17.21", ecosystem: "npm" },
        { name: "lodash", version: "4.17.21", ecosystem: "npm" }, // deduped
        { name: "@types/node", version: "20.0.0", ecosystem: "npm" },
        { name: "requests", version: "2.31.0", ecosystem: "pypi" },
      ],
      vulnerabilities: [
        {
          id: "GHSA-xxxx-yyyy-zzzz",
          sourceName: "OSV.dev",
          sourceUrl: "https://osv.dev/vulnerability/GHSA-xxxx-yyyy-zzzz",
          severity: "HIGH",
          ref: "lodash@4.17.21",
        },
      ],
    });
    expect(doc.bomFormat).toBe("CycloneDX");
    expect(doc.specVersion).toBe("1.6");
    expect(doc.specVersion).toBe(CYCLONEDX_SPEC_VERSION);
    expect(doc.metadata.component.name).toBe("my-app");
    expect(doc.metadata.tools[0]!.version).toBe("2.4.0");
    expect(doc.components).toHaveLength(3);
    expect(doc.components[1]!.purl).toBe("pkg:npm/%40types/node@20.0.0");
    expect(doc.components[2]!.purl).toBe("pkg:pypi/requests@2.31.0");
    expect(doc.vulnerabilities).toHaveLength(1);
    expect(doc.vulnerabilities![0]!.id).toBe("GHSA-xxxx-yyyy-zzzz");
    expect(doc.vulnerabilities![0]!.ratings[0]!.severity).toBe("high");
    expect(doc.vulnerabilities![0]!.affects[0]!.ref).toBe("lodash@4.17.21");
  });

  it("omits the vulnerabilities key entirely when there are none", () => {
    const doc = buildSbom({ toolVersion: "2.4.0", rootName: "x", rootVersion: "1.0.0", components: [] });
    expect(doc.components).toEqual([]);
    expect("vulnerabilities" in doc).toBe(false);
  });
});

describe("sbom CLI", () => {
  it("emits valid CycloneDX for the clean fixture (no deps)", () => {
    const dir = copyFixture(FIXTURE_CLEAN);
    const r = runSbom([], dir);
    expect(r.status).toBe(0);
    const doc = JSON.parse(r.stdout) as {
      bomFormat: string;
      specVersion: string;
      metadata: { component: { name: string } };
      components: unknown[];
    };
    expect(doc.bomFormat).toBe("CycloneDX");
    expect(doc.specVersion).toBe("1.6");
    expect(doc.metadata.component.name).toBe("clean-project");
    expect(doc.components).toEqual([]);
  });

  it("lists Python components with pypi purls on the python fixture", () => {
    const dir = copyFixture(FIXTURE_PY);
    const r = runSbom([], dir);
    expect(r.status).toBe(0);
    const doc = JSON.parse(r.stdout) as {
      components: { name: string; purl: string }[];
      vulnerabilities?: { id: string; affects: { ref: string }[] }[];
    };
    const purls = doc.components.map((c) => c.purl);
    expect(purls).toContain("pkg:pypi/requests@2.31.0");
    expect(purls).toContain("pkg:pypi/flask@2.0.1");
    expect(purls).toContain("pkg:pypi/urllib3@1.26.18");
    // Any vulns (live OSV, may be 0 when unreachable) reference real refs.
    for (const v of doc.vulnerabilities ?? []) {
      expect(v.id).toBeTruthy();
      for (const a of v.affects) {
        expect(a.ref).toMatch(/^[A-Za-z0-9_@./-]+@[0-9A-Za-z.]+$/);
        expect(doc.components.some((c) => a.ref.startsWith(`${c.name}@`))).toBe(true);
      }
    }
  });

  it("--output writes the file and prints a stderr summary", () => {
    const dir = copyFixture(FIXTURE_CLEAN);
    const out = path.join(dir, "sbom.json");
    const r = runSbom(["--output", out], dir);
    expect(r.status).toBe(0);
    expect(r.stdout.trim()).toBe("");
    expect(r.stderr).toMatch(/SBOM written/);
    const doc = JSON.parse(fs.readFileSync(out, "utf-8")) as { bomFormat: string };
    expect(doc.bomFormat).toBe("CycloneDX");
  });

  it("exits 3 when there are no dependency files at all", () => {
    const dir = mkTmp();
    fs.writeFileSync(path.join(dir, "hello.txt"), "hi\n");
    const r = runSbom([], dir);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/No dependencies found/);
  });
});
