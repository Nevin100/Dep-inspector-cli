import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import {
  detectPython,
  getPythonDependencies,
  normalizePythonName,
  parsePipfileLock,
  parseRequirementsTxt,
  queryOsvPython,
  severityFromCvss,
} from "../src/ecosystems/python/index.js";
import type { OsvVuln } from "../src/ecosystems/python/index.js";

// v2.4.0 Phase A: Python adapter — requirements.txt + Pipfile.lock
// parsing, OSV.dev lookups (stubbed fetch for determinism), and the CLI
// on a throwaway copy of the python fixture. Live OSV calls are flaky
// (timeouts observed), so CLI assertions are structural only — vuln
// behavior is covered by the stubbed unit tests below.

const CLI = path.resolve(process.cwd(), "dist", "index.js");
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

function runCli(args: string[], cwd: string) {
  return spawnSync("node", [CLI, ...args], {
    cwd,
    encoding: "utf-8",
    timeout: 120000,
    env: { ...process.env, GROQ_API_KEY: "" },
  });
}

describe("parseRequirementsTxt", () => {
  it("parses pinned, unpinned, extras, markers, comments and skips", () => {
    const deps = parseRequirementsTxt(
      [
        "requests==2.31.0",
        "Flask==2.0.1  # web framework",
        "boto3[extra]==1.28.0",
        "django>=4.0",
        "celery[redis]>=5.0; python_version >= '3.8'",
        "# a comment",
        "",
        "-r other.txt",
        "git+https://github.com/example/pkg.git",
        "  ",
      ].join("\n"),
      "requirements.txt"
    );
    expect(deps).toEqual([
      { name: "requests", version: "2.31.0", spec: "==2.31.0", direct: true, source: "requirements.txt" },
      { name: "flask", version: "2.0.1", spec: "==2.0.1", direct: true, source: "requirements.txt" },
      { name: "boto3", version: "1.28.0", spec: "==1.28.0", direct: true, source: "requirements.txt" },
      { name: "django", version: "unknown", spec: ">=4.0", direct: true, source: "requirements.txt" },
      { name: "celery", version: "unknown", spec: ">=5.0", direct: true, source: "requirements.txt" },
    ]);
  });

  it("returns [] for empty input", () => {
    expect(parseRequirementsTxt("", "requirements.txt")).toEqual([]);
  });
});

describe("normalizePythonName", () => {
  it("lowercases and normalises separators (PEP 503)", () => {
    expect(normalizePythonName("Django")).toBe("django");
    expect(normalizePythonName("my_package")).toBe("my-package");
    expect(normalizePythonName("Some.Package")).toBe("some-package");
    expect(normalizePythonName("a--b__c..d")).toBe("a-b-c-d");
  });
});

describe("parsePipfileLock", () => {
  it("parses default + develop, strips ==, skips bad entries", () => {
    const lock = JSON.stringify({
      default: {
        requests: { version: "==2.31.0" },
        bad: { version: "whatever" },
        "no-version": {},
      },
      develop: { pytest: { version: "==7.4.0" } },
    });
    expect(parsePipfileLock(lock, "Pipfile.lock")).toEqual([
      { name: "requests", version: "2.31.0", spec: "==2.31.0", direct: true, source: "Pipfile.lock" },
      // Non-exact specs are kept with version "unknown", not dropped.
      { name: "bad", version: "unknown", spec: "whatever", direct: true, source: "Pipfile.lock" },
      { name: "no-version", version: "unknown", spec: "", direct: true, source: "Pipfile.lock" },
      // develop entries are not direct.
      { name: "pytest", version: "7.4.0", spec: "==7.4.0", direct: false, source: "Pipfile.lock" },
    ]);
  });

  it("returns [] for malformed JSON", () => {
    expect(parsePipfileLock("{not json", "Pipfile.lock")).toEqual([]);
    expect(parsePipfileLock("[]", "Pipfile.lock")).toEqual([]);
  });
});

describe("detectPython / getPythonDependencies", () => {
  it("detects the fixture and merges requirements.txt + Pipfile.lock", () => {
    const dir = copyFixture(FIXTURE_PY);
    const project = detectPython(dir);
    expect(project).toEqual({ requirementsTxt: true, pipfileLock: true });
    const deps = getPythonDependencies(dir);
    const byName = new Map(deps.map((d) => [d.name, d.version]));
    // requirements.txt wins for the shared name; lockfile-only names merge in.
    expect(byName.get("requests")).toBe("2.31.0");
    expect(byName.get("flask")).toBe("2.0.1");
    expect(byName.get("boto3")).toBe("1.28.0");
    expect(byName.get("urllib3")).toBe("1.26.18");
    expect(byName.get("pytest")).toBe("7.4.0");
    expect(byName.get("django")).toBe("unknown");
  });

  it("returns [] for a directory with no Python files", () => {
    const dir = mkTmp();
    expect(detectPython(dir)).toEqual({ requirementsTxt: false, pipfileLock: false });
    expect(getPythonDependencies(dir)).toEqual([]);
  });
});

describe("severityFromCvss", () => {
  it("maps CVSS bands and null to MEDIUM", () => {
    expect(severityFromCvss(9.8)).toBe("HIGH");
    expect(severityFromCvss(7.0)).toBe("HIGH");
    expect(severityFromCvss(6.9)).toBe("MEDIUM");
    expect(severityFromCvss(4.0)).toBe("MEDIUM");
    expect(severityFromCvss(3.9)).toBe("LOW");
    expect(severityFromCvss(0)).toBe("LOW");
    expect(severityFromCvss(null)).toBe("MEDIUM");
  });
});

describe("queryOsvPython (stubbed fetch)", () => {
  // Stub: querybatch returns vulns without `affected` (as the real API
  // does); the /v1/vulns/<id> enrichment fills in the fixed version.
  function stubFetch(
    batch: Record<string, { id: string; summary?: string; severity?: { type: string; score: string }[] }[]>,
    fixed: Record<string, string>
  ) {
    return async (url: string): Promise<{
      ok: boolean;
      status: number;
      json: () => Promise<unknown>;
    }> => {
      if (url.endsWith("/v1/querybatch")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            results: Object.values(batch).map((vulns) => ({ vulns })),
          }),
        };
      }
      const id = decodeURIComponent(url.split("/").pop() ?? "");
      const f = fixed[id];
      return {
        ok: f !== undefined,
        status: f !== undefined ? 200 : 404,
        json: async () => ({
          affected: [
            {
              ranges: [
                { type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: f }] },
              ],
            },
          ],
        }),
      };
    };
  }

  it("returns vulns with severity and enriched fixed versions", async () => {
    const fetchFn = stubFetch(
      {
        "requests@2.31.0": [
          { id: "GHSA-xxxx-yyyy-zzzz", severity: [{ type: "CVSS_V3", score: "5.5" }] },
          { id: "GHSA-aaaa-bbbb-cccc", severity: [{ type: "CVSS_V3", score: "8.1" }] },
        ],
      },
      { "GHSA-xxxx-yyyy-zzzz": "2.32.0", "GHSA-aaaa-bbbb-cccc": "2.32.3" }
    );
    const out = await queryOsvPython(
      [{ name: "requests", version: "2.31.0" }],
      { fetchFn }
    );
    const vulns = out.get("requests@2.31.0") as OsvVuln[];
    expect(vulns).toHaveLength(2);
    expect(vulns[0]).toEqual(
      expect.objectContaining({ id: "GHSA-xxxx-yyyy-zzzz", severity: "MEDIUM", fixedVersion: "2.32.0" })
    );
    expect(vulns[1]).toEqual(
      expect.objectContaining({ id: "GHSA-aaaa-bbbb-cccc", severity: "HIGH", fixedVersion: "2.32.3" })
    );
  });

  it("skips unpinned deps (no version to query)", async () => {
    let called = 0;
    const fetchFn = async () => {
      called++;
      return { ok: true, status: 200, json: async () => ({ results: [] }) };
    };
    const out = await queryOsvPython(
      [{ name: "django", version: "unknown" }],
      { fetchFn }
    );
    expect(out.size).toBe(0);
    expect(called).toBe(0);
  });

  it("throws on network failure (callers degrade, never crash)", async () => {
    const fetchFn = async () => {
      throw new Error("boom");
    };
    await expect(
      queryOsvPython(
        [{ name: "requests", version: "2.31.0" }],
        { fetchFn }
      )
    ).rejects.toThrow();
  });

  it("ignores a commit-hash 'fixed' event (not a pip version)", async () => {
    const fetchFn = stubFetch(
      { "flask@2.0.1": [{ id: "PYSEC-2023-62", severity: [{ type: "CVSS_V3", score: "5.0" }] }] },
      { "PYSEC-2023-62": "70f906c51ce49c485f1d355703e9cc3386b1cc2b" }
    );
    const out = await queryOsvPython(
      [{ name: "flask", version: "2.0.1" }],
      { fetchFn }
    );
    const vulns = out.get("flask@2.0.1") as OsvVuln[];
    expect(vulns).toHaveLength(1);
    expect(vulns[0]!.fixedVersion).toBeUndefined();
  });
});

describe("analyze on the python fixture (CLI, structural)", () => {
  let dir = "";
  beforeEach(() => {
    dir = copyFixture(FIXTURE_PY);
  });

  it("lists the Python packages in terminal output", () => {
    const r = runCli(["analyze"], dir);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("Python dependencies");
    for (const pkg of ["requests@2.31.0", "flask@2.0.1", "urllib3@1.26.18", "pytest@7.4.0", "django@unknown"]) {
      expect(r.stdout).toContain(pkg);
    }
  });

  it("--json returns a deps result; any findings are pypi dep-vulnerabilities", () => {
    const r = runCli(["analyze", "--json"], dir);
    expect(r.status).toBe(0);
    const parsed = JSON.parse(r.stdout) as {
      command: string;
      results: { scanner: string; findings: { ruleId: string; meta?: Record<string, unknown> }[] }[];
    };
    expect(parsed.command).toBe("analyze");
    expect(parsed.results[0]!.scanner).toBe("deps");
    for (const f of parsed.results[0]!.findings) {
      expect(f.ruleId).toBe("dep-vulnerability");
      expect(f.meta?.["ecosystem"]).toBe("pypi");
    }
  });

  it("exits 3 on a directory with no dependency files at all", () => {
    const empty = mkTmp();
    fs.writeFileSync(path.join(empty, "hello.txt"), "hi\n");
    const r = runCli(["analyze"], empty);
    expect(r.status).toBe(3);
  });
});
