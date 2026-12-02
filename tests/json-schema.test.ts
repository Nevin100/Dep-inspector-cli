import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { Ajv } from "ajv";

// Phase 2 gate: real --json output from the built CLI must validate against
// docs/json-schema-v1.json, parse as ONE JSON object, and never leak a
// planted secret. Covers the D4 fix (scan:all --json used to print one
// JSON document per scanner plus a banner).

const CLI = path.resolve(process.cwd(), "dist", "index.js");
// Fixtures are scanned from a throwaway copy in os.tmpdir(), NOT from the
// repo checkout: scan:secrets flags a .env file tracked by git
// (env-committed-to-git, HIGH), and the fixture .env files ARE tracked
// since the 0b85fd4 force-add — running in-repo made the clean fixture
// report 1 HIGH and the leaky fixture 5. In tmp they are untracked, so
// the counts are the intended ones. Same pattern as baseline.test.ts.
const FIXTURE_CLEAN = path.resolve(process.cwd(), "tests/fixtures/clean-project");
const FIXTURE_LEAKY = path.resolve(process.cwd(), "tests/fixtures/leaky-project");
let CLEAN = FIXTURE_CLEAN;
let LEAKY = FIXTURE_LEAKY;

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

beforeEach(() => {
  CLEAN = copyFixture(FIXTURE_CLEAN);
  LEAKY = copyFixture(FIXTURE_LEAKY);
});
afterEach(() => {
  for (const d of tmpDirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});
const SCHEMA = JSON.parse(
  fs.readFileSync(path.resolve(process.cwd(), "docs/json-schema-v1.json"), "utf-8")
) as Record<string, unknown>;

const ajv = new Ajv({ allErrors: true, strict: false });
const validate = ajv.compile(SCHEMA);

// A fragment of a planted fake secret — must never appear in any output.
const PLANTED = "AKIAIOSFODNN7EXAMPLE";

interface JsonReport {
  schemaVersion: number;
  tool: string;
  version: string;
  command: string;
  results: { scanner: string; findings: { ruleId: string; severity: string }[] }[];
  summary: { high: number; medium: number; low: number; baselineSuppressed: number };
  exitCode: number;
}

function runJson(args: string[], cwd: string) {
  const r = spawnSync("node", [CLI, ...args], {
    cwd,
    encoding: "utf-8",
    timeout: 120000,
    env: { ...process.env, GROQ_API_KEY: "" },
  });
  return r;
}

function parseAndValidate(r: ReturnType<typeof runJson>): JsonReport {
  // Exactly one JSON object on stdout — JSON.parse of the whole stdout
  // must succeed (D4: no banner, no second document).
  expect(r.stdout.trim()).not.toBe("");
  const parsed = JSON.parse(r.stdout) as JsonReport;
  const ok = validate(parsed);
  if (!ok) {
    throw new Error(
      `JSON schema validation failed:\n${JSON.stringify(validate.errors, null, 2)}\nOutput was:\n${r.stdout.slice(0, 2000)}`
    );
  }
  expect(parsed.schemaVersion).toBe(1);
  expect(parsed.tool).toBe("dep-inspector-cli");
  expect(parsed.summary.baselineSuppressed).toBe(0);
  expect(parsed.exitCode).toBe(r.status);
  return parsed;
}

describe("json schema v1", () => {
  it("scan:secrets --json on the leaky fixture validates and finds HIGH secrets", () => {
    const r = runJson(["scan:secrets", "--json"], LEAKY);
    const parsed = parseAndValidate(r);
    expect(parsed.command).toBe("scan:secrets");
    expect(parsed.results).toHaveLength(1);
    expect(parsed.results[0]!.scanner).toBe("secrets");
    expect(parsed.summary.high).toBeGreaterThan(0);
    expect(parsed.exitCode).toBe(0); // no --fail-on, so exit 0
    expect(r.stdout).not.toContain(PLANTED);
  });

  it("scan:secrets --json on the clean fixture validates with zero findings", () => {
    const r = runJson(["scan:secrets", "--json"], CLEAN);
    const parsed = parseAndValidate(r);
    expect(parsed.summary).toEqual({ high: 0, medium: 0, low: 0, baselineSuppressed: 0 });
    expect(parsed.results[0]!.findings).toHaveLength(0);
  });

  it("scan:docker --json validates (leaky Dockerfile)", () => {
    const r = runJson(["scan:docker", "--json"], LEAKY);
    const parsed = parseAndValidate(r);
    expect(parsed.command).toBe("scan:docker");
    expect(parsed.summary.high).toBeGreaterThan(0);
  });

  it("scan:ci --json validates (bad workflows)", () => {
    const r = runJson(["scan:ci", "--json"], LEAKY);
    const parsed = parseAndValidate(r);
    expect(parsed.command).toBe("scan:ci");
    expect(parsed.summary.high + parsed.summary.medium + parsed.summary.low).toBeGreaterThan(0);
  });

  it("scan:logs --json validates", () => {
    const r = runJson(["scan:logs", "--json"], LEAKY);
    const parsed = parseAndValidate(r);
    expect(parsed.command).toBe("scan:logs");
  });

  it("scan:ports --json validates", () => {
    const r = runJson(["scan:ports", "--json"], LEAKY);
    const parsed = parseAndValidate(r);
    expect(parsed.command).toBe("scan:ports");
    // ports --json reports only exposed suspicious ports as findings;
    // the full list is terminal-only, by design.
  });

  it("scan:all --json is ONE parseable object covering all six scanners", () => {
    const r = runJson(["scan:all", "--json"], LEAKY);
    const parsed = parseAndValidate(r);
    expect(parsed.command).toBe("scan:all");
    expect(parsed.results.map((x) => x.scanner)).toEqual([
      "deps",
      "secrets",
      "docker",
      "ci",
      "ports",
      "logs",
    ]);
    const total =
      parsed.summary.high + parsed.summary.medium + parsed.summary.low;
    expect(total).toBeGreaterThan(0);
    expect(r.stdout).not.toContain(PLANTED);
    // exitCode field matches the process exit code (no --fail-on → 0).
    expect(parsed.exitCode).toBe(0);
  });

  it("scan:all --json on the clean fixture validates (no HIGH findings)", () => {
    const r = runJson(["scan:all", "--json"], CLEAN);
    const parsed = parseAndValidate(r);
    // The "clean" fixture has no secrets/vulns, but it has no logger
    // configured, so scan:logs still reports its MEDIUM no-logger finding
    // (v2.2.2 behavior, unchanged).
    expect(parsed.summary.high).toBe(0);
    expect(parsed.summary.low).toBe(0);
    expect(parsed.exitCode).toBe(0);
    // The exact MEDIUM total is machine-dependent: scan:ports reads live
    // listening sockets, not the fixture — e.g. Windows always has SMB
    // (445) on 0.0.0.0. So assert the count only over the fixture-scoped
    // scanners: exactly the one logs no-logger MEDIUM.
    const fixtureMedium = parsed.results
      .filter((x) => x.scanner !== "ports")
      .flatMap((x) => x.findings)
      .filter((f) => f.severity === "MEDIUM").length;
    expect(fixtureMedium).toBe(1);
  });

  it("scan:all --json --fail-on high exits 1 and reports exitCode 1", () => {
    const r = runJson(["scan:all", "--json", "--fail-on", "high"], LEAKY);
    const parsed = parseAndValidate(r);
    expect(parsed.exitCode).toBe(1);
    expect(r.status).toBe(1);
    expect(parsed.summary.high).toBeGreaterThan(0);
  });

  it("analyze --json validates", () => {
    const r = runJson(["analyze", "--json"], CLEAN);
    const parsed = parseAndValidate(r);
    expect(parsed.command).toBe("analyze");
    expect(parsed.results[0]!.scanner).toBe("deps");
  });
});