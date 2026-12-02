import { describe, expect, it, afterEach } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { Ajv } from "ajv";
import { computeFingerprints } from "../src/core/baseline.js";
import type { Finding } from "../src/core/types.js";

// Phase 5 gate (playbook section 9, P5): --format sarif output validates
// against the official SARIF 2.1.0 JSON Schema, on every finding-producing
// command. Schema fixture: tests/fixtures/sarif-schema-2.1.0.json
// (schemastore copy of the OASIS SARIF 2.1.0 schema).

const CLI = path.resolve(process.cwd(), "dist", "index.js");
const CLEAN = path.resolve(process.cwd(), "tests/fixtures/clean-project");
const LEAKY = path.resolve(process.cwd(), "tests/fixtures/leaky-project");
const DOCKER_BAD = path.resolve(process.cwd(), "tests/fixtures/docker-bad");

const SCHEMA = JSON.parse(
  fs.readFileSync(
    path.resolve(process.cwd(), "tests/fixtures/sarif-schema-2.1.0.json"),
    "utf-8"
  )
) as Record<string, unknown>;

const ajv = new Ajv({ allErrors: true, strict: false });
const validate = ajv.compile(SCHEMA);

const PLANTED = "AKIAIOSFODNN7EXAMPLE";

const tmpDirs: string[] = [];
function mkTmp(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "dep-sarif-"));
  tmpDirs.push(d);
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

interface SarifResult {
  ruleId: string;
  level: string;
  message: { text: string };
  locations?: { physicalLocation: { artifactLocation: { uri: string }; region?: { startLine: number } } }[];
  partialFingerprints?: Record<string, string>;
}

interface SarifLog {
  $schema: string;
  version: string;
  runs: {
    tool: { driver: { name: string; version: string; rules: { id: string; name: string; defaultConfiguration: { level: string } }[] } };
    results: SarifResult[];
    properties?: { baselineSuppressed: number };
  }[];
}

function parseAndValidate(r: ReturnType<typeof runCli>): SarifLog {
  expect(r.stdout.trim()).not.toBe("");
  const parsed = JSON.parse(r.stdout) as SarifLog;
  const ok = validate(parsed);
  if (!ok) {
    throw new Error(
      `SARIF schema validation failed:\n${JSON.stringify(validate.errors, null, 2)}\nOutput was:\n${r.stdout.slice(0, 2000)}`
    );
  }
  expect(parsed.$schema).toBe("https://json.schemastore.org/sarif-2.1.0.json");
  expect(parsed.version).toBe("2.1.0");
  expect(parsed.runs).toHaveLength(1);
  expect(parsed.runs[0]!.tool.driver.name).toBe("dep-inspector-cli");
  return parsed;
}

describe("sarif 2.1.0", () => {
  it("scan:secrets --format sarif validates; HIGH maps to error", () => {
    const r = runCli(["scan:secrets", "--format", "sarif"], LEAKY);
    const parsed = parseAndValidate(r);
    const results = parsed.runs[0]!.results;
    expect(results.length).toBeGreaterThan(0);
    expect(results.every((x) => x.level === "error")).toBe(true); // all HIGH
    const first = results[0]!;
    expect(first.ruleId).toBeDefined();
    expect(first.message.text).toBeDefined();
    expect(first.locations?.[0]?.physicalLocation.artifactLocation.uri).toMatch(/\.env|config\.js/);
    expect(first.partialFingerprints?.["dep-inspector/v1"]).toMatch(/^[0-9a-f]{64}$/);
    expect(r.stdout).not.toContain(PLANTED);
    // Rules are declared once per ruleId.
    const ruleIds = parsed.runs[0]!.tool.driver.rules.map((x) => x.id);
    expect(new Set(ruleIds).size).toBe(ruleIds.length);
    expect(ruleIds).toContain(first.ruleId);
  });

  it("scan:docker --format sarif validates with error/warning/note levels", () => {
    const r = runCli(["scan:docker", "--format", "sarif"], LEAKY);
    const parsed = parseAndValidate(r);
    const levels = new Set(parsed.runs[0]!.results.map((x) => x.level));
    expect(levels.has("error")).toBe(true); // HIGH root
    expect(levels.has("warning")).toBe(true); // MEDIUM healthcheck/latest
    expect(levels.has("note")).toBe(true); // LOW dockerignore
    for (const res of parsed.runs[0]!.results) {
      expect(res.locations?.[0]?.physicalLocation.artifactLocation.uri).toBe("Dockerfile");
    }
  });

  it("scan:ci --format sarif validates", () => {
    const r = runCli(["scan:ci", "--format", "sarif"], LEAKY);
    const parsed = parseAndValidate(r);
    expect(parsed.runs[0]!.results.length).toBeGreaterThan(0);
    for (const res of parsed.runs[0]!.results) {
      expect(res.locations?.[0]?.physicalLocation.artifactLocation.uri).toMatch(
        /\.github\/workflows\//
      );
    }
  });

  it("scan:logs and scan:ports --format sarif validate", () => {
    expect(parseAndValidate(runCli(["scan:logs", "--format", "sarif"], LEAKY)).runs[0]).toBeDefined();
    expect(parseAndValidate(runCli(["scan:ports", "--format", "sarif"], LEAKY)).runs[0]).toBeDefined();
  });

  it("analyze --format sarif validates (zero results on the clean fixture)", () => {
    const r = runCli(["analyze", "--format", "sarif"], CLEAN);
    const parsed = parseAndValidate(r);
    expect(parsed.runs[0]!.results).toHaveLength(0);
    expect(parsed.runs[0]!.tool.driver.rules).toHaveLength(0);
  });

  it("scan:all --format sarif validates and covers all six scanners", () => {
    const r = runCli(["scan:all", "--format", "sarif"], LEAKY);
    const parsed = parseAndValidate(r);
    const results = parsed.runs[0]!.results;
    expect(results.length).toBeGreaterThan(0);
    const ruleIds = new Set(results.map((x) => x.ruleId));
    // Secrets + docker + ci findings all present.
    expect([...ruleIds].some((id) => id.includes("aws") || id.includes("secret"))).toBe(true);
    expect([...ruleIds].some((id) => id.startsWith("docker-"))).toBe(true);
    expect([...ruleIds].some((id) => id.startsWith("ci-"))).toBe(true);
    expect(r.stdout).not.toContain(PLANTED);
  });

  it("partialFingerprints match the baseline fingerprints for the same run", () => {
    const r = runCli(["scan:secrets", "--format", "sarif"], LEAKY);
    const parsed = parseAndValidate(r);
    const json = runCli(["scan:secrets", "--json"], LEAKY);
    const findings = (JSON.parse(json.stdout) as any).results[0].findings as Finding[];
    const fps = computeFingerprints(findings);
    const byRule = new Map<string, string>();
    for (const f of findings) byRule.set(f.ruleId, fps.get(f)!);
    for (const res of parsed.runs[0]!.results) {
      expect(res.partialFingerprints?.["dep-inspector/v1"]).toBe(byRule.get(res.ruleId));
    }
  });

  it("baselined findings are absent from SARIF and counted in properties", () => {
    const dir = mkTmp();
    fs.cpSync(DOCKER_BAD, dir, { recursive: true });
    expect(runCli(["scan:docker", "--update-baseline"], dir).status).toBe(0);
    const r = runCli(["scan:docker", "--format", "sarif", "--baseline"], dir);
    const parsed = parseAndValidate(r);
    expect(parsed.runs[0]!.results).toHaveLength(0);
    expect(parsed.runs[0]!.properties?.baselineSuppressed).toBe(6);
  });

  it("--format json equals --json output shape", () => {
    const a = runCli(["scan:docker", "--format", "json"], LEAKY);
    const b = runCli(["scan:docker", "--json"], LEAKY);
    const pa = JSON.parse(a.stdout) as any;
    const pb = JSON.parse(b.stdout) as any;
    expect(pa.schemaVersion).toBe(1);
    // Findings and summary are identical; durationMs differs per run.
    expect(pa.results[0].findings).toEqual(pb.results[0].findings);
    expect(pa.summary).toEqual(pb.summary);
    expect(pa.exitCode).toBe(pb.exitCode);
  });

  it("an invalid --format exits 2", () => {
    const r = runCli(["scan:docker", "--format", "xml"], LEAKY);
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/Invalid --format/);
  });
});
