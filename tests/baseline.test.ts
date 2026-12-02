import { describe, expect, it, afterEach } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import {
  applyBaseline,
  computeFingerprints,
  fingerprintFor,
  isHighSecret,
  isValidEntry,
  parseBaseline,
  serializeBaseline,
  updateBaseline,
  EXPIRY_DAYS,
  type BaselineFile,
  type BaselineEntry,
} from "../src/core/baseline.js";
import { makeFinding } from "../src/core/types.js";
import type { Finding } from "../src/core/types.js";

// Phase 3 gate (playbook section 9, P3): --update-baseline then --baseline
// yields zero failures; a new finding fails; a package upgrade re-reports;
// a copied finding reports as new; a hand-edited HIGH-secret entry is
// ignored; --strict shows everything.

const CLI = path.resolve(process.cwd(), "dist", "index.js");
const LEAKY = path.resolve(process.cwd(), "tests/fixtures/leaky-project");
const DOCKER_BAD = path.resolve(process.cwd(), "tests/fixtures/docker-bad");

const NOW = new Date("2026-12-01T12:00:00Z");

function f(partial: Partial<Finding> & { ruleId: string }): Finding {
  return makeFinding({
    scanner: "docker",
    severity: "MEDIUM",
    message: "test",
    fix: "fix it",
    ...partial,
  });
}

function runCli(args: string[], cwd: string) {
  return spawnSync("node", [CLI, ...args], {
    cwd,
    encoding: "utf-8",
    timeout: 120000,
    env: { ...process.env, GROQ_API_KEY: "" },
  });
}

function runJson(args: string[], cwd: string) {
  const r = runCli(args, cwd);
  return { status: r.status, parsed: JSON.parse(r.stdout) as any, stdout: r.stdout, stderr: r.stderr };
}

const tmpDirs: string[] = [];
function mkTmp(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "dep-baseline-"));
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

describe("fingerprints", () => {
  it("is stable for the same finding and changes with file or version", () => {
    const a = f({ ruleId: "docker-no-healthcheck", file: "Dockerfile" });
    const b = f({ ruleId: "docker-no-healthcheck", file: "Dockerfile" });
    expect(fingerprintFor(a)).toBe(fingerprintFor(b));
    expect(fingerprintFor(a)).not.toBe(
      fingerprintFor(f({ ruleId: "docker-no-healthcheck", file: "other/Dockerfile" }))
    );
    expect(fingerprintFor(a)).not.toBe(
      fingerprintFor(f({ ruleId: "docker-latest-tag", file: "Dockerfile" }))
    );
  });

  it("deps discriminator is name@installedVersion — an upgrade re-reports", () => {
    const v1 = f({
      scanner: "deps",
      ruleId: "dep-vulnerability",
      severity: "HIGH",
      file: "package.json",
      meta: { package: "lodash", version: "4.17.20" },
    });
    const v2 = f({
      scanner: "deps",
      ruleId: "dep-vulnerability",
      severity: "HIGH",
      file: "package.json",
      meta: { package: "lodash", version: "4.17.19" },
    });
    expect(fingerprintFor(v1)).not.toBe(fingerprintFor(v2));
    // A baseline built from v1 does not suppress v2.
    const { baseline } = updateBaseline([v1], null, { now: NOW });
    const applied = applyBaseline([v2], baseline, { now: NOW });
    expect(applied.visible).toHaveLength(1);
    expect(applied.suppressed).toBe(0);
    // …but it does suppress v1 itself.
    expect(applyBaseline([v1], baseline, { now: NOW }).suppressed).toBe(1);
  });

  it("secrets discriminator is the occurrence index in (file, line) order", () => {
    const one = f({ scanner: "secrets", ruleId: "secrets-aws-access-key", severity: "HIGH", file: "src/a.js", line: 10 });
    const two = f({ scanner: "secrets", ruleId: "secrets-aws-access-key", severity: "HIGH", file: "src/a.js", line: 3 });
    const fps = computeFingerprints([one, two]);
    // Different lines of the same rule in the same file get different prints.
    expect(fps.get(one)).not.toBe(fps.get(two));
    // The index follows (file, line) order, not walk order: line 3 is index 0.
    const fpsReversed = computeFingerprints([two, one]);
    expect(fpsReversed.get(two)).toBe(fps.get(two));
    expect(fpsReversed.get(one)).toBe(fps.get(one));
    // Copying the finding to another file changes its fingerprint.
    const moved = f({ scanner: "secrets", ruleId: "secrets-aws-access-key", severity: "HIGH", file: "src/b.js", line: 3 });
    expect(fingerprintFor(moved, 0)).not.toBe(fps.get(two));
  });

  it("never includes secret content or a hash of it", () => {
    const planted = "AKIAIOSFODNN7EXAMPLE";
    const finding = f({
      scanner: "secrets",
      ruleId: "secrets-aws-access-key",
      severity: "HIGH",
      file: "src/a.js",
      line: 1,
      evidence: `const K = "${planted}";`,
    });
    const { baseline } = updateBaseline([finding], null, { now: NOW });
    // HIGH secrets are refused, so the file has no entry at all — but even
    // the fingerprint itself must not encode the secret value.
    expect(fingerprintFor(finding)).not.toContain(planted);
    const med = { ...finding, severity: "MEDIUM" as const };
    const { baseline: b2 } = updateBaseline([med], null, { now: NOW });
    const text = serializeBaseline(b2);
    expect(text).not.toContain(planted);
    expect(text).not.toContain("AKIA");
  });
});

describe("updateBaseline (merge)", () => {
  it("keeps blessedAt for still-present entries, drops missing, fresh dates for new", () => {
    const old = f({ ruleId: "docker-no-healthcheck", file: "Dockerfile", line: 1 });
    const kept = f({ ruleId: "docker-latest-tag", file: "Dockerfile" });
    const first = updateBaseline([old, kept], null, { now: NOW });
    const blessedAt = first.baseline.entries[computeFingerprints([old, kept]).get(old)!]!.blessedAt;
    // Second run: `old` is gone, `kept` stays, `added` is new.
    const added = f({ ruleId: "docker-no-nonroot-user", file: "Dockerfile", severity: "HIGH" });
    const second = updateBaseline([kept, added], first.baseline, {
      now: new Date("2026-12-10T12:00:00Z"),
    });
    const fps = computeFingerprints([kept, added]);
    const keptEntry = second.baseline.entries[fps.get(kept)!]!;
    const addedEntry = second.baseline.entries[fps.get(added)!]!;
    expect(keptEntry.blessedAt).toBe(blessedAt); // kept
    expect(second.baseline.entries[computeFingerprints([old]).get(old)!]).toBeUndefined(); // dropped
    expect(addedEntry.blessedAt).toBe("2026-12-10"); // fresh
    expect(addedEntry.reviewBy).toBe("2027-01-09"); // HIGH = +30 days
  });

  it("expiry is HIGH 30 / MEDIUM 90 / LOW 180 days", () => {
    const findings = [
      f({ ruleId: "a", severity: "HIGH" }),
      f({ ruleId: "b", severity: "MEDIUM" }),
      f({ ruleId: "c", severity: "LOW" }),
    ];
    const { baseline } = updateBaseline(findings, null, { now: NOW });
    const fps = computeFingerprints(findings);
    expect(baseline.entries[fps.get(findings[0]!)!]!.reviewBy).toBe("2026-12-31");
    expect(baseline.entries[fps.get(findings[1]!)!]!.reviewBy).toBe("2027-03-01");
    expect(baseline.entries[fps.get(findings[2]!)!]!.reviewBy).toBe("2027-05-30");
    expect(EXPIRY_DAYS).toEqual({ HIGH: 30, MEDIUM: 90, LOW: 180 });
  });

  it("refuses HIGH secrets and counts them", () => {
    const high = f({ scanner: "secrets", ruleId: "secrets-aws-access-key", severity: "HIGH", file: "a.js" });
    const med = f({ scanner: "secrets", ruleId: "secrets-jwt", severity: "MEDIUM", file: "a.js" });
    const { baseline, refusedHighSecrets } = updateBaseline([high, med], null, { now: NOW });
    expect(refusedHighSecrets).toBe(1);
    expect(Object.keys(baseline.entries)).toHaveLength(1);
    expect(isHighSecret(high)).toBe(true);
    expect(isHighSecret(med)).toBe(false);
    expect(isHighSecret(f({ ruleId: "docker-no-nonroot-user", severity: "HIGH" }))).toBe(false);
  });
});

describe("applyBaseline", () => {
  function baselined(findings: Finding[]): BaselineFile {
    return updateBaseline(findings, null, { now: NOW }).baseline;
  }

  it("suppresses matching findings and reports the count", () => {
    const a = f({ ruleId: "docker-no-healthcheck", file: "Dockerfile" });
    const b = f({ ruleId: "docker-latest-tag", file: "Dockerfile" });
    const applied = applyBaseline([a, b], baselined([a]), { now: NOW });
    expect(applied.visible).toEqual([b]);
    expect(applied.suppressed).toBe(1);
  });

  it("never suppresses a HIGH secret, even with a hand-edited entry for it", () => {
    const high = f({ scanner: "secrets", ruleId: "secrets-aws-access-key", severity: "HIGH", file: "a.js", line: 1 });
    const fp = computeFingerprints([high]).get(high)!;
    // Hand-edited entry claiming the HIGH secret is blessed (and lying
    // about its severity — the check uses the live finding, not the entry).
    const tampered: BaselineFile = {
      version: 1,
      entries: {
        [fp]: {
          scanner: "secrets",
          ruleId: "secrets-aws-access-key",
          severity: "LOW",
          file: "a.js",
          line: 1,
          blessedAt: "2026-12-01",
          reviewBy: "2027-05-30",
        },
      },
    };
    const applied = applyBaseline([high], tampered, { now: NOW });
    expect(applied.visible).toHaveLength(1);
    expect(applied.suppressed).toBe(0);
  });

  it("re-reports after expiry with the note 'baseline expired'", () => {
    const a = f({ ruleId: "docker-no-healthcheck", file: "Dockerfile" });
    const baseline = baselined([a]);
    const afterExpiry = applyBaseline([a], baseline, {
      now: new Date("2027-04-01T12:00:00Z"), // MEDIUM +90d = 2027-03-01
    });
    expect(afterExpiry.visible).toHaveLength(1);
    expect(afterExpiry.visible[0]!.baselineNote).toBe("baseline expired");
    expect(afterExpiry.suppressed).toBe(0);
  });

  it("warns within 14 days of reviewBy, stays silent before that", () => {
    const a = f({ ruleId: "docker-no-healthcheck", file: "Dockerfile" });
    const baseline = baselined([a]); // MEDIUM reviewBy 2027-03-01
    const far = applyBaseline([a], baseline, { now: new Date("2027-02-01T12:00:00Z") });
    expect(far.suppressed).toBe(1);
    expect(far.warnings).toHaveLength(0);
    const near = applyBaseline([a], baseline, { now: new Date("2027-02-20T12:00:00Z") });
    expect(near.suppressed).toBe(1);
    expect(near.warnings).toHaveLength(1);
    expect(near.warnings[0]).toMatch(/expires in 9 days/);
  });

  it("--strict shows everything", () => {
    const a = f({ ruleId: "docker-no-healthcheck", file: "Dockerfile" });
    const applied = applyBaseline([a], baselined([a]), { now: NOW, strict: true });
    expect(applied.visible).toHaveLength(1);
    expect(applied.suppressed).toBe(0);
  });
});

describe("baseline file format", () => {
  it("keys sorted, 2-space indent", () => {
    const findings = [
      f({ ruleId: "z-rule", file: "b" }),
      f({ ruleId: "a-rule", file: "a" }),
    ];
    const { baseline } = updateBaseline(findings, null, { now: NOW });
    const text = serializeBaseline(baseline);
    const sorted = [...Object.keys(baseline.entries)].sort();
    // The file's key order is sorted (insertion order is fingerprint order,
    // which is arbitrary — so assert on the file text, not the object).
    const positions = sorted.map((k) => text.indexOf(`"${k}"`));
    expect(positions).toEqual([...positions].sort((x, y) => x - y)); // …but the file is
    expect(text).toContain('\n    "'); // entry keys indented 4 spaces (2 levels)
    expect(text.endsWith("\n")).toBe(true);
    expect(JSON.parse(text)).toEqual(baseline);
  });

  it("drops malformed entries and warns; bad JSON warns; wrong version warns", () => {
    const good = f({ ruleId: "docker-no-healthcheck", file: "Dockerfile" });
    const fp = computeFingerprints([good]).get(good)!;
    const entry: BaselineEntry = {
      scanner: "docker",
      ruleId: "docker-no-healthcheck",
      severity: "MEDIUM",
      file: "Dockerfile",
      blessedAt: "2026-12-01",
      reviewBy: "2027-03-01",
    };
    const load = parseBaseline(
      JSON.stringify({ version: 1, entries: { [fp]: entry, nothex: entry, "00": { bad: true } } })
    );
    expect(Object.keys(load.baseline!.entries)).toEqual([fp]);
    expect(load.warning).toMatch(/dropped 2 malformed/);
    expect(isValidEntry(fp, entry)).toBe(true);
    expect(isValidEntry("zz", entry)).toBe(false);
    expect(parseBaseline("not json").warning).toMatch(/not valid JSON/);
    expect(parseBaseline(JSON.stringify({ version: 2, entries: {} })).warning).toMatch(/version is not 1/);
  });
});

describe("CLI: baseline mode (P3 gate)", () => {
  it("--update-baseline then --baseline yields zero failures (scan:docker)", () => {
    const dir = copyFixture(DOCKER_BAD);
    const up = runCli(["scan:docker", "--update-baseline"], dir);
    expect(up.status).toBe(0);
    expect(up.stdout).toMatch(/Baseline updated: 6 entries/);
    const file = path.join(dir, ".dep-inspector-baseline.json");
    expect(fs.existsSync(file)).toBe(true);
    const parsed = JSON.parse(fs.readFileSync(file, "utf-8")) as BaselineFile;
    expect(parsed.version).toBe(1);
    expect(Object.keys(parsed.entries)).toHaveLength(6);
    // Sorted keys, 2-space indent.
    const text = fs.readFileSync(file, "utf-8");
    const keys = Object.keys(parsed.entries);
    const positions = keys.map((k) => text.indexOf(`"${k}"`));
    expect(positions).toEqual([...positions].sort((x, y) => x - y));

    const { status, parsed: out } = runJson(["scan:docker", "--baseline", "--fail-on", "high", "--json"], dir);
    expect(status).toBe(0);
    expect(out.summary).toEqual({ high: 0, medium: 0, low: 0, baselineSuppressed: 6 });
    const term = runCli(["scan:docker", "--baseline", "--fail-on", "high"], dir);
    expect(term.status).toBe(0);
    expect(term.stdout).toMatch(/6 findings suppressed by baseline/);
  });

  it("a new finding fails the build after --baseline", () => {
    const dir = copyFixture(LEAKY);
    expect(runCli(["scan:ci", "--update-baseline"], dir).status).toBe(0);
    // New workflow with a hardcoded secret (HIGH) — a new fingerprint.
    fs.writeFileSync(
      path.join(dir, ".github", "workflows", "new.yml"),
      "name: new\non: [push]\njobs:\n  x:\n    runs-on: ubuntu-latest\n    env:\n      API_KEY: abc123\n    steps:\n      - uses: actions/checkout@v4\n"
    );
    const r = runCli(["scan:ci", "--baseline", "--fail-on", "high"], dir);
    expect(r.status).toBe(1);
    expect(r.stdout).toMatch(/new\.yml/);
  });

  it("copying a baselined finding to another file reports it as new", () => {
    const dir = copyFixture(LEAKY);
    expect(runCli(["scan:ci", "--update-baseline"], dir).status).toBe(0);
    expect(runCli(["scan:ci", "--baseline", "--fail-on", "high"], dir).status).toBe(0);
    fs.copyFileSync(
      path.join(dir, ".github", "workflows", "deploy.yml"),
      path.join(dir, ".github", "workflows", "deploy2.yml")
    );
    const r = runCli(["scan:ci", "--baseline", "--fail-on", "high"], dir);
    expect(r.status).toBe(1);
    expect(r.stdout).toMatch(/deploy2\.yml/);
  });

  it("HIGH secrets are never baselined: refused on update, still fail after", () => {
    const dir = copyFixture(LEAKY);
    const up = runCli(["scan:secrets", "--update-baseline"], dir);
    expect(up.status).toBe(0);
    expect(up.stdout + up.stderr).toMatch(/will NOT be baselined/);
    const file = path.join(dir, ".dep-inspector-baseline.json");
    const parsed = JSON.parse(fs.readFileSync(file, "utf-8")) as BaselineFile;
    expect(Object.keys(parsed.entries)).toHaveLength(0);
    const r = runCli(["scan:secrets", "--baseline", "--fail-on", "high"], dir);
    expect(r.status).toBe(1);
    expect(r.stdout).toMatch(/4 HIGH/);
  });

  it("a hand-edited HIGH-secret entry has no effect", () => {
    const dir = copyFixture(LEAKY);
    const { parsed } = runJson(["scan:secrets", "--json"], dir);
    const findings = parsed.results[0].findings as Finding[];
    const high = findings.filter((x) => x.severity === "HIGH");
    expect(high.length).toBeGreaterThan(0);
    const fps = computeFingerprints(findings);
    const entries: Record<string, BaselineEntry> = {};
    for (const h of high) {
      // exactOptionalPropertyTypes: file/line must be omitted when
      // undefined, not assigned as undefined.
      const entry: BaselineEntry = {
        scanner: "secrets",
        ruleId: h.ruleId,
        severity: "HIGH",
        blessedAt: "2026-12-01",
        reviewBy: "2027-05-30",
      };
      if (h.file !== undefined) entry.file = h.file;
      if (h.line !== undefined) entry.line = h.line;
      entries[fps.get(h)!] = entry;
    }
    fs.writeFileSync(
      path.join(dir, ".dep-inspector-baseline.json"),
      JSON.stringify({ version: 1, entries }, null, 2)
    );
    const r = runCli(["scan:secrets", "--baseline", "--fail-on", "high"], dir);
    expect(r.status).toBe(1);
    expect(r.stdout).toMatch(/4 HIGH/);
  });

  it("--strict shows everything after baselining", () => {
    const dir = copyFixture(DOCKER_BAD);
    expect(runCli(["scan:docker", "--update-baseline"], dir).status).toBe(0);
    expect(runCli(["scan:docker", "--baseline", "--fail-on", "high"], dir).status).toBe(0);
    const r = runCli(["scan:docker", "--baseline", "--strict", "--fail-on", "high"], dir);
    expect(r.status).toBe(1);
    expect(r.stdout).toMatch(/No non-root USER/);
  });

  it("--baseline with a missing file exits 2", () => {
    const dir = copyFixture(DOCKER_BAD);
    const r = runCli(["scan:docker", "--baseline", "--fail-on", "high"], dir);
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/Baseline file not found/);
  });

  it("an expired entry re-reports with the note 'baseline expired'", () => {
    const dir = copyFixture(DOCKER_BAD);
    const { parsed } = runJson(["scan:docker", "--json"], dir);
    const findings = parsed.results[0].findings as Finding[];
    const fps = computeFingerprints(findings);
    const entries: Record<string, BaselineEntry> = {};
    for (const fnd of findings) {
      // exactOptionalPropertyTypes: file/line must be omitted when
      // undefined, not assigned as undefined.
      const entry: BaselineEntry = {
        scanner: "docker",
        ruleId: fnd.ruleId,
        severity: fnd.severity,
        blessedAt: "2026-10-01",
        reviewBy: "2026-11-01", // long past
      };
      if (fnd.file !== undefined) entry.file = fnd.file;
      if (fnd.line !== undefined) entry.line = fnd.line;
      entries[fps.get(fnd)!] = entry;
    }
    fs.writeFileSync(
      path.join(dir, ".dep-inspector-baseline.json"),
      JSON.stringify({ version: 1, entries }, null, 2)
    );
    const r = runCli(["scan:docker", "--baseline", "--fail-on", "high"], dir);
    expect(r.status).toBe(1);
    expect(r.stdout).toMatch(/baseline expired/);
  });

  it("an entry expiring within 14 days warns and stays suppressed", () => {
    const dir = copyFixture(DOCKER_BAD);
    const { parsed } = runJson(["scan:docker", "--json"], dir);
    const findings = parsed.results[0].findings as Finding[];
    const fps = computeFingerprints(findings);
    const inFiveDays = new Date(Date.now() + 5 * 86_400_000).toISOString().slice(0, 10);
    const entries: Record<string, BaselineEntry> = {};
    for (const fnd of findings) {
      // exactOptionalPropertyTypes: file/line must be omitted when
      // undefined, not assigned as undefined.
      const entry: BaselineEntry = {
        scanner: "docker",
        ruleId: fnd.ruleId,
        severity: fnd.severity,
        blessedAt: "2026-12-01",
        reviewBy: inFiveDays,
      };
      if (fnd.file !== undefined) entry.file = fnd.file;
      if (fnd.line !== undefined) entry.line = fnd.line;
      entries[fps.get(fnd)!] = entry;
    }
    fs.writeFileSync(
      path.join(dir, ".dep-inspector-baseline.json"),
      JSON.stringify({ version: 1, entries }, null, 2)
    );
    const r = runCli(["scan:docker", "--baseline", "--fail-on", "high"], dir);
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/expires in 5 days/);
    expect(r.stdout).toMatch(/6 findings suppressed by baseline/);
  });

  it("scan:all --update-baseline then --baseline: baselinable findings suppressed", () => {
    const dir = copyFixture(DOCKER_BAD);
    // Only a bad Dockerfile: no secrets, no workflows, no deps.
    fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "x", private: true, version: "1.0.0" }));
    expect(runCli(["scan:all", "--update-baseline"], dir).status).toBe(0);
    const { status, parsed: out } = runJson(["scan:all", "--baseline", "--fail-on", "high", "--json"], dir);
    expect(status).toBe(0);
    expect(out.summary.baselineSuppressed).toBe(6);
    expect(out.summary.high).toBe(0);
  });

  it("--baseline-file can point at a custom path", () => {
    const dir = copyFixture(DOCKER_BAD);
    const custom = path.join(dir, "shared", "baseline.json");
    fs.mkdirSync(path.join(dir, "shared"), { recursive: true });
    expect(runCli(["scan:docker", "--update-baseline", "--baseline-file", "shared/baseline.json"], dir).status).toBe(0);
    expect(fs.existsSync(custom)).toBe(true);
    expect(runCli(["scan:docker", "--baseline-file", "shared/baseline.json", "--fail-on", "high"], dir).status).toBe(0);
  });
});