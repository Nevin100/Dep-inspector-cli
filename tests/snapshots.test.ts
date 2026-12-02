import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

// Phase 2 gate: terminal output must be UNCHANGED from v2.2.2 on the
// fixtures. These snapshots were recorded against the v2.2.2 code before
// the core/render refactor; the refactor must not change a single line.
// Deliberately snapshotted: the deterministic scanners only. analyze is
// network-dependent (npm view) and scan:ports is machine-dependent, so
// they are covered by structural tests instead (see json-schema.test.ts).

const CLI = path.resolve(process.cwd(), "dist", "index.js");
// Fixtures are scanned from a throwaway copy in os.tmpdir(), NOT from the
// repo checkout: scan:secrets flags a .env file tracked by git
// (env-committed-to-git, HIGH), and the fixture .env files ARE tracked
// since the 0b85fd4 force-add — running in-repo made the clean fixture
// report 1 HIGH and the leaky fixture 5. In tmp they are untracked, so
// the counts are the intended ones. Same pattern as baseline.test.ts.
// CASES below store a fixture key (not a path) because the tmp copy is
// made fresh in beforeEach, after the module loads.
const FIXTURE_CLEAN = path.resolve(process.cwd(), "tests/fixtures/clean-project");
const FIXTURE_LEAKY = path.resolve(process.cwd(), "tests/fixtures/leaky-project");
let cleanDir = FIXTURE_CLEAN;
let leakyDir = FIXTURE_LEAKY;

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
function fixtureDir(which: "clean" | "leaky"): string {
  return which === "clean" ? cleanDir : leakyDir;
}

beforeEach(() => {
  cleanDir = copyFixture(FIXTURE_CLEAN);
  leakyDir = copyFixture(FIXTURE_LEAKY);
});
afterEach(() => {
  for (const d of tmpDirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

function runCli(args: string[], cwd: string): string {
  const r = spawnSync("node", [CLI, ...args], {
    cwd,
    encoding: "utf-8",
    timeout: 120000,
    env: { ...process.env, GROQ_API_KEY: "" },
  });
  const raw = `${r.stdout ?? ""}\n${r.stderr ?? ""}`;
  // Normalize machine-specific paths so snapshots are portable, and drop
  // dotenv's rotating tip line (third-party noise, not tool output).
  return raw
    .split("\n")
    .filter((l) => !l.startsWith("◇ injected env"))
    .join("\n")
    .split(cwd)
    .join("<FIXTURE>")
    .split(process.cwd())
    .join("<ROOT>");
}

const CASES: { cmd: string[]; fixture: "clean" | "leaky"; name: string }[] = [
  { cmd: ["scan:secrets"], fixture: "clean", name: "secrets-clean" },
  { cmd: ["scan:secrets"], fixture: "leaky", name: "secrets-leaky" },
  { cmd: ["scan:docker"], fixture: "clean", name: "docker-clean" },
  { cmd: ["scan:docker"], fixture: "leaky", name: "docker-leaky" },
  { cmd: ["scan:ci"], fixture: "clean", name: "ci-clean" },
  { cmd: ["scan:ci"], fixture: "leaky", name: "ci-leaky" },
  { cmd: ["scan:logs"], fixture: "clean", name: "logs-clean" },
  { cmd: ["scan:logs"], fixture: "leaky", name: "logs-leaky" },
];

describe("terminal output snapshots (v2.2.2 baseline)", () => {
  for (const c of CASES) {
    it(`${c.cmd.join(" ")} on ${c.name} is unchanged`, () => {
      expect(runCli(c.cmd, fixtureDir(c.fixture))).toMatchSnapshot(c.name);
    });
  }

  it("snapshots are deterministic across runs", () => {
    const a = runCli(["scan:secrets"], fixtureDir("leaky"));
    const b = runCli(["scan:secrets"], fixtureDir("leaky"));
    expect(a).toBe(b);
  });
});