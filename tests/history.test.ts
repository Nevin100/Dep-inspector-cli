import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { makeContext } from "../src/core/types.js";
import { runHistory, validateSince } from "../src/core/scanners/history.js";

// v2.4.0 Phase A: scan:secrets --history — native git history scan.
// The git repo is built in tmp (a real repo cannot live in tests/fixtures).

const CLI = path.resolve(process.cwd(), "dist", "index.js");
const HAS_GIT = spawnSync("git", ["--version"], { encoding: "utf-8" }).status === 0;
const itGit = HAS_GIT ? it : it.skip;

const FAKE_KEY = "AKIAIOSFODNN7EXAMPLE";

const tmpDirs: string[] = [];
function mkTmp(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "dep-inspector-test-"));
  tmpDirs.push(d);
  return d;
}
afterEach(() => {
  for (const d of tmpDirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

function git(args: string[], cwd: string): void {
  const r = spawnSync("git", args, { cwd, encoding: "utf-8", timeout: 60000 });
  if (r.status !== 0) throw new Error(`git ${args.join(" ")} failed: ${r.stderr}`);
}

/** Repo: commit 1 adds a fake AWS key, commit 2 removes it. */
function buildHistoryRepo(): { dir: string; badCommit: string } {
  const dir = mkTmp();
  git(["init", "-q"], dir);
  git(["config", "user.email", "test@example.com"], dir);
  git(["config", "user.name", "Test User"], dir);
  fs.writeFileSync(path.join(dir, "config.py"), `KEY = "${FAKE_KEY}"\n`);
  git(["add", "."], dir);
  git(["commit", "-qm", "add key"], dir);
  const badCommit = spawnSync("git", ["rev-parse", "HEAD"], { cwd: dir, encoding: "utf-8" })
    .stdout.trim();
  fs.writeFileSync(path.join(dir, "config.py"), `KEY = None\n`);
  git(["add", "."], dir);
  git(["commit", "-qm", "remove key"], dir);
  return { dir, badCommit };
}

function runCli(args: string[], cwd: string) {
  return spawnSync("node", [CLI, ...args], {
    cwd,
    encoding: "utf-8",
    timeout: 120000,
    env: { ...process.env, GROQ_API_KEY: "" },
  });
}

describe("validateSince", () => {
  it("accepts 90d, ISO dates, and relative git dates", () => {
    expect(validateSince(undefined)).toBeNull();
    expect(validateSince("90d")).toBeNull();
    expect(validateSince("2024-01-01")).toBeNull();
    expect(validateSince("2024-01-01T10:00:00")).toBeNull();
    expect(validateSince("90 days ago")).toBeNull();
    expect(validateSince("yesterday")).toBeNull();
  });

  it("rejects garbage (git would silently return zero commits)", () => {
    expect(validateSince("not-a-date")).toMatch(/Invalid --since value/);
    expect(validateSince("")).toMatch(/Invalid --since value/);
    expect(validateSince("next tuesday")).toMatch(/Invalid --since value/);
  });
});

describe("runHistory (unit)", () => {
  itGit("finds the deleted key with commit, author and date", async () => {
    const { dir, badCommit } = buildHistoryRepo();
    const result = await runHistory(makeContext(dir));
    expect(result.scanner).toBe("history");
    expect(result.findings).toHaveLength(1);
    const f = result.findings[0]!;
    // Same ruleId as the current-file secrets scanner (registry is bare).
    expect(f.ruleId).toBe("aws-access-key");
    expect(f.severity).toBe("HIGH");
    expect(f.file).toBe("config.py");
    expect(f.meta?.["commit"]).toBe(badCommit);
    expect(f.meta?.["author"]).toBe("Test User");
    expect(typeof f.meta?.["date"]).toBe("string");
    expect(f.fix).toMatch(/Rotate the key/);
    expect(f.evidence ?? "").not.toContain(FAKE_KEY);
  });

  itGit("returns no findings for a clean repo", async () => {
    const dir = mkTmp();
    git(["init", "-q"], dir);
    git(["config", "user.email", "t@t.t"], dir);
    git(["config", "user.name", "t"], dir);
    fs.writeFileSync(path.join(dir, "a.txt"), "hello\n");
    git(["add", "."], dir);
    git(["commit", "-qm", "init"], dir);
    const result = await runHistory(makeContext(dir));
    expect(result.findings).toHaveLength(0);
    expect(result.skipped).toBeUndefined();
  });

  it("is skipped (not zero findings) outside a git repo", async () => {
    const dir = mkTmp();
    const result = await runHistory(makeContext(dir));
    expect(result.findings).toHaveLength(0);
    expect(result.skipped).toMatch(/Not a git repository/);
  });
});

describe("scan:secrets --history CLI", () => {
  let dir = "";
  let badCommit = "";
  beforeEach(() => {
    if (!HAS_GIT) return;
    ({ dir, badCommit } = buildHistoryRepo());
  });

  itGit("--json reports the history finding alongside the current scan", () => {
    const r = runCli(["scan:secrets", "--history", "--json"], dir);
    expect(r.status).toBe(0);
    const parsed = JSON.parse(r.stdout) as {
      command: string;
      results: {
        scanner: string;
        findings: { ruleId: string; severity: string; meta?: Record<string, unknown> }[];
      }[];
      summary: { high: number };
    };
    expect(parsed.command).toBe("scan:secrets");
    expect(parsed.results.map((x) => x.scanner)).toEqual(["secrets", "history"]);
    const hist = parsed.results[1]!;
    expect(hist.findings).toHaveLength(1);
    expect(hist.findings[0]!.severity).toBe("HIGH");
    expect(hist.findings[0]!.meta?.["commit"]).toBe(badCommit);
    expect(parsed.summary.high).toBe(1);
    expect(r.stdout).not.toContain(FAKE_KEY);
  });

  itGit("--since 90d still finds it (commits are from now)", () => {
    const r = runCli(["scan:secrets", "--history", "--since", "90d", "--json"], dir);
    expect(r.status).toBe(0);
    const parsed = JSON.parse(r.stdout) as { summary: { high: number } };
    expect(parsed.summary.high).toBe(1);
  });

  itGit("invalid --since is a usage error (exit 2)", () => {
    const r = runCli(["scan:secrets", "--history", "--since", "not-a-date"], dir);
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/Invalid --since value/);
  });

  itGit("HIGH history secrets are never baselined", () => {
    const up = runCli(["scan:secrets", "--history", "--update-baseline"], dir);
    expect(up.status).toBe(0);
    expect(up.stdout + up.stderr).toMatch(/will NOT be baselined/);
    const r = runCli(["scan:secrets", "--history", "--baseline", "--fail-on", "high"], dir);
    expect(r.status).toBe(1);
    expect(r.stdout).toMatch(/1 HIGH/);
  });

  itGit("terminal output shows the commit and the rotate fix", () => {
    const r = runCli(["scan:secrets", "--history"], dir);
    expect(r.stdout).toMatch(/git history/);
    expect(r.stdout).toMatch(new RegExp(badCommit.slice(0, 8)));
    expect(r.stdout).toMatch(/Rotate the key/);
  });

  it("non-git directory exits 3", () => {
    const plain = mkTmp();
    const r = runCli(["scan:secrets", "--history"], plain);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/Not a git repository/);
  });
});
