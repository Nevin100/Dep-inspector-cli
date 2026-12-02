import { describe, expect, it, afterEach } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { runSecrets } from "../src/core/scanners/secrets.js";
import { makeContext, DEFAULT_LIMITS } from "../src/core/types.js";
import { parse as parseYaml } from "yaml";

// Phase 4 gate (playbook section 8): loopholes A, B, C, D, E, G, H, L,
// each with its named fixture test. G is covered by tests/baseline.test.ts
// (hand-edited HIGH-secret entry, malformed entries, expiry, --strict);
// this file covers A, B, C, D, E, H, L.

const CLI = path.resolve(process.cwd(), "dist", "index.js");
const FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE";

const tmpDirs: string[] = [];
function mkTmp(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "dep-sec-"));
  tmpDirs.push(d);
  return d;
}

function runCli(args: string[], cwd: string) {
  return spawnSync("node", [CLI, ...args], {
    cwd,
    encoding: "utf-8",
    timeout: 120000,
    env: { ...process.env, GROQ_API_KEY: "" },
  });
}

afterEach(() => {
  for (const d of tmpDirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
}, 120_000);

function collectTsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...collectTsFiles(p));
    else if (e.isFile() && p.endsWith(".ts")) out.push(p);
  }
  return out;
}

describe("loophole A — shell injection", () => {
  it("no exec(, execSync or shell: anywhere in src/ (RegExp .exec() excepted)", () => {
    const files = collectTsFiles(path.resolve(process.cwd(), "src"));
    expect(files.length).toBeGreaterThan(0);
    for (const f of files) {
      const text = fs.readFileSync(f, "utf-8");
      for (const [i, line] of text.split("\n").entries()) {
        expect(line, `${f}:${i + 1}`).not.toContain("execSync");
        expect(line, `${f}:${i + 1}`).not.toMatch(/shell\s*:/);
        // Bare exec( — but not RegExp .exec( (pattern.exec(line)).
        expect(line, `${f}:${i + 1}`).not.toMatch(/(?<![\w$.])exec\s*\(/);
      }
    }
  });

  it("a file named $(touch pwned).js cannot execute anything", () => {
    const dir = mkTmp();
    fs.writeFileSync(
      path.join(dir, "$(touch pwned).js"),
      `const AWS_KEY = "${FAKE_AWS_KEY}";\n`
    );
    const r = runCli(["scan:secrets", "--json"], dir);
    expect(r.status).toBe(0);
    expect(fs.existsSync(path.join(dir, "pwned"))).toBe(false);
    expect(fs.existsSync(path.join(process.cwd(), "pwned"))).toBe(false);
    const parsed = JSON.parse(r.stdout) as any;
    expect(parsed.summary.high).toBe(1); // the secret is still found
  });
});

describe("loophole B — ReDoS / long lines", () => {
  it("a 10 MB single-line file finishes inside a 5 second budget", () => {
    const dir = mkTmp();
    fs.writeFileSync(path.join(dir, "huge.js"), "x".repeat(10 * 1024 * 1024));
    const started = Date.now();
    const r = runCli(["scan:secrets", "--json"], dir);
    const ms = Date.now() - started;
    expect(r.status).toBe(0);
    expect(ms).toBeLessThan(5000);
    const parsed = JSON.parse(r.stdout) as any;
    expect(parsed.summary).toEqual({ high: 0, medium: 0, low: 0, baselineSuppressed: 0 });
  });

  it("truncates lines to 2000 chars before matching (secret in the head is found)", () => {
    const dir = mkTmp();
    // Secret at offset ~100 in a 5000-char line: inside the 2000-char cut.
    fs.writeFileSync(
      path.join(dir, "long.js"),
      "x".repeat(100) + `const AWS_KEY = "${FAKE_AWS_KEY}";\n` + "y".repeat(5000)
    );
    const r = runCli(["scan:secrets", "--json"], dir);
    const parsed = JSON.parse(r.stdout) as any;
    expect(parsed.summary.high).toBe(1);
    // Evidence never carries a giant snippet.
    expect(JSON.stringify(parsed.results[0].findings[0].evidence).length).toBeLessThan(200);
  });
});

describe("loophole C — symlinks", () => {
  it("a symlinked directory outside the root is not read", () => {
    const dir = mkTmp();
    const outside = mkTmp();
    fs.writeFileSync(path.join(outside, "secret.js"), `const K = "${FAKE_AWS_KEY}";\n`);
    try {
      fs.symlinkSync(outside, path.join(dir, "linked"), "dir");
    } catch {
      // Windows without Developer Mode cannot create symlinks — skip there.
      return;
    }
    fs.writeFileSync(path.join(dir, "clean.js"), 'console.log("clean");\n');
    const r = runCli(["scan:secrets", "--json"], dir);
    const parsed = JSON.parse(r.stdout) as any;
    expect(parsed.summary.high).toBe(0);
    expect(parsed.results[0].findings).toHaveLength(0);
  });
});

describe("loophole D — huge files", () => {
  it("a 500 MB sparse file is skipped with a note, fast", () => {
    const dir = mkTmp();
    const big = path.join(dir, "big.js");
    fs.writeFileSync(big, "");
    fs.truncateSync(big, 500 * 1024 * 1024); // sparse: no disk used
    const started = Date.now();
    const r = runCli(["scan:secrets"], dir);
    const ms = Date.now() - started;
    expect(r.status).toBe(0);
    expect(ms).toBeLessThan(5000);
    expect(r.stdout).toMatch(/Skipped 1 file over the 1 MB size cap/);
    expect(r.stdout).not.toContain(FAKE_AWS_KEY);
  });

  it("a Dockerfile over 1 MB is skipped, not read", () => {
    const dir = mkTmp();
    const big = path.join(dir, "Dockerfile");
    fs.writeFileSync(big, "");
    fs.truncateSync(big, 2 * 1024 * 1024);
    const r = runCli(["scan:docker"], dir);
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/Dockerfile over 1 MB — skipping/);
  });

  it("a workflow file over 1 MB is skipped with a note", () => {
    const dir = mkTmp();
    const wf = path.join(dir, ".github", "workflows");
    fs.mkdirSync(wf, { recursive: true });
    const big = path.join(wf, "big.yml");
    fs.writeFileSync(big, "");
    fs.truncateSync(big, 2 * 1024 * 1024);
    fs.writeFileSync(path.join(wf, "good.yml"), "name: ok\non: [push]\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n");
    const r = runCli(["scan:ci"], dir);
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/Skipped big\.yml over the 1 MB size cap/);
  });
});

describe("loophole E — ANSI / log injection", () => {
  it("a file named with an ESC sequence renders as inert text", () => {
    // Windows forbids control characters (0x00–0x1F) in filenames, so the
    // hostile file cannot even be created there — skip, same pattern as
    // the symlink test in tests/secrets.test.ts.
    if (process.platform === "win32") return;
    const dir = mkTmp();
    const hostile = "bad\x1b[31m.js";
    fs.writeFileSync(path.join(dir, hostile), `const K = "${FAKE_AWS_KEY}";\n`);
    const r = runCli(["scan:secrets"], dir);
    expect(r.status).toBe(0);
    // The raw ESC byte sequence from the filename must not appear…
    expect(r.stdout).not.toContain(`bad\x1b[31m.js`);
    // …but the sanitized name (ESC stripped) does, as inert text.
    expect(r.stdout).toContain("bad[31m.js");
  });
});

describe("loophole L — unbounded work", () => {
  it(
    "a 21,000-file tree stops at the 20,000-file cap with a 'scan truncated' note",
    { timeout: 120_000 },
    async () => {
      const dir = mkTmp();
      for (let i = 0; i < 21_000; i++) {
        fs.writeFileSync(path.join(dir, `f${i}.js`), 'console.log("x");\n');
      }
      const started = Date.now();
      const r = runCli(["scan:secrets"], dir);
      const ms = Date.now() - started;
      expect(r.status).toBe(0);
      // The point is the 20,000-file cap + note, not raw speed: on Windows,
      // Defender intercepts every file read, so the same scan takes ~1 min.
      const BUDGET_MS = process.platform === "win32" ? 120_000 : 30_000;
      expect(ms).toBeLessThan(BUDGET_MS);
      expect(r.stdout).toMatch(/Scan truncated at the file limit \(20000 files\)/);
    }
  );

  it("the depth cap (20) stops the walk; deeper files are not scanned", () => {
    const dir = mkTmp();
    let deep = dir;
    for (let i = 0; i < 25; i++) {
      deep = path.join(deep, `d${i}`);
      fs.mkdirSync(deep);
    }
    fs.writeFileSync(path.join(deep, "deep.js"), `const K = "${FAKE_AWS_KEY}";\n`);
    // A secret at depth 5 IS scanned.
    let shallow = dir;
    for (let i = 0; i < 5; i++) shallow = path.join(shallow, `s${i}`);
    fs.mkdirSync(shallow, { recursive: true });
    fs.writeFileSync(path.join(shallow, "shallow.js"), `const K = "${FAKE_AWS_KEY}";\n`);
    const r = runCli(["scan:secrets", "--json"], dir);
    const parsed = JSON.parse(r.stdout) as any;
    const files = (parsed.results[0].findings as any[]).map((f) => f.file);
    expect(files).toContain("s0/s1/s2/s3/s4/shallow.js");
    expect(files.some((f: string) => f.includes("deep.js"))).toBe(false);
    // The truncation note is terminal-only (schema v1 has no notes field).
    const term = runCli(["scan:secrets"], dir);
    expect(term.stdout).toMatch(/Scan truncated at the depth limit \(20 levels\)/);
  });

  it("the time limit truncates (maxMs override, unit level)", async () => {
    const dir = mkTmp();
    for (let i = 0; i < 10; i++) {
      fs.writeFileSync(path.join(dir, `f${i}.js`), 'console.log("x");\n');
    }
    const ctx = makeContext(dir, {
      limits: { ...DEFAULT_LIMITS, maxMs: 0 },
      // Start time in the past: deadline is already passed, so the walk
      // truncates deterministically (no same-millisecond race).
      now: new Date(Date.now() - 60_000),
    });
    const result = await runSecrets(ctx, { dir: "." });
    expect(result.notes?.join(" ")).toMatch(/Scan truncated at the time limit \(0 ms\)/);
  });
});

describe("loophole H — own supply chain", () => {
  it("the lockfile is committed", () => {
    expect(fs.existsSync(path.resolve(process.cwd(), "package-lock.json"))).toBe(true);
  });

  it("CI has a self-scan job that runs the scanner with --fail-on high", () => {
    const text = fs.readFileSync(
      path.resolve(process.cwd(), ".github/workflows/ci.yml"),
      "utf-8"
    );
    const doc = parseYaml(text) as any;
    const job = doc.jobs["self-scan"];
    expect(job).toBeDefined();
    const runs = (job.steps as any[]).map((s) => s.run ?? "").join("\n");
    expect(runs).toContain("npm ci");
    expect(runs).toContain("npm run build");
    expect(runs).toContain("node dist/index.js analyze --fail-on high");
    expect(runs).toContain("node dist/index.js scan:secrets --dir src --fail-on high");
    expect(runs).toContain("node dist/index.js scan:ci --fail-on high");
  });
});