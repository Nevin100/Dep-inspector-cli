import { afterEach, describe, expect, it, vi } from "vitest";
import fs from "fs";
import os from "os";
import path from "path";
import {
  MAX_FILE_BYTES,
  redact,
  scanFile,
  scanSecrets,
  shouldIgnore,
} from "../src/commands/scan-secrets.js";

// Planted fake secrets (AWS docs example key + synthetic tokens — not real).
const FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE";
const FAKE_GH_TOKEN = "ghp_" + "a".repeat(36);
const FAKE_JWT_LINE = 'const JWT_SECRET = "k7f2q9x4zm8p1w3r6t9v2c5";';

// Playbook acceptance: no output may contain more than 4 consecutive
// characters of a planted secret.
function leaksSecret(output: string, secret: string, maxRun = 4): boolean {
  for (let i = 0; i + maxRun + 1 <= secret.length; i++) {
    if (output.includes(secret.slice(i, i + maxRun + 1))) return true;
  }
  return false;
}

describe("redact (D10)", () => {
  it("masks the matched span, showing at most 4 chars of the value", () => {
    const out = redact(`const KEY = "${FAKE_AWS_KEY}";`, /AKIA[0-9A-Z]{16}/);
    expect(out).toContain("AKIA…[redacted]");
    expect(leaksSecret(out, FAKE_AWS_KEY)).toBe(false);
  });

  it("a line STARTING with the key leaks nothing past the first 4 chars", () => {
    const out = redact(FAKE_AWS_KEY, /AKIA[0-9A-Z]{16}/);
    expect(out).toBe("AKIA…[redacted]");
    expect(leaksSecret(out, FAKE_AWS_KEY)).toBe(false);
  });

  it("masks GitHub tokens and JWT secrets the same way", () => {
    const gh = redact(`token = "${FAKE_GH_TOKEN}"`, /ghp_[a-zA-Z0-9]{36}/);
    expect(gh).toContain("ghp_…[redacted]");
    expect(leaksSecret(gh, FAKE_GH_TOKEN)).toBe(false);

    const jwt = redact(FAKE_JWT_LINE, /jwt[_-]?secret\s*[:=]\s*['"][^'"]{8,}/i);
    expect(jwt).toContain("…[redacted]");
    expect(leaksSecret(jwt, "k7f2q9x4zm8p1w3r6t9v2c5")).toBe(false);
  });

  it("returns [redacted] when nothing matches", () => {
    expect(redact("hello world", /AKIA[0-9A-Z]{16}/)).toBe("[redacted]");
  });
});

describe("shouldIgnore (D11)", () => {
  it("ignores ignored dirs on any platform separator", () => {
    expect(shouldIgnore(path.join("a", "node_modules", "b", "x.js"))).toBe(true);
    expect(shouldIgnore(path.join("a", ".git", "x.js"))).toBe(true);
    expect(shouldIgnore(path.join("a", "src", "x.js"))).toBe(false);
  });
});

describe("scanFile (D11)", () => {
  let tmp: string;
  const tmpDirs: string[] = [];

  function mkTmp(): string {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), "dep-inspector-test-"));
    tmpDirs.push(tmp);
    return tmp;
  }

  afterEach(() => {
    for (const d of tmpDirs.splice(0)) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it("finds a fake key in a normal small file", () => {
    const dir = mkTmp();
    const file = path.join(dir, "config.js");
    fs.writeFileSync(file, `const KEY = "${FAKE_AWS_KEY}";\n`);
    const findings = scanFile(file);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.severity).toBe("HIGH");
    expect(leaksSecret(findings[0]!.preview, FAKE_AWS_KEY)).toBe(false);
  });

  it("skips files over the 1 MB cap", () => {
    const dir = mkTmp();
    const file = path.join(dir, "big.js");
    const pad = "x".repeat(MAX_FILE_BYTES + 1);
    fs.writeFileSync(file, `const KEY = "${FAKE_AWS_KEY}";\n${pad}`);
    expect(scanFile(file)).toHaveLength(0);
  });

  it("skips binary files (NUL byte in the first 8 KB)", () => {
    const dir = mkTmp();
    const file = path.join(dir, "blob.js");
    fs.writeFileSync(file, Buffer.concat([
      Buffer.from(`const KEY = "${FAKE_AWS_KEY}";\n`),
      Buffer.from([0x00, 0x01, 0x02]),
    ]));
    expect(scanFile(file)).toHaveLength(0);
  });

  it("does not execute hostile filenames (loophole A hygiene)", () => {
    const dir = mkTmp();
    const hostile = path.join(dir, "$(touch pwned).js");
    fs.writeFileSync(hostile, `const KEY = "${FAKE_AWS_KEY}";\n`);
    const findings = scanFile(hostile);
    expect(findings).toHaveLength(1);
    expect(fs.existsSync(path.join(dir, "pwned"))).toBe(false);
    expect(fs.existsSync(path.join(process.cwd(), "pwned"))).toBe(false);
  });
});

describe("scanSecrets end-to-end on a temp tree", () => {
  let tmp: string;
  const tmpDirs: string[] = [];

  function mkTmp(): string {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), "dep-inspector-test-"));
    tmpDirs.push(tmp);
    return tmp;
  }

  afterEach(() => {
    vi.restoreAllMocks();
    for (const d of tmpDirs.splice(0)) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it("finds fake secrets and never prints more than 4 chars of them", async () => {
    const dir = mkTmp();
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });
    fs.writeFileSync(
      path.join(dir, "src", "config.js"),
      `const AWS_KEY = "${FAKE_AWS_KEY}";\nconst TOKEN = "${FAKE_GH_TOKEN}";\n${FAKE_JWT_LINE}\n`
    );
    const logs: string[] = [];
    vi.spyOn(console, "log").mockImplementation((...args: unknown[]) => {
      logs.push(args.map(String).join(" "));
    });
    await scanSecrets({ dir, json: true });
    const output = logs.join("\n");
    expect(leaksSecret(output, FAKE_AWS_KEY)).toBe(false);
    expect(leaksSecret(output, FAKE_GH_TOKEN)).toBe(false);
    expect(leaksSecret(output, "k7f2q9x4zm8p1w3r6t9v2c5")).toBe(false);
    const parsed = JSON.parse(logs[0]!) as {
      schemaVersion: number;
      summary: { high: number; medium: number; low: number };
      results: { findings: unknown[] }[];
    };
    // Schema v1 (Phase 2): the old {total} shape is replaced by
    // schemaVersion + summary + per-scanner results.
    expect(parsed.schemaVersion).toBe(1);
    expect(parsed.summary.high).toBe(3);
    expect(parsed.results[0]!.findings).toHaveLength(3);
  });

  it("does not follow a symlink out of the scanned tree (loophole C)", async () => {
    const dir = mkTmp();
    const outside = mkTmp();
    fs.writeFileSync(path.join(outside, "secret.js"), `const KEY = "${FAKE_AWS_KEY}";\n`);
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });
    fs.writeFileSync(path.join(dir, "src", "clean.js"), 'console.log("clean");\n');
    try {
      fs.symlinkSync(path.join(outside, "secret.js"), path.join(dir, "src", "link.js"));
    } catch {
      // Windows without Developer Mode cannot create symlinks — skip there.
      return;
    }
    const logs: string[] = [];
    vi.spyOn(console, "log").mockImplementation((...args: unknown[]) => {
      logs.push(args.map(String).join(" "));
    });
    await scanSecrets({ dir, json: true });
    const parsed = JSON.parse(logs[0]!) as {
      schemaVersion: number;
      summary: { high: number; medium: number; low: number };
      results: { findings: unknown[] }[];
    };
    // Schema v1 (Phase 2): the old {total} shape is replaced by
    // schemaVersion + summary + per-scanner results.
    expect(parsed.schemaVersion).toBe(1);
    expect(parsed.summary.high).toBe(0);
    expect(parsed.results[0]!.findings).toHaveLength(0);
  });
});