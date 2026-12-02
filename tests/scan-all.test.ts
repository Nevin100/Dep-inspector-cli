import { describe, expect, it } from "vitest";
import { spawnSync } from "child_process";
import path from "path";

// Phase 1 gate (playbook section 9, P1): scan:all --fail-on high exits 1 on
// the leaky fixture and 0 on the clean fixture; without the flag it exits 0
// on both. Every README command runs without error on the clean fixture.

const CLI = path.resolve(process.cwd(), "dist", "index.js");
const CLEAN = path.resolve(process.cwd(), "tests/fixtures/clean-project");
const LEAKY = path.resolve(process.cwd(), "tests/fixtures/leaky-project");

// Planted fake secrets (AWS docs example key + synthetic tokens — not real).
const PLANTED = [
  "AKIAIOSFODNN7EXAMPLE",
  "ghp_" + "a".repeat(36),
  "k7f2q9x4zm8p1w3r6t9v2c5",
  "abc123" // literal in leaky deploy.yml env,
];

function runCli(args: string[], cwd: string) {
  return spawnSync("node", [CLI, ...args], {
    cwd,
    encoding: "utf-8",
    timeout: 120000,
    env: { ...process.env, GROQ_API_KEY: "" },
  });
}

function leaksSecret(output: string, secret: string, maxRun = 4): boolean {
  for (let i = 0; i + maxRun + 1 <= secret.length; i++) {
    if (output.includes(secret.slice(i, i + maxRun + 1))) return true;
  }
  return false;
}

describe("scan:all --fail-on gate (D2)", () => {
  it("exits 1 on the leaky fixture with --fail-on high", () => {
    const r = runCli(["scan:all", "--fail-on", "high"], LEAKY);
    expect(r.status).toBe(1);
  });

  it("exits 0 on the clean fixture with --fail-on high", () => {
    const r = runCli(["scan:all", "--fail-on", "high"], CLEAN);
    expect(r.status).toBe(0);
  });

  it("exits 0 on both fixtures without --fail-on", () => {
    expect(runCli(["scan:all"], LEAKY).status).toBe(0);
    expect(runCli(["scan:all"], CLEAN).status).toBe(0);
  });

  it("exits 2 on an invalid --fail-on level", () => {
    expect(runCli(["scan:all", "--fail-on", "bogus"], CLEAN).status).toBe(2);
    expect(runCli(["scan:secrets", "--fail-on", "bogus"], CLEAN).status).toBe(2);
  });

  it("leaky output never contains more than 4 chars of a planted secret", () => {
    const r = runCli(["scan:all"], LEAKY);
    const output = `${r.stdout ?? ""}\n${r.stderr ?? ""}`;
    for (const secret of PLANTED) {
      expect(leaksSecret(output, secret)).toBe(false);
    }
  });
});

describe("every README command runs on the clean fixture", () => {
  const commands: string[][] = [
    [],
    ["analyze"],
    ["--depth", "3"],
    ["--json"],
    ["--ai"],
    ["scan:secrets"],
    ["scan:secrets", "--dir", "./src"],
    ["scan:secrets", "--ai"],
    ["scan:docker"],
    ["scan:docker", "--file", "./docker/Dockerfile"],
    ["scan:ci"],
    ["scan:ci", "--dir", ".github/workflows"],
    ["scan:ports"],
    ["scan:logs"],
    ["scan:all"],
    ["scan:all", "--json"],
    ["scan:all", "--ai"],
    ["scan:all", "--fail-on", "high"],
  ];

  for (const args of commands) {
    it(`dep-inspector ${args.join(" ") || "(default)"} exits 0`, () => {
      const r = runCli(args, CLEAN);
      expect(r.status).toBe(0);
    });
  }
});