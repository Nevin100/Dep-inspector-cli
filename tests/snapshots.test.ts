import { describe, expect, it } from "vitest";
import { spawnSync } from "child_process";
import path from "path";

// Phase 2 gate: terminal output must be UNCHANGED from v2.2.2 on the
// fixtures. These snapshots were recorded against the v2.2.2 code before
// the core/render refactor; the refactor must not change a single line.
// Deliberately snapshotted: the deterministic scanners only. analyze is
// network-dependent (npm view) and scan:ports is machine-dependent, so
// they are covered by structural tests instead (see json-schema.test.ts).

const CLI = path.resolve(process.cwd(), "dist", "index.js");
const CLEAN = path.resolve(process.cwd(), "tests/fixtures/clean-project");
const LEAKY = path.resolve(process.cwd(), "tests/fixtures/leaky-project");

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

const CASES: { cmd: string[]; cwd: string; name: string }[] = [
  { cmd: ["scan:secrets"], cwd: CLEAN, name: "secrets-clean" },
  { cmd: ["scan:secrets"], cwd: LEAKY, name: "secrets-leaky" },
  { cmd: ["scan:docker"], cwd: CLEAN, name: "docker-clean" },
  { cmd: ["scan:docker"], cwd: LEAKY, name: "docker-leaky" },
  { cmd: ["scan:ci"], cwd: CLEAN, name: "ci-clean" },
  { cmd: ["scan:ci"], cwd: LEAKY, name: "ci-leaky" },
  { cmd: ["scan:logs"], cwd: CLEAN, name: "logs-clean" },
  { cmd: ["scan:logs"], cwd: LEAKY, name: "logs-leaky" },
];

describe("terminal output snapshots (v2.2.2 baseline)", () => {
  for (const c of CASES) {
    it(`${c.cmd.join(" ")} on ${c.name} is unchanged`, () => {
      expect(runCli(c.cmd, c.cwd)).toMatchSnapshot(c.name);
    });
  }

  it("snapshots are deterministic across runs", () => {
    const a = runCli(["scan:secrets"], LEAKY);
    const b = runCli(["scan:secrets"], LEAKY);
    expect(a).toBe(b);
  });
});
