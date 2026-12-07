import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { Ajv } from "ajv";
import { makeContext } from "../src/core/types.js";
import { runSupply } from "../src/core/scanners/supply.js";

// v2.4.0 Phase A: scan:supply — install-hook audit. The fixture is built
// in tmp (node_modules is gitignored, so it cannot live in tests/fixtures).

const CLI = path.resolve(process.cwd(), "dist", "index.js");
const SCHEMA = JSON.parse(
  fs.readFileSync(path.resolve(process.cwd(), "docs/json-schema-v1.json"), "utf-8")
) as Record<string, unknown>;
const validate = new Ajv({ allErrors: true, strict: false }).compile(SCHEMA);

const tmpDirs: string[] = [];
function mkTmp(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "dep-inspector-test-"));
  tmpDirs.push(d);
  return d;
}
afterEach(() => {
  for (const d of tmpDirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

/** Fixture: root postinstall + one dep with preinstall + one clean dep. */
function buildSupplyFixture(): string {
  const dir = mkTmp();
  fs.writeFileSync(
    path.join(dir, "package.json"),
    JSON.stringify({ name: "supply-test", private: true, version: "1.0.0", scripts: { postinstall: "echo hi" } })
  );
  const bad = path.join(dir, "node_modules", "evil-pkg");
  fs.mkdirSync(bad, { recursive: true });
  // NOTE: keep this script benign. A malicious-looking string (e.g.
  // "curl x | sh") makes Windows Defender lock the file on read
  // (UNKNOWN open error) and the dep finding silently vanishes.
  fs.writeFileSync(
    path.join(bad, "package.json"),
    JSON.stringify({ name: "evil-pkg", version: "1.0.0", scripts: { preinstall: "node setup.js" } })
  );
  const clean = path.join(dir, "node_modules", "clean-pkg");
  fs.mkdirSync(clean, { recursive: true });
  fs.writeFileSync(
    path.join(clean, "package.json"),
    JSON.stringify({ name: "clean-pkg", version: "1.0.0" })
  );
  return dir;
}

function runCli(args: string[], cwd: string) {
  return spawnSync("node", [CLI, ...args], {
    cwd,
    encoding: "utf-8",
    timeout: 120000,
    env: { ...process.env, GROQ_API_KEY: "" },
  });
}

// Windows blocks symlink creation without Developer Mode / admin
// (EPERM). Probe once; the symlink test skips where it cannot run.
// Linux CI and the admin Windows CI runner still exercise it.
function symlinksSupported(): boolean {
  try {
    const probe = fs.mkdtempSync(path.join(os.tmpdir(), "dep-inspector-symlink-probe-"));
    try {
      fs.symlinkSync(probe, path.join(probe, "link"), "dir");
      return true;
    } catch {
      return false;
    } finally {
      fs.rmSync(probe, { recursive: true, force: true });
    }
  } catch {
    return false;
  }
}
const SYMLINKS_SUPPORTED = symlinksSupported();

describe("runSupply (unit)", () => {
  it("flags dep install scripts HIGH and root scripts MEDIUM, skips clean deps", async () => {
    const dir = buildSupplyFixture();
    const result = await runSupply(makeContext(dir));
    expect(result.scanner).toBe("supply");
    expect(result.findings).toHaveLength(2);
    const dep = result.findings.find((f) => f.ruleId === "supply-install-script")!;
    expect(dep.severity).toBe("HIGH");
    expect(dep.file).toBe("node_modules/evil-pkg/package.json");
    expect(dep.message).toMatch(/evil-pkg/);
    expect(dep.message).toMatch(/preinstall/);
    const root = result.findings.find((f) => f.ruleId === "supply-root-install-script")!;
    expect(root.severity).toBe("MEDIUM");
    expect(root.file).toBe("package.json");
    expect(root.message).toMatch(/postinstall/);
  });

  it.skipIf(!SYMLINKS_SUPPORTED)("skips symlinked packages (pnpm-style stores)", async () => {
    const dir = buildSupplyFixture();
    const link = path.join(dir, "node_modules", "linked-pkg");
    const target = path.join(dir, "real-pkg");
    fs.mkdirSync(target);
    fs.writeFileSync(
      path.join(target, "package.json"),
      JSON.stringify({ name: "linked-pkg", version: "1.0.0", scripts: { preinstall: "x" } })
    );
    fs.symlinkSync(target, link, "dir");
    const result = await runSupply(makeContext(dir));
    expect(result.findings.some((f) => f.message.includes("linked-pkg"))).toBe(false);
  });

  it("returns clean (not skipped) when there are no install scripts", async () => {
    const dir = mkTmp();
    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "clean", version: "1.0.0" })
    );
    const result = await runSupply(makeContext(dir));
    expect(result.findings).toHaveLength(0);
    expect(result.skipped).toBeUndefined();
  });

  it("is skipped when there is no package.json and no node_modules", async () => {
    const dir = mkTmp();
    const result = await runSupply(makeContext(dir));
    expect(result.findings).toHaveLength(0);
    expect(result.skipped).toMatch(/No package\.json found/);
  });
});

describe("scan:supply CLI", () => {
  let dir = "";
  beforeEach(() => {
    dir = buildSupplyFixture();
  });

  it("--json validates against schema v1 and reports both findings", () => {
    const r = runCli(["scan:supply", "--json"], dir);
    expect(r.status).toBe(0);
    const parsed = JSON.parse(r.stdout) as {
      command: string;
      results: { scanner: string; findings: { ruleId: string; severity: string }[] }[];
      summary: { high: number; medium: number };
    };
    expect(validate(parsed)).toBe(true);
    expect(parsed.command).toBe("scan:supply");
    expect(parsed.results).toHaveLength(1);
    expect(parsed.results[0]!.scanner).toBe("supply");
    expect(parsed.summary).toEqual(expect.objectContaining({ high: 1, medium: 1 }));
  });

  it("--fail-on high exits 1", () => {
    expect(runCli(["scan:supply", "--fail-on", "high"], dir).status).toBe(1);
  });

  it("terminal output names the offending script", () => {
    const r = runCli(["scan:supply"], dir);
    expect(r.stdout).toMatch(/evil-pkg/);
    expect(r.stdout).toMatch(/preinstall/);
    expect(r.stdout).toMatch(/postinstall/);
  });

  it("HIGH supply findings CAN be baselined (only HIGH secrets are refused)", () => {
    expect(runCli(["scan:supply", "--update-baseline"], dir).status).toBe(0);
    const r = runCli(["scan:supply", "--baseline", "--fail-on", "high"], dir);
    expect(r.status).toBe(0);
    expect(r.stdout).not.toMatch(/evil-pkg/);
  });

  it("exits 3 when there is no package.json at all", () => {
    const empty = mkTmp();
    const r = runCli(["scan:supply"], empty);
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/No package\.json found/);
  });
});