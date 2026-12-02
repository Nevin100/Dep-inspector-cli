import { spawnNpmSync } from "./npm.js";

// npm audit exits 1 precisely when it FINDS vulnerabilities — the JSON on
// stdout is still valid. Parse it; throw a friendly error only when there's
// nothing usable (e.g. npm missing, no network).
// Argument array only (loophole A): no shell, no string-built command; the
// cwd is explicit, never ambient.
export function runAudit(cwd: string = process.cwd()) {
  const r = spawnNpmSync(["audit", "--json"], { encoding: "utf-8", cwd });
  const stdout = r.stdout?.toString() ?? "";
  if (stdout) {
    try {
      return JSON.parse(stdout);
    } catch {
      // fall through to the friendly error below
    }
  }
  throw new Error("Failed to run npm audit. Run 'npm install' first.");
}