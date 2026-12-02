import { spawnSync } from "child_process";

// npm ls exits non-zero on peer-dep problems but still prints usable JSON on
// stdout. Parse stdout first — throw only when there's genuinely nothing to parse.
// Argument array only (loophole A): no shell, no string-built command; the
// cwd is explicit, never ambient.
export function getDependencyTree(cwd: string = process.cwd()) {
  const r = spawnSync("npm", ["ls", "--json"], { encoding: "utf-8", cwd });
  const stdout = r.stdout?.toString() ?? "";
  if (stdout) {
    try {
      return JSON.parse(stdout);
    } catch {
      // fall through to the friendly error below
    }
  }
  throw new Error("Failed to get dependency tree. Run 'npm install' first.");
}