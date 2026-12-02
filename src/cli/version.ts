import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

// Single source of truth for the CLI version string: read from
// package.json at startup, so the version and the package can never
// drift (playbook section 9, step 1). Works from src/ (vitest) and
// dist/ (installed CLI) — both resolve two levels up to the package root.
function readVersion(): string {
  try {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const pkgPath = path.join(here, "..", "..", "package.json");
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf-8")) as {
      version?: string;
    };
    return pkg.version ?? "unknown";
  } catch {
    return "unknown";
  }
}

export const VERSION = readVersion();
