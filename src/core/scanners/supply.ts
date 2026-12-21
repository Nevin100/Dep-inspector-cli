/**
 * Supply-chain audit (v2.4.0, plan doc §7): install hooks are the real
 * supply-chain attack vector — scripts that run automatically at install
 * time. Two layers:
 *
 *   1. The project's own package.json (preinstall / install /
 *      postinstall) — user-authored, MEDIUM.
 *   2. Every dependency in node_modules with one of those scripts —
 *      third-party code executing on the user's machine, HIGH.
 *
 * The node_modules walk is bounded (2,000 packages) and never follows
 * symlinks (Dirent.isDirectory() is false for them — loophole C), so a
 * pnpm-style symlinked store is skipped, not traversed.
 */

import fs from "fs";
import path from "path";
import type { Finding, ScanContext, ScanResult } from "../types.js";
import { makeFinding } from "../types.js";
import { rule } from "../rules.js";

export const INSTALL_SCRIPTS = ["preinstall", "install", "postinstall"];
const MAX_PACKAGES = 2000;
// Never read a package.json larger than this.
const MAX_PKG_JSON_BYTES = 1_048_576;

function readPackageJson(filePath: string): Record<string, unknown> | null {
  try {
    const stat = fs.statSync(filePath);
    if (stat.size > MAX_PKG_JSON_BYTES) return null;
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf-8")) as unknown;
    if (typeof parsed !== "object" || parsed === null) return null;
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

function scriptsOf(pkg: Record<string, unknown>): Record<string, unknown> {
  const scripts = pkg["scripts"];
  if (typeof scripts !== "object" || scripts === null) return {};
  return scripts as Record<string, unknown>;
}

function toPosixRel(cwd: string, absPath: string): string {
  return path.relative(cwd, absPath).split(path.sep).join("/");
}

/**
 * Pure layer-1 check: install scripts declared in a parsed package.json.
 * Shared by runSupply (disk) and content-mode callers (the Graftcode
 * service), so both report exactly the same findings.
 */
export function rootInstallScriptFindings(pkg: Record<string, unknown>): Finding[] {
  const findings: Finding[] = [];
  const scripts = scriptsOf(pkg);
  for (const name of INSTALL_SCRIPTS) {
    if (typeof scripts[name] === "string") {
      const def = rule("supply-root-install-script");
      findings.push(
        makeFinding({
          ruleId: "supply-root-install-script",
          scanner: "supply",
          severity: def.severity,
          message: `Project runs a "${name}" install script`,
          fix: def.fix,
          file: "package.json",
          meta: {
            script: name,
            package: typeof pkg["name"] === "string" ? pkg["name"] : "",
          },
        })
      );
    }
  }
  return findings;
}

export async function runSupply(ctx: ScanContext): Promise<ScanResult> {
  const started = Date.now();
  const findings: Finding[] = [];
  const notes: string[] = [];
  let scanned = 0;
  let truncated = false;

  // 1. The project's own install scripts.
  const rootPkgPath = path.join(ctx.cwd, "package.json");
  const rootPkg = readPackageJson(rootPkgPath);
  if (rootPkg !== null) {
    findings.push(...rootInstallScriptFindings(rootPkg));
  }

  // 2. Dependencies with install scripts. Top-level entries only
  // (node_modules/<pkg> and node_modules/@scope/<pkg>); nested
  // node_modules are the same packages again, not new ones.
  const nmDir = path.join(ctx.cwd, "node_modules");
  const checkPackageDir = (pkgDir: string, displayName: string): void => {
    if (scanned >= MAX_PACKAGES) {
      truncated = true;
      return;
    }
    scanned++;
    const pkg = readPackageJson(path.join(pkgDir, "package.json"));
    if (pkg === null) return;
    const scripts = scriptsOf(pkg);
    for (const name of INSTALL_SCRIPTS) {
      if (typeof scripts[name] === "string") {
        const def = rule("supply-install-script");
        findings.push(
          makeFinding({
            ruleId: "supply-install-script",
            scanner: "supply",
            severity: def.severity,
            message: `Dependency ${displayName} runs a "${name}" install script`,
            fix: def.fix,
            file: toPosixRel(ctx.cwd, path.join(pkgDir, "package.json")),
            meta: { script: name, package: displayName },
          })
        );
      }
    }
  };

  let topEntries: fs.Dirent[] = [];
  let nmMissing = false;
  try {
    topEntries = fs.readdirSync(nmDir, { withFileTypes: true });
  } catch {
    topEntries = [];
    nmMissing = true;
  }
  for (const entry of topEntries) {
    if (truncated) break;
    // isDirectory() is false for symlinks: never follow them (loophole C).
    if (!entry.isDirectory()) continue;
    if (entry.name.startsWith("@")) {
      let scopeEntries: fs.Dirent[] = [];
      try {
        scopeEntries = fs.readdirSync(path.join(nmDir, entry.name), {
          withFileTypes: true,
        });
      } catch {
        continue;
      }
      for (const child of scopeEntries) {
        if (truncated) break;
        if (!child.isDirectory()) continue;
        checkPackageDir(
          path.join(nmDir, entry.name, child.name),
          `${entry.name}/${child.name}`
        );
      }
    } else {
      checkPackageDir(path.join(nmDir, entry.name), entry.name);
    }
  }

  if (truncated) {
    notes.push(
      `Supply scan stopped after ${MAX_PACKAGES} packages — some dependencies were not checked.`
    );
  }

  // Nothing to audit at all: no root package.json and no node_modules.
  // Skipped (exit 3 at the command layer), not a clean bill of health —
  // running in the wrong directory must not look like a pass.
  if (rootPkg === null && nmMissing) {
    return {
      scanner: "supply",
      findings: [],
      durationMs: Date.now() - started,
      skipped: "No package.json found — nothing to audit.",
    };
  }

  return {
    scanner: "supply",
    findings,
    durationMs: Date.now() - started,
    ...(notes.length > 0 ? { notes } : {}),
    data: { scannedPackages: scanned },
  };
}
