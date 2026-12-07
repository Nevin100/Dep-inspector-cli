import fs from "fs";
import path from "path";
import { getDependencyTree } from "../../utils/deps.js";
import {
  prefetchVersions,
  collectAllPackageNames,
} from "../../utils/tree.js";
import { runAudit } from "../../utils/audit.js";
import { getPackageFullInfo, detectBreaking } from "../../utils/version.js";
import {
  detectPython,
  getPythonDependencies,
  queryOsvPython,
  type OsvVuln,
} from "../../ecosystems/python/index.js";
import type { Finding, ScanContext, ScanResult } from "../types.js";
import { makeFinding } from "../types.js";
import { rule } from "../rules.js";

// A vulnerability entry, keyed by `name@installedVersion` (D9: the old map
// was keyed by name only, so two installed versions of one package
// collapsed into a single entry).
export interface VulnEntry {
  severity: string;
  version: string;
}

// Extract vulnerabilities from audit output, one entry per installed version.
export function extractVulnerabilities(audit: any, tree: any): Record<string, VulnEntry> {
  const map: Record<string, VulnEntry> = {};
  const vulns = audit.vulnerabilities || {};
  for (const pkg in vulns) {
    const versions = findInstalledVersions(tree, pkg);
    if (versions.length === 0) versions.push("unknown");
    for (const v of versions) {
      map[`${pkg}@${v}`] = { severity: vulns[pkg].severity, version: v };
    }
  }
  return map;
}

// All installed versions of a package anywhere in the tree.
export function findInstalledVersions(node: any, target: string, out = new Set<string>()): string[] {
  if (!node?.dependencies) return [...out];
  for (const dep in node.dependencies) {
    const child = node.dependencies[dep];
    if (dep === target && child?.version) out.add(child.version);
    findInstalledVersions(child, target, out);
  }
  return [...out];
}

function subtreeContains(node: any, target: string): boolean {
  if (!node?.dependencies) return false;
  for (const dep in node.dependencies) {
    if (dep === target) return true;
    if (subtreeContains(node.dependencies[dep], target)) return true;
  }
  return false;
}

// The direct dependency through which a transitive package is pulled in,
// or null when the package itself is direct / not found.
export function findDirectParent(node: any, target: string): string | null {
  if (!node?.dependencies) return null;
  for (const dep in node.dependencies) {
    if (dep === target) return null; // direct dependency itself
    if (subtreeContains(node.dependencies[dep], target)) return dep;
  }
  return null;
}

// D9: never suggest `npm install <transitive>@latest` — bumping a transitive
// dep directly can push a major bump past its parent's range. Upgrade the
// direct parent instead (or run npm audit fix).
export function buildFixSuggestion(pkg: string, direct: boolean, parent: string | null): string {
  if (direct) return `npm install ${pkg}@latest`;
  if (parent) return `upgrade direct parent ${parent} (npm install ${parent}@latest) or run npm audit fix`;
  return `npm audit fix`;
}

const ALTERNATIVES: Record<string, string> = {
  request: "axios",
  moment: "dayjs",
  underscore: "lodash",
  "node-fetch": "axios or native fetch",
};

function suggestTests(pkg: string): string[] {
  const tests: Record<string, string[]> = {
    axios: ["Test API calls", "Validate request/response headers"],
    lodash: ["Test utility functions", "Check object mutation behavior"],
    express: ["Test route handlers", "Validate middleware chain"],
  };
  return tests[pkg] || ["Run full test suite", "Check integration tests"];
}

export async function runDeps(ctx: ScanContext): Promise<ScanResult> {
  const started = Date.now();
  const hasNpm = fs.existsSync(path.join(ctx.cwd, "package.json"));
  const python = detectPython(ctx.cwd);
  const hasPython = python.requirementsTxt || python.pipfileLock;

  if (!hasNpm && !hasPython) {
    // Same message the npm path used to throw: no dependency files at
    // all means the scan cannot run (exit 3 in the command layer).
    return {
      scanner: "deps",
      findings: [],
      skipped: "Failed to get dependency tree. Run 'npm install' first.",
      durationMs: Date.now() - started,
    };
  }

  const findings: Finding[] = [];
  const notes: string[] = [];
  const data: Record<string, unknown> = {};
  // Only a total failure (npm broken AND no Python files) skips the scan.
  // A broken npm tree next to a healthy requirements.txt still reports
  // the Python findings, with the npm failure as a note.
  let npmFailed: string | undefined;

  if (hasNpm) {
    const npm = await runNpmDeps(ctx);
    if (npm.skipped !== undefined) {
      npmFailed = npm.skipped;
    } else {
      findings.push(...npm.findings);
      Object.assign(data, npm.data);
    }
  }

  if (hasPython) {
    const py = await runPythonDeps(ctx);
    findings.push(...py.findings);
    notes.push(...py.notes);
    Object.assign(data, py.data);
  }

  if (npmFailed !== undefined) {
    if (findings.length === 0 && !hasPython) {
      return {
        scanner: "deps",
        findings: [],
        skipped: npmFailed,
        durationMs: Date.now() - started,
      };
    }
    notes.push(`npm dependency scan failed: ${npmFailed}`);
  }

  return {
    scanner: "deps",
    findings,
    durationMs: Date.now() - started,
    ...(notes.length > 0 ? { notes } : {}),
    // Renderer-only: the tree and the name-keyed severity map the terminal
    // tree printer needs. Never serialized to JSON/SARIF.
    data,
  };
}

/**
 * Python dependency scan (v2.4.0): parse requirements.txt / Pipfile.lock,
 * look the pinned versions up on OSV.dev. OSV failure degrades to a note,
 * never a failed scan.
 */
async function runPythonDeps(ctx: ScanContext): Promise<{
  findings: Finding[];
  notes: string[];
  data: Record<string, unknown>;
}> {
  const deps = getPythonDependencies(ctx.cwd);
  const findings: Finding[] = [];
  const notes: string[] = [];

  const unpinned = deps.filter((d) => d.version === "unknown").length;
  if (unpinned > 0) {
    notes.push(
      `${unpinned} Python dependenc${unpinned === 1 ? "y" : "ies"} unpinned — pin exact versions for vulnerability lookup`
    );
  }

  let vulns = new Map<string, OsvVuln[]>();
  if (ctx.offline === true) {
    notes.push("Offline mode — Python vulnerability data skipped");
  } else {
    try {
      vulns = await queryOsvPython(deps);
    } catch {
      notes.push("OSV.dev lookup unavailable — Python vulnerability data skipped");
    }
  }

  for (const d of deps) {
    const list = vulns.get(`${d.name}@${d.version}`) ?? [];
    for (const v of list) {
      findings.push(
        makeFinding({
          ruleId: "dep-vulnerability",
          scanner: "deps",
          severity: v.severity,
          message: `${d.name}@${d.version} has a ${v.severity} severity vulnerability (${v.id})`,
          fix:
            v.fixedVersion !== undefined
              ? `pip install ${d.name}==${v.fixedVersion}`
              : `Upgrade ${d.name} (pip install ${d.name} --upgrade)`,
          file: d.source,
          meta: {
            package: d.name,
            version: d.version,
            latest: "unknown",
            breaking: false,
            ecosystem: "pypi",
            osvId: v.id,
            fixedVersion: v.fixedVersion ?? null,
            direct: d.direct,
          },
        })
      );
    }
  }

  return {
    findings,
    notes,
    data: {
      python: true,
      pythonPackages: deps.map((d) => ({
        name: d.name,
        version: d.version,
        direct: d.direct,
      })),
    },
  };
}

/** The v2.3.0 npm flow, unchanged: tree + audit + version prefetch. */
async function runNpmDeps(
  ctx: ScanContext
): Promise<{
  findings: Finding[];
  data: Record<string, unknown>;
  skipped?: string;
}> {
  let tree: any;
  let audit: any;
  try {
    tree = getDependencyTree(ctx.cwd);
    audit = runAudit(ctx.cwd);
  } catch (err: any) {
    return {
      findings: [],
      data: {},
      skipped: err?.message ?? "Failed to analyze project",
    };
  }

  // Collect all package names and prefetch versions in batch. Network
  // failures degrade to "unknown" — a scan never crashes on them.
  const allPkgNames = [...collectAllPackageNames(tree)];
  await prefetchVersions(allPkgNames);

  const vulnMap = extractVulnerabilities(audit, tree);

  // printTree looks findings up by bare package name — keep a name-keyed
  // map with the worst severity per name for the tree markers.
  const SEV_RANK: Record<string, number> = { HIGH: 0, MEDIUM: 1, LOW: 2 };
  const vulnByName: Record<string, string> = {};
  for (const key of Object.keys(vulnMap)) {
    const entry = vulnMap[key]!;
    const name = key.slice(0, key.lastIndexOf("@"));
    const prev = vulnByName[name];
    if (prev === undefined || (SEV_RANK[entry.severity] ?? 9) < (SEV_RANK[prev] ?? 9)) {
      vulnByName[name] = entry.severity;
    }
  }

  const findings: Finding[] = [];
  for (const key of Object.keys(vulnMap)) {
    const entry = vulnMap[key]!;
    const pkg = key.slice(0, key.lastIndexOf("@"));
    const current = entry.version;
    const info = getPackageFullInfo(pkg);
    const breaking = detectBreaking(current, info.version);
    const direct = tree.dependencies !== undefined && pkg in tree.dependencies;
    const parent = direct ? null : findDirectParent(tree, pkg);
    const def = rule("dep-vulnerability");
    findings.push(
      makeFinding({
        ruleId: "dep-vulnerability",
        scanner: "deps",
        severity: (entry.severity as Finding["severity"]) ?? def.severity,
        message: `${pkg}@${current} has a ${entry.severity} severity vulnerability`,
        fix: buildFixSuggestion(pkg, direct, parent),
        meta: {
          package: pkg,
          version: current,
          latest: info.version,
          breaking,
          homepage: info.homepage,
          author: info.author,
          repo: info.repo,
          description: info.description,
          alternative: ALTERNATIVES[pkg] ?? null,
          suggestedTests: suggestTests(pkg),
        },
      })
    );
  }

  return {
    findings,
    data: { tree, vulnByName, rootName: tree.name, rootVersion: tree.version },
  };
}