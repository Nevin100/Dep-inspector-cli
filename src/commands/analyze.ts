import chalk from "chalk";
import ora from "ora";
import { getDependencyTree } from "../utils/deps.js";
import {
  printTree,
  prefetchVersions,
  collectAllPackageNames,
} from "../utils/tree.js";
import { runAudit } from "../utils/audit.js";
import { getPackageFullInfo, detectBreaking } from "../utils/version.js";
import { analyzeWithAI } from "../utils/ai.js";
import { failIfBreached } from "../utils/exit.js";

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

// Print dependency chain
function printDependencyChains(node: any, target: string, path: string[] = []) {
  if (!node.dependencies) return;
  for (const dep in node.dependencies) {
    const newPath = [...path, dep];
    if (dep === target) {
      console.log(chalk.cyan("🔗 Chain: ") + chalk.white(newPath.join(" → ")));
    }
    printDependencyChains(node.dependencies[dep], target, newPath);
  }
}

// Alternatives map
const alternatives: Record<string, string> = {
  request: "axios",
  moment: "dayjs",
  underscore: "lodash",
  "node-fetch": "axios or native fetch",
};

// Test suggestions
function suggestTests(pkg: string): string[] {
  const tests: Record<string, string[]> = {
    axios: ["Test API calls", "Validate request/response headers"],
    lodash: ["Test utility functions", "Check object mutation behavior"],
    express: ["Test route handlers", "Validate middleware chain"],
  };
  return tests[pkg] || ["Run full test suite", "Check integration tests"];
}

export interface AnalyzeOptions {
  ai?: boolean;
  json?: boolean;
  depth?: number;
  failOn?: string;
  exitOnFail?: boolean;
}

export async function analyzeProject(options?: AnalyzeOptions): Promise<boolean> {
  const spinner = ora("🔍 Analyzing dependencies...").start();

  let tree: any;
  let audit: any;

  try {
    tree = getDependencyTree();
    audit = runAudit();
  } catch (err: any) {
    spinner.fail("Failed to analyze project");
    console.error(chalk.red(err.message));
    process.exit(1);
  }

  spinner.text = "📦 Fetching latest versions...";

  // Collect all package names and prefetch versions in batch
  const allPkgNames = [...collectAllPackageNames(tree)];
  await prefetchVersions(allPkgNames);

  spinner.stop();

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
  const vulnSeverities = Object.values(vulnMap).map((v) => v.severity);

  // JSON output mode
  if (options?.json) {
    const jsonOutput: any = {
      name: tree.name,
      version: tree.version,
      vulnerabilities: vulnByName,
      packages: {} as Record<string, any>,
    };

    for (const key of Object.keys(vulnMap)) {
      const entry = vulnMap[key]!;
      const pkg = key.slice(0, key.lastIndexOf("@"));
      const current = entry.version;
      const info = getPackageFullInfo(pkg);
      const breaking = detectBreaking(current, info.version);

      jsonOutput.packages[key] = {
        severity: entry.severity,
        current,
        latest: info.version,
        breaking,
        homepage: info.homepage,
        author: info.author,
        repo: info.repo,
        alternative: alternatives[pkg] || null,
        suggestedTests: suggestTests(pkg),
      };
    }

    console.log(JSON.stringify(jsonOutput, null, 2));
    return failIfBreached(vulnSeverities, options ?? {});
  }

  // Normal output mode
  console.log(chalk.blue.bold("\n🌳 Dependency Tree\n"));
  await printTree(tree, "", true, "root", vulnByName, [], 0, options?.depth);

  console.log(chalk.red.bold("\n  ⚠️  Vulnerability Analysis\n"));

  if (Object.keys(vulnMap).length === 0) {
    console.log(chalk.green("✅ No vulnerabilities found\n"));
    return failIfBreached([], options ?? {});
  }

  let aiInput = "";

  for (const key of Object.keys(vulnMap)) {
    const entry = vulnMap[key]!;
    const pkg = key.slice(0, key.lastIndexOf("@"));
    const severity = entry.severity;
    const current = entry.version;

    // Single npm view call per package (version + info together)
    const info = getPackageFullInfo(pkg);
    const breaking = detectBreaking(current, info.version);

    console.log(chalk.yellow(`\n📦 ${pkg}`));
    console.log(`  Severity  : ${chalk.red(severity)}`);
    console.log(`  Version   : ${current} → ${info.version}`);

    if (breaking) {
      console.log(chalk.red("  ⚠️  Breaking change possible!"));
    }

    if (info.description) {
      console.log(`  About     : ${info.description}`);
    }

    if (info.homepage) {
      console.log(`  Docs      : ${info.homepage}`);
    }

    if (info.author) {
      console.log(`  Author    : ${info.author}`);
    }

    if (info.repo) {
      console.log(`  Repo      : ${info.repo}`);
    }

    if (alternatives[pkg]) {
      console.log(`  Alternative: ${chalk.cyan(alternatives[pkg])}`);
    }

    console.log(`  Tests     :`);
    suggestTests(pkg).forEach((t) => console.log(`    - ${t}`));

    printDependencyChains(tree, pkg, ["root"]);

    aiInput += `\nPackage: ${pkg}\nSeverity: ${severity}\nCurrent: ${current}\nLatest: ${info.version}\n`;
  }

  // AI analysis
  if (options?.ai) {
    console.log(chalk.blue.bold("\n🤖 AI Analysis\n"));
    const aiResult = await analyzeWithAI(aiInput);
    console.log(aiResult);
  }

  // Fix suggestions
  console.log(chalk.green.bold("\n💡 Fix Suggestions\n"));
  for (const key of Object.keys(vulnMap)) {
    const pkg = key.slice(0, key.lastIndexOf("@"));
    const direct = tree.dependencies !== undefined && pkg in tree.dependencies;
    const parent = direct ? null : findDirectParent(tree, pkg);
    console.log(
      `  → ${chalk.yellow(key)}: ${chalk.cyan(buildFixSuggestion(pkg, direct, parent))}`,
    );
  }

  console.log(chalk.gray("\n✨ Analysis Complete\n"));

  return failIfBreached(vulnSeverities, options ?? {});
}