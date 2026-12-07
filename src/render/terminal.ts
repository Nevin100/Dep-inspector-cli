import path from "path";
import chalk from "chalk";
import { printTree } from "../utils/tree.js";
import type { Finding, ScanResult } from "../core/types.js";
import type { GitignoreStatus } from "../core/scanners/secrets.js";
import type { ParsedPort } from "../core/scanners/ports.js";
import { portWarning } from "../core/scanners/ports.js";

/**
 * Terminal rendering. This file must reproduce the v2.2.2 terminal output
 * byte-for-byte (see tests/snapshots.test.ts) — change it only when the
 * output is intentionally changing, and update the snapshots in the same PR.
 */

// --- shared ---------------------------------------------------------------

export function printFailingLine(): void {
  console.log(chalk.red("\n❌ Failing: findings at or above --fail-on threshold"));
}

function severityColor(severity: string): (s: string) => string {
  if (severity === "HIGH") return chalk.red;
  if (severity === "MEDIUM") return chalk.yellow;
  return chalk.gray;
}

/** " (baseline expired)" when the baseline layer re-reported the finding. */
export function expiredSuffix(f: Finding): string {
  return f.baselineNote === "baseline expired" ? " (baseline expired)" : "";
}

/**
 * One-line baseline summary, printed by the command adapter after the
 * scan output (terminal mode only; JSON carries summary.baselineSuppressed).
 */
export function printBaselineNote(
  suppressed: number,
  warnings: string[],
  displayPath: string
): void {
  if (suppressed > 0) {
    console.log(
      chalk.gray(
        `ℹ️  ${suppressed} finding${suppressed === 1 ? "" : "s"} suppressed by baseline (${displayPath})`
      )
    );
  }
  for (const w of warnings) {
    console.log(chalk.yellow(`⚠️  ${w}`));
  }
}

/** Print a result's informational notes (size skips, scan truncated). */
function printNotes(result: ScanResult): void {
  for (const n of result.notes ?? []) {
    console.log(chalk.gray(`ℹ️  ${n}`));
  }
}

// --- secrets --------------------------------------------------------------

export function renderSecretsTerminal(
  result: ScanResult,
  opts?: { aiSummary?: string | undefined; aiSkipped?: boolean | undefined; aiSkippedReason?: string | undefined }
): void {
  console.log(chalk.bold.cyan("\n🔐 Secrets Scanner\n"));

  const status = (result.data?.["gitignoreStatus"] as GitignoreStatus | undefined) ?? "ok";
  if (status === "missing") {
    console.log(chalk.red("[HIGH] .gitignore missing — .env may get committed to git"));
  } else if (status === "not-ignored") {
    console.log(chalk.red("[HIGH] .env is NOT in .gitignore — risk of secret exposure in git"));
  } else {
    console.log(chalk.green("✅ .env is gitignored"));
  }

  if (result.findings.length === 0) {
    console.log(chalk.green("✅ No secrets detected!"));
    printNotes(result);
    return;
  }

  const highCount = result.findings.filter((f) => f.severity === "HIGH").length;
  const medCount = result.findings.filter((f) => f.severity === "MEDIUM").length;
  console.log(chalk.red(`❌ ${highCount} HIGH`) + "  " + chalk.yellow(`⚠️  ${medCount} MEDIUM`) + "\n");

  for (const f of result.findings) {
    const color = f.severity === "HIGH" ? chalk.red : chalk.yellow;
    console.log(color(`[${f.severity}] ${f.message}${expiredSuffix(f)}`));
    console.log(`  File : ${f.file ?? ""}${f.line ? ":" + f.line : ""}`);
    console.log(`  Code : ${chalk.gray(f.evidence ?? "")}\n`);
  }

  if (opts?.aiSummary !== undefined) {
    console.log(chalk.cyan("\n💡 AI Insights\n") + opts.aiSummary);
  }
  if (opts?.aiSkipped === true) {
    console.log(
      chalk.gray(
        opts.aiSkippedReason ?? "ℹ️  AI insights skipped — GROQ_API_KEY not set"
      )
    );
  }
  printNotes(result);
}

// --- history --------------------------------------------------------------

/** Git history secrets (scan:secrets --history). Commit first, code second. */
export function renderHistoryTerminal(result: ScanResult): void {
  console.log(chalk.bold.cyan("\n🕰️  Git History Secrets\n"));

  if (result.skipped !== undefined) {
    console.log(chalk.yellow(`⚠️  ${result.skipped}`));
    return;
  }

  if (result.findings.length === 0) {
    console.log(chalk.green("✅ No secrets in git history!"));
    printNotes(result);
    return;
  }

  const highCount = result.findings.filter((f) => f.severity === "HIGH").length;
  const medCount = result.findings.filter((f) => f.severity === "MEDIUM").length;
  console.log(chalk.red(`❌ ${highCount} HIGH`) + "  " + chalk.yellow(`⚠️  ${medCount} MEDIUM`) + "\n");

  for (const f of result.findings) {
    const meta = (f.meta ?? {}) as Record<string, unknown>;
    const color = f.severity === "HIGH" ? chalk.red : chalk.yellow;
    console.log(color(`[${f.severity}] ${f.message}${expiredSuffix(f)}`));
    console.log(`  File   : ${f.file ?? ""}${f.line ? ":" + f.line : ""}`);
    console.log(
      `  Commit : ${String(meta["commit"] ?? "").slice(0, 12)} by ${String(meta["author"] ?? "")} on ${String(meta["date"] ?? "")}`
    );
    console.log(`  Fix    : ${f.fix}`);
    console.log(`  Code   : ${chalk.gray(f.evidence ?? "")}\n`);
  }
  printNotes(result);
}

// --- supply ---------------------------------------------------------------

export function renderSupplyTerminal(result: ScanResult): void {
  console.log(chalk.bold.cyan("\n📦 Supply-Chain Audit\n"));

  if (result.findings.length === 0) {
    console.log(chalk.green("✅ No install scripts found!"));
    printNotes(result);
    return;
  }

  for (const f of result.findings) {
    console.log(severityColor(f.severity)(`[${f.severity}] ${f.message}${expiredSuffix(f)}`));
    console.log(`  File : ${f.file ?? ""}`);
    console.log(`  Fix  : ${f.fix}\n`);
  }
  printNotes(result);
}

// --- docker ---------------------------------------------------------------

export function renderDockerTerminal(result: ScanResult): void {
  console.log(chalk.bold.cyan("\n🐳 Docker Analysis\n"));

  if (result.skipped !== undefined) {
    console.log(chalk.yellow(`⚠️  ${result.skipped} — skipping`));
    printNotes(result);
    return;
  }

  if (result.findings.length === 0) {
    console.log(chalk.green("✅ Dockerfile looks good!"));
    printNotes(result);
    return;
  }

  for (const f of result.findings) {
    console.log(severityColor(f.severity)(`[${f.severity}] ${f.message}${expiredSuffix(f)}`));
  }
  console.log();
  printNotes(result);
}

// --- CI -------------------------------------------------------------------

export function renderCiTerminal(result: ScanResult): void {
  console.log(chalk.bold.cyan("\n⚙️  CI/CD Pipeline Analysis\n"));

  if (result.skipped !== undefined) {
    console.log(chalk.yellow(`⚠️  ${result.skipped} — skipping`));
    printNotes(result);
    return;
  }

  if (result.findings.length === 0) {
    console.log(chalk.green("✅ All workflows look good!"));
    printNotes(result);
    return;
  }

  for (const f of result.findings) {
    console.log(
      severityColor(f.severity)(
        `[${f.severity}] ${path.basename(f.file ?? "")}: ${f.message}${expiredSuffix(f)}`
      )
    );
  }
  console.log();
  printNotes(result);
}

// --- ports ----------------------------------------------------------------

export function renderPortsTerminal(result: ScanResult): void {
  console.log(chalk.bold.cyan("\n🔌 Port & Process Monitor\n"));

  const ports = (result.data?.["ports"] as ParsedPort[] | undefined) ?? [];
  for (const p of ports) {
    const warning = portWarning(p.port, p.exposed);
    if (warning) {
      console.log(chalk.red(`[WARN] :${p.port} — ${warning}`));
    } else {
      console.log(chalk.green(`[OK]   :${p.port}`));
    }
  }
  console.log();
}

// --- logs -----------------------------------------------------------------

export function renderLogsTerminal(result: ScanResult): void {
  if (result.skipped !== undefined) {
    console.log(chalk.yellow("⚠️  package.json not found"));
    return;
  }

  console.log(chalk.bold.cyan("\n📋 Logger Health Check\n"));
  const passed = (result.data?.["passed"] as string[] | undefined) ?? [];
  for (const p of passed) console.log(chalk.green(`✅ ${p}`));
  for (const f of result.findings) console.log(chalk.yellow(`⚠️  ${f.message}`));
  console.log();
}

// --- deps -----------------------------------------------------------------

function printDependencyChains(node: any, target: string, pathSoFar: string[] = []): void {
  if (!node.dependencies) return;
  for (const dep in node.dependencies) {
    const newPath = [...pathSoFar, dep];
    if (dep === target) {
      console.log(chalk.cyan("🔗 Chain: ") + chalk.white(newPath.join(" → ")));
    }
    printDependencyChains(node.dependencies[dep], target, newPath);
  }
}

export async function renderDepsTerminal(
  result: ScanResult,
  opts?: { depth?: number | undefined; aiSummary?: string | undefined }
): Promise<void> {
  const tree = result.data?.["tree"] as any;
  const vulnByName = (result.data?.["vulnByName"] as Record<string, string> | undefined) ?? {};

  console.log(chalk.blue.bold("\n🌳 Dependency Tree\n"));
  if (tree !== undefined) {
    await printTree(tree, "", true, "root", vulnByName, [], 0, opts?.depth);
  }

  // v2.4.0: Python projects have no npm tree — list the parsed packages
  // instead, with the worst severity per package from the findings.
  const pythonPackages = (result.data?.["pythonPackages"] as
    | { name: string; version: string; direct: boolean }[]
    | undefined) ?? undefined;
  if (pythonPackages !== undefined) {
    console.log(chalk.blue.bold("\n🐍 Python dependencies\n"));
    const sevByPkg = new Map<string, string>();
    for (const f of result.findings) {
      const meta = (f.meta ?? {}) as Record<string, unknown>;
      if (meta["ecosystem"] !== "pypi") continue;
      const pkg = String(meta["package"] ?? "");
      const prev = sevByPkg.get(pkg);
      const rank: Record<string, number> = { HIGH: 0, MEDIUM: 1, LOW: 2 };
      if (prev === undefined || (rank[f.severity] ?? 9) < (rank[prev] ?? 9)) {
        sevByPkg.set(pkg, f.severity);
      }
    }
    for (const p of pythonPackages) {
      const sev = sevByPkg.get(p.name);
      const label = `  ${p.name}@${p.version}${p.direct ? "" : " (dev)"}`;
      console.log(sev ? label + chalk.red(` ❌ ${sev}`) : label);
    }
  }

  console.log(chalk.red.bold("\n  ⚠️  Vulnerability Analysis\n"));

  if (result.findings.length === 0) {
    console.log(chalk.green("✅ No vulnerabilities found\n"));
    printNotes(result);
    return;
  }

  let aiInput = "";
  for (const f of result.findings) {
    const meta = (f.meta ?? {}) as Record<string, unknown>;
    const pkg = String(meta["package"] ?? "");
    const current = String(meta["version"] ?? "");
    const latest = String(meta["latest"] ?? "unknown");
    const breaking = meta["breaking"] === true;

    console.log(chalk.yellow(`\n📦 ${pkg}${expiredSuffix(f)}`));
    console.log(`  Severity  : ${chalk.red(f.severity)}`);
    console.log(`  Version   : ${current} → ${latest}`);

    if (breaking) {
      console.log(chalk.red("  ⚠️  Breaking change possible!"));
    }
    if (meta["description"]) console.log(`  About     : ${meta["description"]}`);
    if (meta["homepage"]) console.log(`  Docs      : ${meta["homepage"]}`);
    if (meta["author"]) console.log(`  Author    : ${meta["author"]}`);
    if (meta["repo"]) console.log(`  Repo      : ${meta["repo"]}`);
    if (meta["alternative"]) {
      console.log(`  Alternative: ${chalk.cyan(String(meta["alternative"]))}`);
    }

    console.log(`  Tests     :`);
    for (const t of (meta["suggestedTests"] as string[] | undefined) ?? []) {
      console.log(`    - ${t}`);
    }

    if (tree !== undefined) printDependencyChains(tree, pkg, ["root"]);

    aiInput += `\nPackage: ${pkg}\nSeverity: ${f.severity}\nCurrent: ${current}\nLatest: ${latest}\n`;
  }

  if (opts?.aiSummary !== undefined) {
    console.log(chalk.blue.bold("\n🤖 AI Analysis\n"));
    console.log(opts.aiSummary);
  }

  console.log(chalk.green.bold("\n💡 Fix Suggestions\n"));
  for (const f of result.findings) {
    const pkg = String((f.meta as Record<string, unknown> | undefined)?.["package"] ?? "");
    const key = `${pkg}@${String((f.meta as Record<string, unknown> | undefined)?.["version"] ?? "")}`;
    console.log(`  → ${chalk.yellow(key)}: ${chalk.cyan(f.fix)}`);
  }

  console.log(chalk.gray("\n✨ Analysis Complete\n"));
  printNotes(result);
}

// --- scan:all -------------------------------------------------------------

export function printScanAllBanner(): void {
  console.log(chalk.bold.magenta("\n🚀 dep-inspector v2 — Full DevOps Scan\n"));
  console.log(chalk.gray("─".repeat(50)));
}

export async function renderScanAllSections(
  results: ScanResult[],
  opts?: { depth?: number | undefined; aiSummary?: string | undefined; aiSkipped?: boolean | undefined; aiSkippedReason?: string | undefined }
): Promise<void> {
  const byScanner = new Map<string, ScanResult>();
  for (const r of results) byScanner.set(r.scanner, r);

  const deps = byScanner.get("deps");
  if (deps) await renderDepsTerminal(deps, { depth: opts?.depth, aiSummary: undefined });
  const secrets = byScanner.get("secrets");
  if (secrets) {
    renderSecretsTerminal(secrets, {
      aiSummary: opts?.aiSummary,
      aiSkipped: opts?.aiSkipped,
      aiSkippedReason: opts?.aiSkippedReason,
    });
  }
  const docker = byScanner.get("docker");
  if (docker) renderDockerTerminal(docker);
  const ci = byScanner.get("ci");
  if (ci) renderCiTerminal(ci);
  const ports = byScanner.get("ports");
  if (ports) renderPortsTerminal(ports);
  const logs = byScanner.get("logs");
  if (logs) renderLogsTerminal(logs);
}

export function printScanAllComplete(): void {
  console.log(chalk.bold.magenta("\n✅ Full scan complete.\n"));
}

/** A finding's terminal line, used by the failing-line checks in tests. */
export function findingLine(f: Finding): string {
  return `[${f.severity}] ${f.message}`;
}