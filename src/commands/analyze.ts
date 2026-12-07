import ora from "ora";
import chalk from "chalk";
import { runDeps } from "../core/scanners/deps.js";
import {
  buildFixSuggestion,
  extractVulnerabilities,
  findDirectParent,
  findInstalledVersions,
} from "../core/scanners/deps.js";
import { makeContext, breachedThreshold } from "../core/types.js";
import { parseFailOn, resolveFormat } from "../cli/exit.js";
import type { CommandOutcome } from "../cli/exit.js";
import { VERSION } from "../cli/version.js";
import { buildJsonReport, renderJson } from "../render/json.js";
import { buildSarifReport, renderSarif } from "../render/sarif.js";
import {
  renderDepsTerminal,
  printFailingLine,
  printBaselineNote,
} from "../render/terminal.js";
import {
  runBaselineFlow,
  printBaselineMessages,
  baselineDisplayPath,
} from "./baseline-flow.js";
import { analyzeWithAI, resolveModelFlag } from "../utils/ai.js";

export { buildFixSuggestion, extractVulnerabilities, findDirectParent, findInstalledVersions };

export interface AnalyzeOptions {
  ai?: boolean;
  model?: string | boolean;
  json?: boolean;
  format?: string;
  depth?: number;
  failOn?: string;
  exitOnFail?: boolean;
  updateBaseline?: boolean;
  baseline?: boolean;
  baselineFile?: string;
  strict?: boolean;
}

export async function analyzeProject(options?: AnalyzeOptions): Promise<CommandOutcome> {
  const failOn = parseFailOn(options?.failOn);
  const format = resolveFormat(options ?? {});
  const ctx = makeContext(process.cwd());
  const spinner = ora("🔍 Analyzing dependencies...").start();

  let result;
  try {
    spinner.text = "📦 Fetching latest versions...";
    result = await runDeps(ctx);
  } catch (err: any) {
    spinner.fail("Failed to analyze project");
    console.error(chalk.red(err?.message ?? "Failed to analyze project"));
    return { breached: false, errored: true };
  }

  if (result.skipped !== undefined) {
    spinner.fail("Failed to analyze project");
    console.error(chalk.red(result.skipped));
    return { breached: false, errored: true };
  }
  spinner.stop();

  const bl = runBaselineFlow(ctx.cwd, [result], {
    updateBaseline: options?.updateBaseline,
    baseline: options?.baseline,
    baselineFile: options?.baselineFile,
    strict: options?.strict,
  });
  const visible = bl.results[0]!;
  const breached = breachedThreshold([visible], failOn);

  if (format === "sarif") {
    renderSarif(
      buildSarifReport({
        version: VERSION,
        results: bl.results,
        baselineSuppressed: bl.suppressed,
      })
    );
    printBaselineMessages(bl, true);
    return { breached, errored: false };
  }

  if (format === "json") {
    renderJson(
      buildJsonReport({
        version: VERSION,
        command: "analyze",
        results: bl.results,
        exitCode: breached ? 1 : 0,
        baselineSuppressed: bl.suppressed,
      })
    );
    printBaselineMessages(bl, true);
    return { breached, errored: false };
  }

  let aiSummary: string | undefined;
  if (options?.ai && visible.findings.length > 0) {
    let aiInput = "";
    for (const f of visible.findings) {
      const meta = (f.meta ?? {}) as Record<string, unknown>;
      aiInput += `\nPackage: ${meta["package"]}\nSeverity: ${f.severity}\nCurrent: ${meta["version"]}\nLatest: ${meta["latest"]}\n`;
    }
    // --model with no value opens the picker; a string is a
    // provider:model spec; undefined resolves via env/config/default.
    // No key / no local model → analyzeWithAI returns the failure note
    // and the scan still completes (a scan never depends on AI).
    const modelSpec = await resolveModelFlag(options.model);
    aiSummary = await analyzeWithAI(aiInput, { model: modelSpec });
  }

  await renderDepsTerminal(visible, { depth: options?.depth, aiSummary });
  printBaselineNote(bl.suppressed, bl.warnings, baselineDisplayPath(bl));
  printBaselineMessages(bl, false);
  if (breached) printFailingLine();
  return { breached, errored: false };
}