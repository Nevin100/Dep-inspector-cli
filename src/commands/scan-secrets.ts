import path from "path";
import chalk from "chalk";
import {
  MAX_FILE_BYTES,
  redact,
  runSecrets,
  scanFileCore,
  shouldIgnore,
} from "../core/scanners/secrets.js";
import { runHistory, validateSince } from "../core/scanners/history.js";
import { makeContext, breachedThreshold } from "../core/types.js";
import type { ScanResult } from "../core/types.js";
import { rule } from "../core/rules.js";
import { parseFailOn, resolveFormat, UsageError } from "../cli/exit.js";
import type { CommandOutcome } from "../cli/exit.js";
import { VERSION } from "../cli/version.js";
import { buildJsonReport, renderJson } from "../render/json.js";
import { buildSarifReport, renderSarif } from "../render/sarif.js";
import {
  renderSecretsTerminal,
  renderHistoryTerminal,
  printFailingLine,
  printBaselineNote,
} from "../render/terminal.js";
import {
  runBaselineFlow,
  printBaselineMessages,
  baselineDisplayPath,
} from "./baseline-flow.js";
import {
  aiAvailable,
  analyzeWithAI,
  resolveAiSelection,
  resolveModelFlag,
  PROVIDER_KEY_ENV,
} from "../utils/ai.js";

export { MAX_FILE_BYTES, redact, shouldIgnore };

// Legacy shape kept for the v2.2.2 test suite: {file, line, pattern,
// severity, preview}. The core returns Finding objects; this maps them
// back so existing callers keep working.
export interface LegacySecretFinding {
  file: string;
  line: number;
  pattern: string;
  severity: "HIGH" | "MEDIUM" | "LOW";
  preview: string;
}

export function scanFile(filePath: string): LegacySecretFinding[] {
  const ctx = makeContext(process.cwd());
  return scanFileCore(filePath, ctx).findings.map((f) => ({
    file: path.resolve(ctx.cwd, f.file ?? ""),
    line: f.line ?? 0,
    pattern: rule(f.ruleId).title,
    severity: f.severity,
    preview: f.evidence ?? "",
  }));
}

export async function scanSecrets(options: {
  dir: string;
  json?: boolean;
  format?: string;
  ai?: boolean;
  model?: string | boolean;
  history?: boolean;
  since?: string;
  failOn?: string;
  exitOnFail?: boolean;
  updateBaseline?: boolean;
  baseline?: boolean;
  baselineFile?: string;
  strict?: boolean;
}): Promise<CommandOutcome> {
  const failOn = parseFailOn(options.failOn);
  const format = resolveFormat(options);
  const ctx = makeContext(process.cwd());
  const result = await runSecrets(ctx, { dir: options.dir });

  // --history: also scan git history. A history scan that cannot run
  // (not a git repo) fails the command (exit 3); an invalid --since is
  // a usage error (exit 2).
  let historyResult: ScanResult | undefined;
  if (options.history === true) {
    const sinceError = validateSince(options.since);
    if (sinceError !== null) throw new UsageError(sinceError);
    historyResult = await runHistory(ctx, { since: options.since });
    if (historyResult.skipped !== undefined) {
      if (historyResult.skipped.startsWith("Invalid --since")) {
        throw new UsageError(historyResult.skipped);
      }
      console.error(chalk.red(historyResult.skipped));
      return { breached: false, errored: true };
    }
  }

  const results = historyResult === undefined ? [result] : [result, historyResult];
  const bl = runBaselineFlow(ctx.cwd, results, {
    updateBaseline: options.updateBaseline,
    baseline: options.baseline,
    baselineFile: options.baselineFile,
    strict: options.strict,
  });
  const visible = bl.results[0]!;
  const visibleHistory =
    historyResult === undefined ? undefined : bl.results[1]!;
  const breached = breachedThreshold(bl.results, failOn);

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
        command: "scan:secrets",
        results: bl.results,
        exitCode: breached ? 1 : 0,
        baselineSuppressed: bl.suppressed,
      })
    );
    printBaselineMessages(bl, true);
    return { breached, errored: false };
  }

  let aiSummary: string | undefined;
  let aiSkipped = false;
  let aiSkippedReason: string | undefined;
  if (options.ai && visible.findings.length > 0) {
    // --model with no value opens the picker; a string is a provider:model
    // spec; undefined resolves via env/config/default (see ai.ts).
    const modelSpec = await resolveModelFlag(options.model);
    const sel = resolveAiSelection({ model: modelSpec });
    if (await aiAvailable(sel)) {
      // Previews are already redacted — no raw secrets leave the machine.
      aiSummary = await analyzeWithAI(
        visible.findings
          .map((f) => `${rule(f.ruleId).title} in ${f.file ?? ""}:${f.line ?? ""}`)
          .join("\n"),
        { model: modelSpec }
      );
    } else {
      aiSkipped = true;
      aiSkippedReason =
        sel.provider === "ollama"
          ? "ℹ️  AI insights skipped — Ollama is not running (start it with 'ollama serve')"
          : `ℹ️  AI insights skipped — no API key for ${sel.provider} (set ${PROVIDER_KEY_ENV[sel.provider]} or use --model ollama:<model>)`;
    }
  }

  renderSecretsTerminal(visible, { aiSummary, aiSkipped, aiSkippedReason });
  if (visibleHistory !== undefined) renderHistoryTerminal(visibleHistory);
  printBaselineNote(bl.suppressed, bl.warnings, baselineDisplayPath(bl));
  printBaselineMessages(bl, false);
  if (breached) printFailingLine();
  return { breached, errored: false };
}

// Re-exported for callers that only need the pure gitignore check.
export { envGitignoreStatus } from "../core/scanners/secrets.js";