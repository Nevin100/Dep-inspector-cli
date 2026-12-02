import path from "path";
import {
  MAX_FILE_BYTES,
  redact,
  runSecrets,
  scanFileCore,
  shouldIgnore,
} from "../core/scanners/secrets.js";
import { makeContext, breachedThreshold } from "../core/types.js";
import { rule } from "../core/rules.js";
import { parseFailOn, resolveFormat } from "../cli/exit.js";
import type { CommandOutcome } from "../cli/exit.js";
import { VERSION } from "../cli/version.js";
import { buildJsonReport, renderJson } from "../render/json.js";
import { buildSarifReport, renderSarif } from "../render/sarif.js";
import {
  renderSecretsTerminal,
  printFailingLine,
  printBaselineNote,
} from "../render/terminal.js";
import {
  runBaselineFlow,
  printBaselineMessages,
  baselineDisplayPath,
} from "./baseline-flow.js";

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
  const bl = runBaselineFlow(ctx.cwd, [result], {
    updateBaseline: options.updateBaseline,
    baseline: options.baseline,
    baselineFile: options.baselineFile,
    strict: options.strict,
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
  if (options.ai && visible.findings.length > 0) {
    const key = process.env["GROQ_API_KEY"];
    if (!key) {
      aiSkipped = true;
    } else {
      const { analyzeWithAI } = await import("../utils/ai.js");
      // Previews are already redacted — no raw secrets leave the machine.
      aiSummary = await analyzeWithAI(
        visible.findings
          .map((f) => `${rule(f.ruleId).title} in ${f.file ?? ""}:${f.line ?? ""}`)
          .join("\n")
      );
    }
  }

  renderSecretsTerminal(visible, { aiSummary, aiSkipped });
  printBaselineNote(bl.suppressed, bl.warnings, baselineDisplayPath(bl));
  printBaselineMessages(bl, false);
  if (breached) printFailingLine();
  return { breached, errored: false };
}

// Re-exported for callers that only need the pure gitignore check.
export { envGitignoreStatus } from "../core/scanners/secrets.js";