import ora from "ora";
import { runDeps } from "../core/scanners/deps.js";
import { runSecrets } from "../core/scanners/secrets.js";
import { runDocker } from "../core/scanners/docker.js";
import { runCI } from "../core/scanners/ci.js";
import { runPorts } from "../core/scanners/ports.js";
import { runLogs } from "../core/scanners/logs.js";
import { makeContext, breachedThreshold } from "../core/types.js";
import { rule } from "../core/rules.js";
import { parseFailOn, resolveFormat } from "../cli/exit.js";
import type { CommandOutcome } from "../cli/exit.js";
import { VERSION } from "../cli/version.js";
import { buildJsonReport, renderJson } from "../render/json.js";
import { buildSarifReport, renderSarif } from "../render/sarif.js";
import {
  printScanAllBanner,
  renderScanAllSections,
  printScanAllComplete,
  printFailingLine,
  printBaselineNote,
} from "../render/terminal.js";
import {
  runBaselineFlow,
  printBaselineMessages,
  baselineDisplayPath,
} from "./baseline-flow.js";

// D2/D4: the old scan:all accepted --fail-on and silently dropped it, and
// printed one JSON document per scanner plus a banner in --json mode.
// Now every scanner runs through the shared core, the results are rendered
// exactly once (one JSON object), and the process exits exactly once at
// the end, from the CLI layer.
export async function scanAll(options: {
  ai?: boolean;
  model?: string | boolean;
  json?: boolean;
  format?: string;
  failOn?: string;
  updateBaseline?: boolean;
  baseline?: boolean;
  baselineFile?: string;
  strict?: boolean;
}): Promise<CommandOutcome> {
  // Exits 2 on an invalid level, before any scanning starts.
  const failOn = parseFailOn(options.failOn);
  const format = resolveFormat(options);
  const ctx = makeContext(process.cwd());

  if (format === "terminal") printScanAllBanner();

  const spinner = ora("🔍 Analyzing dependencies...").start();
  const deps = await runDeps(ctx);
  spinner.stop();

  const secrets = await runSecrets(ctx, { dir: "." });
  const docker = await runDocker(ctx, { file: "Dockerfile" });
  const ci = await runCI(ctx, { dir: ".github/workflows" });
  const ports = await runPorts(ctx);
  const logs = await runLogs(ctx);

  const results = [deps, secrets, docker, ci, ports, logs];
  const bl = runBaselineFlow(ctx.cwd, results, {
    updateBaseline: options.updateBaseline,
    baseline: options.baseline,
    baselineFile: options.baselineFile,
    strict: options.strict,
  });
  const visibleResults = bl.results;
  const visibleSecrets = visibleResults.find((r) => r.scanner === "secrets") ?? secrets;
  const breached = breachedThreshold(visibleResults, failOn);
  // A failed dependency scan means the scan itself could not run (exit 3).
  // A missing Dockerfile / workflows dir is a normal skip, not an error.
  const errored = deps.skipped !== undefined;

  if (format === "sarif") {
    renderSarif(
      buildSarifReport({
        version: VERSION,
        results: visibleResults,
        baselineSuppressed: bl.suppressed,
      })
    );
    printBaselineMessages(bl, true);
    return { breached, errored };
  }

  if (format === "json") {
    renderJson(
      buildJsonReport({
        version: VERSION,
        command: "scan:all",
        results: visibleResults,
        exitCode: errored ? 3 : breached ? 1 : 0,
        baselineSuppressed: bl.suppressed,
      })
    );
    printBaselineMessages(bl, true);
    return { breached, errored };
  }

  let aiSummary: string | undefined;
  let aiSkipped = false;
  let aiSkippedReason: string | undefined;
  if (options.ai && visibleSecrets.findings.length > 0) {
    const { aiAvailable, analyzeWithAI, resolveAiSelection, resolveModelFlag, PROVIDER_KEY_ENV } =
      await import("../utils/ai.js");
    // --model with no value opens the picker; a string is a provider:model
    // spec; undefined resolves via env/config/default (see ai.ts).
    const modelSpec = await resolveModelFlag(options.model);
    const sel = resolveAiSelection({ model: modelSpec });
    if (await aiAvailable(sel)) {
      aiSummary = await analyzeWithAI(
        visibleSecrets.findings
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

  await renderScanAllSections(visibleResults, { depth: 2, aiSummary, aiSkipped, aiSkippedReason });
  printScanAllComplete();
  printBaselineNote(bl.suppressed, bl.warnings, baselineDisplayPath(bl));
  printBaselineMessages(bl, false);
  if (breached) printFailingLine();
  return { breached, errored };
}