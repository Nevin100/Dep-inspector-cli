import chalk from "chalk";
import { runSupply } from "../core/scanners/supply.js";
import { makeContext, breachedThreshold } from "../core/types.js";
import { parseFailOn, resolveFormat } from "../cli/exit.js";
import type { CommandOutcome } from "../cli/exit.js";
import { VERSION } from "../cli/version.js";
import { buildJsonReport, renderJson } from "../render/json.js";
import { buildSarifReport, renderSarif } from "../render/sarif.js";
import {
  renderSupplyTerminal,
  printFailingLine,
  printBaselineNote,
} from "../render/terminal.js";
import {
  runBaselineFlow,
  printBaselineMessages,
  baselineDisplayPath,
} from "./baseline-flow.js";

// dep-inspector scan:supply — install-hook audit (v2.4.0). Same shape as
// the other finding commands: baseline flags, --fail-on, --format.

export async function scanSupply(options: {
  json?: boolean;
  format?: string;
  failOn?: string;
  updateBaseline?: boolean;
  baseline?: boolean;
  baselineFile?: string;
  strict?: boolean;
}): Promise<CommandOutcome> {
  const failOn = parseFailOn(options.failOn);
  const format = resolveFormat(options);
  const ctx = makeContext(process.cwd());
  const result = await runSupply(ctx);
  if (result.skipped !== undefined) {
    console.error(chalk.red(result.skipped));
    return { breached: false, errored: true };
  }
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
        command: "scan:supply",
        results: bl.results,
        exitCode: breached ? 1 : 0,
        baselineSuppressed: bl.suppressed,
      })
    );
    printBaselineMessages(bl, true);
    return { breached, errored: false };
  }

  renderSupplyTerminal(visible);
  printBaselineNote(bl.suppressed, bl.warnings, baselineDisplayPath(bl));
  printBaselineMessages(bl, false);
  if (breached) printFailingLine();
  return { breached, errored: false };
}
