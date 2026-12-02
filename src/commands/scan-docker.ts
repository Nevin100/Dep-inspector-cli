import fs from "fs";
import { analyzeDockerfile as analyzeDockerfileCore, runDocker } from "../core/scanners/docker.js";
import { makeContext, breachedThreshold } from "../core/types.js";
import { parseFailOn, resolveFormat } from "../cli/exit.js";
import type { CommandOutcome } from "../cli/exit.js";
import { VERSION } from "../cli/version.js";
import { buildJsonReport, renderJson } from "../render/json.js";
import { buildSarifReport, renderSarif } from "../render/sarif.js";
import {
  renderDockerTerminal,
  printFailingLine,
  printBaselineNote,
} from "../render/terminal.js";
import {
  runBaselineFlow,
  printBaselineMessages,
  baselineDisplayPath,
} from "./baseline-flow.js";

// The core analyzer takes the .dockerignore presence explicitly; this
// wrapper keeps the old one-argument call shape (check against the cwd,
// as v2.2.2 did).
export function analyzeDockerfile(content: string) {
  return analyzeDockerfileCore(content, {
    dockerignoreExists: fs.existsSync(".dockerignore"),
  });
}

export async function scanDocker(options: {
  file: string;
  json?: boolean;
  format?: string;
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
  const result = await runDocker(ctx, { file: options.file });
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
        command: "scan:docker",
        results: bl.results,
        exitCode: breached ? 1 : 0,
        baselineSuppressed: bl.suppressed,
      })
    );
    printBaselineMessages(bl, true);
    return { breached, errored: false };
  }

  renderDockerTerminal(visible);
  printBaselineNote(bl.suppressed, bl.warnings, baselineDisplayPath(bl));
  printBaselineMessages(bl, false);
  if (breached) printFailingLine();
  return { breached, errored: false };
}