import { runLogs } from "../core/scanners/logs.js";
import { makeContext } from "../core/types.js";
import { resolveFormat } from "../cli/exit.js";
import type { CommandOutcome } from "../cli/exit.js";
import { VERSION } from "../cli/version.js";
import { buildJsonReport, renderJson } from "../render/json.js";
import { buildSarifReport, renderSarif } from "../render/sarif.js";
import { renderLogsTerminal } from "../render/terminal.js";

export async function scanLogs(options: { json?: boolean; format?: string }): Promise<CommandOutcome> {
  const format = resolveFormat(options);
  const ctx = makeContext(process.cwd());
  const result = await runLogs(ctx);

  if (format === "sarif") {
    renderSarif(buildSarifReport({ version: VERSION, results: [result] }));
    return { breached: false, errored: false };
  }

  if (format === "json") {
    renderJson(
      buildJsonReport({
        version: VERSION,
        command: "scan:logs",
        results: [result],
        exitCode: 0,
      })
    );
    return { breached: false, errored: false };
  }

  renderLogsTerminal(result);
  return { breached: false, errored: false };
}