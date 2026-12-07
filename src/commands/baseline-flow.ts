import chalk from "chalk";
import {
  applyBaseline,
  loadBaseline,
  resolveBaselinePath,
  saveBaseline,
  updateBaseline,
  BASELINE_FILENAME,
} from "../core/baseline.js";
import type { ScanResult } from "../core/types.js";
import { UsageError } from "../cli/exit.js";

/**
 * Shared baseline wiring for analyze, scan:secrets, scan:docker, scan:ci
 * and scan:all. scan:ports / scan:logs never take baseline flags.
 *
 * Flags:
 *   --update-baseline   bless current findings (merge), then enforce
 *   --baseline          enforce the default baseline file
 *   --baseline-file <p> enforce/update that file instead (may be outside
 *                       the project root; the default never escapes it)
 *   --strict            show everything — ignore the baseline entirely
 *
 * The baseline is applied BEFORE the --fail-on check: suppressed findings
 * do not fail the build. Only scanners deps/secrets/docker/ci/supply/
 * history are baselinable; ports/logs findings pass through untouched.
 */

export interface BaselineFlags {
  updateBaseline?: boolean | undefined;
  baseline?: boolean | undefined;
  baselineFile?: string | undefined;
  strict?: boolean | undefined;
}

export interface BaselineOutcome {
  /** Results with findings replaced by the visible (unsuppressed) ones. */
  results: ScanResult[];
  suppressed: number;
  warnings: string[];
  /** Lines the adapter prints after rendering (update / refusal notes). */
  messages: string[];
  /** Path of the baseline file used, for the suppressed line. */
  baselinePath?: string;
  /** Short display form of the baseline path (filename or user-given path). */
  displayPath?: string;
}

/** Print baseline messages: stderr in --json mode (stdout stays pure JSON),
 * stdout in terminal mode. */
export function printBaselineMessages(outcome: BaselineOutcome, json: boolean): void {
  for (const m of outcome.messages) {
    if (json) console.error(m);
    else console.log(m);
  }
}

/** Display path for the suppressed line (default file name when unset). */
export function baselineDisplayPath(outcome: BaselineOutcome): string {
  return outcome.displayPath ?? BASELINE_FILENAME;
}

const BASELINABLE = new Set(["deps", "secrets", "docker", "ci", "supply", "history"]);

export function runBaselineFlow(
  cwd: string,
  results: ScanResult[],
  flags: BaselineFlags,
  opts?: { now?: Date; json?: boolean }
): BaselineOutcome {
  const noBaseline: BaselineOutcome = {
    results,
    suppressed: 0,
    warnings: [],
    messages: [],
  };
  const enforce = flags.updateBaseline === true || flags.baseline === true || flags.baselineFile !== undefined;
  if (!enforce) return noBaseline;

  const baselinePath = resolveBaselinePath(cwd, { baselineFile: flags.baselineFile });
  const displayPath =
    flags.baselineFile !== undefined
      ? flags.baselineFile
      : BASELINE_FILENAME;

  if (flags.updateBaseline === true) {
    const existing = loadBaseline(baselinePath).baseline;
    const applicable = results.flatMap((r) =>
      BASELINABLE.has(r.scanner) ? r.findings : []
    );
    const updated = updateBaseline(applicable, existing, { now: opts?.now });
    saveBaseline(baselinePath, updated.baseline);
    const messages = [
      `✅ Baseline updated: ${Object.keys(updated.baseline.entries).length} entr${Object.keys(updated.baseline.entries).length === 1 ? "y" : "ies"} → ${displayPath}`,
    ];
    if (updated.refusedHighSecrets > 0) {
      messages.push(
        `⚠️  ${updated.refusedHighSecrets} HIGH secret finding${updated.refusedHighSecrets === 1 ? "" : "s"} will NOT be baselined — fix ${updated.refusedHighSecrets === 1 ? "it" : "them"} instead.`
      );
    }
    // Enforce the baseline just written (unless --strict shows everything).
    if (flags.strict === true) {
      return { results, suppressed: 0, warnings: [], messages, baselinePath, displayPath };
    }
    const applied = applyBaseline(applicable, updated.baseline, { now: opts?.now });
    return finish(results, applied, messages, baselinePath, displayPath);
  }

  if (flags.strict === true) return noBaseline;

  const load = loadBaseline(baselinePath);
  if (load.baseline === null && load.warning === undefined) {
    throw new UsageError(
      `Baseline file not found: ${displayPath} — run with --update-baseline to create it`
    );
  }
  const messages = load.warning !== undefined ? [chalk.yellow(`⚠️  ${load.warning}`)] : [];
  const applicable = results.flatMap((r) =>
    BASELINABLE.has(r.scanner) ? r.findings : []
  );
  const applied = applyBaseline(applicable, load.baseline, { now: opts?.now });
  return finish(results, applied, messages, baselinePath, displayPath);
}

function finish(
  results: ScanResult[],
  applied: { visible: import("../core/types.js").Finding[]; suppressed: number; warnings: string[] },
  messages: string[],
  baselinePath: string,
  displayPath: string
): BaselineOutcome {
  // Replace findings only on baselinable scanners; ports/logs untouched.
  // applyBaseline preserves input order, so visible findings map back
  // 1:1 onto the applicable findings in order.
  const visibleQueue = [...applied.visible];
  const next: ScanResult[] = results.map((r) => {
    if (!BASELINABLE.has(r.scanner)) return r;
    const count = r.findings.length;
    const visible = visibleQueue.splice(0, count);
    return { ...r, findings: visible };
  });
  return {
    results: next,
    suppressed: applied.suppressed,
    warnings: applied.warnings,
    messages,
    baselinePath,
    displayPath,
  };
}