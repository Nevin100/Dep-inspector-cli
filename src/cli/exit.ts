import type { Severity } from "../core/types.js";

/**
 * Exit-code handling. This file (under src/cli/) is the ONLY place in the
 * codebase that calls process.exit. Core scanners return results; command
 * adapters return an outcome; the CLI layer turns the outcome into a
 * process exit code.
 *
 *   0 — clean (or only below-threshold findings)
 *   1 — findings at/above --fail-on threshold
 *   2 — invalid usage (bad --fail-on level, bad flag value)
 *   3 — the scan itself could not run (e.g. npm ls / npm audit failed)
 */

export class UsageError extends Error {}

const ORDER: Record<Severity, number> = { HIGH: 0, MEDIUM: 1, LOW: 2 };

export function parseFailOn(level?: string): Severity | null {
  if (!level) return null;
  const up = level.toUpperCase() as Severity;
  if (up === "HIGH" || up === "MEDIUM" || up === "LOW") return up;
  throw new UsageError(`Invalid --fail-on level "${level}" (use high|medium|low)`);
}

export function breachedThreshold(severities: string[], threshold: Severity | null): boolean {
  if (!threshold) return false;
  return severities.some((s) => ORDER[s as Severity] <= ORDER[threshold]);
}

export type OutputFormat = "terminal" | "json" | "sarif";

/**
 * Effective output format: --format wins when given; --json is shorthand
 * for --format json; otherwise terminal. Exits 2 on an invalid value.
 */
export function resolveFormat(options: {
  json?: boolean | undefined;
  format?: string | undefined;
}): OutputFormat {
  if (options.format !== undefined) {
    if (
      options.format === "json" ||
      options.format === "terminal" ||
      options.format === "sarif"
    ) {
      return options.format;
    }
    throw new UsageError(
      `Invalid --format "${options.format}" (use json|terminal|sarif)`
    );
  }
  return options.json === true ? "json" : "terminal";
}

/** Outcome of one command adapter. */
export interface CommandOutcome {
  /** Findings at/above --fail-on threshold were found. */
  breached: boolean;
  /** The scan itself could not run (exit 3). */
  errored: boolean;
}

export function exitCodeFor(outcome: CommandOutcome): number {
  if (outcome.errored) return 3;
  if (outcome.breached) return 1;
  return 0;
}
