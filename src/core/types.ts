import { sanitize } from "./sanitize.js";

export type Severity = "HIGH" | "MEDIUM" | "LOW";

export type Scanner =
  | "deps"
  | "secrets"
  | "docker"
  | "ci"
  | "history"
  | "ports"
  | "logs"
  | "supply";

/** Lower number = more severe. */
export const SEVERITY_RANK: Record<Severity, number> = {
  HIGH: 0,
  MEDIUM: 1,
  LOW: 2,
};

/**
 * One finding. Rule IDs are public API: they appear in baselines, SARIF
 * and agent output. Add new ones; never rename or reuse one.
 *
 * `file` is always relative to the scan root, with forward slashes.
 * `evidence` is always masked — never a raw secret.
 */
export interface Finding {
  ruleId: string;
  scanner: Scanner;
  severity: Severity;
  /** One sentence. Never contains a secret. */
  message: string;
  /** Concrete remediation. */
  fix: string;
  file?: string;
  line?: number;
  evidence?: string;
  /** Scanner-specific facts: package, version, fixedIn, commit, … */
  meta?: Record<string, unknown>;
  /** Baseline/SARIF notes, e.g. "expired". Set by the baseline layer. */
  baselineNote?: string;
}

export interface ScanResult {
  scanner: Scanner;
  findings: Finding[];
  /** Reason when the scan could not run at all. */
  skipped?: string;
  durationMs: number;
  /**
   * Informational notes (size skips, scan truncated). Terminal-only:
   * never serialized to JSON/SARIF (schema v1 has no notes field), so a
   * truncated scan is visible in the terminal but JSON consumers see a
   * partial result — see the Phase 4 report note.
   */
  notes?: string[];
  /**
   * Renderer-only data (never serialized to JSON/SARIF and never part of
   * baselines): e.g. the full port list or the dependency tree, which the
   * terminal renderer needs but which are not findings.
   */
  data?: Record<string, unknown>;
}

export interface Limits {
  /** Never read a file larger than this. */
  maxFileBytes: number;
  /** Stop scanning after this many files. */
  maxFiles: number;
  /** Maximum directory depth below the scan root. */
  maxDepth: number;
  /** Abort a single command after this many milliseconds. */
  maxMs: number;
}

export const DEFAULT_LIMITS: Limits = {
  maxFileBytes: 1_048_576, // 1 MB
  maxFiles: 20_000,
  maxDepth: 20,
  maxMs: 120_000, // 120 s
};

export interface ScanContext {
  /** Project root. Never read process.cwd() inside core. */
  cwd: string;
  offline?: boolean;
  limits: Limits;
  /** Test hook: override Date.now(). */
  now?: Date;
}

export function makeContext(cwd: string, overrides?: Partial<ScanContext>): ScanContext {
  return { cwd, limits: DEFAULT_LIMITS, ...overrides };
}

/**
 * The only way to build a Finding. Sanitizes every free-form string
 * (loophole E: control characters / ANSI escapes in paths or snippets
 * must never reach the terminal, a log, or serialized output) and caps
 * lengths, so no scanner can forget it.
 */
export function makeFinding(input: {
  ruleId: string;
  scanner: Scanner;
  severity: Severity;
  message: string;
  fix: string;
  file?: string;
  line?: number;
  evidence?: string;
  meta?: Record<string, unknown>;
}): Finding {
  const finding: Finding = {
    ruleId: input.ruleId,
    scanner: input.scanner,
    severity: input.severity,
    message: sanitize(input.message),
    fix: sanitize(input.fix),
  };
  if (input.file !== undefined) {
    finding.file = sanitize(input.file.replace(/\\/g, "/"));
  }
  if (input.line !== undefined) finding.line = input.line;
  if (input.evidence !== undefined) finding.evidence = sanitize(input.evidence, 120);
  if (input.meta !== undefined) finding.meta = input.meta;
  return finding;
}

/** Count findings per severity across results. */
export function countBySeverity(results: ScanResult[]): {
  high: number;
  medium: number;
  low: number;
} {
  let high = 0;
  let medium = 0;
  let low = 0;
  for (const r of results) {
    for (const f of r.findings) {
      if (f.severity === "HIGH") high++;
      else if (f.severity === "MEDIUM") medium++;
      else low++;
    }
  }
  return { high, medium, low };
}

/** True when any finding in the results is at/above the threshold. */
export function breachedThreshold(
  results: ScanResult[],
  threshold: Severity | null
): boolean {
  if (!threshold) return false;
  return results.some((r) =>
    r.findings.some((f) => SEVERITY_RANK[f.severity] <= SEVERITY_RANK[threshold])
  );
}