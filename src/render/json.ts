import type { Finding, ScanResult, Severity } from "../core/types.js";
import { countBySeverity } from "../core/types.js";

export interface JsonReport {
  schemaVersion: 1;
  tool: "dep-inspector-cli";
  version: string;
  command: string;
  results: JsonScanResult[];
  summary: {
    high: number;
    medium: number;
    low: number;
    baselineSuppressed: number;
  };
  exitCode: number;
}

export interface JsonScanResult {
  scanner: string;
  findings: JsonFinding[];
  skipped?: string;
  durationMs: number;
}

export interface JsonFinding {
  ruleId: string;
  scanner: string;
  severity: Severity;
  message: string;
  fix: string;
  file?: string;
  line?: number;
  evidence?: string;
  meta?: Record<string, unknown>;
  baselineNote?: string;
}

function toJsonFinding(f: Finding): JsonFinding {
  const out: JsonFinding = {
    ruleId: f.ruleId,
    scanner: f.scanner,
    severity: f.severity,
    message: f.message,
    fix: f.fix,
  };
  if (f.file !== undefined) out.file = f.file;
  if (f.line !== undefined) out.line = f.line;
  if (f.evidence !== undefined) out.evidence = f.evidence;
  if (f.meta !== undefined) out.meta = f.meta;
  if (f.baselineNote !== undefined) out.baselineNote = f.baselineNote;
  return out;
}

function toJsonResult(r: ScanResult): JsonScanResult {
  const out: JsonScanResult = {
    scanner: r.scanner,
    findings: r.findings.map(toJsonFinding),
    durationMs: r.durationMs,
  };
  if (r.skipped !== undefined) out.skipped = r.skipped;
  return out;
}

/**
 * JSON schema v1: one object per command. Fields are only ever added
 * within v1 — never renamed or removed. See docs/json-schema-v1.md.
 */
export function buildJsonReport(input: {
  version: string;
  command: string;
  results: ScanResult[];
  baselineSuppressed?: number;
  exitCode: number;
}): JsonReport {
  const counts = countBySeverity(input.results);
  return {
    schemaVersion: 1,
    tool: "dep-inspector-cli",
    version: input.version,
    command: input.command,
    results: input.results.map(toJsonResult),
    summary: {
      high: counts.high,
      medium: counts.medium,
      low: counts.low,
      baselineSuppressed: input.baselineSuppressed ?? 0,
    },
    exitCode: input.exitCode,
  };
}

export function renderJson(report: JsonReport): void {
  console.log(JSON.stringify(report, null, 2));
}
