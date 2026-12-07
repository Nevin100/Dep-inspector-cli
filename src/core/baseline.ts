import { createHash } from "crypto";
import fs from "fs";
import path from "path";
import type { Finding, Scanner, Severity } from "./types.js";

/**
 * Baseline mode (Phase 3).
 *
 * A baseline is a file of findings the team has reviewed and accepted for
 * now. Matching findings are suppressed from output (terminal and JSON)
 * until their reviewBy date passes, when they are reported again with the
 * note "baseline expired".
 *
 * Fingerprint: sha256(scanner + ruleId + relativePosixPath + discriminator),
 * joined with NUL separators. The discriminator is name@installedVersion
 * for deps, the occurrence index of that rule in that file for secrets,
 * the commit hash for history, the script name for supply, empty for
 * docker/ci. Secret CONTENT is never part of a fingerprint and
 * never stored in the file — only ruleId, severity, file, line and dates.
 *
 * HIGH secrets are NEVER baselined: --update-baseline refuses them, and a
 * hand-edited entry for one has no effect (the check uses the live
 * finding, not the stored entry, so tampering with the stored severity
 * cannot bless a HIGH secret).
 */

export const BASELINE_FILENAME = ".dep-inspector-baseline.json";
export const BASELINE_VERSION = 1;

/** Expiry by severity (days from blessedAt). */
export const EXPIRY_DAYS: Record<Severity, number> = {
  HIGH: 30,
  MEDIUM: 90,
  LOW: 180,
};

/** Warn when a baseline entry expires within this many days. */
export const EXPIRY_WARN_DAYS = 14;

export interface BaselineEntry {
  scanner: Scanner;
  ruleId: string;
  severity: Severity;
  file?: string;
  line?: number;
  /** ISO date (YYYY-MM-DD) the entry was blessed. */
  blessedAt: string;
  /** ISO date (YYYY-MM-DD) the entry must be reviewed by. */
  reviewBy: string;
}

export interface BaselineFile {
  version: 1;
  entries: Record<string, BaselineEntry>; // key = fingerprint (hex)
}

/** A HIGH secret finding — can never be baselined, by any path. */
export function isHighSecret(f: Finding): boolean {
  // A HIGH secret in git history is still a HIGH secret: deleting the
  // line from the current tree does not un-leak it.
  return (f.scanner === "secrets" || f.scanner === "history") && f.severity === "HIGH";
}

export function toISODate(d: Date): string {
  return d.toISOString().slice(0, 10);
}

function addDays(d: Date, days: number): Date {
  return new Date(d.getTime() + days * 86_400_000);
}

export function discriminatorFor(f: Finding, occurrenceIndex: number): string {
  if (f.scanner === "deps") {
    const meta = (f.meta ?? {}) as Record<string, unknown>;
    const name = typeof meta["package"] === "string" ? meta["package"] : "";
    const version = typeof meta["version"] === "string" ? meta["version"] : "";
    return `${name}@${version}`;
  }
  if (f.scanner === "secrets") return String(occurrenceIndex);
  if (f.scanner === "history") {
    // Same secret in two commits is two leaks: the commit hash is the
    // discriminator, so each commit's finding is baselined separately.
    const meta = (f.meta ?? {}) as Record<string, unknown>;
    return typeof meta["commit"] === "string" ? meta["commit"] : "";
  }
  if (f.scanner === "supply") {
    // One package.json can carry several install scripts; the script name
    // (or package, for the root project) disambiguates them.
    const meta = (f.meta ?? {}) as Record<string, unknown>;
    const script = typeof meta["script"] === "string" ? meta["script"] : "";
    const pkg = typeof meta["package"] === "string" ? meta["package"] : "";
    return script !== "" ? script : pkg;
  }
  return ""; // docker, ci
}

export function fingerprintFor(f: Finding, occurrenceIndex = 0): string {
  const h = createHash("sha256");
  h.update(
    [f.scanner, f.ruleId, f.file ?? "", discriminatorFor(f, occurrenceIndex)].join("\0")
  );
  return h.digest("hex");
}

/**
 * Fingerprints for a finding list. Secrets occurrence indices are computed
 * from (file, line)-sorted findings of the same rule in the same file, so
 * they are stable across runs on unchanged code. Do not sort the findings
 * themselves — walk order is load-bearing for terminal snapshots.
 */
export function computeFingerprints(findings: Finding[]): Map<Finding, string> {
  const out = new Map<Finding, string>();
  const groups = new Map<string, Finding[]>();
  for (const f of findings) {
    if (f.scanner !== "secrets") continue;
    const key = `${f.ruleId}\0${f.file ?? ""}`;
    const g = groups.get(key) ?? [];
    g.push(f);
    groups.set(key, g);
  }
  const indexOf = new Map<Finding, number>();
  for (const g of groups.values()) {
    [...g]
      .sort((a, b) => (a.line ?? 0) - (b.line ?? 0))
      .forEach((f, i) => indexOf.set(f, i));
  }
  for (const f of findings) {
    out.set(f, fingerprintFor(f, indexOf.get(f) ?? 0));
  }
  return out;
}

/** Validate one stored entry (loophole G: the baseline file is user-editable). */
export function isValidEntry(key: string, e: unknown): e is BaselineEntry {
  if (typeof e !== "object" || e === null) return false;
  const r = e as Record<string, unknown>;
  if (!/^[0-9a-f]{64}$/.test(key)) return false;
  if (typeof r["scanner"] !== "string" || r["scanner"] === "") return false;
  if (typeof r["ruleId"] !== "string" || r["ruleId"] === "") return false;
  if (r["severity"] !== "HIGH" && r["severity"] !== "MEDIUM" && r["severity"] !== "LOW") {
    return false;
  }
  if (typeof r["blessedAt"] !== "string" || Number.isNaN(Date.parse(r["blessedAt"]))) {
    return false;
  }
  if (typeof r["reviewBy"] !== "string" || Number.isNaN(Date.parse(r["reviewBy"]))) {
    return false;
  }
  if (r["file"] !== undefined && typeof r["file"] !== "string") return false;
  if (r["line"] !== undefined && typeof r["line"] !== "number") return false;
  return true;
}

export interface BaselineLoad {
  baseline: BaselineFile | null;
  /** Human-readable warning when the file exists but could not be used. */
  warning?: string;
}

/** Parse baseline file text. Never throws. */
export function parseBaseline(text: string): BaselineLoad {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { baseline: null, warning: "Baseline file is not valid JSON — ignoring it" };
  }
  if (typeof parsed !== "object" || parsed === null) {
    return { baseline: null, warning: "Baseline file is not an object — ignoring it" };
  }
  const r = parsed as Record<string, unknown>;
  if (r["version"] !== 1) {
    return {
      baseline: null,
      warning: "Baseline file version is not 1 — ignoring it",
    };
  }
  if (typeof r["entries"] !== "object" || r["entries"] === null) {
    return { baseline: null, warning: "Baseline file has no entries object — ignoring it" };
  }
  const entries: Record<string, BaselineEntry> = {};
  let dropped = 0;
  for (const [key, entry] of Object.entries(r["entries"] as Record<string, unknown>)) {
    if (isValidEntry(key, entry)) {
      entries[key] = entry;
    } else {
      dropped++;
    }
  }
  const load: BaselineLoad = { baseline: { version: 1, entries } };
  if (dropped > 0) {
    load.warning = `Baseline file: dropped ${dropped} malformed entr${dropped === 1 ? "y" : "ies"}`;
  }
  return load;
}

/** Load a baseline file. Returns null (no warning) when it does not exist. */
export function loadBaseline(filePath: string): BaselineLoad {
  let text: string;
  try {
    text = fs.readFileSync(filePath, "utf-8");
  } catch {
    return { baseline: null };
  }
  const load = parseBaseline(text);
  if (load.warning !== undefined) {
    load.warning = `Baseline file ${filePath}: ${load.warning}`;
  }
  return load;
}

/** Serialize with keys sorted, 2-space indent (stable, diff-friendly). */
export function serializeBaseline(baseline: BaselineFile): string {
  const entries: Record<string, BaselineEntry> = {};
  for (const key of Object.keys(baseline.entries).sort()) {
    entries[key] = baseline.entries[key]!;
  }
  return JSON.stringify({ version: 1, entries }, null, 2) + "\n";
}

/** Atomic write (temp file in the same directory, then rename). */
export function saveBaseline(filePath: string, baseline: BaselineFile): void {
  const tmp = `${filePath}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, serializeBaseline(baseline), "utf-8");
  fs.renameSync(tmp, filePath);
}

export interface BaselineApplication {
  /** Findings to report (suppressed ones removed). */
  visible: Finding[];
  suppressed: number;
  /** Expiry warnings for entries expiring within 14 days. */
  warnings: string[];
}

/**
 * Apply a baseline to a finding list. Expired entries re-report the
 * finding with baselineNote "baseline expired". HIGH secrets are never
 * suppressed, even if an entry exists for them.
 */
export function applyBaseline(
  findings: Finding[],
  baseline: BaselineFile | null,
  opts?: { strict?: boolean | undefined; now?: Date | undefined }
): BaselineApplication {
  const now = opts?.now ?? new Date();
  if (opts?.strict === true || baseline === null) {
    return { visible: findings, suppressed: 0, warnings: [] };
  }
  const fps = computeFingerprints(findings);
  const visible: Finding[] = [];
  const warnings: string[] = [];
  let suppressed = 0;
  for (const f of findings) {
    if (isHighSecret(f)) {
      visible.push(f);
      continue;
    }
    const entry = baseline.entries[fps.get(f) ?? ""];
    if (entry === undefined) {
      visible.push(f);
      continue;
    }
    const reviewBy = new Date(entry.reviewBy);
    if (now.getTime() > reviewBy.getTime()) {
      visible.push({ ...f, baselineNote: "baseline expired" });
      continue;
    }
    const daysLeft = Math.ceil((reviewBy.getTime() - now.getTime()) / 86_400_000);
    if (daysLeft <= EXPIRY_WARN_DAYS) {
      warnings.push(
        `Baseline entry for ${f.ruleId} in ${f.file ?? "(no file)"} expires in ${daysLeft} day${daysLeft === 1 ? "" : "s"} (review by ${entry.reviewBy})`
      );
    }
    suppressed++;
  }
  return { visible, suppressed, warnings };
}

export interface BaselineUpdate {
  baseline: BaselineFile;
  /** HIGH secret findings refused (never baselined). */
  refusedHighSecrets: number;
}

/**
 * Merge current findings into an existing baseline: entries still present
 * keep their blessedAt/reviewBy, missing entries are removed, new entries
 * get fresh dates. HIGH secrets are refused and counted, never written.
 */
export function updateBaseline(
  findings: Finding[],
  existing: BaselineFile | null,
  opts?: { now?: Date | undefined }
): BaselineUpdate {
  const now = opts?.now ?? new Date();
  const fps = computeFingerprints(findings);
  const entries: Record<string, BaselineEntry> = {};
  let refused = 0;
  for (const f of findings) {
    if (isHighSecret(f)) {
      refused++;
      continue;
    }
    const fp = fps.get(f) ?? "";
    const old = existing?.entries[fp];
    if (old !== undefined && isValidEntry(fp, old)) {
      entries[fp] = old;
    } else {
      entries[fp] = {
        scanner: f.scanner,
        ruleId: f.ruleId,
        severity: f.severity,
        ...(f.file !== undefined ? { file: f.file } : {}),
        ...(f.line !== undefined ? { line: f.line } : {}),
        blessedAt: toISODate(now),
        reviewBy: toISODate(addDays(now, EXPIRY_DAYS[f.severity])),
      };
    }
  }
  return { baseline: { version: 1, entries }, refusedHighSecrets: refused };
}

/** Default baseline path for a project root. Always inside the root. */
export function defaultBaselinePath(cwd: string): string {
  return path.join(cwd, BASELINE_FILENAME);
}

/**
 * Resolve the baseline path. The default always resolves inside the
 * project root; an explicit --baseline-file may point anywhere (the user
 * chose it). Throws UsageError when a non-explicit path escapes the root.
 */
export function resolveBaselinePath(
  cwd: string,
  opts: { baselineFile?: string | undefined }
): string {
  if (opts.baselineFile !== undefined) {
    return path.resolve(cwd, opts.baselineFile);
  }
  const p = defaultBaselinePath(cwd);
  const rel = path.relative(cwd, p);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Baseline path ${p} escapes the project root ${cwd}`);
  }
  return p;
}