import fs from "fs";
import path from "path";
import { spawnSync } from "child_process";
import type { Finding, ScanContext, ScanResult } from "../types.js";
import { makeFinding, DEFAULT_LIMITS } from "../types.js";
import { rule } from "../rules.js";

// Secret patterns — no AI needed. Titles and fixes come from the rule
// registry; the regex is the only scanner-local part.
// Exported for the history scanner (scan:secrets --history), which runs
// these exact patterns over git diff lines.
export const SECRET_PATTERNS: { ruleId: string; pattern: RegExp }[] = [
  { ruleId: "aws-access-key", pattern: /AKIA[0-9A-Z]{16}/ },
  { ruleId: "aws-secret-key", pattern: /aws_secret_access_key\s*=\s*[^\s]{20,}/i },
  { ruleId: "private-key-block", pattern: /-----BEGIN (RSA |EC )?PRIVATE KEY-----/ },
  { ruleId: "groq-api-key", pattern: /gsk_[a-zA-Z0-9]{40,}/ },
  { ruleId: "openai-api-key", pattern: /sk-[a-zA-Z0-9]{32,}/ },
  { ruleId: "github-token", pattern: /ghp_[a-zA-Z0-9]{36}/ },
  { ruleId: "jwt-secret-hardcoded", pattern: /jwt[_-]?secret\s*[:=]\s*['"][^'"]{8,}/i },
  { ruleId: "database-url-mongodb", pattern: /mongodb(\+srv)?:\/\/[^:]+:[^@]+@/i },
  { ruleId: "database-url-postgres", pattern: /postgres(ql)?:\/\/[^:]+:[^@]+@/i },
  { ruleId: "stripe-secret-key", pattern: /sk_live_[a-zA-Z0-9]{24,}/ },
  { ruleId: "razorpay-secret", pattern: /rzp_live_[a-zA-Z0-9]{14,}/ },
  { ruleId: "generic-password", pattern: /password\s*[:=]\s*['"][^'"]{6,}/i },
  { ruleId: "generic-secret", pattern: /secret\s*[:=]\s*['"][^'"]{6,}/i },
];

export interface SecretMatch {
  ruleId: string;
  pattern: RegExp;
}

/**
 * First matching pattern for one line, or null. The history scanner uses
 * this on added diff lines so both scanners share exactly one pattern set.
 * Callers must truncate the line to MAX_LINE_CHARS first (loophole B).
 */
export function matchSecretInLine(line: string): SecretMatch | null {
  for (const { ruleId, pattern } of SECRET_PATTERNS) {
    if (pattern.test(line)) return { ruleId, pattern };
  }
  return null;
}

const IGNORE_DIRS = ["node_modules", ".git", "dist", ".next", "build", "coverage"];
const SCAN_EXTENSIONS = [".ts", ".js", ".tsx", ".jsx", ".env", ".json", ".yaml", ".yml", ".sh"];
// Never read a file larger than this into memory.
export const MAX_FILE_BYTES = 1_048_576; // 1 MB
// Loophole B (ReDoS): never run a regex against a longer line than this.
// A secret past the cut is missed by design — the guard is the point.
export const MAX_LINE_CHARS = 2000;

export function shouldIgnore(filePath: string): boolean {
  return filePath.split(path.sep).some((seg) => IGNORE_DIRS.includes(seg));
}

function isEnvFile(filePath: string): boolean {
  const base = path.basename(filePath);
  return base === ".env" || base.startsWith(".env.");
}

// Is this file actually tracked by git? (spawnSync, argument array —
// no shell, no injection.)
function isTrackedByGit(filePath: string, cwd: string): boolean {
  const r = spawnSync("git", ["ls-files", "--error-unmatch", filePath], {
    cwd,
    stdio: "pipe",
    timeout: 5000,
  });
  return r.status === 0;
}

// Never print a full secret to the terminal / CI logs.
// Masks the MATCHED span (not the first 8 chars of the line — a line
// starting with the key used to leak 8 characters of it). At most the
// first 4 characters of the matched value are shown; they are always the
// key/prefix (AKIA, gsk_, ghp_, sk_live_, …), never secret material.
export function redact(line: string, pattern: RegExp): string {
  const m = pattern.exec(line);
  if (!m || m[0].length === 0) return "[redacted]";
  const masked = m[0].slice(0, 4) + "…[redacted]";
  return line.replace(m[0], masked).slice(0, 80);
}

export type GitignoreStatus = "missing" | "not-ignored" | "ok";

// Pure status check; the CLI layer decides how to print it. This is
// deliberately NOT a finding (v2.2.2 behavior kept): it is a property of
// the project setup, not of a file:line.
export function envGitignoreStatus(targetDir: string): GitignoreStatus {
  const giPath = path.join(targetDir, ".gitignore");
  if (!fs.existsSync(giPath)) return "missing";
  const lines = fs.readFileSync(giPath, "utf-8").split("\n").map((l) => l.trim());
  const ignored = lines.some((l) => l === ".env" || l === ".env*");
  return ignored ? "ok" : "not-ignored";
}

function toPosixRel(cwd: string, absPath: string): string {
  return path.relative(cwd, absPath).split(path.sep).join("/");
}

export interface ScanFileOutcome {
  findings: Finding[];
  /** True when the file was skipped for exceeding the 1 MB cap. */
  skippedOversize: boolean;
}

export function scanFileCore(filePath: string, ctx: ScanContext): ScanFileOutcome {
  const findings: Finding[] = [];
  const ext = path.extname(filePath);
  if (!SCAN_EXTENSIONS.includes(ext) && !isEnvFile(filePath)) {
    return { findings, skippedOversize: false };
  }
  if (shouldIgnore(filePath)) return { findings, skippedOversize: false };

  const rel = toPosixRel(ctx.cwd, filePath);

  // .env committed to git = HIGH, regardless of content
  if (isEnvFile(filePath) && isTrackedByGit(filePath, ctx.cwd)) {
    const def = rule("env-committed-to-git");
    findings.push(
      makeFinding({
        ruleId: "env-committed-to-git",
        scanner: "secrets",
        severity: def.severity,
        message: def.title,
        fix: def.fix,
        file: rel,
        line: 0,
        evidence: path.basename(filePath),
      })
    );
  }

  // Size cap + binary skip — never read a huge or binary file fully.
  let stat: fs.Stats;
  try {
    stat = fs.statSync(filePath);
  } catch {
    return { findings, skippedOversize: false };
  }
  if (stat.size > MAX_FILE_BYTES) return { findings, skippedOversize: true };

  let content: string;
  try {
    content = fs.readFileSync(filePath, "utf-8");
  } catch {
    return { findings, skippedOversize: false };
  }
  if (content.slice(0, 8192).includes("\0")) return { findings, skippedOversize: false }; // binary

  findings.push(...scanContentForSecrets(content, rel));
  return { findings, skippedOversize: false };
}

/**
 * Pure line scan of an in-memory string — the part of scanFileCore that
 * needs no disk or git. Used by scanFileCore and by content-mode callers
 * (the Graftcode service). `file`, when given, is attached to findings.
 */
export function scanContentForSecrets(content: string, file?: string): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split("\n");

  // Loophole B: truncate every line to MAX_LINE_CHARS before matching, so
  // a crafted megabyte-long line cannot make a regex run away. Evidence
  // comes from the truncated line, so it can never be a giant snippet.
  lines.forEach((line, idx) => {
    const haystack =
      line.length > MAX_LINE_CHARS ? line.slice(0, MAX_LINE_CHARS) : line;
    const match = matchSecretInLine(haystack);
    if (match !== null) {
      const def = rule(match.ruleId);
      findings.push(
        makeFinding({
          ruleId: match.ruleId,
          scanner: "secrets",
          severity: def.severity,
          message: def.title,
          fix: def.fix,
          ...(file !== undefined ? { file } : {}),
          line: idx + 1,
          evidence: redact(haystack, match.pattern),
        })
      );
    }
  });
  return findings;
}

export interface WalkOutcome {
  files: string[];
  /** True when the walk stopped early on a limit (L). */
  truncated: boolean;
  /** Which limit stopped the walk, e.g. "file limit (20000 files)". */
  reason?: string;
}

/**
 * Loophole L: bounded walk. Stops at ctx.limits.maxFiles files, maxDepth
 * directories deep, or maxMs milliseconds — and says so, instead of
 * silently scanning a partial tree. Symlinks are never followed
 * (loophole C): Dirent.isFile()/isDirectory() are both false for them.
 */
export function walkDir(dir: string, ctx?: ScanContext): WalkOutcome {
  const limits = ctx?.limits ?? DEFAULT_LIMITS;
  const deadline = (ctx?.now ?? new Date()).getTime() + limits.maxMs;
  const files: string[] = [];
  // `stopped` aborts the whole walk (file/time limits); `truncated` only
  // records that something was skipped (a too-deep branch is skipped but
  // its siblings are still scanned).
  let stopped = false;
  let truncated = false;
  let reason = "";

  const walk = (d: string, depth: number): void => {
    if (stopped) return;
    if (depth > limits.maxDepth) {
      truncated = true;
      reason = `depth limit (${limits.maxDepth} levels)`;
      return; // skip this branch only — siblings are still scanned
    }
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (stopped) return;
      if (Date.now() >= deadline) {
        stopped = true;
        truncated = true;
        reason = `time limit (${limits.maxMs} ms)`;
        return;
      }
      const fullPath = path.join(d, entry.name);
      if (entry.isDirectory() && !IGNORE_DIRS.includes(entry.name)) {
        walk(fullPath, depth + 1);
      } else if (entry.isFile()) {
        // Dirent.isFile() is false for symlinks: symlinked files and
        // directories are never followed (loophole C).
        files.push(fullPath);
        if (files.length >= limits.maxFiles) {
          stopped = true;
          truncated = true;
          reason = `file limit (${limits.maxFiles} files)`;
          return;
        }
      }
    }
  };

  if (fs.existsSync(dir)) walk(dir, 0);
  return { files, truncated, ...(truncated ? { reason } : {}) };
}

export async function runSecrets(
  ctx: ScanContext,
  opts?: { dir?: string }
): Promise<ScanResult> {
  const started = Date.now();
  const targetDir = path.resolve(ctx.cwd, opts?.dir ?? ".");
  const { files: allFiles, truncated, reason } = walkDir(targetDir, ctx);
  const findings: Finding[] = [];
  const notes: string[] = [];
  let oversize = 0;
  for (const file of allFiles) {
    const outcome = scanFileCore(file, ctx);
    if (outcome.skippedOversize) oversize++;
    findings.push(...outcome.findings);
  }
  // Loophole L: say plainly when the scan did not cover the whole tree.
  if (truncated) {
    notes.push(
      `Scan truncated at the ${reason} — some files were not scanned.`
    );
  }
  // Loophole D: say plainly when huge files were skipped.
  if (oversize > 0) {
    notes.push(
      `Skipped ${oversize} file${oversize === 1 ? "" : "s"} over the 1 MB size cap.`
    );
  }
  return {
    scanner: "secrets",
    findings,
    durationMs: Date.now() - started,
    ...(notes.length > 0 ? { notes } : {}),
    data: { gitignoreStatus: envGitignoreStatus(targetDir) },
  };
}