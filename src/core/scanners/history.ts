/**
 * Git history secrets scanning (v2.4.0, plan doc §6).
 *
 * A secret that was committed and later deleted still lives in git
 * history — that is how real leaks happen. This streams
 * `git log --all -p` and runs the EXACT same patterns as the
 * current-files scanner over every added diff line (no gitleaks binary:
 * shelling out to an external tool would add Windows install friction).
 *
 * Every finding reports file, commit hash, author and date; the
 * remediation is rotate the key — deleting the line from the current
 * code is not enough. Findings are scanner "history" with the same
 * ruleIds as secrets, so they baseline like any other finding (the
 * fingerprint discriminator is the commit hash, and HIGH history
 * secrets are never baselined, like HIGH secrets).
 *
 * Bounds: --since to limit the range, a 5,000-commit cap and the
 * scan-context time limit, with a note when the scan stops early.
 * Output is streamed, never loaded whole into memory.
 */

import { spawn } from "child_process";
import {
  matchSecretInLine,
  redact,
  MAX_LINE_CHARS,
} from "./secrets.js";
import type { Finding, ScanContext, ScanResult } from "../types.js";
import { makeFinding } from "../types.js";
import { rule } from "../rules.js";

export const MAX_HISTORY_COMMITS = 5000;

export interface RunHistoryOptions {
  /** git --since value, e.g. "90d". */
  since?: string | undefined;
  maxCommits?: number | undefined;
}

const SINCE_PATTERNS = [
  /^\d+d$/, // short form, translated to "N days ago" for git
  /^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})?)?$/,
  /^(yesterday|today|now)$/i,
  /^\d+ (second|seconds|minute|minutes|hour|hours|day|days|week|weeks|month|months|year|years) ago$/i,
];

/**
 * Validate --since before git sees it: git silently accepts an
 * unparseable date and returns zero commits (exit 0), which would look
 * like a clean history. Returns an error message, or null when valid.
 */
export function validateSince(since: string | undefined): string | null {
  if (since === undefined) return null;
  const s = since.trim();
  if (s === "" || !SINCE_PATTERNS.some((p) => p.test(s))) {
    return `Invalid --since value "${since}" — use a git date like "90 days ago" or "2024-01-01".`;
  }
  return null;
}

interface CurrentCommit {
  hash: string;
  author: string;
  date: string;
}

const COMMIT_MARKER = "@@COMMIT@@ ";

function parseCommitHeader(line: string): CurrentCommit | null {
  if (!line.startsWith(COMMIT_MARKER)) return null;
  const rest = line.slice(COMMIT_MARKER.length);
  const parts = rest.split("|");
  if (parts.length < 3) return null;
  return {
    hash: parts[0] ?? "",
    author: parts[1] ?? "",
    date: parts[2] ?? "",
  };
}

/** `@@ -12,3 +14,5 @@` → new-file start line (14). */
function parseHunkHeader(line: string): number | null {
  const m = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
  if (!m) return null;
  return Number(m[1]);
}

function stripBPrefix(p: string): string {
  return p.startsWith("b/") ? p.slice(2) : p;
}

export async function runHistory(
  ctx: ScanContext,
  opts?: RunHistoryOptions
): Promise<ScanResult> {
  const started = Date.now();
  const maxCommits = opts?.maxCommits ?? MAX_HISTORY_COMMITS;
  const deadline = Date.now() + ctx.limits.maxMs;

  const args = [
    "log",
    "--all",
    "-p",
    "--no-color",
    "--pretty=format:@@COMMIT@@ %H|%an|%ad",
  ];
  if (opts?.since !== undefined) {
    // git's date parser takes "90 days ago" / "2024-01-01", not "90d" —
    // translate the short form the CLI documents.
    const short = /^(\d+)d$/.exec(opts.since.trim());
    args.push("--since", short ? `${short[1]} days ago` : opts.since);
  }

  const findings: Finding[] = [];
  const notes: string[] = [];

  const child = spawn("git", args, {
    cwd: ctx.cwd,
    stdio: ["ignore", "pipe", "pipe"],
  });

  let stderr = "";
  let commit: CurrentCommit | null = null;
  let file: string | undefined;
  let newLine = 0;
  let commitCount = 0;
  let stoppedEarly = false;
  let stopReason = "";
  let buffer = "";

  const killed = { byTimeout: false };

  const timer = setTimeout(() => {
    killed.byTimeout = true;
    child.kill("SIGTERM");
    // If git ignores SIGTERM, force it — the timer must not hang the CLI.
    const force = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // Already exited.
      }
    }, 2000);
    if (typeof force.unref === "function") force.unref();
  }, ctx.limits.maxMs);
  // The timer must not keep the process alive on its own.
  if (typeof timer.unref === "function") timer.unref();

  const processLine = (line: string): void => {
    const header = parseCommitHeader(line);
    if (header !== null) {
      commit = header;
      file = undefined;
      newLine = 0;
      commitCount++;
      if (commitCount > maxCommits && !stoppedEarly) {
        stoppedEarly = true;
        stopReason = `stopped after ${maxCommits} commits — use --since to bound the scan`;
        child.kill("SIGTERM");
      }
      return;
    }
    if (line.startsWith("diff --git ")) {
      file = undefined;
      return;
    }
    if (line.startsWith("+++ ")) {
      const target = line.slice(4).trim();
      file = target === "/dev/null" ? undefined : stripBPrefix(target);
      return;
    }
    const hunkStart = parseHunkHeader(line);
    if (hunkStart !== null) {
      newLine = hunkStart;
      return;
    }
    if (commit === null || file === undefined) return;
    if (line.startsWith("+") && !line.startsWith("+++")) {
      const content = line.slice(1);
      const haystack =
        content.length > MAX_LINE_CHARS
          ? content.slice(0, MAX_LINE_CHARS)
          : content;
      const match = matchSecretInLine(haystack);
      if (match !== null) {
        const def = rule(match.ruleId);
        findings.push(
          makeFinding({
            ruleId: match.ruleId,
            scanner: "history",
            severity: def.severity,
            message: `${def.title} in git history`,
            fix: "Rotate the key — it is in git history; deleting the line from the current code is not enough.",
            file,
            line: newLine,
            evidence: redact(haystack, match.pattern),
            meta: {
              commit: commit.hash,
              author: commit.author,
              date: commit.date,
            },
          })
        );
      }
      newLine++;
      return;
    }
    if (line.startsWith("-")) return; // removed line: new-file counter stays
    newLine++; // context line (or empty line)
  };

  const done = new Promise<number | null>((resolve) => {
    child.on("error", () => resolve(null));
    child.on("close", (code) => resolve(code));
    child.stdout.on("data", (chunk: Buffer) => {
      buffer += chunk.toString("utf-8");
      let idx: number;
      while ((idx = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, idx).replace(/\r$/, "");
        buffer = buffer.slice(idx + 1);
        if (stoppedEarly) return;
        processLine(line);
      }
      if (Date.now() >= deadline && !stoppedEarly) {
        stoppedEarly = true;
        stopReason = `stopped after the ${ctx.limits.maxMs} ms time limit — use --since to bound the scan`;
        child.kill("SIGTERM");
      }
    });
    child.stderr.on("data", (chunk: Buffer) => {
      if (stderr.length < 4096) stderr += chunk.toString("utf-8").slice(0, 4096);
    });
  });

  const code = await done;
  clearTimeout(timer);
  if (buffer !== "" && !stoppedEarly) processLine(buffer);

  if (killed.byTimeout && !stoppedEarly) {
    stoppedEarly = true;
    stopReason = `stopped after the ${ctx.limits.maxMs} ms time limit — use --since to bound the scan`;
  }
  if (stoppedEarly) notes.push(`History scan ${stopReason}.`);

  // Not a git repo (or git missing): git exits non-zero with no commits
  // seen. That is an environment failure, not "zero findings".
  if (commitCount === 0 && code !== 0) {
    if (
      stderr.includes("invalid date") ||
      stderr.includes("malformed") ||
      stderr.includes("unknown date")
    ) {
      return {
        scanner: "history",
        findings: [],
        skipped: `Invalid --since value "${opts?.since ?? ""}" — use a git date like "90 days ago" or "2024-01-01".`,
        durationMs: Date.now() - started,
      };
    }
    return {
      scanner: "history",
      findings: [],
      skipped:
        stderr.includes("not a git repository")
          ? "Not a git repository — git history scanning needs a git repo."
          : "git log failed — is git installed and is this a git repository?",
      durationMs: Date.now() - started,
    };
  }

  return {
    scanner: "history",
    findings,
    durationMs: Date.now() - started,
    ...(notes.length > 0 ? { notes } : {}),
    data: { commitsScanned: commitCount },
  };
}
