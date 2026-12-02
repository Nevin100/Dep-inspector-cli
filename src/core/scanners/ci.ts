import fs from "fs";
import path from "path";
import { parse as parseYaml } from "yaml";
import type { Finding, ScanContext, ScanResult } from "../types.js";
import { makeFinding } from "../types.js";
import { rule } from "../rules.js";

const SECRET_KEY = /password|secret|token|api_key/i;

type YamlMap = Record<string, unknown>;

function isRecord(v: unknown): v is YamlMap {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// A value like "${{ secrets.X }}" is a GitHub expression, not a literal secret.
function isExpression(value: unknown): boolean {
  return typeof value === "string" && value.trim().startsWith("${{");
}

function addFinding(
  findings: Finding[],
  ruleId: string,
  filePath: string,
  message: string
): void {
  const def = rule(ruleId);
  findings.push(
    makeFinding({
      ruleId,
      scanner: "ci",
      severity: def.severity,
      message,
      fix: def.fix,
      file: filePath,
    })
  );
}

// Walk the parsed workflow. `env:` / `with:` values are inspected one by one,
// so a file that uses ${{ secrets.X }} in one place still gets flagged for a
// literal password in another (D6: the old code skipped the whole check when
// the file contained any "${{").
function walkYaml(node: unknown, trail: string, findings: Finding[], filePath: string): void {
  if (Array.isArray(node)) {
    node.forEach((item, i) => walkYaml(item, `${trail}[${i}]`, findings, filePath));
    return;
  }
  if (!isRecord(node)) return;
  for (const [key, value] of Object.entries(node)) {
    const here = trail ? `${trail}.${key}` : key;
    if ((key === "env" || key === "with") && isRecord(value)) {
      for (const [k, v] of Object.entries(value)) {
        if (SECRET_KEY.test(k) && typeof v === "string" && !isExpression(v)) {
          addFinding(
            findings,
            "ci-hardcoded-secret",
            filePath,
            `Hardcoded secret in ${here} (key '${k}') — use \${{ secrets.X }}`
          );
        }
      }
    }
    if (key === "run" && typeof value === "string") {
      if (/\$\{\{\s*github\.event\./.test(value) || /\$\{\{\s*github\.head_ref/.test(value)) {
        addFinding(
          findings,
          "ci-script-injection",
          filePath,
          `Script injection: \${{ github.event.* }} / github.head_ref in run: at ${here} — pass values via env: instead`
        );
      }
    }
    walkYaml(value, here, findings, filePath);
  }
}

// Every job needs least-privilege permissions (or a top-level permissions:
// block covering all jobs).
function checkPermissions(doc: unknown, filePath: string, findings: Finding[]): void {
  if (!isRecord(doc)) return;
  const topPermissions = doc["permissions"] !== undefined;
  const jobs = doc["jobs"];
  if (!isRecord(jobs)) return;
  for (const [jobName, job] of Object.entries(jobs)) {
    if (!isRecord(job)) continue;
    if (!topPermissions && job["permissions"] === undefined) {
      addFinding(
        findings,
        "ci-missing-permissions",
        filePath,
        `Job '${jobName}' has no permissions: — set least-privilege permissions`
      );
    }
  }
}

// Never read a file larger than this into memory (loophole D — same cap
// as the secrets scanner).
const MAX_FILE_BYTES = 1_048_576; // 1 MB

export function analyzeWorkflow(filePath: string, content: string): Finding[] {
  const findings: Finding[] = [];

  let doc: unknown;
  let parsed = false;
  try {
    doc = parseYaml(content);
    parsed = true;
  } catch {
    parsed = false;
  }

  if (parsed) {
    walkYaml(doc, "", findings, filePath);
    checkPermissions(doc, filePath, findings);
  } else {
    // Fallback: line-based secret check so an unparsable file still gets
    // scanned instead of silently passing.
    addFinding(
      findings,
      "ci-unparsable-yaml",
      filePath,
      "Workflow YAML could not be parsed — skipping structured checks"
    );
    for (const line of content.split("\n")) {
      const m = line.match(/^\s*(?:-\s*)?(password|secret|token|api_key)\s*:\s*(.+)$/i);
      if (m) {
        const value = (m[2] ?? "").trim().replace(/^['"]|['"]$/g, "");
        if (value && !value.startsWith("${{")) {
          addFinding(
            findings,
            "ci-hardcoded-secret",
            filePath,
            `Possible hardcoded secret in workflow (key '${m[1]}') — use \${{ secrets.X }}`
          );
        }
      }
    }
  }

  // Text-based rules (valid on raw content either way).
  if (content.includes("::set-output")) {
    addFinding(
      findings,
      "ci-deprecated-set-output",
      filePath,
      "Deprecated '::set-output' command used — replace with $GITHUB_OUTPUT"
    );
  }
  if (content.includes("pull_request_target") && content.includes("actions/checkout")) {
    addFinding(
      findings,
      "ci-pull-request-target-checkout",
      filePath,
      "pull_request_target + actions/checkout is a security risk (privilege escalation)"
    );
  }
  if (/uses:\s+\S+@(main|master|latest)/i.test(content)) {
    addFinding(
      findings,
      "ci-unpinned-action",
      filePath,
      "Actions using @main/@master/@latest — pin to a specific commit SHA or version"
    );
  }
  if (!content.includes("actions/cache") && !/cache\s*:/.test(content)) {
    addFinding(
      findings,
      "ci-no-cache",
      filePath,
      "No caching configured — builds will be slow (add actions/cache for node_modules)"
    );
  }
  if (!content.includes("timeout-minutes")) {
    addFinding(
      findings,
      "ci-no-timeout",
      filePath,
      "No timeout-minutes set — stuck jobs can run indefinitely"
    );
  }

  return findings;
}

export async function runCI(
  ctx: ScanContext,
  opts?: { dir?: string }
): Promise<ScanResult> {
  const started = Date.now();
  const dir = opts?.dir ?? ".github/workflows";
  const absDir = path.resolve(ctx.cwd, dir);
  if (!fs.existsSync(absDir)) {
    return {
      scanner: "ci",
      findings: [],
      skipped: `No workflows directory found at ${dir}`,
      durationMs: Date.now() - started,
    };
  }
  const files = fs
    .readdirSync(absDir)
    .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"));
  const findings: Finding[] = [];
  const notes: string[] = [];
  for (const file of files) {
    const fullPath = path.join(absDir, file);
    // Loophole D: never read a huge workflow file fully into memory.
    if (fs.statSync(fullPath).size > MAX_FILE_BYTES) {
      notes.push(`Skipped ${file} over the 1 MB size cap.`);
      continue;
    }
    const content = fs.readFileSync(fullPath, "utf-8");
    const rel = path.relative(ctx.cwd, fullPath).split(path.sep).join("/");
    findings.push(...analyzeWorkflow(rel, content));
  }
  return {
    scanner: "ci",
    findings,
    durationMs: Date.now() - started,
    ...(notes.length > 0 ? { notes } : {}),
  };
}
