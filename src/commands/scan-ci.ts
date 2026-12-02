import fs from "fs";
import path from "path";
import chalk from "chalk";
import { parse as parseYaml } from "yaml";
import { failIfBreached } from "../utils/exit.js";

interface CIIssue {
  file: string;
  severity: "HIGH" | "MEDIUM" | "LOW";
  message: string;
}

const SECRET_KEY = /password|secret|token|api_key/i;

type YamlMap = Record<string, unknown>;

function isRecord(v: unknown): v is YamlMap {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// A value like "${{ secrets.X }}" is a GitHub expression, not a literal secret.
function isExpression(value: unknown): boolean {
  return typeof value === "string" && value.trim().startsWith("${{");
}

// Walk the parsed workflow. `env:` / `with:` values are inspected one by one,
// so a file that uses ${{ secrets.X }} in one place still gets flagged for a
// literal password in another (D6: the old code skipped the whole check when
// the file contained any "${{").
function walkYaml(node: unknown, trail: string, issues: CIIssue[], filePath: string): void {
  if (Array.isArray(node)) {
    node.forEach((item, i) => walkYaml(item, `${trail}[${i}]`, issues, filePath));
    return;
  }
  if (!isRecord(node)) return;
  for (const [key, value] of Object.entries(node)) {
    const here = trail ? `${trail}.${key}` : key;
    if ((key === "env" || key === "with") && isRecord(value)) {
      for (const [k, v] of Object.entries(value)) {
        if (SECRET_KEY.test(k) && typeof v === "string" && !isExpression(v)) {
          issues.push({
            file: filePath,
            severity: "HIGH",
            message: `Hardcoded secret in ${here} (key '${k}') — use \${{ secrets.X }}`,
          });
        }
      }
    }
    if (key === "run" && typeof value === "string") {
      if (/\$\{\{\s*github\.event\./.test(value) || /\$\{\{\s*github\.head_ref/.test(value)) {
        issues.push({
          file: filePath,
          severity: "HIGH",
          message: `Script injection: \${{ github.event.* }} / github.head_ref in run: at ${here} — pass values via env: instead`,
        });
      }
    }
    walkYaml(value, here, issues, filePath);
  }
}

// Every job needs least-privilege permissions (or a top-level permissions:
// block covering all jobs).
function checkPermissions(doc: unknown, filePath: string, issues: CIIssue[]): void {
  if (!isRecord(doc)) return;
  const topPermissions = doc["permissions"] !== undefined;
  const jobs = doc["jobs"];
  if (!isRecord(jobs)) return;
  for (const [jobName, job] of Object.entries(jobs)) {
    if (!isRecord(job)) continue;
    if (!topPermissions && job["permissions"] === undefined) {
      issues.push({
        file: filePath,
        severity: "MEDIUM",
        message: `Job '${jobName}' has no permissions: — set least-privilege permissions`,
      });
    }
  }
}

export function analyzeWorkflow(filePath: string, content: string): CIIssue[] {
  const issues: CIIssue[] = [];

  let doc: unknown;
  let parsed = false;
  try {
    doc = parseYaml(content);
    parsed = true;
  } catch {
    parsed = false;
  }

  if (parsed) {
    walkYaml(doc, "", issues, filePath);
    checkPermissions(doc, filePath, issues);
  } else {
    // Fallback: line-based secret check so an unparsable file still gets
    // scanned instead of silently passing.
    issues.push({
      file: filePath,
      severity: "LOW",
      message: "Workflow YAML could not be parsed — skipping structured checks",
    });
    for (const line of content.split("\n")) {
      const m = line.match(/^\s*(?:-\s*)?(password|secret|token|api_key)\s*:\s*(.+)$/i);
      if (m) {
        const value = (m[2] ?? "").trim().replace(/^['"]|['"]$/g, "");
        if (value && !value.startsWith("${{")) {
          issues.push({
            file: filePath,
            severity: "HIGH",
            message: `Possible hardcoded secret in workflow (key '${m[1]}') — use \${{ secrets.X }}`,
          });
        }
      }
    }
  }

  // Text-based rules (valid on raw content either way).
  if (content.includes("::set-output")) {
    issues.push({ file: filePath, severity: "HIGH", message: "Deprecated '::set-output' command used — replace with $GITHUB_OUTPUT" });
  }
  if (content.includes("pull_request_target") && content.includes("actions/checkout")) {
    issues.push({ file: filePath, severity: "HIGH", message: "pull_request_target + actions/checkout is a security risk (privilege escalation)" });
  }
  if (/uses:\s+\S+@(main|master|latest)/i.test(content)) {
    issues.push({ file: filePath, severity: "MEDIUM", message: "Actions using @main/@master/@latest — pin to a specific commit SHA or version" });
  }
  if (!content.includes("actions/cache") && !/cache\s*:/.test(content)) {
    issues.push({ file: filePath, severity: "LOW", message: "No caching configured — builds will be slow (add actions/cache for node_modules)" });
  }
  if (!content.includes("timeout-minutes")) {
    issues.push({ file: filePath, severity: "LOW", message: "No timeout-minutes set — stuck jobs can run indefinitely" });
  }

  return issues;
}

export async function scanCI(options: { dir: string; json?: boolean; failOn?: string; exitOnFail?: boolean }): Promise<boolean> {
  const workflowDir = options.dir;
  const allIssues: CIIssue[] = [];

  if (!fs.existsSync(workflowDir)) {
    if (options.json) {
      console.log(JSON.stringify({ issues: [], total: 0, skipped: "workflows directory not found" }, null, 2));
    } else {
      console.log(chalk.bold.cyan("\n⚙️  CI/CD Pipeline Analysis\n"));
      console.log(chalk.yellow(`⚠️  No workflows directory found at ${workflowDir} — skipping`));
    }
    return false;
  }

  const files = fs.readdirSync(workflowDir).filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"));

  for (const file of files) {
    const fullPath = path.join(workflowDir, file);
    const content = fs.readFileSync(fullPath, "utf-8");
    allIssues.push(...analyzeWorkflow(fullPath, content));
  }

  if (options.json) {
    console.log(JSON.stringify({ issues: allIssues, total: allIssues.length }, null, 2));
    return failIfBreached(allIssues.map((i) => i.severity), options);
  }

  console.log(chalk.bold.cyan("\n⚙️  CI/CD Pipeline Analysis\n"));

  if (allIssues.length === 0) {
    console.log(chalk.green("✅ All workflows look good!"));
    return failIfBreached([], options);
  }

  for (const issue of allIssues) {
    const color = issue.severity === "HIGH" ? chalk.red : issue.severity === "MEDIUM" ? chalk.yellow : chalk.gray;
    console.log(color(`[${issue.severity}] ${path.basename(issue.file)}: ${issue.message}`));
  }
  console.log();

  return failIfBreached(allIssues.map((i) => i.severity), options);
}