import fs from "fs";
import path from "path";
import { spawnSync } from "child_process";
import chalk from "chalk";
import { failIfBreached } from "../utils/exit.js";

// Secret patterns — no AI needed
const SECRET_PATTERNS: { name: string; pattern: RegExp; severity: "HIGH" | "MEDIUM" | "LOW" }[] = [
  { name: "AWS Access Key",        pattern: /AKIA[0-9A-Z]{16}/,                          severity: "HIGH" },
  { name: "AWS Secret Key",        pattern: /aws_secret_access_key\s*=\s*[^\s]{20,}/i,  severity: "HIGH" },
  { name: "Private Key Block",     pattern: /-----BEGIN (RSA |EC )?PRIVATE KEY-----/,    severity: "HIGH" },
  { name: "Groq API Key",          pattern: /gsk_[a-zA-Z0-9]{40,}/,                     severity: "HIGH" },
  { name: "OpenAI API Key",        pattern: /sk-[a-zA-Z0-9]{32,}/,                      severity: "HIGH" },
  { name: "GitHub Token",          pattern: /ghp_[a-zA-Z0-9]{36}/,                      severity: "HIGH" },
  { name: "JWT Secret hardcoded",  pattern: /jwt[_-]?secret\s*[:=]\s*['"][^'"]{8,}/i,   severity: "HIGH" },
  { name: "Database URL",          pattern: /mongodb(\+srv)?:\/\/[^:]+:[^@]+@/i,        severity: "HIGH" },
  { name: "Database URL (PG)",     pattern: /postgres(ql)?:\/\/[^:]+:[^@]+@/i,          severity: "HIGH" },
  { name: "Stripe Secret Key",     pattern: /sk_live_[a-zA-Z0-9]{24,}/,                 severity: "HIGH" },
  { name: "Razorpay Secret",       pattern: /rzp_live_[a-zA-Z0-9]{14,}/,               severity: "HIGH" },
  { name: "Generic Password",      pattern: /password\s*[:=]\s*['"][^'"]{6,}/i,         severity: "MEDIUM" },
  { name: "Generic Secret",        pattern: /secret\s*[:=]\s*['"][^'"]{6,}/i,           severity: "MEDIUM" },
];

const IGNORE_DIRS = ["node_modules", ".git", "dist", ".next", "build", "coverage"];
const SCAN_EXTENSIONS = [".ts", ".js", ".tsx", ".jsx", ".env", ".json", ".yaml", ".yml", ".sh"];
// D11: never read a file larger than this into memory.
export const MAX_FILE_BYTES = 1_048_576; // 1 MB

interface Finding {
  file: string;
  line: number;
  pattern: string;
  severity: "HIGH" | "MEDIUM" | "LOW";
  preview: string;
}

// D11: split on the platform separator instead of assuming "/".
export function shouldIgnore(filePath: string): boolean {
  return filePath.split(path.sep).some((seg) => IGNORE_DIRS.includes(seg));
}

function isEnvFile(filePath: string): boolean {
  const base = path.basename(filePath);
  return base === ".env" || base.startsWith(".env.");
}

// Is this file actually tracked by git? (spawnSync — no shell, no injection)
function isTrackedByGit(filePath: string): boolean {
  const r = spawnSync("git", ["ls-files", "--error-unmatch", filePath], {
    stdio: "pipe",
    timeout: 5000,
  });
  return r.status === 0;
}

// Never print a full secret to the terminal / CI logs.
// D10: mask the MATCHED span (not the first 8 chars of the line — a line
// starting with the key used to leak 8 characters of it). At most the
// first 4 characters of the matched value are shown; they are always the
// key/prefix (AKIA, gsk_, ghp_, sk_live_, …), never secret material.
export function redact(line: string, pattern: RegExp): string {
  const m = pattern.exec(line);
  if (!m || m[0].length === 0) return "[redacted]";
  const masked = m[0].slice(0, 4) + "…[redacted]";
  return line.replace(m[0], masked).slice(0, 80);
}

function checkEnvInGitignore(targetDir: string): void {
  const giPath = path.join(targetDir, ".gitignore");
  if (!fs.existsSync(giPath)) {
    console.log(chalk.red("[HIGH] .gitignore missing — .env may get committed to git"));
    return;
  }
  const lines = fs.readFileSync(giPath, "utf-8").split("\n").map((l) => l.trim());
  const ignored = lines.some((l) => l === ".env" || l === ".env*");
  if (!ignored) {
    console.log(chalk.red("[HIGH] .env is NOT in .gitignore — risk of secret exposure in git"));
  } else {
    console.log(chalk.green("✅ .env is gitignored"));
  }
}

export function scanFile(filePath: string): Finding[] {
  const findings: Finding[] = [];
  const ext = path.extname(filePath);
  if (!SCAN_EXTENSIONS.includes(ext) && !isEnvFile(filePath)) return findings;
  if (shouldIgnore(filePath)) return findings;

  // .env committed to git = HIGH, regardless of content
  if (isEnvFile(filePath) && isTrackedByGit(filePath)) {
    findings.push({
      file: filePath,
      line: 0,
      pattern: ".env file committed to git",
      severity: "HIGH",
      preview: path.basename(filePath),
    });
  }

  // D11: size cap + binary skip — never read a huge or binary file fully.
  let stat: fs.Stats;
  try {
    stat = fs.statSync(filePath);
  } catch {
    return findings;
  }
  if (stat.size > MAX_FILE_BYTES) return findings;

  let content: string;
  try {
    content = fs.readFileSync(filePath, "utf-8");
  } catch {
    return findings;
  }
  if (content.slice(0, 8192).includes("\0")) return findings; // binary

  const lines = content.split("\n");

  lines.forEach((line, idx) => {
    for (const { name, pattern, severity } of SECRET_PATTERNS) {
      if (pattern.test(line)) {
        findings.push({
          file: filePath,
          line: idx + 1,
          pattern: name,
          severity,
          preview: redact(line, pattern),
        });
        break;
      }
    }
  });
  return findings;
}

function walkDir(dir: string): string[] {
  const files: string[] = [];
  if (!fs.existsSync(dir)) return files;
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory() && !IGNORE_DIRS.includes(entry.name)) {
      files.push(...walkDir(fullPath));
    } else if (entry.isFile()) {
      files.push(fullPath);
    }
  }
  return files;
}

export async function scanSecrets(options: { dir: string; json?: boolean; ai?: boolean; failOn?: string; exitOnFail?: boolean }): Promise<boolean> {
  const targetDir = path.resolve(options.dir);
  const allFiles = walkDir(targetDir);
  const allFindings: Finding[] = [];

  for (const file of allFiles) {
    allFindings.push(...scanFile(file));
  }

  if (options.json) {
    console.log(JSON.stringify({ findings: allFindings, total: allFindings.length }, null, 2));
    return failIfBreached(allFindings.map((f) => f.severity), options);
  }

  console.log(chalk.bold.cyan("\n🔐 Secrets Scanner\n"));

  checkEnvInGitignore(targetDir);

  if (allFindings.length === 0) {
    console.log(chalk.green("✅ No secrets detected!"));
    return failIfBreached([], options);
  }

  const highCount = allFindings.filter((f) => f.severity === "HIGH").length;
  const medCount  = allFindings.filter((f) => f.severity === "MEDIUM").length;

  console.log(chalk.red(`❌ ${highCount} HIGH`) + "  " + chalk.yellow(`⚠️  ${medCount} MEDIUM`) + "\n");

  for (const f of allFindings) {
    const color = f.severity === "HIGH" ? chalk.red : chalk.yellow;
    console.log(color(`[${f.severity}] ${f.pattern}`));
    console.log(`  File : ${f.file}${f.line ? ":" + f.line : ""}`);
    console.log(`  Code : ${chalk.gray(f.preview)}\n`);
  }

  if (options.ai) {
    const key = process.env["GROQ_API_KEY"];
    if (!key) {
      console.log(chalk.gray("ℹ️  AI insights skipped — GROQ_API_KEY not set"));
    } else {
      const { analyzeWithAI } = await import("../utils/ai.js");
      // previews are already redacted — no raw secrets leave the machine
      const summary = await analyzeWithAI(
        allFindings.map((f) => `${f.pattern} in ${f.file}:${f.line}`).join("\n")
      );
      console.log(chalk.cyan("\n💡 AI Insights\n") + summary);
    }
  }

  return failIfBreached(allFindings.map((f) => f.severity), options);
}