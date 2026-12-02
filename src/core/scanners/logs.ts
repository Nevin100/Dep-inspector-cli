import fs from "fs";
import path from "path";
import type { Finding, ScanContext, ScanResult } from "../types.js";
import { makeFinding } from "../types.js";
import { rule } from "../rules.js";

export interface LogsScan {
  findings: Finding[];
  passed: string[];
  containerized: boolean;
}

export function analyzeLogs(pkg: {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  bin?: Record<string, string> | string;
}, envContent: string, envHasLogLevel: boolean, isContainerized: boolean): LogsScan {
  const findings: Finding[] = [];
  const passed: string[] = [];

  const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };

  const hasWinston = "winston" in allDeps;
  const hasMorgan = "morgan" in allDeps;
  const hasPino = "pino" in allDeps;
  const hasLogger = hasWinston || hasMorgan || hasPino;

  const add = (ruleId: string, message: string): void => {
    const def = rule(ruleId);
    findings.push(
      makeFinding({
        ruleId,
        scanner: "logs",
        severity: def.severity,
        message,
        fix: def.fix,
      })
    );
  };

  if (!hasLogger) {
    if (pkg.bin !== undefined) {
      passed.push("CLI tool detected — console output is fine, no logger required");
    } else {
      add("logs-no-logger", "No logger found (winston/morgan/pino) — console.log is not production-grade");
    }
  } else {
    if (hasWinston) passed.push("winston detected");
    if (hasMorgan) passed.push("morgan detected");
    if (hasPino) passed.push("pino detected");

    // LOG_LEVEL only matters when a real logger exists (no false positive for CLI tools)
    if (!envContent.includes("LOG_LEVEL") && !envHasLogLevel) {
      add("logs-no-log-level", "LOG_LEVEL not set — logger may default to verbose in production");
    }
  }

  // Rotation advice is environment-aware: in containers, file transports are
  // an anti-pattern — log JSON to stdout and let the platform collect it.
  if (hasWinston) {
    if (isContainerized) {
      passed.push("containerized setup — prefer stdout JSON logs over file transports");
    } else if (!("winston-daily-rotate-file" in allDeps)) {
      add("logs-no-rotation", "winston-daily-rotate-file not found — logs may grow unbounded");
    } else {
      passed.push("log rotation configured");
    }
  }

  return { findings, passed, containerized: isContainerized };
}

export async function runLogs(ctx: ScanContext): Promise<ScanResult> {
  const started = Date.now();
  const pkgPath = path.join(ctx.cwd, "package.json");
  if (!fs.existsSync(pkgPath)) {
    return {
      scanner: "logs",
      findings: [],
      skipped: "package.json not found",
      durationMs: Date.now() - started,
    };
  }

  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf-8")) as {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
    bin?: Record<string, string> | string;
  };

  const isContainerized =
    fs.existsSync(path.join(ctx.cwd, "Dockerfile")) ||
    fs.existsSync(path.join(ctx.cwd, "docker-compose.yml")) ||
    fs.existsSync(path.join(ctx.cwd, "compose.yaml"));

  const envPath = path.join(ctx.cwd, ".env");
  const envFile = fs.existsSync(envPath) ? fs.readFileSync(envPath, "utf-8") : "";

  const { findings, passed, containerized } = analyzeLogs(
    pkg,
    envFile,
    process.env["LOG_LEVEL"] !== undefined,
    isContainerized
  );
  return {
    scanner: "logs",
    findings,
    durationMs: Date.now() - started,
    data: { passed, containerized },
  };
}
