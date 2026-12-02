import fs from "fs";
import path from "path";
import type { Finding, ScanContext, ScanResult } from "../types.js";
import { makeFinding } from "../types.js";
import { rule } from "../rules.js";

export function analyzeDockerfile(
  content: string,
  opts?: { dockerignoreExists?: boolean }
): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split("\n");

  const add = (ruleId: string, message: string): void => {
    const def = rule(ruleId);
    findings.push(
      makeFinding({
        ruleId,
        scanner: "docker",
        severity: def.severity,
        message,
        fix: def.fix,
      })
    );
  };

  // 1. Running as root
  const hasUser = lines.some((l) => l.trim().startsWith("USER ") && !l.includes("root"));
  if (!hasUser) add("docker-no-nonroot-user", "No non-root USER defined — container runs as root");

  // 2. HEALTHCHECK missing
  if (!content.includes("HEALTHCHECK")) {
    add(
      "docker-no-healthcheck",
      "No HEALTHCHECK instruction — Docker can't auto-restart unhealthy containers"
    );
  }

  // 3. latest tag usage
  if (/FROM\s+\S+:latest/i.test(content)) {
    add("docker-latest-tag", "Using ':latest' tag — not reproducible, pin a specific version");
  }

  // 4. Secrets in ENV/ARG
  const secretPattern = /(?:ENV|ARG)\s+(?:PASSWORD|SECRET|KEY|TOKEN|API_KEY)\s*=/i;
  if (secretPattern.test(content)) {
    add(
      "docker-secret-in-env-arg",
      "Sensitive variable (PASSWORD/SECRET/KEY) hardcoded in ENV/ARG"
    );
  }

  // 5. No .dockerignore warning
  if (!opts?.dockerignoreExists) {
    add("docker-no-dockerignore", ".dockerignore missing — may include node_modules or .env in image");
  }

  // 6. npm install without --omit=dev in production
  if (
    content.includes("npm install") &&
    !content.includes("--omit=dev") &&
    !content.includes("--only=production")
  ) {
    add(
      "docker-npm-install-dev-deps",
      "'npm install' without --omit=dev — devDependencies included in image"
    );
  }

  // 7. Multi-stage — good practice check
  const fromCount = (content.match(/^FROM\s/gim) ?? []).length;
  if (fromCount === 1) {
    add("docker-single-stage-build", "Single-stage build — consider multi-stage to reduce image size");
  }

  return findings;
}

// Never read a file larger than this into memory (loophole D — same cap
// as the secrets scanner).
const MAX_FILE_BYTES = 1_048_576; // 1 MB

export async function runDocker(
  ctx: ScanContext,
  opts?: { file?: string }
): Promise<ScanResult> {
  const started = Date.now();
  const file = opts?.file ?? "Dockerfile";
  const absPath = path.resolve(ctx.cwd, file);
  if (!fs.existsSync(absPath)) {
    return {
      scanner: "docker",
      findings: [],
      skipped: `Dockerfile not found at ${file}`,
      durationMs: Date.now() - started,
    };
  }
  if (fs.statSync(absPath).size > MAX_FILE_BYTES) {
    return {
      scanner: "docker",
      findings: [],
      skipped: `Dockerfile over 1 MB`,
      durationMs: Date.now() - started,
    };
  }
  const content = fs.readFileSync(absPath, "utf-8");
  const dockerignoreExists = fs.existsSync(path.join(ctx.cwd, ".dockerignore"));
  const findings = analyzeDockerfile(content, { dockerignoreExists });
  // File is set on every finding so SARIF/baseline can locate it.
  const rel = path.relative(ctx.cwd, absPath).split(path.sep).join("/");
  for (const f of findings) f.file = rel;
  return { scanner: "docker", findings, durationMs: Date.now() - started };
}
