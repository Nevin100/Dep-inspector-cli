import type { Severity } from "./types.js";

/**
 * Rule registry. Rule IDs are public API — they appear in baselines,
 * SARIF and agent output. Add new ones; never rename or reuse one.
 * `severity` is the default; scanners may override it per finding
 * (e.g. dep-vulnerability takes its severity from the audit).
 */
export interface RuleDef {
  title: string;
  severity: Severity;
  fix: string;
}

export const RULES: Record<string, RuleDef> = {
  // --- secrets ------------------------------------------------------------
  "aws-access-key": {
    title: "AWS Access Key",
    severity: "HIGH",
    fix: "Revoke the key in the AWS console and rotate it; move it to an environment variable or secret manager.",
  },
  "aws-secret-key": {
    title: "AWS Secret Key",
    severity: "HIGH",
    fix: "Revoke the secret in the AWS console and rotate it; never commit it — use env vars or a secret manager.",
  },
  "private-key-block": {
    title: "Private Key Block",
    severity: "HIGH",
    fix: "Remove the private key from source; store it in a secret manager and rotate it.",
  },
  "groq-api-key": {
    title: "Groq API Key",
    severity: "HIGH",
    fix: "Revoke the key at console.groq.com and rotate it.",
  },
  "openai-api-key": {
    title: "OpenAI API Key",
    severity: "HIGH",
    fix: "Revoke the key at platform.openai.com and rotate it.",
  },
  "github-token": {
    title: "GitHub Token",
    severity: "HIGH",
    fix: "Revoke the token on GitHub and rotate it; use ${{ secrets.X }} in CI.",
  },
  "jwt-secret-hardcoded": {
    title: "JWT Secret hardcoded",
    severity: "HIGH",
    fix: "Move the JWT secret to an environment variable and rotate it.",
  },
  "database-url-mongodb": {
    title: "Database URL",
    severity: "HIGH",
    fix: "Move the connection string to an environment variable and rotate the credentials.",
  },
  "database-url-postgres": {
    title: "Database URL (PG)",
    severity: "HIGH",
    fix: "Move the connection string to an environment variable and rotate the credentials.",
  },
  "stripe-secret-key": {
    title: "Stripe Secret Key",
    severity: "HIGH",
    fix: "Revoke the key in the Stripe dashboard and rotate it.",
  },
  "razorpay-secret": {
    title: "Razorpay Secret",
    severity: "HIGH",
    fix: "Revoke the key in the Razorpay dashboard and rotate it.",
  },
  "generic-password": {
    title: "Generic Password",
    severity: "MEDIUM",
    fix: "Move the password to an environment variable or secret manager.",
  },
  "generic-secret": {
    title: "Generic Secret",
    severity: "MEDIUM",
    fix: "Move the secret to an environment variable or secret manager.",
  },
  "env-committed-to-git": {
    title: ".env file committed to git",
    severity: "HIGH",
    fix: "Remove the file from git history (git rm --cached) and rotate every credential in it.",
  },

  // --- docker -------------------------------------------------------------
  "docker-no-nonroot-user": {
    title: "Docker: no non-root USER",
    severity: "HIGH",
    fix: "Add a non-root USER (e.g. USER node) before CMD.",
  },
  "docker-no-healthcheck": {
    title: "Docker: no HEALTHCHECK",
    severity: "MEDIUM",
    fix: "Add a HEALTHCHECK instruction.",
  },
  "docker-latest-tag": {
    title: "Docker: :latest tag",
    severity: "MEDIUM",
    fix: "Pin the base image to a specific version tag.",
  },
  "docker-secret-in-env-arg": {
    title: "Docker: secret in ENV/ARG",
    severity: "HIGH",
    fix: "Pass secrets at runtime (env vars / BuildKit secrets), not in ENV/ARG.",
  },
  "docker-no-dockerignore": {
    title: "Docker: no .dockerignore",
    severity: "LOW",
    fix: "Add a .dockerignore excluding node_modules and .env.",
  },
  "docker-npm-install-dev-deps": {
    title: "Docker: npm install without --omit=dev",
    severity: "LOW",
    fix: "Use npm install --omit=dev in the production image.",
  },
  "docker-single-stage-build": {
    title: "Docker: single-stage build",
    severity: "LOW",
    fix: "Use a multi-stage build to shrink the image.",
  },

  // --- CI -----------------------------------------------------------------
  "ci-hardcoded-secret": {
    title: "CI: hardcoded secret",
    severity: "HIGH",
    fix: "Use ${{ secrets.X }} instead of a literal value.",
  },
  "ci-script-injection": {
    title: "CI: script injection",
    severity: "HIGH",
    fix: "Pass values via env: instead of interpolating ${{ github.event.* }} in run:.",
  },
  "ci-missing-permissions": {
    title: "CI: missing permissions",
    severity: "MEDIUM",
    fix: "Set least-privilege permissions: on the job or workflow.",
  },
  "ci-deprecated-set-output": {
    title: "CI: deprecated ::set-output",
    severity: "HIGH",
    fix: "Replace ::set-output with $GITHUB_OUTPUT.",
  },
  "ci-pull-request-target-checkout": {
    title: "CI: pull_request_target + checkout",
    severity: "HIGH",
    fix: "Avoid pull_request_target with actions/checkout, or pin checkout to a trusted SHA and don't run untrusted code.",
  },
  "ci-unpinned-action": {
    title: "CI: unpinned action",
    severity: "MEDIUM",
    fix: "Pin the action to a commit SHA or a specific version.",
  },
  "ci-no-cache": {
    title: "CI: no cache",
    severity: "LOW",
    fix: "Add actions/cache for dependencies.",
  },
  "ci-no-timeout": {
    title: "CI: no timeout-minutes",
    severity: "LOW",
    fix: "Set timeout-minutes on the job.",
  },
  "ci-unparsable-yaml": {
    title: "CI: unparsable YAML",
    severity: "LOW",
    fix: "Fix the YAML syntax so the workflow can be parsed.",
  },

  // --- dependencies -------------------------------------------------------
  "dep-vulnerability": {
    title: "Vulnerable dependency",
    severity: "MEDIUM",
    fix: "Upgrade the package (see the fix suggestion) or run npm audit fix.",
  },

  // --- supply -------------------------------------------------------------
  // Install-hook audit (v2.4.0): scripts that run automatically at
  // install time. A dependency's install script is third-party code
  // executing on the user's machine — HIGH. The project's own install
  // script is user-authored, so MEDIUM.
  "supply-install-script": {
    title: "Supply: install script in dependency",
    severity: "HIGH",
    fix: "Review the script in the dependency's package.json before installing; use npm install --ignore-scripts if you don't need it.",
  },
  "supply-root-install-script": {
    title: "Supply: install script in project",
    severity: "MEDIUM",
    fix: "Install scripts run on every install — keep them minimal and reviewable.",
  },

  // --- ports --------------------------------------------------------------
  "port-publicly-exposed": {
    title: "Port publicly exposed",
    severity: "MEDIUM",
    fix: "Bind the service to localhost (127.0.0.1) or restrict it with a firewall.",
  },

  // --- logs ---------------------------------------------------------------
  "logs-no-logger": {
    title: "Logs: no logger",
    severity: "MEDIUM",
    fix: "Add a logger (winston, morgan or pino) instead of console.log.",
  },
  "logs-no-log-level": {
    title: "Logs: LOG_LEVEL not set",
    severity: "LOW",
    fix: "Set LOG_LEVEL in your environment.",
  },
  "logs-no-rotation": {
    title: "Logs: no log rotation",
    severity: "LOW",
    fix: "Add winston-daily-rotate-file, or log JSON to stdout in containers.",
  },
};

export function rule(ruleId: string): RuleDef {
  const def = RULES[ruleId];
  if (!def) throw new Error(`Unknown rule id: ${ruleId}`);
  return def;
}