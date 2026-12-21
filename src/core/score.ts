/**
 * Security score (0-100) built only from the existing scanners' findings.
 * No hidden inputs: the formula is fixed and returned with every result.
 *
 *   score = max(0, 100 - 25*HIGH - 10*MEDIUM - 3*LOW)
 *
 * Scanners that run (content mode, no disk):
 *   - supply  : install scripts in package.json      (always)
 *   - secrets : the package.json text itself          (always)
 *   - docker  : a Dockerfile, if one is supplied      (optional)
 *   - ci      : a GitHub Actions workflow, if supplied (optional)
 *
 * Not covered: dependency vulnerabilities (needs npm audit + an install),
 * node_modules install scripts, git history. A high score means "no
 * findings in what was scanned", not "safe".
 */

import type { Finding, Scanner, Severity } from "./types.js";
import { parseManifest } from "./manifest.js";
import { rootInstallScriptFindings } from "./scanners/supply.js";
import { scanContentForSecrets } from "./scanners/secrets.js";
import { analyzeDockerfile } from "./scanners/docker.js";
import { analyzeWorkflow } from "./scanners/ci.js";

export const SCORE_MAX = 100;

export const SCORE_WEIGHTS: Record<Severity, number> = {
  HIGH: 25,
  MEDIUM: 10,
  LOW: 3,
};

export const SCORE_FORMULA = "max(0, 100 - 25*HIGH - 10*MEDIUM - 3*LOW)";

export interface ScoreInput {
  packageJsonContent: string;
  dockerfileContent?: string | undefined;
  /** Whether the build context has a .dockerignore. Default false, as in scan:docker. */
  dockerignoreExists?: boolean | undefined;
  workflowContent?: string | undefined;
}

export interface ScoreResult {
  score: number;
  maxScore: number;
  formula: string;
  breakdown: Record<Severity, { count: number; weight: number; points: number }>;
  totalDeduction: number;
  byScanner: Partial<Record<Scanner, number>>;
  scannersRun: Scanner[];
  notCovered: string[];
  findings: Finding[];
}

/** Pure scoring of an already-collected finding list. */
export function scoreFindings(findings: Finding[]): Pick<
  ScoreResult,
  "score" | "maxScore" | "formula" | "breakdown" | "totalDeduction"
> {
  const breakdown = {
    HIGH: { count: 0, weight: SCORE_WEIGHTS.HIGH, points: 0 },
    MEDIUM: { count: 0, weight: SCORE_WEIGHTS.MEDIUM, points: 0 },
    LOW: { count: 0, weight: SCORE_WEIGHTS.LOW, points: 0 },
  };
  for (const f of findings) breakdown[f.severity].count++;
  let totalDeduction = 0;
  for (const sev of ["HIGH", "MEDIUM", "LOW"] as const) {
    breakdown[sev].points = breakdown[sev].count * breakdown[sev].weight;
    totalDeduction += breakdown[sev].points;
  }
  return {
    score: Math.max(0, SCORE_MAX - totalDeduction),
    maxScore: SCORE_MAX,
    formula: SCORE_FORMULA,
    breakdown,
    totalDeduction,
  };
}

export function computeScore(input: ScoreInput): ScoreResult {
  const pkg = parseManifest(input.packageJsonContent);
  const findings: Finding[] = [];
  const scannersRun: Scanner[] = ["supply", "secrets"];

  findings.push(...rootInstallScriptFindings(pkg));
  findings.push(...scanContentForSecrets(input.packageJsonContent, "package.json"));

  if (input.dockerfileContent !== undefined) {
    scannersRun.push("docker");
    // Content mode cannot see the build context: the caller says whether
    // a .dockerignore exists (default false, same as scan:docker).
    findings.push(
      ...analyzeDockerfile(input.dockerfileContent, {
        dockerignoreExists: input.dockerignoreExists === true,
      })
    );
  }
  if (input.workflowContent !== undefined) {
    scannersRun.push("ci");
    findings.push(...analyzeWorkflow("workflow.yml", input.workflowContent));
  }

  const byScanner: Partial<Record<Scanner, number>> = {};
  for (const s of scannersRun) byScanner[s] = 0;
  for (const f of findings) byScanner[f.scanner] = (byScanner[f.scanner] ?? 0) + 1;

  const notCovered = [
    "dependency vulnerabilities (needs npm audit on an installed project)",
    "install scripts inside node_modules",
    "git history",
  ];
  if (input.dockerfileContent === undefined) notCovered.push("Dockerfile (not supplied)");
  if (input.workflowContent === undefined) notCovered.push("CI workflow (not supplied)");

  return {
    ...scoreFindings(findings),
    byScanner,
    scannersRun,
    notCovered,
    findings,
  };
}
