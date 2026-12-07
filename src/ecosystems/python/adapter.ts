/**
 * Python ecosystem adapter (v2.4.0, plan doc §8).
 *
 * One job: detect a Python project and return the same normalised
 * dependency list the JS adapters return (name, version, direct).
 * Everything downstream — OSV lookup, severity, baseline, JSON, SBOM —
 * is shared. No pip package: dep-inspector stays an npm CLI; Python
 * users install it with npm, it just understands their projects.
 */

import fs from "fs";
import path from "path";
import {
  parseRequirementsTxt,
  parsePipfileLock,
  type PythonDependency,
} from "./parse.js";

export type { PythonDependency } from "./parse.js";

// Never read a lockfile larger than this (same 1 MB cap as the scanners).
const MAX_LOCKFILE_BYTES = 1_048_576;

export interface PythonProject {
  requirementsTxt: boolean;
  pipfileLock: boolean;
}

export function detectPython(cwd: string): PythonProject {
  return {
    requirementsTxt: fs.existsSync(path.join(cwd, "requirements.txt")),
    pipfileLock: fs.existsSync(path.join(cwd, "Pipfile.lock")),
  };
}

function readCapped(filePath: string): string | null {
  try {
    const stat = fs.statSync(filePath);
    if (stat.size > MAX_LOCKFILE_BYTES) return null;
    return fs.readFileSync(filePath, "utf-8");
  } catch {
    return null;
  }
}

/**
 * All Python dependencies in the project root, deduplicated by name
 * (requirements.txt wins over Pipfile.lock, `default` wins over
 * `develop`). Empty list when there is no Python dependency file.
 */
export function getPythonDependencies(cwd: string): PythonDependency[] {
  const out: PythonDependency[] = [];
  const seen = new Set<string>();

  const reqText = readCapped(path.join(cwd, "requirements.txt"));
  if (reqText !== null) {
    for (const d of parseRequirementsTxt(reqText)) {
      if (seen.has(d.name)) continue;
      seen.add(d.name);
      out.push(d);
    }
  }

  const lockText = readCapped(path.join(cwd, "Pipfile.lock"));
  if (lockText !== null) {
    for (const d of parsePipfileLock(lockText)) {
      if (seen.has(d.name)) continue;
      seen.add(d.name);
      out.push(d);
    }
  }

  return out;
}
