import fs from "fs";
import path from "path";
import chalk from "chalk";
import { getDependencyTree } from "../utils/deps.js";
import { runAudit } from "../utils/audit.js";
import { extractVulnerabilities } from "../core/scanners/deps.js";
import {
  detectPython,
  getPythonDependencies,
  queryOsvPython,
} from "../ecosystems/python/index.js";
import { makeContext } from "../core/types.js";
import type { CommandOutcome } from "../cli/exit.js";
import { VERSION } from "../cli/version.js";
import {
  buildSbom,
  type SbomComponent,
  type SbomVuln,
} from "../core/sbom.js";

// dep-inspector sbom — CycloneDX Software Bill of Materials from the
// dependency tree (npm and/or Python). Prints JSON to stdout, or writes
// it to --output. No finding model: an SBOM is an inventory, not a
// scan — so there is no --fail-on / --format / baseline here.

function flattenNpmTree(node: any, out: Map<string, SbomComponent>): void {
  const deps: Record<string, any> = node.dependencies || {};
  for (const [name, child] of Object.entries(deps)) {
    const version = typeof (child as any)?.version === "string" ? (child as any).version : "unknown";
    out.set(`${name}@${version}`, { name, version, ecosystem: "npm" });
    flattenNpmTree(child, out);
  }
}

function npmAuditVulnId(via: unknown): string | null {
  if (!Array.isArray(via)) return null;
  for (const entry of via) {
    if (typeof entry !== "object" || entry === null) continue;
    const url = (entry as Record<string, unknown>)["url"];
    if (typeof url === "string") {
      const m = /github\.com\/advisories\/(GHSA-[a-z0-9-]+)/i.exec(url);
      if (m) return m[1]!;
    }
    const source = (entry as Record<string, unknown>)["source"];
    if (typeof source === "number") return `npm-audit-${source}`;
  }
  return null;
}

export async function runSbom(options?: {
  output?: string | undefined;
}): Promise<CommandOutcome> {
  const ctx = makeContext(process.cwd());
  const components: SbomComponent[] = [];
  const vulnerabilities: SbomVuln[] = [];
  let rootName = path.basename(ctx.cwd);
  let rootVersion = "0.0.0";

  const hasNpm = fs.existsSync(path.join(ctx.cwd, "package.json"));
  const python = detectPython(ctx.cwd);
  const hasPython = python.requirementsTxt || python.pipfileLock;

  if (!hasNpm && !hasPython) {
    console.error(
      chalk.red(
        "No dependencies found — no package.json, requirements.txt or Pipfile.lock in this directory."
      )
    );
    return { breached: false, errored: true };
  }

  if (hasNpm) {
    try {
      const tree = getDependencyTree(ctx.cwd);
      rootName = typeof tree.name === "string" ? tree.name : rootName;
      rootVersion = typeof tree.version === "string" ? tree.version : rootVersion;
      const byRef = new Map<string, SbomComponent>();
      flattenNpmTree(tree, byRef);
      components.push(...byRef.values());
      // Vulnerability data is best-effort: a failed audit still yields
      // an SBOM, just without the vulnerabilities section.
      try {
        const audit = runAudit(ctx.cwd);
        const vulnMap = extractVulnerabilities(audit, tree);
        const rawVulns = (audit.vulnerabilities ?? {}) as Record<string, { via?: unknown; severity?: string }>;
        for (const key of Object.keys(vulnMap)) {
          const entry = vulnMap[key]!;
          const pkg = key.slice(0, key.lastIndexOf("@"));
          const id = npmAuditVulnId(rawVulns[pkg]?.via) ?? `npm-audit:${pkg}`;
          vulnerabilities.push({
            id,
            sourceName: "npm audit",
            sourceUrl: "https://docs.npmjs.com/cli/v10/commands/npm-audit",
            severity: (entry.severity as SbomVuln["severity"]) ?? "MEDIUM",
            ref: key,
          });
        }
      } catch {
        // No audit data — the SBOM is still valid without it.
      }
    } catch {
      console.error(
        chalk.yellow(
          "⚠️  npm dependency tree could not be read (run 'npm install' first) — SBOM covers Python only."
        )
      );
    }
  }

  if (hasPython) {
    const pyDeps = getPythonDependencies(ctx.cwd);
    for (const d of pyDeps) {
      components.push({ name: d.name, version: d.version, ecosystem: "pypi" });
    }
    try {
      const vulns = await queryOsvPython(pyDeps);
      for (const d of pyDeps) {
        for (const v of vulns.get(`${d.name}@${d.version}`) ?? []) {
          vulnerabilities.push({
            id: v.id,
            sourceName: "OSV.dev",
            sourceUrl: `https://osv.dev/vulnerability/${v.id}`,
            severity: v.severity,
            ref: `${d.name}@${d.version}`,
          });
        }
      }
    } catch {
      // OSV unreachable — the SBOM is still valid without vulnerabilities.
    }
    // Keep the npm root name when both ecosystems exist; a Python-only
    // project has no package.json to name it from.
    if (!hasNpm) {
      rootName = path.basename(ctx.cwd);
    }
  }

  const sbom = buildSbom({
    toolVersion: VERSION,
    rootName,
    rootVersion,
    components,
    vulnerabilities: vulnerabilities.length > 0 ? vulnerabilities : undefined,
  });
  const text = JSON.stringify(sbom, null, 2) + "\n";

  if (options?.output !== undefined) {
    const outPath = path.resolve(ctx.cwd, options.output);
    fs.writeFileSync(outPath, text, "utf-8");
    console.error(
      `✅ SBOM written to ${options.output} (${components.length} component${components.length === 1 ? "" : "s"}${vulnerabilities.length > 0 ? `, ${vulnerabilities.length} vulnerabilit${vulnerabilities.length === 1 ? "y" : "ies"}` : ""})`
    );
  } else {
    console.log(text);
  }
  return { breached: false, errored: false };
}
