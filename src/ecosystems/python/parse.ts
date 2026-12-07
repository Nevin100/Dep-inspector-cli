/**
 * Python lockfile parsers (v2.4.0, plan doc §8).
 *
 * One job: read a Python dependency file and return a normalised list
 * (name, version, spec). Everything downstream — vulnerability lookup,
 * severity, baseline, JSON, SBOM — is shared with the npm path.
 *
 * Only exact pins (`==x.y.z`) get a concrete version: OSV.dev answers
 * exact-version queries, and a range (`>=2.0`, `~=1.4`) has no single
 * version to ask about. Unpinned entries keep version "unknown" and are
 * reported as data, not as vulnerabilities.
 */

export interface PythonDependency {
  /** PEP 503 normalised name (lowercase, runs of -_. collapsed to -). */
  name: string;
  /** Exact pinned version, or "unknown" when the spec is a range / absent. */
  version: string;
  /** Raw version spec as written ("" when unpinned). */
  spec: string;
  /** requirements.txt / Pipfile.lock `default` are direct; `develop` is not. */
  direct: boolean;
  source: "requirements.txt" | "Pipfile.lock";
}

export function normalizePythonName(name: string): string {
  return name.replace(/[-_.]+/g, "-").toLowerCase();
}

// `==1.2.3` is exact; `==1.2.*`, `>=1.0`, `~=1.4`, `!=1.0` are not.
const EXACT_PIN = /^==\s*([0-9][0-9A-Za-z.!+_-]*)$/;

function exactVersion(spec: string): string {
  const m = EXACT_PIN.exec(spec.trim());
  if (!m) return "unknown";
  if (m[1]!.includes("*")) return "unknown";
  return m[1]!;
}

/**
 * Parse requirements.txt content. Skips blank lines, comments, pip
 * options (-r, -c, -e, --index-url, …), direct URLs (`name @ https://…`)
 * and environment markers (`; python_version > "3.8"`).
 */
export function parseRequirementsTxt(
  text: string,
  source: "requirements.txt" = "requirements.txt"
): PythonDependency[] {
  const out: PythonDependency[] = [];
  for (const raw of text.split("\n")) {
    let line = raw.trim();
    if (line === "" || line.startsWith("#") || line.startsWith("-")) continue;
    // Strip an inline comment, then the environment marker.
    const hash = line.indexOf("#");
    if (hash >= 0) line = line.slice(0, hash).trim();
    const semi = line.indexOf(";");
    if (semi >= 0) line = line.slice(0, semi).trim();
    if (line === "") continue;
    // Direct URL installs (`name @ https://…`) have no registry version.
    if (line.includes(" @ ")) continue;
    // Bare VCS / URL installs (`git+https://…`, `https://…`, `file://…`)
    // have no package name to query — without this, `git+https://…`
    // parses as a bogus dependency named "git".
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(line)) continue;
    // Name is everything up to an extra bracket, a version operator, or
    // whitespace. Extras (`name[extra]==1.0`) are skipped.
    const m = /^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(.*)$/.exec(line);
    if (!m) continue;
    const name = normalizePythonName(m[1]!);
    const spec = (m[2] ?? "").trim();
    out.push({
      name,
      version: spec === "" ? "unknown" : exactVersion(spec),
      spec,
      direct: true,
      source,
    });
  }
  return out;
}

export interface PipfileLockPackage {
  version?: string;
  [key: string]: unknown;
}

/**
 * Parse Pipfile.lock content (JSON). `default` entries are direct,
 * `develop` entries are dev dependencies.
 */
export function parsePipfileLock(
  text: string,
  source: "Pipfile.lock" = "Pipfile.lock"
): PythonDependency[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return [];
  }
  if (typeof parsed !== "object" || parsed === null) return [];
  const root = parsed as Record<string, unknown>;
  const out: PythonDependency[] = [];
  for (const [section, direct] of [
    ["default", true],
    ["develop", false],
  ] as const) {
    const group = root[section];
    if (typeof group !== "object" || group === null) continue;
    for (const [rawName, entry] of Object.entries(
      group as Record<string, unknown>
    )) {
      if (typeof entry !== "object" || entry === null) continue;
      const versionField = (entry as PipfileLockPackage).version;
      const spec =
        typeof versionField === "string" ? versionField.trim() : "";
      out.push({
        name: normalizePythonName(rawName),
        version: spec === "" ? "unknown" : exactVersion(spec),
        spec,
        direct,
        source,
      });
    }
  }
  return out;
}
