/**
 * Content-mode helpers for a package.json given as a string (no disk).
 * Used by score, policy and the Graftcode service. Pure.
 */

import semver from "semver";
import type { SbomComponent } from "./sbom.js";

/** Same cap the disk scanners use for one file. */
export const MAX_MANIFEST_CHARS = 1_048_576;

export type Manifest = Record<string, unknown>;

/**
 * Parse package.json content. Throws a plain Error with a clear message
 * on anything that is not a JSON object, so callers (CLI or MCP tool)
 * surface one readable reason.
 */
export function parseManifest(content: string): Manifest {
  if (typeof content !== "string") {
    throw new Error("packageJsonContent must be a string");
  }
  if (content.length > MAX_MANIFEST_CHARS) {
    throw new Error(`packageJsonContent is larger than ${MAX_MANIFEST_CHARS} characters`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    throw new Error("packageJsonContent is not valid JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("packageJsonContent must be a JSON object");
  }
  return parsed as Manifest;
}

export const DEPENDENCY_FIELDS = [
  "dependencies",
  "devDependencies",
  "optionalDependencies",
  "peerDependencies",
] as const;

export type DependencyField = (typeof DEPENDENCY_FIELDS)[number];

/** `{ name: range }` for one dependency field; non-string ranges dropped. */
export function depsOf(pkg: Manifest, field: DependencyField): Record<string, string> {
  const raw = pkg[field];
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return {};
  const out: Record<string, string> = {};
  for (const [name, range] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof range === "string") out[name] = range;
  }
  return out;
}

/**
 * Direct npm dependencies as SBOM components. A manifest holds ranges,
 * not installed versions: the version is the range only when the range
 * is an exact version ("1.2.3"); otherwise "unknown" (purl without a
 * version). The declared range is always kept in `declaredRange`.
 */
export function directComponents(
  pkg: Manifest,
  opts?: { includeDev?: boolean }
): SbomComponent[] {
  const fields: DependencyField[] = ["dependencies", "optionalDependencies"];
  if (opts?.includeDev === true) fields.push("devDependencies");
  const out: SbomComponent[] = [];
  for (const field of fields) {
    for (const [name, range] of Object.entries(depsOf(pkg, field))) {
      const exact = semver.valid(range);
      out.push({
        name,
        version: exact ?? "unknown",
        ecosystem: "npm",
        declaredRange: range,
      });
    }
  }
  return out;
}
