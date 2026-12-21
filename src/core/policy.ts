/**
 * Policy check: a JSON policy of named rules evaluated against
 * package.json content. Each rule passes or fails with a reason.
 *
 * Supported rules (all optional):
 *   bannedPackages          string[]  none of these in any dependency field
 *   requiredFields          string[]  top-level fields that must be present and non-empty
 *   maxInstallScripts       number    max preinstall/install/postinstall scripts
 *   forbidWildcardVersions  boolean   no "*", "x", "latest" or "" ranges
 *   allowedLicenses         string[]  package "license" must be one of these
 *
 * An unknown rule or a rule with the wrong value type FAILS (a typo must
 * never switch a check off silently). Pure.
 */

import { DEPENDENCY_FIELDS, depsOf, parseManifest, type Manifest } from "./manifest.js";
import { rootInstallScriptFindings } from "./scanners/supply.js";

export interface PolicyRuleResult {
  rule: string;
  passed: boolean;
  reason: string;
  details?: string[];
}

export interface PolicyResult {
  passed: boolean;
  summary: { total: number; passed: number; failed: number };
  results: PolicyRuleResult[];
}

export const POLICY_RULES = [
  "bannedPackages",
  "requiredFields",
  "maxInstallScripts",
  "forbidWildcardVersions",
  "allowedLicenses",
] as const;

const WILDCARD_RANGES = new Set(["*", "x", "X", "latest", ""]);

function isStringArray(v: unknown): v is string[] {
  return Array.isArray(v) && v.every((x) => typeof x === "string");
}

function invalid(rule: string, expected: string): PolicyRuleResult {
  return { rule, passed: false, reason: `Invalid value — expected ${expected}` };
}

function checkBanned(pkg: Manifest, value: unknown): PolicyRuleResult {
  const rule = "bannedPackages";
  if (!isStringArray(value)) return invalid(rule, "an array of package names");
  const banned = new Set(value);
  const hits: string[] = [];
  for (const field of DEPENDENCY_FIELDS) {
    for (const name of Object.keys(depsOf(pkg, field))) {
      if (banned.has(name)) hits.push(`${name} (${field})`);
    }
  }
  return hits.length === 0
    ? { rule, passed: true, reason: `None of ${value.length} banned package(s) found` }
    : { rule, passed: false, reason: `Banned package(s) found: ${hits.length}`, details: hits };
}

function isEmpty(v: unknown): boolean {
  if (v === undefined || v === null) return true;
  if (typeof v === "string") return v.trim() === "";
  if (Array.isArray(v)) return v.length === 0;
  if (typeof v === "object") return Object.keys(v).length === 0;
  return false;
}

function checkRequired(pkg: Manifest, value: unknown): PolicyRuleResult {
  const rule = "requiredFields";
  if (!isStringArray(value)) return invalid(rule, "an array of field names");
  const missing = value.filter((f) => isEmpty(pkg[f]));
  return missing.length === 0
    ? { rule, passed: true, reason: `All ${value.length} required field(s) present` }
    : { rule, passed: false, reason: `Missing or empty field(s): ${missing.join(", ")}`, details: missing };
}

function checkMaxInstallScripts(pkg: Manifest, value: unknown): PolicyRuleResult {
  const rule = "maxInstallScripts";
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    return invalid(rule, "a non-negative integer");
  }
  const scripts = rootInstallScriptFindings(pkg).map((f) => String(f.meta?.["script"]));
  const ok = scripts.length <= value;
  return {
    rule,
    passed: ok,
    reason: `${scripts.length} install script(s) found, limit ${value}`,
    ...(scripts.length > 0 ? { details: scripts } : {}),
  };
}

function checkWildcards(pkg: Manifest, value: unknown): PolicyRuleResult {
  const rule = "forbidWildcardVersions";
  if (typeof value !== "boolean") return invalid(rule, "true or false");
  if (!value) return { rule, passed: true, reason: "Rule disabled (false)" };
  const hits: string[] = [];
  for (const field of DEPENDENCY_FIELDS) {
    for (const [name, range] of Object.entries(depsOf(pkg, field))) {
      if (WILDCARD_RANGES.has(range.trim())) hits.push(`${name}@"${range}" (${field})`);
    }
  }
  return hits.length === 0
    ? { rule, passed: true, reason: "No wildcard version ranges" }
    : { rule, passed: false, reason: `Wildcard version range(s): ${hits.length}`, details: hits };
}

function checkLicenses(pkg: Manifest, value: unknown): PolicyRuleResult {
  const rule = "allowedLicenses";
  if (!isStringArray(value)) return invalid(rule, "an array of SPDX license ids");
  const license = pkg["license"];
  if (typeof license !== "string" || license.trim() === "") {
    return { rule, passed: false, reason: "package.json has no license field" };
  }
  return value.includes(license)
    ? { rule, passed: true, reason: `License ${license} is allowed` }
    : { rule, passed: false, reason: `License ${license} is not in the allowed list` };
}

const CHECKS: Record<(typeof POLICY_RULES)[number], (pkg: Manifest, v: unknown) => PolicyRuleResult> = {
  bannedPackages: checkBanned,
  requiredFields: checkRequired,
  maxInstallScripts: checkMaxInstallScripts,
  forbidWildcardVersions: checkWildcards,
  allowedLicenses: checkLicenses,
};

export function parsePolicy(policyJson: string): Record<string, unknown> {
  if (typeof policyJson !== "string") throw new Error("policyJson must be a string");
  let parsed: unknown;
  try {
    parsed = JSON.parse(policyJson);
  } catch {
    throw new Error("policyJson is not valid JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("policyJson must be a JSON object");
  }
  return parsed as Record<string, unknown>;
}

export function evaluatePolicy(packageJsonContent: string, policyJson: string): PolicyResult {
  const pkg = parseManifest(packageJsonContent);
  const policy = parsePolicy(policyJson);
  const results: PolicyRuleResult[] = [];
  for (const [key, value] of Object.entries(policy)) {
    const check = (CHECKS as Record<string, (p: Manifest, v: unknown) => PolicyRuleResult>)[key];
    if (check === undefined || !Object.prototype.hasOwnProperty.call(CHECKS, key)) {
      results.push({
        rule: key,
        passed: false,
        reason: `Unknown rule — not evaluated. Supported: ${POLICY_RULES.join(", ")}`,
      });
    } else {
      results.push(check(pkg, value));
    }
  }
  const passedCount = results.filter((r) => r.passed).length;
  return {
    passed: passedCount === results.length,
    summary: { total: results.length, passed: passedCount, failed: results.length - passedCount },
    results,
  };
}
