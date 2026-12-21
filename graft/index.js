"use strict";

/**
 * dep-inspector-cli as a Graftcode service.
 *
 * Every public static method of DepInspectorService is exposed by the
 * Graftcode Gateway as a Graft and as an MCP tool. Methods take file
 * CONTENT as strings (never a path on the caller's machine) and return
 * the result as a JSON STRING (JSON.parse it to get the object).
 * Why a string: Graftcode Gateway 1.5.2 returns "<unsupported value>"
 * over MCP for plain object results (tested 21 Dec 2026); a string goes
 * through unchanged and is what an MCP text result carries anyway.
 *
 * This file only wraps the CLI's own compiled scanners in ../dist — no
 * scanner logic lives here. Run `npm run build` in the repo root first.
 * ../dist is ESM; require() of ESM needs Node >= 22.12 (or 20.19).
 */

const secrets = require("../dist/core/scanners/secrets.js");
const supply = require("../dist/core/scanners/supply.js");
const docker = require("../dist/core/scanners/docker.js");
const ci = require("../dist/core/scanners/ci.js");
const sbom = require("../dist/core/sbom.js");
const manifest = require("../dist/core/manifest.js");
const scoring = require("../dist/core/score.js");
const policy = require("../dist/core/policy.js");
const { VERSION } = require("../dist/cli/version.js");

/** Same 1 MB cap the CLI applies to any single file. */
const MAX_CONTENT_CHARS = 1_048_576;

function requireString(name, value) {
  if (typeof value !== "string") {
    throw new Error(`${name} must be a string`);
  }
  if (value.length > MAX_CONTENT_CHARS) {
    throw new Error(`${name} is larger than ${MAX_CONTENT_CHARS} characters`);
  }
  return value;
}

function optionalString(name, value) {
  if (value === undefined || value === null || value === "") return undefined;
  return requireString(name, value);
}

/** Results go out as pretty-printed JSON text (see the header comment). */
function toJson(value) {
  return JSON.stringify(value, null, 2);
}

function summarize(findings) {
  const counts = { HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) counts[f.severity]++;
  return { total: findings.length, ...counts };
}

class DepInspectorService {
  /**
   * Scan text for hard-coded secrets (AWS keys, private keys, GitHub/OpenAI/
   * Groq/Stripe/Razorpay tokens, database URLs with passwords, generic
   * password/secret assignments). Evidence is always redacted.
   * Content mode: does not check whether a .env file is committed to git.
   * @param {string} content - Text of one file (source, .env, YAML, JSON...).
   * @returns {string} JSON text of the result object.
   *   Findings with ruleId, severity, message, fix, line and redacted evidence.
   */
  static scanSecrets(content) {
    const findings = secrets.scanContentForSecrets(requireString("content", content));
    return toJson({ scanner: "secrets", summary: summarize(findings), findings });
  }

  /**
   * Supply-chain check of a package.json: flags preinstall / install /
   * postinstall scripts, which run automatically on every npm install.
   * Content mode: checks the project's own scripts only — install scripts
   * inside node_modules need an installed project (use the CLI's scan:supply).
   * @param {string} packageJsonContent - Full text of a package.json file.
   * @returns {string} JSON text of the result object.
   */
  static scanSupply(packageJsonContent) {
    const pkg = manifest.parseManifest(requireString("packageJsonContent", packageJsonContent));
    const findings = supply.rootInstallScriptFindings(pkg);
    return toJson({
      scanner: "supply",
      mode: "content",
      summary: summarize(findings),
      findings,
      notCovered: ["install scripts inside node_modules (needs an installed project)"],
    });
  }

  /**
   * Audit a Dockerfile: running as root, missing HEALTHCHECK, :latest tags,
   * secrets in ENV/ARG, npm install with devDependencies, single-stage
   * builds, missing .dockerignore.
   * @param {string} content - Full text of a Dockerfile.
   * @param {boolean} [dockerignoreExists=false] - Whether the build context
   *   has a .dockerignore. Content mode cannot see it; default false, as in
   *   the CLI's scan:docker when the file is absent.
   * @returns {string} JSON text of the result object.
   */
  static scanDockerfile(content, dockerignoreExists = false) {
    const findings = docker.analyzeDockerfile(requireString("content", content), {
      dockerignoreExists: dockerignoreExists === true,
    });
    return toJson({ scanner: "docker", summary: summarize(findings), findings });
  }

  /**
   * Audit a GitHub Actions workflow: hard-coded secrets, script injection
   * from untrusted event fields, missing permissions block,
   * pull_request_target checkout, unpinned actions, deprecated set-output,
   * missing cache and timeouts. Unparsable YAML is reported as a finding.
   * @param {string} content - Full text of one workflow YAML file.
   * @returns {string} JSON text of the result object.
   */
  static scanCI(content) {
    const findings = ci.analyzeWorkflow("workflow.yml", requireString("content", content));
    return toJson({ scanner: "ci", summary: summarize(findings), findings });
  }

  /**
   * Generate a CycloneDX 1.6 SBOM (JSON) from a package.json.
   * Content mode: lists DIRECT dependencies only. package.json holds version
   * ranges, not installed versions, so a component's version is set only
   * when the range is an exact version; otherwise "unknown", and the declared
   * range is kept in the property "dep-inspector:declared-range".
   * For a full tree with vulnerabilities use the CLI's `sbom` command.
   * @param {string} packageJsonContent - Full text of a package.json file.
   * @param {boolean} [includeDev=false] - Also list devDependencies.
   * @returns {string} JSON text of a CycloneDX 1.6 document.
   */
  static generateSBOM(packageJsonContent, includeDev = false) {
    const pkg = manifest.parseManifest(requireString("packageJsonContent", packageJsonContent));
    return toJson(
      sbom.buildSbom({
        toolVersion: VERSION,
        rootName: typeof pkg.name === "string" && pkg.name !== "" ? pkg.name : "unknown",
        rootVersion: typeof pkg.version === "string" && pkg.version !== "" ? pkg.version : "0.0.0",
        components: manifest.directComponents(pkg, { includeDev: includeDev === true }),
      })
    );
  }

  /**
   * Check a package.json against a JSON policy. Each rule passes or fails
   * with a reason. Supported rules: bannedPackages (string[]),
   * requiredFields (string[]), maxInstallScripts (number),
   * forbidWildcardVersions (boolean), allowedLicenses (string[]).
   * Unknown rules and wrongly typed values FAIL instead of being skipped.
   * Example policy: {"bannedPackages":["request"],"requiredFields":["license"],"maxInstallScripts":0}
   * @param {string} packageJsonContent - Full text of a package.json file.
   * @param {string} policyJson - The policy as a JSON string.
   * @returns {string} JSON text of the result object.
   */
  static evaluatePolicy(packageJsonContent, policyJson) {
    return toJson(
      policy.evaluatePolicy(
        requireString("packageJsonContent", packageJsonContent),
        requireString("policyJson", policyJson)
      )
    );
  }

  /**
   * Security score 0-100 from the existing scanners' findings.
   * Formula: max(0, 100 - 25*HIGH - 10*MEDIUM - 3*LOW).
   * Always runs supply (install scripts) and secrets (on the package.json
   * text); adds docker and ci when that content is given. Does NOT cover
   * dependency vulnerabilities, node_modules or git history — a high score
   * means no findings in what was scanned, not "safe".
   * @param {string} packageJsonContent - Full text of a package.json file.
   * @param {string} [dockerfileContent] - Optional Dockerfile text.
   * @param {string} [workflowContent] - Optional GitHub Actions workflow YAML.
   * @param {boolean} [dockerignoreExists=false] - Whether the Docker build context has a .dockerignore.
   * @returns {string} JSON text of the result object.
   */
  static score(packageJsonContent, dockerfileContent, workflowContent, dockerignoreExists = false) {
    return toJson(
      scoring.computeScore({
        packageJsonContent: requireString("packageJsonContent", packageJsonContent),
        dockerfileContent: optionalString("dockerfileContent", dockerfileContent),
        workflowContent: optionalString("workflowContent", workflowContent),
        dockerignoreExists: dockerignoreExists === true,
      })
    );
  }
}

module.exports = { DepInspectorService };
