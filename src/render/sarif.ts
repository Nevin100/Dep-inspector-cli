import type { Finding, ScanResult } from "../core/types.js";
import { computeFingerprints } from "../core/baseline.js";
import { rule } from "../core/rules.js";

/**
 * SARIF 2.1.0 output (--format sarif). One JSON object on stdout, like
 * --json. Levels: HIGH → error, MEDIUM → warning, LOW → note.
 * partialFingerprints carry the baseline fingerprint, so a SARIF result
 * and a baseline entry for the same finding share an identity.
 *
 * Validated against the official SARIF 2.1.0 JSON Schema in
 * tests/sarif.test.ts (fixture: tests/fixtures/sarif-schema-2.1.0.json).
 */

export const SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json";
export const SARIF_VERSION = "2.1.0";
export const TOOL_INFORMATION_URI = "https://github.com/Nevin100/Dep-inspector-cli";

const LEVEL: Record<string, string> = {
  HIGH: "error",
  MEDIUM: "warning",
  LOW: "note",
};

function pascalCase(ruleId: string): string {
  return ruleId
    .split("-")
    .map((w) => (w.length > 0 ? w.charAt(0).toUpperCase() + w.slice(1) : w))
    .join("");
}

export interface SarifLog {
  $schema: string;
  version: string;
  runs: {
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: {
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          help: { text: string };
          defaultConfiguration: { level: string };
        }[];
      };
    };
    results: {
      ruleId: string;
      level: string;
      message: { text: string };
      locations?: {
        physicalLocation: {
          artifactLocation: { uri: string };
          region?: { startLine: number };
        };
      }[];
      partialFingerprints: Record<string, string>;
    }[];
    properties?: { baselineSuppressed: number };
  }[];
}

export function buildSarifReport(input: {
  version: string;
  results: ScanResult[];
  baselineSuppressed?: number;
}): SarifLog {
  const allFindings: Finding[] = input.results.flatMap((r) => r.findings);
  const fingerprints = computeFingerprints(allFindings);

  const seenRules = new Map<string, { title: string; fix: string; level: string }>();
  const results: SarifLog["runs"][number]["results"] = [];

  for (const f of allFindings) {
    let title = f.message;
    let fix = f.fix;
    try {
      const def = rule(f.ruleId);
      title = def.title;
      fix = def.fix;
    } catch {
      // Unknown rule id: fall back to the finding's own message/fix.
    }
    const level = LEVEL[f.severity] ?? "warning";
    if (!seenRules.has(f.ruleId)) {
      seenRules.set(f.ruleId, { title, fix, level });
    }

    const messageText =
      f.baselineNote === "baseline expired" ? `${f.message} (baseline expired)` : f.message;

    const result: (typeof results)[number] = {
      ruleId: f.ruleId,
      level,
      message: { text: messageText },
      partialFingerprints: {
        "dep-inspector/v1": fingerprints.get(f) ?? "",
      },
    };

    // Location: the finding's file when known; dependency findings are
    // anchored on package.json; port/log findings have no file and carry
    // no location (valid SARIF — locations are optional).
    const uri = f.file ?? (f.scanner === "deps" ? "package.json" : undefined);
    if (uri !== undefined) {
      const physicalLocation: {
        artifactLocation: { uri: string };
        region?: { startLine: number };
      } = { artifactLocation: { uri } };
      if (f.line !== undefined && f.line > 0) {
        physicalLocation.region = { startLine: f.line };
      }
      result.locations = [{ physicalLocation }];
    }

    results.push(result);
  }

  const rules = [...seenRules.entries()].map(([id, def]) => ({
    id,
    name: pascalCase(id),
    shortDescription: { text: def.title },
    fullDescription: { text: def.title },
    help: { text: def.fix },
    defaultConfiguration: { level: def.level },
  }));

  return {
    $schema: SARIF_SCHEMA_URL,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: "dep-inspector-cli",
            version: input.version,
            informationUri: TOOL_INFORMATION_URI,
            rules,
          },
        },
        results,
        properties: { baselineSuppressed: input.baselineSuppressed ?? 0 },
      },
    ],
  };
}

export function renderSarif(report: SarifLog): void {
  console.log(JSON.stringify(report, null, 2));
}
