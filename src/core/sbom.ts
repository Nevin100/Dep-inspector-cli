/**
 * CycloneDX SBOM builder (v2.4.0, plan doc §7).
 *
 * Pure: takes a normalised component list (npm + Python) and an
 * optional vulnerability list and returns a CycloneDX 1.6 document.
 * The command layer gathers the inputs; this file only shapes them.
 */

import type { Severity } from "./types.js";

export interface SbomComponent {
  name: string;
  version: string;
  ecosystem: "npm" | "pypi";
  /**
   * The range as declared in a manifest (e.g. "^5.6.2"), when the
   * component came from package.json content rather than an installed
   * tree. Emitted as a CycloneDX property, never as the version.
   */
  declaredRange?: string;
}

/** CycloneDX property name carrying a manifest's declared range. */
export const DECLARED_RANGE_PROPERTY = "dep-inspector:declared-range";

export interface SbomVuln {
  id: string;
  sourceName: string;
  sourceUrl?: string;
  severity: Severity;
  /** bom-ref of the affected component (`name@version`). */
  ref: string;
}

export const CYCLONEDX_SPEC_VERSION = "1.6";

/** `pkg:npm/%40scope/name@1.2.3` / `pkg:pypi/requests@2.31.0`. */
export function purlFor(
  ecosystem: "npm" | "pypi",
  name: string,
  version: string
): string {
  const encodedName = ecosystem === "npm" ? name.replace(/^@/, "%40") : name;
  const base = `pkg:${ecosystem}/${encodedName}`;
  return version === "unknown" ? base : `${base}@${version}`;
}

function cyclonedxSeverity(severity: Severity): string {
  if (severity === "HIGH") return "high";
  if (severity === "MEDIUM") return "medium";
  return "low";
}

export interface CycloneDxDocument {
  bomFormat: "CycloneDX";
  specVersion: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: { vendor: string; name: string; version: string }[];
    component: {
      type: "application";
      "bom-ref": string;
      name: string;
      version: string;
    };
  };
  components: {
    type: "library";
    "bom-ref": string;
    name: string;
    version: string;
    purl: string;
    properties?: { name: string; value: string }[];
  }[];
  vulnerabilities?: {
    id: string;
    source: { name: string; url?: string };
    ratings: { severity: string; method: string }[];
    affects: { ref: string }[];
  }[];
}

export function buildSbom(input: {
  toolVersion: string;
  rootName: string;
  rootVersion: string;
  components: SbomComponent[];
  vulnerabilities?: SbomVuln[] | undefined;
  now?: Date | undefined;
}): CycloneDxDocument {
  const seen = new Set<string>();
  const components: CycloneDxDocument["components"] = [];
  for (const c of input.components) {
    const ref = `${c.name}@${c.version}`;
    if (seen.has(ref)) continue;
    seen.add(ref);
    const comp: CycloneDxDocument["components"][number] = {
      type: "library",
      "bom-ref": ref,
      name: c.name,
      version: c.version,
      purl: purlFor(c.ecosystem, c.name, c.version),
    };
    if (c.declaredRange !== undefined) {
      comp.properties = [{ name: DECLARED_RANGE_PROPERTY, value: c.declaredRange }];
    }
    components.push(comp);
  }

  const doc: CycloneDxDocument = {
    bomFormat: "CycloneDX",
    specVersion: CYCLONEDX_SPEC_VERSION,
    version: 1,
    metadata: {
      timestamp: (input.now ?? new Date()).toISOString(),
      tools: [
        {
          vendor: "dep-inspector-cli",
          name: "dep-inspector-cli",
          version: input.toolVersion,
        },
      ],
      component: {
        type: "application",
        "bom-ref": `${input.rootName}@${input.rootVersion}`,
        name: input.rootName,
        version: input.rootVersion,
      },
    },
    components,
  };

  if (input.vulnerabilities !== undefined && input.vulnerabilities.length > 0) {
    doc.vulnerabilities = input.vulnerabilities.map((v) => ({
      id: v.id,
      source: {
        name: v.sourceName,
        ...(v.sourceUrl !== undefined ? { url: v.sourceUrl } : {}),
      },
      ratings: [
        { severity: cyclonedxSeverity(v.severity), method: "CVSSv3" },
      ],
      affects: [{ ref: v.ref }],
    }));
  }

  return doc;
}
