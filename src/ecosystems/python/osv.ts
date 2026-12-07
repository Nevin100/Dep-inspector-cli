/**
 * OSV.dev vulnerability lookup for Python (PyPI) packages (v2.4.0,
 * plan doc §8: one vulnerability query path for every ecosystem).
 *
 * POST https://api.osv.dev/v1/querybatch — no API key, free. Only exact
 * pinned versions are queried; unpinned entries are the caller's job to
 * skip. Network failure throws: the caller degrades to "OSV lookup
 * unavailable" instead of failing the scan (the v2 principle that a
 * scan never crashes on a network error).
 */

import type { Severity } from "../../core/types.js";

export interface OsvVuln {
  /** e.g. GHSA-xxxx-yyyy-zzzz or CVE-2023-00000. */
  id: string;
  summary: string;
  severity: Severity;
  /** First `fixed` version from the affected ranges, when OSV reports one. */
  fixedVersion?: string;
}

interface OsvSeverityEntry {
  type?: string;
  score?: string;
}

interface OsvRangeEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

interface OsvAffected {
  ranges?: { events?: OsvRangeEvent[] }[];
}

interface OsvVulnEntry {
  id?: string;
  summary?: string;
  severity?: OsvSeverityEntry[];
  affected?: OsvAffected[];
}

const OSV_URL = "https://api.osv.dev/v1/querybatch";
const CHUNK_SIZE = 100;
const REQUEST_TIMEOUT_MS = 15_000;

/** CVSS score → severity. No score at all defaults to MEDIUM. */
export function severityFromCvss(score: number | null): Severity {
  if (score === null) return "MEDIUM";
  if (score >= 7) return "HIGH";
  if (score >= 4) return "MEDIUM";
  return "LOW";
}

function vulnFromEntry(entry: OsvVulnEntry): OsvVuln | null {
  const id = typeof entry.id === "string" ? entry.id : "";
  if (id === "") return null;
  let worst: number | null = null;
  for (const s of entry.severity ?? []) {
    const n = Number(s.score);
    if (Number.isFinite(n) && (worst === null || n > worst)) worst = n;
  }
  // querybatch responses carry no `affected` ranges — fixed versions are
  // enriched separately (see enrichFixedVersions). The ranges path is
  // kept for any caller that passes a full entry.
  const fixedVersion = fixedFromAffected(entry.affected);
  const vuln: OsvVuln = {
    id,
    summary: typeof entry.summary === "string" ? entry.summary : "",
    severity: severityFromCvss(worst),
  };
  if (fixedVersion !== undefined) vuln.fixedVersion = fixedVersion;
  return vuln;
}

function fixedFromAffected(affected: OsvAffected[] | undefined): string | undefined {
  for (const aff of affected ?? []) {
    for (const range of aff.ranges ?? []) {
      for (const ev of range.events ?? []) {
        if (typeof ev.fixed === "string" && ev.fixed !== "") {
          // OSV sometimes reports a commit hash as the "fixed" event
          // (40 hex chars) — that is not a pip-installable version.
          if (/^[0-9a-f]{40}$/i.test(ev.fixed)) continue;
          if (/^\d/.test(ev.fixed)) return ev.fixed;
        }
      }
    }
  }
  return undefined;
}

/**
 * Best-effort enrichment: GET /v1/vulns/<id> for each vuln found, to
 * fill in the fixed version from the full entry's affected ranges.
 * Runs in parallel with a short timeout; any failure just leaves the
 * fixed version unset (the fix falls back to generic upgrade advice).
 */
async function enrichFixedVersions(
  vulns: OsvVuln[],
  fetchFn: FetchFn,
  timeoutMs: number
): Promise<void> {
  const pending = vulns.filter((v) => v.fixedVersion === undefined).slice(0, 25);
  if (pending.length === 0) return;
  await Promise.all(
    pending.map(async (v) => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const res = await fetchFn(
          `https://api.osv.dev/v1/vulns/${encodeURIComponent(v.id)}`,
          { signal: controller.signal }
        );
        if (!res.ok) return;
        const data = (await res.json()) as { affected?: OsvAffected[] };
        const fixed = fixedFromAffected(data.affected);
        if (fixed !== undefined) v.fixedVersion = fixed;
      } catch {
        // Best-effort only.
      } finally {
        clearTimeout(timer);
      }
    })
  );
}

export type FetchFn = (
  input: string,
  init?: { method?: string; headers?: Record<string, string>; body?: string; signal?: AbortSignal }
) => Promise<{ ok: boolean; status: number; json: () => Promise<unknown> }>;

/**
 * Query OSV.dev for exact-version PyPI packages. Returns a map keyed by
 * `name@version` → vulnerabilities (empty array when OSV knows none).
 * Throws on network / HTTP failure — the caller decides how to degrade.
 */
export async function queryOsvPython(
  deps: { name: string; version: string }[],
  opts?: { fetchFn?: FetchFn | undefined; timeoutMs?: number | undefined }
): Promise<Map<string, OsvVuln[]>> {
  const fetchFn: FetchFn =
    opts?.fetchFn ?? (globalThis.fetch as unknown as FetchFn);
  const timeoutMs = opts?.timeoutMs ?? REQUEST_TIMEOUT_MS;
  const pinned = deps.filter((d) => d.version !== "unknown");
  const out = new Map<string, OsvVuln[]>();
  for (const d of pinned) out.set(`${d.name}@${d.version}`, []);

  for (let i = 0; i < pinned.length; i += CHUNK_SIZE) {
    const chunk = pinned.slice(i, i + CHUNK_SIZE);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let data: unknown;
    try {
      const res = await fetchFn(OSV_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          queries: chunk.map((d) => ({
            package: { name: d.name, ecosystem: "PyPI" },
            version: d.version,
          })),
        }),
        signal: controller.signal,
      });
      if (!res.ok) {
        throw new Error(`OSV.dev query failed (HTTP ${res.status})`);
      }
      data = await res.json();
    } finally {
      clearTimeout(timer);
    }
    const results = (data as { results?: { vulns?: OsvVulnEntry[] }[] } | null)
      ?.results;
    if (!Array.isArray(results)) continue;
    chunk.forEach((d, idx) => {
      const vulns = (results[idx]?.vulns ?? [])
        .map(vulnFromEntry)
        .filter((v): v is OsvVuln => v !== null);
      out.set(`${d.name}@${d.version}`, vulns);
    });
  }
  // Fixed versions live in the full vuln entries, not in querybatch
  // results — enrich them in parallel, best-effort.
  const allVulns = [...out.values()].flat();
  await enrichFixedVersions(allVulns, fetchFn, Math.min(timeoutMs, 8000));
  return out;
}
