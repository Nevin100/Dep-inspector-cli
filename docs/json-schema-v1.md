# dep-inspector JSON output — schema v1

Every `dep-inspector` command accepts `--json` — except `sbom`, which
emits CycloneDX, not schema v1. In `--json` mode the CLI
prints **exactly one JSON object** to stdout and nothing else (spinners and
banners go to stderr or are suppressed), so `dep-inspector scan:all --json |
jq .` always works. This fixed the v2.2.x bug where `scan:all --json` printed
one JSON document per scanner plus a banner, which no parser could read
(defect D4).

The machine-readable schema is `docs/json-schema-v1.json` (JSON Schema
draft-07). `tests/json-schema.test.ts` validates real CLI output against it.

## Shape

```jsonc
{
  "schemaVersion": 1,
  "tool": "dep-inspector-cli",
  "version": "2.3.0",
  "command": "scan:all",            // analyze | scan:secrets | scan:docker
                                    // | scan:ci | scan:ports | scan:logs | scan:all
                                    // | scan:supply (v2.4.0)
  "results": [
    {
      "scanner": "secrets",         // deps | secrets | docker | ci | ports | logs
                                    // | supply | history (v2.4.0)
      "findings": [ { /* finding, see below */ } ],
      "skipped": "…",               // optional: scanner had nothing to scan
      "durationMs": 42
    }
  ],
  "summary": { "high": 1, "medium": 0, "low": 2, "baselineSuppressed": 0 },
  "exitCode": 1                     // 0 clean | 1 --fail-on breached
                                    // | 2 usage error | 3 scan could not run
}
```

## Finding

```jsonc
{
  "ruleId": "secrets-aws-access-key",   // stable kebab-case id, never renamed
  "scanner": "secrets",                  // scanner that produced it
  "severity": "HIGH",                   // HIGH | MEDIUM | LOW
  "message": "AWS Access Key found",    // human-readable, never a raw secret
  "fix": "Remove the key and rotate it.", // remediation hint (when known)
  "file": "src/config.js",              // relative to project root, POSIX
  "line": 3,                            // 1-based; 0 = whole-file finding
  "evidence": "const AWS_KEY = \"AKIA…[redacted]\";", // redacted snippet
  "meta": { "package": "lodash", "version": "4.17.20", "latest": "4.17.21" }
  // ^ scanner-specific detail; keys are free-form
}
```

Notes:

- **`file` is always relative** to the scanned project root. Terminal output
  shows the same relative paths (v2.2.x showed absolute paths — the one
  intentional terminal-output change in v2.3.0; relative paths are required
  for SARIF `artifactLocation.uri` and baseline fingerprints, and they do
  not leak the machine's directory layout).
- **`evidence` never contains a raw secret.** Values are masked at scan time
  (at most 4 characters shown). The JSON output is as safe to store or pipe
  as the terminal output.
- **`summary.baselineSuppressed`** counts findings hidden by the baseline
  (0 when no baseline is applied; see the README's Baseline mode section).
- **`exitCode` mirrors the process exit code**, so a CI step can read the
  field and the shell can read `$?` and get the same answer.
- **`skipped`** is informational (e.g. `Dockerfile not found at
  Dockerfile`, `No workflows directory found at .github/workflows`). A
  skipped scanner is not an error — `scan:all` still exits 0 on a clean
  project that simply has no Dockerfile.
- **Terminal-only data is not in the JSON.** The full open-port list
  (`scan:ports`) and the dependency tree (`analyze`) are printed to the
  terminal only; JSON carries the findings. (The tree is available via
  `--format sarif` in Phase 5 only as findings, not as a tree.)

## Versioning

`schemaVersion` is 1. It bumps only on a breaking change to this document
(renamed/removed fields, new required fields). Additive changes (new
optional fields, new `meta` keys, new ruleIds) do **not** bump it.
v2.4.0 added the `supply` and `history` scanner values and the
`scan:supply` command value — additive, so the version stays 1.
