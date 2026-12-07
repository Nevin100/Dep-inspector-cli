# Changelog

## v2.4.0 — 2026-12-07

### Added

- **Python adapter (first non-JS ecosystem)** — `analyze` now also scans
  Python projects: `requirements.txt` and `Pipfile.lock` are parsed into
  the same normalised dependency list as npm, and pinned packages are
  checked against OSV.dev (`querybatch`, fixed versions enriched from the
  full vuln entries). Only exact `==` pins get a vulnerability lookup;
  unpinned packages are listed with a note. No pip package — the tool
  stays an npm CLI. Python findings use the same severity, baseline,
  SARIF, and JSON schema v1 as npm findings; `meta.ecosystem` is
  `"pypi"`. Offline or OSV unreachable → the scan still completes with a
  note, never a failed scan.
- **Multi-model AI router** — `src/utils/ai.ts` is now a provider router
  (Vercel AI SDK): Groq (default, `openai/gpt-oss-120b`), OpenRouter,
  OpenAI direct, Anthropic direct, and local Ollama (no key). Selection
  order: `--model` flag > `DEP_INSPECTOR_AI_PROVIDER` /
  `DEP_INSPECTOR_AI_MODEL` env vars > `.dep-inspector.json` > Groq
  default. `--ai --model` with no value opens an interactive picker
  (Ollama first when detected). No key and no local model → the scan runs
  normally and AI output is skipped with a provider-specific note. Only
  redacted previews are ever sent to any provider. The `groq-sdk`
  dependency is gone — Groq now goes through the AI SDK's
  OpenAI-compatible endpoint.
- **SBOM export (CycloneDX 1.6)** — `dep-inspector sbom` emits a Software
  Bill of Materials from the dependency tree (npm + Python, `pkg:npm` /
  `pkg:pypi` purls), with a `vulnerabilities` section from `npm audit` /
  OSV.dev. `--output <path>` writes the file; without it, JSON goes to
  stdout. Exits 3 only when no dependency files exist at all.
- **`scan:supply`** — audits `preinstall` / `install` / `postinstall`
  hooks across `node_modules` (HIGH) and the project's own `package.json`
  scripts (MEDIUM). Symlinked packages are skipped, not followed.
  Baseline-aware like every other finding command.
- **`scan:secrets --history`** — runs the existing secret patterns over
  every commit (`git log --all -p`, streamed natively — no gitleaks
  install). `--since` bounds large repos (`90d`, `2024-01-01`,
  `90 days ago`); an invalid `--since` is a usage error (exit 2), because
  git silently accepts bad dates and returns zero commits. Every finding
  reports file, commit hash, author, and date; the fix is rotate the key.
  HIGH history secrets are never baselined, like current-file secrets.
  Not a git repo / git missing → skipped (exit 3).

### Changed

- JSON schema v1 (additive, version stays 1): `supply` and `history`
  added to the scanner enums; `scan:supply` added to the command enum.
  `sbom` is not in the schema — it emits CycloneDX, not schema v1.
- `scan:secrets` and `scan:all` accept `--model [model]`; `--ai` help text
  now says BYOK.

## v2.3.0 — 2026-12-01

> v2.2.2 shipped 2026-12-02; its fixes are included here, listed under
> "Folded in from v2.2.2" below.

### Added

- **Finding model + JSON schema v1 (Phase 2)** — every scanner returns a
  shared `Finding` / `ScanResult`; `--json` prints exactly one JSON object
  (`schemaVersion: 1`, per-scanner `results`, `summary {high, medium, low,
  baselineSuppressed}`, `exitCode`). Schema: `docs/json-schema-v1.json`,
  documented in `docs/json-schema-v1.md`.
- **Baseline mode (Phase 3)** — `--update-baseline`, `--baseline`,
  `--baseline-file <path>`, `--strict` on `analyze`, `scan:secrets`,
  `scan:docker`, `scan:ci`, `scan:all`. Fingerprints are
  `sha256(scanner + rule + file + discriminator)`; HIGH secrets are never
  baselined; entries expire (HIGH 30d, MEDIUM 90d, LOW 180d), warn within
  14 days, and re-report with the note `baseline expired`. See the README's
  Baseline mode section.
- **SARIF 2.1.0 output (Phase 5)** — `--format sarif` on every
  finding-producing command. HIGH → error, MEDIUM → warning, LOW → note;
  relative `artifactLocation.uri`, `region.startLine`,
  `partialFingerprints` from the baseline fingerprint. Validated against
  the official SARIF 2.1.0 JSON Schema in `tests/sarif.test.ts`.
- **Security hardening (Phase 4)** — loopholes A, B, C, D, E, G, H, L:
  argument arrays only (no `exec`/`shell: true`), 2000-char line
  truncation, 1 MB file caps (secrets, Dockerfile, workflows), symlinks
  never followed, control characters stripped from every path/message,
  bounded walks (20,000 files, depth 20, 120 s) with a `Scan truncated`
  note, and a CI self-scan job that fails the build on HIGH.
- **CI self-scan job (loophole H)** — `.github/workflows/ci.yml` now runs
  the tool on its own repo (`analyze`, `scan:secrets --dir src`,
  `scan:ci`, all `--fail-on high`). `scan:secrets` is scoped to `src/`
  because `tests/fixtures` deliberately contains planted fake secrets.

### Fixed

- **D4** — `scan:all --json` printed one JSON document per scanner plus a
  banner, which no parser could read. It now prints one schema-v1 object.
- **D12** — `process.exit` lived inside library functions. It now lives
  only in `src/cli/`; commands return an outcome and the CLI exits once.
- **D4-adjacent** — dotenv v17 printed a rotating tip line to stdout on
  every load, breaking `--json` output in any directory with a `.env`
  file. dotenv now loads with `quiet: true`.
- **Groq model** — `llama-3.3-70b-versatile` was deprecated by Groq on
  2026-06-17 and shut down for free/dev tiers on 2026-08-16 (Enterprise
  only since), so `--ai` silently failed on free keys. The default model
  is now Groq's recommended replacement, `openai/gpt-oss-120b`.
- **analyze failure exit code 1 → 3** — a scan that could not run (e.g.
  `npm ls` / `npm audit` failed) now exits 3, distinct from "findings
  found" (1) and "usage error" (2).

### Changed

- **Terminal output: finding paths are now relative** to the project root
  (was: absolute). Required for SARIF `artifactLocation.uri` and baseline
  fingerprints; also stops leaking the machine's directory layout. The
  one intentional terminal-output change in this release — everything
  else (labels, counts, ordering, redaction) is byte-identical to v2.2.2.
- **Version source of truth** — `src/cli/version.ts` reads the version
  from `package.json`, so the two cannot drift.
- **npm helpers use `spawnSync` argument arrays** (was: fixed-string
  `execSync`). Same behavior; no shell is ever involved.

### Folded in from v2.2.2

Fix-and-tests release. No new features.

- **D2** — `scan:all --fail-on` was accepted and silently ignored. The
  flag is now forwarded to every finding-based scanner and the process
  exits once (code 1) at the end; invalid levels exit 2.
- **D5** — `scan:ports` flagged any database bound to `127.0.0.1` as
  publicly exposed (every IPv4 `ss` line has peer `0.0.0.0:*`). Exposure
  is now decided from the local-address column only; only wildcard binds
  (`0.0.0.0`, `*`, `[::]`) count as exposed. Socket listing no longer
  uses a shell string.
- **D6** — `scan:ci` skipped the hardcoded-secret check whenever the file
  contained any `${{` (i.e. almost every workflow). Workflows are now
  parsed as YAML and `env:`/`with:` values are checked one by one. New
  rules: `ci-missing-permissions` (MEDIUM) and script injection via
  `${{ github.event.* }}` / `github.head_ref` in `run:` (HIGH).
- **D9** — Vulnerability map was keyed by package name only, collapsing
  two installed versions of one package. It is now keyed by
  `name@version`, and fix suggestions no longer tell users to
  `npm install <transitive>@latest` (that can push a major bump past the
  parent's range) — they point at the direct parent or `npm audit fix`
  instead.
- **D10** — Secret previews showed the first 8 characters of the *line*,
  leaking key material when a line started with the secret. Previews now
  mask the matched span, showing at most its first 4 characters.
- **D11** — `scan:secrets` read whole files with no size cap and assumed
  `/` separators in ignore checks. Files over 1 MB are skipped, binary
  files (NUL byte in the first 8 KB) are skipped, and ignore matching is
  `path.sep`-safe.
- **D7** — `engines` said Node `>=16`, but commander 14 and ora 9 require
  Node `>=20`. Engines are now `>=20` and CI tests Node 20 and 22.
- **D1** — README documented baseline mode (`--baseline`,
  `--update-baseline`, `--baseline-file`) that did not exist in the code.
  The section was removed; baseline mode now ships (see above).
- **D3** — README documented `scan:all --report` (HTML report) that was
  never implemented and Commander rejects. Dropped, not implemented.
- **D8** — Vitest harness (`vitest run`, `pretest` builds first),
  fixtures (`clean-project`, `leaky-project` with fake keys only,
  `docker-bad`, `workflows-bad`), and `.github/workflows/ci.yml` (Node 20
  + 22 on ubuntu and windows).

## Not in this release

MCP server, package-manager adapters (pnpm/yarn/bun), `score`,
`scan:repo`, `scan:env`, watch mode, HTML `--report`, TUI, pre-commit
hook. See the README's "Not in this release" section.
