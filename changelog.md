# Changelog

## Unreleased — v2.2.2

Fix-and-tests release. No new features; no version bump yet (bumped in the
release phase).

### Fixed

- **D2** — `scan:all --fail-on` was accepted and silently ignored. The flag
  is now forwarded to every finding-based scanner and the process exits once
  (code 1) at the end; invalid levels exit 2.
- **D5** — `scan:ports` flagged any database bound to `127.0.0.1` as publicly
  exposed (every IPv4 `ss` line has peer `0.0.0.0:*`). Exposure is now decided
  from the local-address column only; only wildcard binds (`0.0.0.0`, `*`,
  `[::]`) count as exposed. Socket listing no longer uses a shell string.
- **D6** — `scan:ci` skipped the hardcoded-secret check whenever the file
  contained any `${{` (i.e. almost every workflow). Workflows are now parsed
  as YAML and `env:`/`with:` values are checked one by one. New rules:
  `ci-missing-permissions` (MEDIUM) and script injection via
  `${{ github.event.* }}` / `github.head_ref` in `run:` (HIGH).
- **D9** — Vulnerability map was keyed by package name only, collapsing two
  installed versions of one package. It is now keyed by `name@version`, and
  fix suggestions no longer tell users to `npm install <transitive>@latest`
  (that can push a major bump past the parent's range) — they point at the
  direct parent or `npm audit fix` instead.
- **D10** — Secret previews showed the first 8 characters of the *line*,
  leaking key material when a line started with the secret. Previews now mask
  the matched span, showing at most its first 4 characters.
- **D11** — `scan:secrets` read whole files with no size cap and assumed `/`
  separators in ignore checks. Files over 1 MB are skipped, binary files
  (NUL byte in the first 8 KB) are skipped, and ignore matching is
  `path.sep`-safe.
- **D7** — `engines` said Node `>=16`, but commander 14 and ora 9 require
  Node `>=20`. Engines are now `>=20` and CI tests Node 20 and 22.

### Removed

- **D1** — README documented baseline mode (`--baseline`,
  `--update-baseline`, `--baseline-file`) that does not exist in the code.
  The section is removed; baseline mode is marked "coming in v2.3.0".
- **D3** — README documented `scan:all --report` (HTML report) that was
  never implemented and Commander rejects. Dropped, not implemented.

### Added

- **D8** — Vitest harness (`vitest run`, `pretest` builds first), fixtures
  (`clean-project`, `leaky-project` with fake keys only, `docker-bad`,
  `workflows-bad`), and `.github/workflows/ci.yml` (Node 20 + 22 on ubuntu
  and windows).

### Deferred (per playbook)

- **D4** (`scan:all --json` emits several JSON documents) — Phase 2.
- **D12** (`process.exit` inside library functions) — Phase 2.