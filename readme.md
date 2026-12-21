# dep-inspector-cli

> DevOps-grade dependency, security & infrastructure scanner for Node.js projects.

[![npm version](https://img.shields.io/npm/v/dep-inspector-cli)](https://www.npmjs.com/package/dep-inspector-cli)
[![npm downloads](https://img.shields.io/npm/dw/dep-inspector-cli)](https://www.npmjs.com/package/dep-inspector-cli)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![TypeScript](https://img.shields.io/badge/TypeScript-6.x-blue)](https://www.typescriptlang.org/)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://github.com/Nevin100/Dep-inspector-cli/pulls)

---

## What's new in v2

Version 2 transforms `dep-inspector` from a dependency analyzer into a full **DevOps security toolkit** — covering secrets, Docker, CI/CD pipelines, ports, and logging. All features work **without any API key**. AI insights are optional.

- **v2.2.1** — `--fail-on high|medium|low` exit codes on every finding-based command.
- **v2.3.0** — Shared finding model + JSON schema v1, baseline mode, SARIF
  output, security hardening (loopholes A–E, G, H, L). Includes the
  unreleased v2.2.2 fixes (test harness, `scan:all --fail-on`, ports, CI
  secrets, redaction) and Node.js >= 20.
- **v2.4.0** — First non-JS ecosystem: Python adapter (`requirements.txt`
  + `Pipfile.lock`, OSV.dev lookups). Multi-model AI router (Groq,
  OpenRouter, OpenAI, Anthropic, local Ollama — `--model`). CycloneDX
  SBOM export (`sbom`). `scan:supply` (install-hook audit).
  `scan:secrets --history` (git history secrets, with `--since`).

> Baseline mode and SARIF output are new in v2.3.0 — see
> [Baseline mode](#baseline-mode) and [SARIF output](#sarif-output).

---

## Features

| Command | What it does |
| --- | --- |
| `dep-inspector` | Dependency tree + vulnerability scan (v1), now npm + Python |
| `scan:secrets` | Detect hardcoded API keys, .env leaks, private keys |
| `scan:secrets --history` | Same patterns over every git commit (`--since` bounds it) |
| `scan:supply` | Audit preinstall/postinstall hooks in node_modules + package.json |
| `sbom` | CycloneDX 1.6 Software Bill of Materials (npm + Python) |
| `scan:docker` | Dockerfile security analysis |
| `scan:ci` | GitHub Actions workflow linting |
| `scan:ports` | Open port detection & process monitoring |
| `scan:logs` | Winston/Morgan/Pino logger health check |
| `scan:all` | Run everything, one report, one exit code |

---

## Graftcode service (MCP)

dep-inspector's scanners are also available as a **Graftcode** service in
[`graft/`](graft/README.md). The Graftcode Gateway exposes every public method
of `DepInspectorService` as a Graft and as an MCP tool, so any MCP client
(Claude, Cursor, …) can run the scanners directly — no hand-written MCP server.

| Method | What it does |
| --- | --- |
| `scanSecrets(content)` | Hard-coded secrets in any text |
| `scanSupply(packageJsonContent)` | Install-script audit from package.json |
| `scanDockerfile(content)` | Dockerfile security analysis |
| `scanCI(content)` | GitHub Actions workflow linting |
| `generateSBOM(packageJsonContent)` | CycloneDX 1.6 SBOM from package.json |
| `evaluatePolicy(packageJsonContent, policyJson)` | Policy rules checked against package.json |
| `score(packageJsonContent)` | 0–100 score from scanner findings |

```bash
docker build -f graft/Dockerfile -t dep-inspector-graft .
docker run --rm -p 80:80 dep-inspector-graft
# MCP: http://localhost:80/mcp · Vision UI: http://localhost:80/GV
```

Full details, examples and tested status: [`graft/README.md`](graft/README.md).

> Built with Graftcode as part of the Graftcode Impact Programme.

---

## Installation

```bash
npm install -g dep-inspector-cli
```

---

## Usage

### Dependency Analysis (v1)

```bash
dep-inspector                   # Full analysis
dep-inspector analyze           # Same, explicit subcommand
dep-inspector --depth 3         # Limit tree depth
dep-inspector --json            # Machine-readable output
dep-inspector --ai              # AI-powered insights (optional, BYOK)
dep-inspector --ai --model openrouter:claude-sonnet-4.5   # Pick a provider/model
dep-inspector --ai --model      # Interactive picker (Ollama first if detected)
```

Python projects work the same way — if the directory has a
`requirements.txt` or `Pipfile.lock`, its packages are checked against
OSV.dev and reported alongside the npm results. Only exact `==` pins get
a vulnerability lookup; unpinned packages are listed with a note.
No pip install, no Python needed — the tool stays an npm CLI.

### Security Scans (v2)

```bash
dep-inspector scan:secrets               # Scan current directory
dep-inspector scan:secrets --dir ./src   # Scan specific directory
dep-inspector scan:secrets --ai          # With AI explanations (optional)
dep-inspector scan:secrets --history     # + every git commit (rotate, don't just delete)
dep-inspector scan:secrets --history --since 90d   # Bound the history scan

dep-inspector scan:supply                # Install-hook audit (node_modules + package.json)

dep-inspector sbom                       # CycloneDX SBOM on stdout
dep-inspector sbom --output sbom.json    # Write it to a file

dep-inspector scan:docker                # Analyze Dockerfile
dep-inspector scan:docker --file ./docker/Dockerfile

dep-inspector scan:ci                    # Lint GitHub Actions workflows
dep-inspector scan:ci --dir .github/workflows

dep-inspector scan:ports                 # Check open ports

dep-inspector scan:logs                  # Logger health check

dep-inspector scan:all                   # Full DevOps scan
dep-inspector scan:all --json            # + JSON output
dep-inspector scan:all --ai              # + AI summary (optional)

dep-inspector scan:all --fail-on high    # Exit code 1 only on HIGH findings
```

---

## What gets detected

### `scan:secrets`

- AWS Access Keys & Secret Keys
- OpenAI, Groq, GitHub tokens
- Hardcoded JWT secrets
- MongoDB / PostgreSQL connection strings
- Stripe & Razorpay live keys
- Generic `password=` / `secret=` assignments
- `.env` files committed to git (checked via `git ls-files`, not filename guessing)
- `.env` missing from `.gitignore`
- Previews are redacted — full secrets never hit your terminal or CI logs

### `scan:secrets --history`

Runs the same secret patterns over every commit in git history
(`git log --all -p`, streamed — no gitleaks install needed). Findings
report the file, commit hash, author, and date. The fix is **rotate the
key** — deleting the line from current code is not enough, it is still in
history. Bound large repos with `--since` (`90d`, `2024-01-01`,
`90 days ago`). Not a git repo, or git missing → the scan is skipped
(exit 3), not reported clean.

### `scan:supply`

- `preinstall` / `install` / `postinstall` scripts in any installed
  dependency's `package.json` (HIGH — code that runs on `npm install`)
- The project's own install scripts in its root `package.json` (MEDIUM)
- Symlinked packages (pnpm-style stores) are skipped, not followed

### `sbom`

- CycloneDX 1.6, npm + Python components with `pkg:npm` / `pkg:pypi`
  purls, and a `vulnerabilities` section from `npm audit` / OSV.dev
- `--output <path>` writes the file; without it, JSON goes to stdout

- Container running as root (no non-root `USER`)
- Missing `HEALTHCHECK`
- `:latest` tag usage (non-reproducible builds)
- Secrets hardcoded in `ENV`/`ARG`
- Missing `.dockerignore`
- `npm install` without `--omit=dev` in production
- Single-stage builds (image size warning)

### `scan:ci`

- Hardcoded secrets in workflow YAML
- Deprecated `::set-output` command
- `pull_request_target` + `actions/checkout` (privilege escalation risk)
- Actions pinned to `@main` / `@latest` instead of a version
- Missing dependency cache
- No `timeout-minutes` (stuck jobs)
- Jobs missing `permissions:` (least-privilege)
- Script injection via `${{ github.event.* }}` / `github.head_ref` in `run:`

### `scan:ports`

- Lists all open/listening ports, deduplicated
- Flags database ports (Redis, MongoDB, PostgreSQL, MySQL) publicly exposed
- Flags FTP, Telnet, and other insecure services

### `scan:logs`

- Detects missing logger (console.log in production)
- Checks for `winston-daily-rotate-file` (log rotation)
- Container-aware: recommends stdout JSON logging instead of file transports when a Dockerfile is present
- Validates `LOG_LEVEL` environment variable (only when a real logger exists — no false positives for CLI tools)

---

## Output

All commands support `--json` for machine-readable output (schema v1,
see `docs/json-schema-v1.md`), and `--format sarif` for SARIF 2.1.0
(see [SARIF output](#sarif-output)):

```bash
dep-inspector scan:secrets --json > secrets-report.json
dep-inspector scan:all --json > full-report.json
dep-inspector scan:all --format sarif > results.sarif
```

Severity levels: `HIGH` · `MEDIUM` · `LOW`

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Clean (or only below-threshold findings) |
| 1 | Findings at/above `--fail-on` threshold |
| 2 | Invalid flag value (`--fail-on` level, `--since` date) |
| 3 | The scan itself could not run (e.g. `npm ls` / `npm audit` failed, not a git repo for `--history`) |

---

## Baseline mode

Already-triaged findings can be **baselined** — accepted for now, hidden from
output until they expire. Works on `analyze`, `scan:secrets` (including
`--history`), `scan:supply`, `scan:docker`, `scan:ci` and `scan:all`
(not `scan:ports` / `scan:logs`).

```bash
# Bless the current findings (writes .dep-inspector-baseline.json)
dep-inspector scan:all --update-baseline

# Enforce it: baselined findings are hidden, everything else still fails the build
dep-inspector scan:all --baseline --fail-on high

# Show everything, baseline ignored
dep-inspector scan:all --baseline --strict

# Use a different file (may live outside the project)
dep-inspector scan:secrets --baseline-file ./shared/baseline.json
```

How it works:

- The baseline file is `.dep-inspector-baseline.json` in the project root
  (keys sorted, 2-space indent — commit it to git). Each entry stores the
  finding's fingerprint, rule, severity, file, line, `blessedAt` and
  `reviewBy` dates. **Secret content is never stored** — not even a hash of it.
- Fingerprints are `sha256(scanner + rule + file + discriminator)`: the
  discriminator is `name@installedVersion` for dependencies, the occurrence
  index of that rule in that file for secrets, empty for Docker/CI. Moving a
  finding to another file, or upgrading a baselined package, reports it as
  new.
- **HIGH secrets are never baselined.** `--update-baseline` refuses them with
  a message, and a hand-edited baseline entry for one has no effect.
  (History secrets count as secrets — a HIGH key in an old commit is
  never baselined either.)
- Entries expire by severity: HIGH 30 days, MEDIUM 90 days, LOW 180 days.
  The tool warns when an entry expires within 14 days, and reports the
  finding again with the note `baseline expired` after its `reviewBy` date.
- `--update-baseline` merges: entries still present keep their `blessedAt`,
  missing entries are removed, new entries get fresh dates.
- The suppressed count is reported in terminal output and in JSON as
  `summary.baselineSuppressed` (see `docs/json-schema-v1.md`).

---

## SARIF output

Every finding-producing command accepts `--format sarif` and prints a
single SARIF 2.1.0 log to stdout (HIGH → error, MEDIUM → warning,
LOW → note). Upload it to GitHub code scanning with
`github/codeql-action/upload-sarif`:

```yaml
- name: Scan
  run: npx dep-inspector-cli scan:all --format sarif > results.sarif

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

Alerts then appear in the repository's Security tab. Each result carries
`partialFingerprints` from the baseline fingerprint, so the same finding
has the same identity in SARIF and in `.dep-inspector-baseline.json`.
Baselined findings are omitted from the SARIF output; the suppressed
count is in the run's `properties.baselineSuppressed`.

---

## Not in this release

Plainly, the v2.4.0 CLI release does **not** include: MCP server,
package-manager adapters (pnpm/yarn/bun), `score`, `scan:repo`,
`scan:env`, watch mode, HTML `--report`, TUI, or a pre-commit hook.
Those are later releases (see Roadmap).

Since then, an MCP server and `score` have arrived through the
[Graftcode service](#graftcode-service-mcp), not as CLI commands. The
TUI is still not built.

---

## AI Setup (optional)

The `--ai` flag sends redacted finding previews to an LLM for
human-readable explanations and fix suggestions. It is **completely
optional** — every scan works without it. Only redacted previews ever
leave your machine, and if no provider is available the scan runs
normally and skips AI output with a note.

Providers, in selection order — `--model` flag, then
`DEP_INSPECTOR_AI_PROVIDER` / `DEP_INSPECTOR_AI_MODEL` env vars, then
`.dep-inspector.json`, then Groq by default:

| Provider | Env var | Default model |
| --- | --- | --- |
| Groq (default) | `GROQ_API_KEY` | `openai/gpt-oss-120b` |
| OpenRouter | `OPENROUTER_API_KEY` | `anthropic/claude-sonnet-4.5` |
| OpenAI | `OPENAI_API_KEY` | `gpt-4o-mini` |
| Anthropic | `ANTHROPIC_API_KEY` | `claude-sonnet-4-5` |
| Ollama (local, no key) | — | `qwen2.5-coder:7b` |

```bash
# One provider is enough — pick yours
export GROQ_API_KEY=your_key_here
# export OPENROUTER_API_KEY=...
# export OPENAI_API_KEY=...
# export ANTHROPIC_API_KEY=...

dep-inspector scan:secrets --ai
dep-inspector scan:all --ai
dep-inspector analyze --ai --model ollama:qwen2.5-coder:7b   # local, free
dep-inspector analyze --ai --model                            # interactive picker
```

With no key and no Ollama running, AI is skipped with a note — the scan
still completes. `DEP_INSPECTOR_AI_PROVIDER=openai` pins a provider
without touching the flag. Get a free Groq key at
[console.groq.com](https://console.groq.com).

---

## CI/CD Integration

```yaml
# .github/workflows/security.yml
name: Security Scan

on: [push, pull_request]

jobs:
  dep-inspector:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install dep-inspector
        run: npm install -g dep-inspector-cli

      - name: Scan secrets
        run: dep-inspector scan:secrets --json > secrets.json

      - name: Scan dependencies
        run: dep-inspector --json > deps.json

      - name: Lint CI workflows
        run: dep-inspector scan:ci

      - name: Upload reports
        uses: actions/upload-artifact@v4
        with:
          name: dep-inspector-reports
          path: "*.json"
```

**Fail build on HIGH severity secrets:**

```bash
dep-inspector scan:secrets --fail-on high
```

---

## Project Structure

```
dep-inspector/
├── src/
│   ├── index.ts                   # thin entry — all wiring lives in cli/
│   ├── cli/
│   │   ├── index.ts               # commander setup (only place that exits)
│   │   ├── exit.ts                # exit codes, --fail-on, --format parsing
│   │   └── version.ts             # version, read from package.json
│   ├── commands/                  # thin adapters: core → renderers
│   │   ├── analyze.ts             # v1 dependency analysis
│   │   ├── scan-secrets.ts        # secrets & key scanner (+ --history)
│   │   ├── scan-supply.ts         # install-hook audit
│   │   ├── sbom.ts                # CycloneDX SBOM export
│   │   ├── scan-docker.ts         # Dockerfile analysis
│   │   ├── scan-ci.ts             # GitHub Actions linter
│   │   ├── scan-ports.ts          # port monitor
│   │   ├── scan-logs.ts           # logger health check
│   │   ├── scan-all.ts            # full scan orchestrator
│   │   └── baseline-flow.ts       # --baseline / --update-baseline wiring
│   ├── core/                      # pure scanners — no console, no exit
│   │   ├── types.ts               # Finding, ScanResult, limits
│   │   ├── rules.ts               # rule registry (stable ruleIds)
│   │   ├── sanitize.ts            # control-char stripping
│   │   ├── baseline.ts            # fingerprints, expiry, merge
│   │   ├── sbom.ts                # CycloneDX 1.6 builder
│   │   └── scanners/              # secrets, docker, ci, ports, logs, deps,
│   │                              # supply, history
│   ├── ecosystems/                # non-JS ecosystems (Python first)
│   │   └── python/                # requirements.txt + Pipfile.lock, OSV.dev
│   ├── render/
│   │   ├── terminal.ts            # terminal output (v2.2.2 look)
│   │   ├── json.ts                # JSON schema v1
│   │   └── sarif.ts               # SARIF 2.1.0
│   └── utils/
│       ├── ai.ts                  # multi-model router (Groq/OpenRouter/
│       │                          # OpenAI/Anthropic/Ollama, Vercel AI SDK)
│       ├── audit.ts               # npm audit wrapper (spawnSync args)
│       ├── deps.ts                # npm ls wrapper (spawnSync args)
│       ├── tree.ts                # tree printer
│       └── version.ts             # semver comparison
├── docs/
│   ├── json-schema-v1.md          # JSON output schema, human-readable
│   └── json-schema-v1.json        # JSON output schema, machine-readable
├── tests/
│   ├── fixtures/                  # clean-project, leaky-project (fake keys only),
│   │                              # docker-bad, workflows-bad, sarif-schema-2.1.0.json
│   └── *.test.ts                  # vitest regression tests
├── .github/workflows/ci.yml       # Node 20 + 22, ubuntu + windows; self-scan job
├── CHANGELOG.md
├── package.json
└── tsconfig.json
```

---

## Requirements

- Node.js >= 20
- npm in PATH
- An API key for your AI provider — only needed for `--ai` (see AI Setup);
  Ollama needs no key

---

## Tech Stack

- **TypeScript** — fully typed
- **Commander.js** — CLI argument parsing
- **Chalk** — colored output
- **Ora** — terminal spinners
- **Vercel AI SDK** — multi-model router (Groq / OpenRouter / OpenAI /
  Anthropic / Ollama)
- **Semver** — version comparison
- **YAML** — GitHub Actions workflow parsing
- **Vitest** — tests (dev only)

---

## Roadmap

- [x] `--format sarif` — findings straight into GitHub's Security tab
- [x] `scan:supply` — preinstall/postinstall hook audit across node_modules (supply-chain)
- [x] SBOM export (CycloneDX)
- [x] `scan:secrets --history` — scan git history for deleted-but-committed keys
- [ ] `score <package>` — dependency trust score before you `npm install`
- [ ] `scan:repo` — GitHub repo settings audit (branch protection, secret scanning, Dependabot)
- [ ] `scan:env` — `.env` vs `.env.example` drift detection

---

## Contributing

```bash
git clone https://github.com/Nevin100/Dep-inspector-cli
cd Dep-inspector-cli
npm install
npm run build
```

Pull requests welcome. For major changes, open an issue first.

---

## License

MIT © [Nevin Bali](https://github.com/Nevin100)