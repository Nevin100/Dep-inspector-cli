# dep-inspector-graft

dep-inspector-cli's scanners as a **Graftcode** service. The Graftcode
Gateway exposes every public static method of `DepInspectorService` as a
Graft and as an MCP tool. That gives you dep-inspector inside any MCP client
or Graftcode app, with no hand-written MCP server.

> Built with Graftcode as part of the Graftcode Impact Programme.

- **Content in, JSON text out.** Every method takes file *content* as a
  string, never a path on the caller's machine. Every method returns its
  result as a **JSON string** (pretty-printed). Over MCP this arrives as the
  tool's text result; in code, `JSON.parse()` it. Why a string: Graftcode
  Gateway 1.5.2 returned `<unsupported value>` over MCP for plain-object
  results (tested 21 Dec 2026).
- **No new scanner logic.** `index.js` wraps the CLI's own compiled scanners
  in `../dist`, the same code `dep-inspector scan:*` runs.
  `score` and `evaluatePolicy` are new in this service. They live in
  `src/core/score.ts` and `src/core/policy.ts` and have their own unit tests.

## Run

### With Docker (Graftcode Gateway)

Build from the **repository root**. The image needs `dist/` and the CLI's
runtime dependencies:

```bash
docker build -f graft/Dockerfile -t dep-inspector-graft .
docker run --rm -p 80:80 dep-inspector-graft
```

- MCP endpoint: `http://localhost:80/mcp`
- Graftcode Vision UI: `http://localhost:80/GV`

**Tested status (21 Dec 2026, Graftcode Gateway 1.5.2):**

| Check | Result |
|---|---|
| Image build (`docker build`) | Passed |
| Gateway startup | Loads the module (`Completed in 11–19s`), no errors in the log |
| `/` and `/GV` | Both return HTTP 200 and serve the same Vision page. Right after the "ready" log line they returned 404 for a few seconds, then 200. |
| MCP `initialize` | Works |
| MCP `tools/list` | Lists all 7 methods, with their JSDoc descriptions and parameters |
| MCP `tools/call` | All 7 methods return correct results |
| Errors | Thrown errors come back with `isError: true` and the message |

**Over MCP, the result is JSON-encoded twice.** The Gateway JSON-encodes
the string the method returns, so the tool's text is a quoted JSON string.
`JSON.parse` the text once to get the JSON string, then once more to get the
object. An LLM client reads it as is.

The Dockerfile has two stages. Stage 1 compiles the TypeScript with
`npm ci && npm run build`, then prunes dev dependencies. Stage 2 installs the
Graftcode Gateway (`gg`) and copies in `dist/`, `node_modules/`, the root
`package.json` (it marks `dist/*.js` as ES modules) and `graft/`.

### Locally, without Docker

```bash
npm ci && npm run build      # in the repo root
node graft/smoke.js          # calls all seven methods with sample input
```

`index.js` is CommonJS and loads the ESM `dist/` with `require()`. That needs
**Node ≥ 22.12** (or ≥ 20.19).

## Methods

Each example below shows the call, then a shortened version of the
**parsed** result, i.e. what `JSON.parse()` of the returned string gives.

### `scanSecrets(content)`
Hard-coded secrets in any text: AWS keys, private keys, GitHub, OpenAI, Groq,
Stripe and Razorpay tokens, database URLs with passwords, and generic
password/secret assignments. Evidence is always redacted.

```js
DepInspectorService.scanSecrets('AWS_KEY=AKIAIOSFODNN7EXAMPLE\nDB_PASSWORD = "hunter2hunter2"');
// { scanner: "secrets", summary: { total: 2, HIGH: 1, MEDIUM: 1, LOW: 0 },
//   findings: [{ ruleId: "aws-access-key", line: 1, evidence: "AWS_KEY=AKIA…[redacted]", ... }, ...] }
```

### `scanSupply(packageJsonContent)`
Flags `preinstall` / `install` / `postinstall` scripts. These run
automatically on every `npm install`.

```js
DepInspectorService.scanSupply('{"name":"demo","scripts":{"postinstall":"node setup.js"}}');
// { scanner: "supply", mode: "content", summary: { total: 1, MEDIUM: 1, ... },
//   findings: [{ ruleId: "supply-root-install-script", message: "Project runs a \"postinstall\" install script", ... }],
//   notCovered: ["install scripts inside node_modules (needs an installed project)"] }
```

### `scanDockerfile(content, dockerignoreExists = false)`
Flags running as root, a missing HEALTHCHECK, `:latest` tags, secrets in
ENV/ARG, `npm install` with devDependencies, single-stage builds and a
missing `.dockerignore`.

```js
DepInspectorService.scanDockerfile("FROM node:latest\nRUN npm install\n");
// { scanner: "docker", summary: { total: 6, HIGH: 1, MEDIUM: 2, LOW: 3 },
//   findings: [{ ruleId: "docker-no-nonroot-user", ... }, { ruleId: "docker-latest-tag", ... }, ...] }
```

### `scanCI(content)`
Audits a GitHub Actions workflow for:
- script injection from `${{ github.event.* }}`
- `pull_request_target` combined with checkout
- a missing `permissions:` block
- hard-coded secrets, unpinned actions and deprecated `set-output`
- missing cache and timeouts

```js
DepInspectorService.scanCI("on: pull_request_target\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo ${{ github.event.pull_request.title }}\n");
// { scanner: "ci", summary: { total: 5, HIGH: 2, MEDIUM: 1, LOW: 2 },
//   findings: [{ ruleId: "ci-script-injection", ... }, { ruleId: "ci-pull-request-target-checkout", ... }, ...] }
```

### `generateSBOM(packageJsonContent, includeDev = false)`
Builds a CycloneDX 1.6 SBOM from a package.json.

```js
DepInspectorService.generateSBOM('{"name":"demo","version":"1.0.0","dependencies":{"express":"^4.19.2","request":"2.88.2"}}');
// { bomFormat: "CycloneDX", specVersion: "1.6",
//   metadata: { component: { name: "demo", version: "1.0.0", ... }, ... },
//   components: [
//     { name: "express", version: "unknown", purl: "pkg:npm/express",
//       properties: [{ name: "dep-inspector:declared-range", value: "^4.19.2" }] },
//     { name: "request", version: "2.88.2", purl: "pkg:npm/request@2.88.2", ... } ] }
```

### `evaluatePolicy(packageJsonContent, policyJson)`
Checks a package.json against a JSON policy. Each rule passes or fails with
a reason.

| Rule | Value | Fails when |
|---|---|---|
| `bannedPackages` | `string[]` | a listed package is in dependencies, devDependencies, optionalDependencies or peerDependencies |
| `requiredFields` | `string[]` | a listed top-level field is missing or empty |
| `maxInstallScripts` | integer ≥ 0 | there are more preinstall/install/postinstall scripts than allowed |
| `forbidWildcardVersions` | `boolean` | `true` and a range is `*`, `x`, `latest` or `""` |
| `allowedLicenses` | `string[]` | `license` is missing or not in the list |

An **unknown rule, or a rule with the wrong value type, fails**. It is never
skipped, so a typo cannot switch a check off without anyone noticing. An
empty policy `{}` passes with zero rules.

```js
DepInspectorService.evaluatePolicy(
  '{"name":"demo","license":"MIT","dependencies":{"request":"2.88.2"}}',
  '{"bannedPackages":["request"],"allowedLicenses":["MIT"]}'
);
// { passed: false, summary: { total: 2, passed: 1, failed: 1 },
//   results: [
//     { rule: "bannedPackages", passed: false, reason: "Banned package(s) found: 1", details: ["request (dependencies)"] },
//     { rule: "allowedLicenses", passed: true, reason: "License MIT is allowed" } ] }
```

### `score(packageJsonContent, dockerfileContent?, workflowContent?, dockerignoreExists = false)`
A 0–100 security score built only from the scanners' findings above.

**Formula:**

```
score = max(0, 100 - 25 × HIGH - 10 × MEDIUM - 3 × LOW)
```

Which scanners run:

| Scanner | When it runs |
|---|---|
| `supply` | always |
| `secrets` (on the package.json text) | always |
| `docker` | only when `dockerfileContent` is passed |
| `ci` | only when `workflowContent` is passed |

The result returns the formula, the count and points per severity, the
findings per scanner, every finding, and a `notCovered` list.

```js
DepInspectorService.score('{"name":"demo","scripts":{"postinstall":"node setup.js"}}');
// { score: 90, maxScore: 100, formula: "max(0, 100 - 25*HIGH - 10*MEDIUM - 3*LOW)",
//   breakdown: { HIGH: { count: 0, weight: 25, points: 0 }, MEDIUM: { count: 1, weight: 10, points: 10 }, LOW: { ... } },
//   totalDeduction: 10, byScanner: { supply: 1, secrets: 0 }, scannersRun: ["supply", "secrets"],
//   notCovered: ["dependency vulnerabilities (...)", "install scripts inside node_modules", "git history", ...],
//   findings: [...] }
```

The repository's severity model has three levels: HIGH, MEDIUM and LOW.
There is no separate "critical" level. A high score means *no findings in
what was scanned*. It does **not** mean the project is safe: see the limits
below.

## Content-mode limits (read before trusting a result)

The service only sees the strings you pass in. Compared with the CLI:

| Method | What content mode cannot do | Use instead |
|---|---|---|
| `scanSecrets` | check whether a `.env` file is committed to git | `dep-inspector scan:secrets` |
| `scanSupply` | check install scripts *inside `node_modules`* (the HIGH, third-party layer) | `dep-inspector scan:supply` |
| `generateSBOM` | list transitive dependencies, installed versions or vulnerabilities. package.json holds ranges, so `version` is set only for an exact pin; otherwise it is `"unknown"` and the declared range is kept in a property. | `dep-inspector sbom` |
| `scanDockerfile` | see the build context. Pass `dockerignoreExists: true` if a `.dockerignore` exists. | `dep-inspector scan:docker` |
| `score` | include dependency vulnerabilities (needs `npm audit` on an installed project) or git history | `dep-inspector scan:all` |

All inputs are capped at 1 MB, the same cap the CLI applies to any file.
Invalid input throws an `Error` with a clear message, such as
`packageJsonContent is not valid JSON`.

## Known findings on this service's own Dockerfile

Running `scanDockerfile` on `graft/Dockerfile` (with `dockerignoreExists: true`)
reports two findings:

- **HIGH `docker-no-nonroot-user`**: the Gateway listens on port 80, a
  privileged port, so the image runs as root.
- **MEDIUM `docker-no-healthcheck`**: the Gateway's health endpoint is not
  verified yet, so no HEALTHCHECK has been added rather than guessing one.

Both are tracked to fix once the Gateway's port and health options are
confirmed.

## Tests

- `tests/graft.test.ts` calls all seven methods the way the Gateway does.
- `tests/score.test.ts` and `tests/policy.test.ts` unit-test the new logic.
- `tests/content-mode.test.ts` covers the pure helpers extracted from the
  scanners.
