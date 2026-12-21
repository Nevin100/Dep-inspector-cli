"use strict";

// Smoke test: calls all seven DepInspectorService methods with sample
// input and prints the results. Run from the repo root after a build:
//   npm run build && node graft/smoke.js
// The AWS key below is AWS's documented example key, not a real secret.

const { DepInspectorService } = require("./index.js");

// Every method returns JSON text (that is what goes over MCP). Parse it
// here so the printout below can pick fields.
const S = new Proxy(DepInspectorService, {
  get: (target, name) => (...args) => JSON.parse(target[name](...args)),
});

const packageJson = JSON.stringify(
  {
    name: "demo-app",
    version: "1.0.0",
    license: "MIT",
    scripts: { postinstall: "node scripts/setup.js" },
    dependencies: { express: "^4.19.2", request: "2.88.2", lodash: "*" },
  },
  null,
  2
);

const dockerfile = ["FROM node:latest", "WORKDIR /app", "COPY . .", "RUN npm install", 'CMD ["node", "index.js"]'].join("\n");

const workflow = [
  "on: pull_request_target",
  "jobs:",
  "  build:",
  "    runs-on: ubuntu-latest",
  "    steps:",
  "      - uses: actions/checkout@v4",
  "      - run: echo ${{ github.event.pull_request.title }}",
].join("\n");

const envFile = ["PORT=3000", "AWS_KEY=AKIAIOSFODNN7EXAMPLE", 'DB_PASSWORD = "hunter2hunter2"'].join("\n");

const policyJson = JSON.stringify({
  bannedPackages: ["request"],
  requiredFields: ["name", "license", "repository"],
  maxInstallScripts: 0,
  forbidWildcardVersions: true,
  allowedLicenses: ["MIT", "Apache-2.0"],
});

function show(title, value) {
  console.log(`\n===== ${title} =====`);
  console.log(JSON.stringify(value, null, 2));
}

function brief(r) {
  return { summary: r.summary, findings: r.findings.map((f) => `${f.severity} ${f.ruleId}: ${f.message}`) };
}

show("scanSecrets(.env)", { ...brief(S.scanSecrets(envFile)), evidence: S.scanSecrets(envFile).findings.map((f) => f.evidence) });
show("scanSupply(package.json)", brief(S.scanSupply(packageJson)));
show("scanDockerfile(Dockerfile)", brief(S.scanDockerfile(dockerfile)));
show("scanCI(workflow.yml)", brief(S.scanCI(workflow)));
const sbom = S.generateSBOM(packageJson);
show("generateSBOM(package.json)", {
  bomFormat: sbom.bomFormat,
  specVersion: sbom.specVersion,
  root: sbom.metadata.component,
  components: sbom.components,
});
show("evaluatePolicy(package.json, policy)", S.evaluatePolicy(packageJson, policyJson));
const sc = S.score(packageJson, dockerfile, workflow);
show("score(package.json, Dockerfile, workflow)", {
  score: sc.score,
  formula: sc.formula,
  breakdown: sc.breakdown,
  byScanner: sc.byScanner,
  notCovered: sc.notCovered,
});
