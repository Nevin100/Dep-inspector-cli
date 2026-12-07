import { Command } from "commander";
import { analyzeProject } from "../commands/analyze.js";
import { scanSecrets } from "../commands/scan-secrets.js";
import { scanDocker } from "../commands/scan-docker.js";
import { scanCI } from "../commands/scan-ci.js";
import { scanPorts } from "../commands/scan-ports.js";
import { scanLogs } from "../commands/scan-logs.js";
import { scanAll } from "../commands/scan-all.js";
import { runSbom } from "../commands/sbom.js";
import { scanSupply } from "../commands/scan-supply.js";
import { UsageError, exitCodeFor } from "./exit.js";
import type { CommandOutcome } from "./exit.js";
import { VERSION } from "./version.js";

// Version is read from package.json in the v2.3.0 release step so the two
// can never drift (playbook section 9, step 1). Until then it lives in
// ./version.ts — do not bump it outside a release.
export { VERSION };

const program = new Command();

program
  .name("dep-inspector")
  .description("DevOps-grade dependency & security toolkit")
  .version(VERSION);

// NOTE: --ai / --json / --fail-on are declared on the root program AND on
// subcommands. Commander assigns a shadowed option's value to the PARENT, so
// every action merges via cmd.optsWithGlobals() — otherwise --json/--fail-on
// silently stop working on subcommands.

async function run(outcome: Promise<CommandOutcome>): Promise<void> {
  try {
    process.exit(exitCodeFor(await outcome));
  } catch (err) {
    if (err instanceof UsageError) {
      console.error(err.message);
      process.exit(2);
    }
    throw err;
  }
}

// V1 — existing
function addBaselineOptions(cmd: Command) {
  return cmd
    .option("--update-baseline", "Bless current findings into .dep-inspector-baseline.json")
    .option("--baseline", "Suppress findings listed in .dep-inspector-baseline.json")
    .option("--baseline-file <path>", "Baseline file to read/write (default .dep-inspector-baseline.json)")
    .option("--strict", "Show all findings — ignore the baseline");
}

function addAnalyzeOptions(cmd: Command) {
  return addBaselineOptions(cmd)
    .option("--ai", "Enable AI insights (optional, BYOK)")
    .option("--model [model]", "AI model as provider:model, e.g. openrouter:claude-sonnet-4.5 (opens a picker when empty)")
    .option("--json", "Output as JSON")
    .option("--depth <number>", "Limit dependency tree depth", parseInt)
    .option("--fail-on <level>", "Exit 1 if findings at/above severity (high|medium|low)")
    .option("--format <format>", "Output format: terminal|json|sarif");
}

addAnalyzeOptions(program).action(async (_opts, cmd) => {
  await run(analyzeProject(cmd.optsWithGlobals()));
});
addAnalyzeOptions(
  program.command("analyze").description("Analyze dependencies (V1)")
).action(async (_opts, cmd) => {
  await run(analyzeProject(cmd.optsWithGlobals()));
});

// V2 — new scan commands
program
  .command("scan:secrets")
  .description("Scan for hardcoded secrets, API keys, .env leaks")
  .option("--dir <path>", "Directory to scan", ".")
  .option("--json", "Output as JSON")
  .option("--ai", "AI-powered explanation (optional, BYOK)")
  .option("--model [model]", "AI model as provider:model, e.g. ollama:qwen2.5-coder:7b (opens a picker when empty)")
  .option("--fail-on <level>", "Exit 1 if findings at/above severity (high|medium|low)")
  .option("--format <format>", "Output format: terminal|json|sarif")
  .option("--history", "Also scan git history for deleted-but-committed secrets")
  .option("--since <value>", "Bound --history (git --since value, e.g. 90d)")
  .option("--update-baseline", "Bless current findings into .dep-inspector-baseline.json")
  .option("--baseline", "Suppress findings listed in .dep-inspector-baseline.json")
  .option("--baseline-file <path>", "Baseline file to read/write (default .dep-inspector-baseline.json)")
  .option("--strict", "Show all findings — ignore the baseline")
  .action(async (_opts, cmd) => {
    await run(scanSecrets(cmd.optsWithGlobals()));
  });

program
  .command("scan:docker")
  .description("Analyze Dockerfile for security issues")
  .option("--file <path>", "Path to Dockerfile", "Dockerfile")
  .option("--json", "Output as JSON")
  .option("--fail-on <level>", "Exit 1 if findings at/above severity (high|medium|low)")
  .option("--format <format>", "Output format: terminal|json|sarif")
  .option("--update-baseline", "Bless current findings into .dep-inspector-baseline.json")
  .option("--baseline", "Suppress findings listed in .dep-inspector-baseline.json")
  .option("--baseline-file <path>", "Baseline file to read/write (default .dep-inspector-baseline.json)")
  .option("--strict", "Show all findings — ignore the baseline")
  .action(async (_opts, cmd) => {
    await run(scanDocker(cmd.optsWithGlobals()));
  });

program
  .command("scan:ci")
  .description("Lint GitHub Actions workflows for security & best practices")
  .option("--dir <path>", "Workflows directory", ".github/workflows")
  .option("--json", "Output as JSON")
  .option("--fail-on <level>", "Exit 1 if findings at/above severity (high|medium|low)")
  .option("--format <format>", "Output format: terminal|json|sarif")
  .option("--update-baseline", "Bless current findings into .dep-inspector-baseline.json")
  .option("--baseline", "Suppress findings listed in .dep-inspector-baseline.json")
  .option("--baseline-file <path>", "Baseline file to read/write (default .dep-inspector-baseline.json)")
  .option("--strict", "Show all findings — ignore the baseline")
  .action(async (_opts, cmd) => {
    await run(scanCI(cmd.optsWithGlobals()));
  });

program
  .command("scan:ports")
  .description("Check open ports and running processes")
  .option("--json", "Output as JSON")
  .option("--format <format>", "Output format: terminal|json|sarif")
  .action(async (_opts, cmd) => {
    await run(scanPorts(cmd.optsWithGlobals()));
  });

program
  .command("scan:logs")
  .description("Check Winston/Morgan logger configuration health")
  .option("--json", "Output as JSON")
  .option("--format <format>", "Output format: terminal|json|sarif")
  .action(async (_opts, cmd) => {
    await run(scanLogs(cmd.optsWithGlobals()));
  });

program
  .command("scan:all")
  .description("Run all scans and generate a full report")
  .option("--ai", "AI summary (optional, BYOK)")
  .option("--model [model]", "AI model as provider:model (opens a picker when empty)")
  .option("--json", "Output as JSON")
  .option("--fail-on <level>", "Exit 1 if findings at/above severity (high|medium|low)")
  .option("--format <format>", "Output format: terminal|json|sarif")
  .option("--update-baseline", "Bless current findings into .dep-inspector-baseline.json")
  .option("--baseline", "Suppress findings listed in .dep-inspector-baseline.json")
  .option("--baseline-file <path>", "Baseline file to read/write (default .dep-inspector-baseline.json)")
  .option("--strict", "Show all findings — ignore the baseline")
  .action(async (_opts, cmd) => {
    await run(scanAll(cmd.optsWithGlobals()));
  });

program
  .command("sbom")
  .description("Emit a CycloneDX Software Bill of Materials")
  .option("--output <path>", "Write the SBOM to a file instead of stdout")
  .action(async (_opts, cmd) => {
    await run(runSbom(cmd.optsWithGlobals()));
  });

program
  .command("scan:supply")
  .description("Audit preinstall/postinstall hooks (supply-chain)")
  .option("--json", "Output as JSON")
  .option("--fail-on <level>", "Exit 1 if findings at/above severity (high|medium|low)")
  .option("--format <format>", "Output format: terminal|json|sarif")
  .option("--update-baseline", "Bless current findings into .dep-inspector-baseline.json")
  .option("--baseline", "Suppress findings listed in .dep-inspector-baseline.json")
  .option("--baseline-file <path>", "Baseline file to read/write (default .dep-inspector-baseline.json)")
  .option("--strict", "Show all findings — ignore the baseline")
  .action(async (_opts, cmd) => {
    await run(scanSupply(cmd.optsWithGlobals()));
  });

program.parse();