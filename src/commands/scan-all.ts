import { scanSecrets } from "./scan-secrets.js";
import { scanDocker }  from "./scan-docker.js";
import { scanCI }      from "./scan-ci.js";
import { scanPorts }   from "./scan-ports.js";
import { scanLogs }    from "./scan-logs.js";
import { analyzeProject } from "./analyze.js";
import { parseFailOn } from "../utils/exit.js";
import chalk from "chalk";

// D2: --fail-on used to be accepted by the CLI and then silently dropped —
// scanAll never forwarded it, so `scan:all --fail-on high` never failed.
// Now every finding-based scanner gets failOn with exitOnFail:false, the
// breaches are collected, and the process exits exactly once at the end.
export async function scanAll(options: { ai?: boolean; json?: boolean; failOn?: string }) {
  // Exits 2 on an invalid level, before any scanning starts.
  parseFailOn(options.failOn);

  console.log(chalk.bold.magenta("\n🚀 dep-inspector v2 — Full DevOps Scan\n"));
  console.log(chalk.gray("─".repeat(50)));

  const jsonOpt = options.json ? { json: true as const } : {};
  const aiOpt   = options.ai   ? { ai: true as const }   : {};
  const failOpt = options.failOn
    ? { failOn: options.failOn, exitOnFail: false as const }
    : {};

  let breached = false;
  breached = (await analyzeProject({ ai: false, ...jsonOpt, depth: 2, ...failOpt })) || breached;
  breached = (await scanSecrets({ dir: ".", ...jsonOpt, ...aiOpt, ...failOpt })) || breached;
  breached = (await scanDocker({ file: "Dockerfile", ...jsonOpt, ...failOpt })) || breached;
  breached = (await scanCI({ dir: ".github/workflows", ...jsonOpt, ...failOpt })) || breached;
  await scanPorts({ ...jsonOpt });
  await scanLogs({ ...jsonOpt });

  console.log(chalk.bold.magenta("\n✅ Full scan complete.\n"));

  if (breached) {
    if (!options.json) {
      console.log(chalk.red("\n❌ Failing: findings at or above --fail-on threshold"));
    }
    process.exit(1);
  }
}