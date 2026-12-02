import { spawn, spawnSync } from "child_process";
import type {
  ChildProcessWithoutNullStreams,
  SpawnOptionsWithoutStdio,
  SpawnSyncOptionsWithStringEncoding,
  SpawnSyncReturns,
} from "child_process";
import fs from "fs";
import path from "path";

// How to invoke npm without a shell (loophole A: argument arrays only).
//
// - POSIX: `npm` is a real executable, found via PATH.
// - Windows: `npm` is npm.cmd, and spawning .cmd files fails on some Node
//   versions (EINVAL — observed 2026-12-02 on the maintainer's Windows
//   box, where both bare `npm` and `npm.cmd` fail via spawnSync). So run
//   npm's CLI through the current Node binary instead — exactly what
//   npm.cmd itself does (`node <nodeDir>/node_modules/npm/bin/npm-cli.js`).
function npmCommand(): { cmd: string; prefixArgs: string[] } {
  if (process.platform !== "win32") return { cmd: "npm", prefixArgs: [] };
  const cli = path.join(
    path.dirname(process.execPath),
    "node_modules",
    "npm",
    "bin",
    "npm-cli.js"
  );
  if (fs.existsSync(cli)) return { cmd: process.execPath, prefixArgs: [cli] };
  return { cmd: "npm.cmd", prefixArgs: [] };
}

export function spawnNpmSync(
  args: string[],
  options: SpawnSyncOptionsWithStringEncoding
): SpawnSyncReturns<string> {
  const { cmd, prefixArgs } = npmCommand();
  return spawnSync(cmd, [...prefixArgs, ...args], options);
}

export function spawnNpm(
  args: string[],
  options: SpawnOptionsWithoutStdio
): ChildProcessWithoutNullStreams {
  const { cmd, prefixArgs } = npmCommand();
  return spawn(cmd, [...prefixArgs, ...args], options);
}