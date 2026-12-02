import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["tests/**/*.test.ts"],
    environment: "node",
    testTimeout: 120000,
    // CLI-spawning tests run the real binary (node + npm ls/audit/view
    // with network calls). On Windows each invocation takes 8–30s+
    // (Defender + npm spawns), so the timeout must match runCli's own
    // 120s spawn timeout — the old 30s killed healthy tests mid-run.
  },
});