import { describe, expect, it } from "vitest";
import fs from "fs";
import path from "path";
import { analyzeDockerfile } from "../src/commands/scan-docker.js";

const BAD = fs.readFileSync(
  path.resolve(process.cwd(), "tests/fixtures/docker-bad/Dockerfile"),
  "utf-8"
);
const GOOD = fs.readFileSync(
  path.resolve(process.cwd(), "tests/fixtures/clean-project/Dockerfile"),
  "utf-8"
);

describe("analyzeDockerfile", () => {
  it("flags root user, :latest, missing HEALTHCHECK in the bad fixture", () => {
    const issues = analyzeDockerfile(BAD);
    expect(issues.some((i) => i.severity === "HIGH" && i.message.includes("root"))).toBe(true);
    expect(issues.some((i) => i.message.includes(":latest"))).toBe(true);
    expect(issues.some((i) => i.message.includes("HEALTHCHECK"))).toBe(true);
  });

  it("finds no HIGH/MEDIUM issues in the clean fixture Dockerfile", () => {
    const issues = analyzeDockerfile(GOOD);
    // The clean fixture has a .dockerignore next to it in the repo, but
    // analyzeDockerfile checks process.cwd() — only assert on content rules.
    expect(issues.filter((i) => i.severity === "HIGH")).toHaveLength(0);
    expect(issues.filter((i) => i.severity === "MEDIUM")).toHaveLength(0);
  });
});