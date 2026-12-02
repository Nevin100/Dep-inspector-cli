import { describe, expect, it } from "vitest";
import fs from "fs";
import path from "path";
import { analyzeWorkflow } from "../src/commands/scan-ci.js";

// D6 regression: the old check skipped the whole secret scan when the file
// contained any "${{" — which is every real workflow. Secrets must be
// checked per value: a literal password is HIGH even next to ${{ secrets.X }}.

const BAD_WORKFLOW = fs.readFileSync(
  path.resolve(process.cwd(), "tests/fixtures/workflows-bad/deploy.yml"),
  "utf-8"
);
const GOOD_WORKFLOW = fs.readFileSync(
  path.resolve(process.cwd(), "tests/fixtures/workflows-bad/good.yml"),
  "utf-8"
);

describe("analyzeWorkflow (D6)", () => {
  it("flags a literal password HIGH even when ${{ secrets.X }} is present", () => {
    const issues = analyzeWorkflow("deploy.yml", BAD_WORKFLOW);
    const secret = issues.find(
      (i) => i.severity === "HIGH" && i.message.includes("password")
    );
    expect(secret).toBeDefined();
    expect(secret!.message).toMatch(/password/);
  });

  it("does NOT flag the ${{ secrets.API_TOKEN }} value itself", () => {
    const issues = analyzeWorkflow("deploy.yml", BAD_WORKFLOW);
    const apiToken = issues.filter((i) => i.message.includes("API_TOKEN"));
    expect(apiToken).toHaveLength(0);
  });

  it("flags script injection via ${{ github.event.* }} in run:", () => {
    const issues = analyzeWorkflow("deploy.yml", BAD_WORKFLOW);
    expect(
      issues.some((i) => i.severity === "HIGH" && i.message.includes("Script injection"))
    ).toBe(true);
  });

  it("flags @main pinning and missing permissions/timeout/cache", () => {
    const issues = analyzeWorkflow("deploy.yml", BAD_WORKFLOW);
    expect(issues.some((i) => i.message.includes("@main"))).toBe(true);
    expect(issues.some((i) => i.message.includes("permissions"))).toBe(true);
    expect(issues.some((i) => i.message.includes("timeout-minutes"))).toBe(true);
    expect(issues.some((i) => i.message.includes("caching"))).toBe(true);
  });

  it("clean workflow has no HIGH or MEDIUM issues", () => {
    const issues = analyzeWorkflow("good.yml", GOOD_WORKFLOW);
    expect(issues.filter((i) => i.severity !== "LOW")).toHaveLength(0);
  });

  it("a workflow using only ${{ secrets.X }} has no secret finding", () => {
    const content = [
      "name: CI",
      "on: [push]",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  build:",
      "    runs-on: ubuntu-latest",
      "    timeout-minutes: 5",
      "    permissions:",
      "      contents: read",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "      - uses: actions/cache@v4",
      "      - run: npm test",
      "        env:",
      "          TOKEN: ${{ secrets.TOKEN }}",
      "",
    ].join("\n");
    const issues = analyzeWorkflow("ok.yml", content);
    expect(issues.filter((i) => i.message.includes("secret"))).toHaveLength(0);
  });

  it("unparsable YAML falls back to a line-based secret check", () => {
    const content = [
      "name: Broken",
      "jobs: [unclosed",
      "  password: hunter2",
      "",
    ].join("\n");
    const issues = analyzeWorkflow("broken.yml", content);
    expect(issues.some((i) => i.message.includes("could not be parsed"))).toBe(true);
    expect(
      issues.some((i) => i.severity === "HIGH" && i.message.includes("password"))
    ).toBe(true);
  });
});