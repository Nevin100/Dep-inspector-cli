import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  AI_PROVIDERS,
  analyzeWithAI,
  buildPickerOptions,
  DEFAULT_MODELS,
  detectOllama,
  hasAiCredentials,
  parseModelSpec,
  PROVIDER_KEY_ENV,
  resolveAiSelection,
  resolveModelFlag,
} from "../src/utils/ai.js";

// v2.4.0 Phase A: multi-model AI router. Pure selection logic is tested
// here; no live provider calls (no keys in CI, Ollama not guaranteed).

const KEY_ENVS = ["GROQ_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY"];
const savedEnv: Record<string, string | undefined> = {};

beforeEach(() => {
  for (const k of KEY_ENVS) {
    savedEnv[k] = process.env[k];
    delete process.env[k];
  }
  delete process.env["DEP_INSPECTOR_AI_PROVIDER"];
  delete process.env["DEP_INSPECTOR_AI_MODEL"];
});
afterEach(() => {
  for (const k of KEY_ENVS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
  delete process.env["DEP_INSPECTOR_AI_PROVIDER"];
  delete process.env["DEP_INSPECTOR_AI_MODEL"];
});

describe("parseModelSpec", () => {
  it("parses provider:model", () => {
    expect(parseModelSpec("openrouter:claude-sonnet-4.5")).toEqual({
      provider: "openrouter",
      model: "claude-sonnet-4.5",
    });
    expect(parseModelSpec("ollama:qwen2.5-coder:7b")).toEqual({
      provider: "ollama",
      model: "qwen2.5-coder:7b",
    });
  });

  it("bare provider name uses that provider's default model", () => {
    expect(parseModelSpec("anthropic")).toEqual({
      provider: "anthropic",
      model: DEFAULT_MODELS.anthropic,
    });
    expect(parseModelSpec("ollama")).toEqual({
      provider: "ollama",
      model: DEFAULT_MODELS.ollama,
    });
  });

  it("bare model name goes to Groq (the default provider)", () => {
    expect(parseModelSpec("gpt-4o-mini")).toEqual({ provider: "groq", model: "gpt-4o-mini" });
  });

  it("empty / provider-with-colon / unknown provider return null (caller falls back)", () => {
    expect(parseModelSpec("")).toBeNull();
    expect(parseModelSpec("groq:")).toBeNull();
    expect(parseModelSpec("bogus:xyz")).toBeNull();
  });
});

describe("DEFAULT_MODELS (llama-3.3-70b is dead — never the default)", () => {
  it("Groq default is openai/gpt-oss-120b", () => {
    expect(DEFAULT_MODELS.groq).toBe("openai/gpt-oss-120b");
    for (const p of AI_PROVIDERS) {
      expect(DEFAULT_MODELS[p]).not.toContain("llama-3.3-70b");
    }
  });
});

describe("resolveAiSelection precedence: flag > env > config > default", () => {
  it("defaults to Groq with no flag, env, or config", () => {
    expect(resolveAiSelection({})).toEqual({ provider: "groq", model: DEFAULT_MODELS.groq });
  });

  it("env provider wins over the default", () => {
    process.env["DEP_INSPECTOR_AI_PROVIDER"] = "openai";
    expect(resolveAiSelection({})).toEqual({ provider: "openai", model: DEFAULT_MODELS.openai });
  });

  it("env model wins over the provider default", () => {
    process.env["DEP_INSPECTOR_AI_PROVIDER"] = "openai";
    process.env["DEP_INSPECTOR_AI_MODEL"] = "gpt-4o";
    expect(resolveAiSelection({})).toEqual({ provider: "openai", model: "gpt-4o" });
  });

  it("config wins over the default, env wins over config, flag wins over both", () => {
    expect(resolveAiSelection({ config: { aiProvider: "anthropic" } })).toEqual({
      provider: "anthropic",
      model: DEFAULT_MODELS.anthropic,
    });
    process.env["DEP_INSPECTOR_AI_PROVIDER"] = "openai";
    expect(resolveAiSelection({ config: { aiProvider: "anthropic" } })).toEqual({
      provider: "openai",
      model: DEFAULT_MODELS.openai,
    });
    expect(
      resolveAiSelection({ model: "ollama:llama3.1", config: { aiProvider: "anthropic" } })
    ).toEqual({ provider: "ollama", model: "llama3.1" });
  });

  it("unparseable flag falls back to the Groq default", () => {
    expect(resolveAiSelection({ model: "" })).toEqual({
      provider: "groq",
      model: DEFAULT_MODELS.groq,
    });
  });

  it("reads real process.env when no env object is passed", () => {
    process.env["DEP_INSPECTOR_AI_PROVIDER"] = "anthropic";
    expect(resolveAiSelection({})).toEqual({
      provider: "anthropic",
      model: DEFAULT_MODELS.anthropic,
    });
  });
});

describe("hasAiCredentials", () => {
  it("Ollama needs no key; remote providers need their key env var", () => {
    expect(hasAiCredentials({ provider: "ollama", model: "x" })).toBe(true);
    expect(hasAiCredentials({ provider: "groq", model: "x" })).toBe(false);
    process.env["GROQ_API_KEY"] = "gsk_test";
    expect(hasAiCredentials({ provider: "groq", model: "x" })).toBe(true);
    expect(hasAiCredentials({ provider: "openai", model: "x" })).toBe(false);
    expect(PROVIDER_KEY_ENV.openai).toBe("OPENAI_API_KEY");
    expect(PROVIDER_KEY_ENV.anthropic).toBe("ANTHROPIC_API_KEY");
    expect(PROVIDER_KEY_ENV.openrouter).toBe("OPENROUTER_API_KEY");
  });
});

describe("analyzeWithAI graceful failure", () => {
  it("returns the failure string (never throws) with no credentials", async () => {
    const out = await analyzeWithAI("some findings", { model: "groq:openai/gpt-oss-120b" });
    expect(out).toBe("⚠️ AI analysis failed.");
  });

  it("returns the failure string for an unreachable Ollama model", async () => {
    const out = await analyzeWithAI("some findings", { model: "ollama:does-not-exist" });
    expect(out).toBe("⚠️ AI analysis failed.");
  });
});

describe("buildPickerOptions", () => {
  it("lists detected Ollama models first, then the remote providers", () => {
    const withOllama = buildPickerOptions(["llama3.1:latest", "qwen2.5-coder:7b"]);
    expect(withOllama[0]!.selection).toEqual({ provider: "ollama", model: "llama3.1:latest" });
    expect(withOllama[1]!.selection).toEqual({ provider: "ollama", model: "qwen2.5-coder:7b" });
    expect(withOllama[2]!.selection.provider).toBe("groq");
    expect(withOllama).toHaveLength(AI_PROVIDERS.length + 1);
  });

  it("with no Ollama detected, still offers the default local model first", () => {
    const without = buildPickerOptions([]);
    expect(without[0]!.selection).toEqual({ provider: "ollama", model: DEFAULT_MODELS.ollama });
    expect(without[1]!.selection).toEqual({ provider: "groq", model: DEFAULT_MODELS.groq });
    expect(without).toHaveLength(AI_PROVIDERS.length);
  });
});

describe("resolveModelFlag", () => {
  it("passes a string through and keeps undefined", async () => {
    expect(await resolveModelFlag("openai:gpt-4o-mini")).toBe("openai:gpt-4o-mini");
    expect(await resolveModelFlag(undefined)).toBeUndefined();
  });

  it("true opens the picker; non-TTY falls back to the Groq default", async () => {
    // vitest stdin is not a TTY, so the picker returns the default.
    expect(await resolveModelFlag(true)).toBe("groq:openai/gpt-oss-120b");
  });
});

describe("detectOllama", () => {
  it("returns detected model names from /api/tags (stubbed fetch)", async () => {
    const stubFetch = (async () => ({
      ok: true,
      status: 200,
      json: async () => ({ models: [{ name: "llama3.1:latest" }, { name: "qwen2.5-coder:7b" }] }),
    })) as unknown as typeof fetch;
    expect(await detectOllama(2000, stubFetch)).toEqual(["llama3.1:latest", "qwen2.5-coder:7b"]);
  });

  it("returns [] when the server is unreachable (stubbed fetch throws)", async () => {
    const stubFetch = (async () => {
      throw new Error("ECONNREFUSED");
    }) as unknown as typeof fetch;
    expect(await detectOllama(2000, stubFetch)).toEqual([]);
  });
});
