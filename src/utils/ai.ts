import Groq from "groq-sdk";
import { config } from "dotenv";

// quiet: dotenv v17 prints a rotating "tip" line to stdout on every load —
// that breaks JSON.parse on --json output in any directory with a .env file.
config({ quiet: true });

const cache = new Map<string, string>();

export async function analyzeWithAI(input: string): Promise<string> {
  try {
    if (cache.has(input)) return cache.get(input)!;

    const client = new Groq({ apiKey: process.env["GROQ_API_KEY"] });

    const prompt = `
You are a senior software security engineer with 10+ years of experience.
Provide detailed and actionable insights for each issue found.

Analyze the following:
${input}

Respond in this format:
1. Issue
2. Impact
3. Security Risk
4. Fix
5. Alternative
`;

    const res = await client.chat.completions.create({
      // llama-3.3-70b-versatile was deprecated by Groq on 2026-06-17 and shut
      // down for free/dev tiers on 2026-08-16. Groq's recommended replacement.
      model: "openai/gpt-oss-120b",
      messages: [{ role: "user", content: prompt }],
      max_tokens: 500,
      temperature: 0.3,
    });

    const output = res.choices[0]?.message?.content?.trim() ?? "⚠️ No response";
    cache.set(input, output);
    return output;

  } catch {
    return "⚠️ AI analysis failed.";
  }
}