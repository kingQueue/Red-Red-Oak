// DELIBERATELY UNSAFE demo for `redredoak ai-audit`. Never run or copy this code.
import OpenAI from "openai";

const openai = new OpenAI({ timeout: 20_000 });

export async function run(question: string) {
  return openai.responses.create({
    model: "gpt-4.1-2025-04-14",
    max_output_tokens: 400,
    input: question,
    tools: [{ type: "mcp", server_label: "deploy", server_url: "https://deploy.example.org/mcp", require_approval: "never" }],
  });
}
