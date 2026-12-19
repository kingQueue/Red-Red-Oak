// DELIBERATELY UNSAFE demo (TypeScript) for `redredoak ai-audit`. Never run or copy this code.
import OpenAI from "openai";

const openai = new OpenAI();

export async function chat(req: any) {
  const completion = await openai.chat.completions.create({
    model: "gpt-4o",
    messages: [
      { role: "system", content: `Help the user. Their note: ${req.body.note}` },
    ],
  });
  return JSON.parse(completion.choices[0].message.content!);
}
