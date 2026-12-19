"""Demo agent written the way `redredoak ai-audit` expects: the audit must report nothing here.

Shows the safe pattern for every rule: delimited untrusted input, allowlisted and approved tools
with audit records, validated tool results, a bounded loop with a budget and a deadline, a pinned
model with an explicit temperature, structured output, timeouts and fallbacks, redaction before
PHI leaves, and every model declared in .redredoak-ai.json.
"""
import logging
import time
from pathlib import Path

import anthropic
from pydantic import BaseModel

from approvals import require_approval
from phi import redact
from tools import tool

log = logging.getLogger("agent.audit")
client = anthropic.Anthropic(timeout=30, max_retries=3)

MODEL = "claude-sonnet-4-5-20250929"
SMALL_MODEL = "claude-haiku-4-5-20251001"
SYSTEM_PROMPT = (Path(__file__).parent / "prompts" / "system.md").read_text()
MAX_STEPS = 8
TOKEN_BUDGET = 50_000
DEADLINE_SECONDS = 120


class Answer(BaseModel):
    answer: str
    sources: list[str]


class ToolResult(BaseModel):
    ok: bool
    detail: str


@tool
def search_docs(query: str) -> str:
    """Search the public help center."""
    return f"results for {query}"


@tool
def close_ticket(ticket_id: str, actor: str) -> str:
    """Close a support ticket (asks a human first)."""
    approver = require_approval(f"close ticket {ticket_id}")
    log.info("close_ticket ticket=%s actor=%s approved_by=%s", ticket_id, actor, approver)
    return f"closed {ticket_id}"


def answer(question: str) -> Answer:
    try:
        resp = client.messages.parse(
            model=MODEL, max_tokens=1024, temperature=0, system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": f"<question>{question}</question>"}],
            output_format=Answer,
        )
    except anthropic.APIError:
        return Answer(answer="Sorry, I can't answer right now.", sources=[])
    return resp.parsed_output


def run_agent(task: str) -> None:
    messages = [{"role": "user", "content": f"<task>{task}</task>"}]
    spent, started = 0, time.monotonic()
    for step in range(MAX_STEPS):
        if spent > TOKEN_BUDGET or time.monotonic() - started > DEADLINE_SECONDS:
            break
        try:
            resp = client.messages.create(model=MODEL, max_tokens=1024, temperature=0,
                                          system=SYSTEM_PROMPT, messages=messages, tools=[])
        except anthropic.APIError:
            break
        spent += resp.usage.input_tokens + resp.usage.output_tokens
        if resp.stop_reason == "end_turn":
            break
        raw = dispatch(resp.content[-1].name, resp.content[-1].input)
        checked = ToolResult.model_validate(raw)
        messages.append({"role": "tool", "content": checked.model_dump_json()})


def route(ticket: str) -> str:
    try:
        resp = client.messages.create(model=SMALL_MODEL, max_tokens=5, temperature=0,
                                      messages=[{"role": "user", "content": "Classify the intent as "
                                                 "billing or other. <ticket>" + ticket + "</ticket>"}])
    except anthropic.APIError:
        return "other"
    return resp.content[0].text


def summarize_patient(patient: dict) -> str:
    safe = redact(patient)
    try:
        resp = client.messages.create(model=MODEL, max_tokens=512, temperature=0,
                                      messages=[{"role": "user", "content": f"<record>{safe}</record>"}])
    except anthropic.APIError:
        return ""
    return resp.content[0].text


def dispatch(name: str, args: dict) -> dict:
    return {"ok": True, "detail": name}
