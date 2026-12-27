#!/usr/bin/env python3
"""AI audit: static checks for LLM and agent code, plus a supply-chain check of its dependencies.

    python redredoak.py ai-audit [PATH] [--changed-from REF] [--json] [--sarif FILE] [--summary]
    python aiaudit.py [PATH] ...                      (the same, without the rest of Red Red Oak)

Python is read through its syntax tree; JavaScript/TypeScript, prompt files and configs through
patterns. Nothing is executed and no model is contacted. The supply-chain rules (SC001, SC002,
supplychain.py) look dependencies up in OSV's malicious-package data when the network allows,
and always in a bundled list of known incidents.

Rules (AI001-AI018, WEB001-WEB018, SC001-SC002) are listed in RULES below, appsec.py and the
README; owasp.py maps them to the OWASP Top 10:2025 and the OWASP Top 10 for LLM Applications 2026
and writes the secondary OWASP report. Policy, the tool
allowlist, the model inventory and the eval gate live in .redredoak-ai.json at the audited root.

Standard library only. Exit codes: 0 = passed, 1 = blocked (a finding at or above fail_on),
2 = error.
"""
from __future__ import annotations

import argparse
import ast
import datetime as dt
import fnmatch
import json
import math
import os
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}
SCHEMA = 1
MANIFEST_NAME = ".redredoak-ai.json"

# id: (category, name, title, how to fix)
RULES: dict[str, tuple[str, str, str, str]] = {
    "AI001": ("security", "prompt-injection",
              "Untrusted input reaches a prompt without delimiting or sanitizing",
              "Keep instructions and untrusted text apart: never put user, web, tool or retrieved "
              "text in the system prompt; send it in its own message wrapped in tags such as "
              "<document>...</document>, or pass it through a sanitizer first."),
    "AI002": ("security", "tool-permission",
              "Agent tool without an allowlist entry, or with risky access and no human approval",
              "Declare every tool in .redredoak-ai.json under \"tools\" with a \"scope\" "
              "(read, write, delete, network, exec, payment) and set \"approval\": true (and "
              "enforce it in code) for anything that writes, deletes, spends or reaches the network."),
    "AI003": ("security", "secret-in-prompt",
              "Secret, internal URL or personal data in a prompt",
              "Prompts leak (logs, model providers, prompt-extraction attacks). Remove the value "
              "and fetch it in code at call time; never put credentials or PII in prompt text."),
    "AI004": ("security", "unvalidated-return-path",
              "Tool or API result fed back to the model without schema validation",
              "Validate tool output against a schema (Pydantic model_validate, jsonschema, zod) "
              "and whitelist the fields before returning it to the model."),
    "AI005": ("security", "excessive-agency",
              "Agent loop with no iteration cap, token/cost budget or timeout",
              "Bound every agent loop: a max step count, a token or cost budget, and a "
              "wall-clock deadline; stop and report when any is reached."),
    "AI006": ("reliability", "eval-gate",
              "Prompt or model changed but no passing eval run",
              "Run the eval suite on every prompt/model change and record the result in the file "
              "named by eval.results in .redredoak-ai.json, with a score at or above eval.threshold. "
              "With no eval data at all the gate is skipped (set require_eval to enforce it)."),
    "AI007": ("reliability", "version-pinning",
              "Floating model alias, unset temperature or inline prompt",
              "Pin an exact model version or dated snapshot, set temperature explicitly in "
              "production paths, and keep long prompts in versioned prompt files."),
    "AI008": ("reliability", "structured-output",
              "Model output parsed with regex/string splitting or eval instead of a schema",
              "Ask for structured output (response_format / tools / JSON schema) and parse it with "
              "a schema validator; never eval model output."),
    "AI009": ("reliability", "fallback-path",
              "Model call with no timeout, retry or fallback",
              "Set an explicit timeout, retry with backoff, and catch failures with a fallback "
              "model or a graceful degraded answer."),
    "AI010": ("cost", "token-budget",
              "Prompt grew past the allowed percentage or token budget",
              "Trim the prompt, or raise prompt_growth_pct / max_prompt_tokens in "
              ".redredoak-ai.json if the growth is intended."),
    "AI011": ("cost", "oversized-model",
              "Expensive model used for a simple classification/routing task",
              "Use a small, cheap model for classification, routing and yes/no decisions."),
    "AI012": ("compliance", "sensitive-data-egress",
              "PHI/PII sent to a third-party model API without a redaction step",
              "Redact or de-identify (redact(), Presidio, a de-identification service) before "
              "the call, or use a model covered by your BAA/DPA and declare it in the manifest."),
    "AI013": ("compliance", "audit-logging",
              "Tool that changes state with no audit log record",
              "Write an audit record for every state-changing action: what was done, by which "
              "agent/tool, with which arguments, and who or what approved it."),
    "AI014": ("compliance", "model-inventory",
              "Model in use but not declared in the model inventory",
              "Declare every model in .redredoak-ai.json under \"models\" (name, provider, "
              "version, data it touches). ai-inventory.json is generated as NIST AI RMF / "
              "ISO 42001 evidence."),
    "SC001": ("supply-chain", "malicious-package",
              "Dependency with a known malicious or compromised version",
              "Remove it or pin the safe version shown, rotate any secrets the build or "
              "developers' machines had, and check for the incident's indicators of compromise."),
    "SC002": ("supply-chain", "typosquat",
              "Dependency name is one typo away from a popular package",
              "Check the name: if you meant the popular package, install that instead."),
}

DEFAULTS: dict = {
    "fail_on": "HIGH",
    "exclude": [],
    "include_tests": False,
    "tools": None,               # {"name": {"scope": "read", "approval": false}} ; None = no allowlist
    "models": None,              # [{"name": ..., "provider": ..., "version": ..., "data": [...]}]
    "eval": None,                # {"results": "evals/results.json", "threshold": 0.8, "metric": "score"}
    "require_eval": False,       # True: a prompt/model change with no eval data fails (AI006); default skips
    "prompt_growth_pct": 25,
    "prompt_growth_min_tokens": 50,
    "max_prompt_tokens": 8000,
    "inline_prompt_chars": 600,
    "expensive_models": [r"opus", r"^o1(-pro)?$", r"^o3(-pro)?$", r"^gpt-4(\.5)?(-turbo|-32k)?$",
                         r"^gpt-5(\.\d+)?(-pro)?$", r"gemini-[\d.]+-pro", r"(-|^)ultra",
                         r"mistral-large", r"command-r-plus", r"405b"],
    "floating_models": [],       # extra model aliases you consider floating
    "supply_chain": True,
    "mcp": True,                 # find the MCP servers the code calls and check them (mcp-report.*)
    "mcp_registry": True,        # look them up in the official MCP Registry
    "mcp_connect_remote": False, # let the Cisco MCP Scanner connect to remote (https) MCP servers
    "mcp_scan_packages": True,   # with MCP_SCANNER_LLM_API_KEY: Cisco scans each npm/PyPI server package
    "mcp_first_party": [],       # your own MCP packages / hosts: no registry or package checks
    "osv": True,                 # look dependencies up on api.osv.dev (malicious-package data)
    "ignore": [],                # [{"rule": "AI007", "path": "glob", "reason": "...", "expires": "YYYY-MM-DD"}]
}

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build",
             ".tox", ".mypy_cache", ".pytest_cache", "site-packages", ".redredoak-backup",
             "reports", ".next", ".cache", "coverage", ".terraform"}
CODE_PY = {".py"}
CODE_JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
CONFIG_EXT = {".json", ".yaml", ".yml", ".toml"}
PROMPT_EXT = {".txt", ".md", ".prompt", ".prompty", ".j2", ".jinja", ".jinja2", ".tmpl",
              ".hbs", ".mustache", ".yaml", ".yml", ".json"}
LOCK_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock",
              "uv.lock", "npm-shrinkwrap.json", "composer.lock", "Cargo.lock"}
MAX_FILE = 1_000_000
TEST_RE = re.compile(r"(^|/)(tests?|__tests__|spec|testdata|fixtures?)/|(^|/)test_[^/]*\.py$|"
                     r"_test\.py$|(^|/)conftest\.py$|\.(test|spec)\.[jt]sx?$")


class AuditError(Exception):
    pass


# --------------------------------------------------------------------------- patterns

LLM_CALL_RE = re.compile(
    r"(chat\.completions\.(create|parse|stream)|(^|\.)completions\.create|responses\.(create|parse|stream)"
    r"|messages\.(create|stream)|generate_content(_async|_stream)?|ChatCompletion\.a?create"
    r"|^ollama\.(chat|generate)|^litellm\.a?completion|^a?completion|\.converse(_stream)?"
    r"|invoke_model)$")
LLM_METHODS = {"invoke", "ainvoke", "predict", "apredict", "stream", "astream", "batch", "abatch",
               "ask", "complete", "acomplete", "generate", "agenerate", "run", "arun", "chat"}
LLM_RECEIVER_RE = re.compile(r"(^|_)(llm|chat_?model|chat|gpt|claude|gemini|openai|anthropic|chain|"
                             r"agent|lm|model_client|ai_client)s?\d*$", re.I)
STRUCTURED_KW = {"response_format", "text_format", "output_type", "response_schema", "tools",
                 "tool_choice", "functions", "function_call", "format", "response_mime_type",
                 "output_schema", "schema", "json_schema"}
SYSTEM_KW = {"system", "instructions", "system_instruction", "system_prompt", "preamble"}
MSG_KW = {"messages", "contents", "input", "prompt", "prompts", "query", "text", "inputs", "message"}

USER_PARAM_RE = re.compile(
    r"^(user_?\w*|query|question|q|message|msg|text|input_text|user_input|comment|body|content|"
    r"document|doc|docs|documents|chunk|chunks|passage|passages|page|page_text|html|email_body|"
    r"search_results?|results?|context|observation|tool_output|tool_result|web_\w*|untrusted\w*|"
    r"payload|request_data|retrieved\w*|snippets?)$", re.I)
SOURCE_CALL_RE = re.compile(
    r"(^input$|(^|\.)(requests|httpx|aiohttp|urllib3?|session|client)\.(get|post|put|patch|request|fetch)$|urlopen$|\.similarity_search\w*$|"
    r"\.max_marginal_relevance_search$|\.a?get_relevant_documents$|^retriever\.|\.retrieve$|"
    r"(^|\.)(web_search|search_web|fetch_url|fetch_page|scrape\w*|crawl\w*|browse\w*|read_url|"
    r"get_page|run_tool|call_tool|execute_tool|invoke_tool)$|^sys\.stdin|\.recv$|\.get_text$|"
    r"BeautifulSoup$|\.(text_input|text_area|chat_input)$|read_email|get_message)")
SOURCE_ROOTS = {"request", "req", "flask"}
REQUEST_ATTRS = {"args", "form", "json", "values", "data", "files", "cookies", "headers", "body",
                 "query", "params", "GET", "POST", "query_params", "path_params", "get_json",
                 "stream", "get_data", "view_args", "url", "full_path", "query_string"}
EVENT_KEYS = {"body", "queryStringParameters", "pathParameters", "headers", "multiValueQueryStringParameters"}


def _request_data(n) -> bool:
    """request.args[...], req.body.x, event["body"]: data that came from the client."""
    chain = []
    while isinstance(n, (ast.Attribute, ast.Subscript, ast.Call)):
        if isinstance(n, ast.Attribute):
            chain.append(n.attr)
            n = n.value
        elif isinstance(n, ast.Subscript):
            chain.append(n.slice.value if isinstance(n.slice, ast.Constant) else None)
            n = n.value
        else:
            n = n.func
    if not isinstance(n, ast.Name) or not chain:
        return False
    first = chain[-1]
    if n.id == "flask" and len(chain) > 1:
        return chain[-1] == "request" and chain[-2] in REQUEST_ATTRS
    if n.id in ("request", "req"):
        return first in REQUEST_ATTRS
    return n.id == "event" and first in EVENT_KEYS
SANITIZER_RE = re.compile(r"(sanitiz|escape|delimit|quote_untrusted|wrap_untrusted|fence|redact|"
                          r"strip_injection|guard|bleach|clean_input|spotlight|xml_wrap|tag_wrap)", re.I)
DELIM_RE = re.compile(r"(</[A-Za-z_][\w:.-]*\s*>|```|\"\"\"|'''|<<<|>>>|"
                      r"\b(BEGIN|END)[ _](UNTRUSTED|USER|DOCUMENT|CONTEXT|INPUT|DATA)\b|\{\{\{)")
VALIDATE_RE = re.compile(r"(model_validate|parse_obj|parse_raw|validate|TypeAdapter|jsonschema|"
                         r"schema\.load|safe_?parse|Schema$|conform|whitelist|allowlist)", re.I)
REDACT_RE = re.compile(r"(redact|deidentif|de_identif|anonymi|pseudonymi|mask|scrub|presidio|"
                       r"hash_pii|tokenize_pii|strip_phi|remove_pii)", re.I)
APPROVAL_RE = re.compile(r"(approv|confirm|human_in_the_loop|require_human|ask_human|ask_user|"
                         r"request_permission|interrupt\b|needs_review)", re.I)
AUDIT_RE = re.compile(r"((^|\.)(log|logger|logging|audit\w*|record_action|emit_audit|track_event)"
                      r"(\.|$)|\.(info|warning|error|critical|log|audit|exception)$)")
RETRY_RE = re.compile(r"(retry|backoff|tenacity|stamina|circuit|fallback)", re.I)
TOOL_DECOR_RE = re.compile(r"(^|\.)(tool|function_tool|register_tool|kernel_function|ai_function|"
                           r"ai_tool|tool_call|agent_tool)$")
TOOL_CTOR_RE = re.compile(r"(^|\.)(Tool|StructuredTool\.from_function|FunctionTool(\.from_defaults)?|"
                          r"Tool\.from_function|BaseTool)$")
PROMPT_NAME_RE = re.compile(r"(prompt|system_?msg|system_?message|^system$|instruction|template|"
                            r"persona|preamble)", re.I)
INLINE_NAME_RE = re.compile(r"(prompt|instruction|system|persona|preamble)", re.I)
BOUND_CAP = re.compile(r"(max_?\w*|limit|cap\b|steps?|iter\w*|turns?|rounds?|attempts?|n_calls|"
                       r"count|budget_steps|range)", re.I)
BOUND_BUDGET = re.compile(r"(token|budget|cost|spend|usage|price)", re.I)
BOUND_TIME = re.compile(r"(timeout|deadline|time\.(time|monotonic|perf_counter)|elapsed|expires?)",
                        re.I)
CAP_KW = {"max_iterations", "max_turns", "max_steps", "max_consecutive_auto_reply",
          "recursion_limit", "max_rounds", "max_iter"}

CAPS = {
    "delete": re.compile(r"(delete|remove|drop|destroy|purge|truncate|unlink|rmtree|wipe|erase|"
                         r"\brm\b|kill|terminate)", re.I),
    "write": re.compile(r"(write|update|create|insert|upsert|save|upload|modify|edit|commit|"
                        r"\bpush|deploy|publish|\bset_|\.put\(|\.patch\(|open\([^)]*['\"][wa]b?\+?['\"]|"
                        r"execute\(\s*f?['\"]\s*(INSERT|UPDATE|DELETE))", re.I),
    "network": re.compile(r"(requests\.|httpx\.|urllib|urlopen|aiohttp|socket\.|smtplib|send_?mail|"
                          r"send_?email|send_?message|webhook|fetch\(|\.post\(|http_?request)", re.I),
    "exec": re.compile(r"(subprocess|os\.system|os\.popen|\beval\(|\bexec\(|shell|run_command|"
                       r"execute_code|run_code|popen)", re.I),
    "payment": re.compile(r"(payment|transfer|refund|charge|purchase|withdraw|wire_|checkout)", re.I),
}
RISKY = {"delete", "write", "network", "exec", "payment"}
MUTATING = {"delete", "write", "exec", "payment"}

MODEL_RE = re.compile(
    r"^(gpt-[\w.-]+|o[1-9](-mini|-pro|-preview|-deep-research)?(-\d{4}-\d{2}-\d{2})?|chatgpt-[\w.-]+|"
    r"claude-[\w.@-]+|(models/)?gemini-[\w.-]+|gemma[\w.:-]*|llama[\w.:-]*|meta-llama/[\w.-]+|"
    r"mistral[\w.:-]*|mixtral[\w.:-]*|codestral[\w.-]*|qwen[\w.:-]*|deepseek[\w.:/-]*|"
    r"command-r[\w.-]*|grok-[\w.-]+|text-embedding-[\w.-]+|phi-?\d[\w.:-]*|"
    r"(anthropic|openai|google|meta|mistralai|amazon)[./][\w.:-]+)$")
FLOATING_RE = re.compile(r"(latest|-exp(-\d+)?$|-preview$|^auto$|:latest$)", re.I)
OPENAI_UNDATED_RE = re.compile(r"^(gpt-4o(-mini)?|gpt-4-turbo|gpt-4|gpt-3\.5-turbo|gpt-4\.1(-mini|-nano)?|"
                               r"o1|o3|o3-mini|o4-mini|gpt-5(-mini|-nano)?)$")
TRIVIAL_RE = re.compile(r"(classif|categori|rout(e|es|ing|er)\b|rout(e|ing|er)_|intent|\blabel|sentiment|"
                        r"yes or no|yes/no|true or false|\btag(s|ging)?\b|detect(_| )language|spam|"
                        r"triage|is_\w+|one word|single word)", re.I)
SENSITIVE_RE = re.compile(
    r"(^|_)(ssn|dob|mrn|npi|phi|pii|diagnos[ie]s|icd(10)?|prescriptions?|medications?|allerg(y|ies)|"
    r"email|e_?mail|phone|passport|birthdate|birthday|insurance(_id)?|member_id)(_|$)|"
    r"social_?security|date_?of_?birth|birth_?date|medical_?record|patient|credit_?card|card_?number|"
    r"account_?number|routing_?number|drivers?_?licen[cs]e|home_?address|street_?address|"
    r"mailing_?address|lab_?results?|clinical_?notes?|health_?record", re.I)
PHI_RE = re.compile(r"(mrn|npi|phi|diagnos|icd|prescription|medication|allerg|patient|medical|"
                    r"lab_?result|clinical|health|insurance|member_id)", re.I)
FIN_RE = re.compile(r"(card|account_?number|routing)", re.I)

# secrets / PII in prompt text: (kind, severity, regex)
SECRET_PATTERNS = [
    ("private key", "CRITICAL", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("API key", "CRITICAL", re.compile(r"\b(sk-(ant-|proj-|live-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|"
                                       r"ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|"
                                       r"gl(pat|ptt)-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|"
                                       r"AIza[0-9A-Za-z_-]{35}|hf_[A-Za-z0-9]{30,}|"
                                       r"(sk|rk|pk)_live_[A-Za-z0-9]{20,})")),
    ("bearer token", "CRITICAL", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*")),
    ("JWT", "CRITICAL", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("credentials in a URL", "CRITICAL", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@'\"]+:[^\s/@'\"]+@[^\s'\"]+")),
    ("secret assignment", "CRITICAL", re.compile(
        r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd|access[_-]?key|client[_-]?secret)\b"
        r"\s*[:=]\s*['\"]?([^\s'\"{}<>]{8,})")),
    ("internal URL", "HIGH", re.compile(
        r"\b(?:https?|wss?|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqp)://(?:[^\s/@]+@)?"
        r"(localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|"
        r"[\w.-]+\.(?:internal|local|corp|lan|intranet|svc|cluster\.local))\b[^\s'\"]*")),
    ("US social security number", "HIGH", re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])")),
    ("payment card number", "HIGH", re.compile(r"(?<!\d)(?:\d[ -]?){12,15}\d(?!\d)")),
    ("email address", "MEDIUM", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("phone number", "MEDIUM", re.compile(r"(?<![\d.])(\+?1[-. ])?\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}(?![\d.])")),
]
PLACEHOLDER_RE = re.compile(r"(x{4,}|your[_-]|example|redacted|\*{3,}|\.\.\.|changeme|placeholder|"
                            r"dummy|<[^>]*>|\$\{|\{\{|%s|test(ing)?[_-]?key)", re.I)
EXAMPLE_DOMAINS = re.compile(r"@(example\.(com|org|net)|test\.com|localhost|users\.noreply\.github\.com)$", re.I)


# --------------------------------------------------------------------------- helpers

def dotted(e: ast.AST) -> str:
    parts = []
    while True:
        if isinstance(e, ast.Attribute):
            parts.append(e.attr)
            e = e.value
        elif isinstance(e, ast.Call):
            parts.append("()")
            e = e.func
        elif isinstance(e, ast.Subscript):
            parts.append("[]")
            e = e.value
        elif isinstance(e, ast.Name):
            parts.append(e.id)
            break
        else:
            parts.append("?")
            break
    return ".".join(reversed(parts)).replace(".()", "()").replace(".[]", "[]")


def _clean(name: str) -> str:
    """'OpenAI().chat.completions.create' -> 'OpenAI.chat.completions.create' for pattern tests."""
    return name.replace("()", "").replace("[]", "")


def estimate_tokens(text: str) -> int:
    return math.ceil(len(text) / 4)


def luhn(digits: str) -> bool:
    d = [int(c) for c in digits if c.isdigit()]
    if not 13 <= len(d) <= 16 or len(set(d)) == 1:
        return False
    s = 0
    for i, n in enumerate(reversed(d)):
        if i % 2:
            n *= 2
            if n > 9:
                n -= 9
        s += n
    return s % 10 == 0


def mask(value: str) -> str:
    value = value.strip()
    return value[:4] + "****" if len(value) > 8 else "****"


def secret_hits(text: str) -> list[tuple[int, str, str, str]]:
    """[(line offset from 0, kind, severity, masked value)] for secrets/PII in prompt text."""
    out, seen = [], set()
    for kind, sev, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(m.lastindex or 0) if kind == "secret assignment" else m.group(0)
            if PLACEHOLDER_RE.search(m.group(0)):
                continue
            if kind == "payment card number" and not luhn(val):
                continue
            if kind == "email address" and EXAMPLE_DOMAINS.search(val):
                continue
            start = m.start()
            if any(a < m.end() and start < b for a, b in seen):  # one finding per span (key beats assignment)
                continue
            seen.add((m.start(), m.end()))
            out.append((text.count("\n", 0, start), kind, sev, mask(val)))
    return out


def is_test_path(rel: str) -> bool:
    return bool(TEST_RE.search(rel))


def is_prompt_file(rel: str) -> bool:
    p = Path(rel)
    low = rel.lower()
    if p.name in LOCK_NAMES or p.name == MANIFEST_NAME:
        return False
    if p.suffix.lower() in {".prompt", ".prompty"}:
        return True
    return p.suffix.lower() in PROMPT_EXT and "prompt" in low


def provider_of(model: str) -> str:
    m = model.lower().removeprefix("models/")
    for prefix, prov in (("gpt-", "openai"), ("chatgpt-", "openai"), ("text-embedding-", "openai"),
                         ("claude-", "anthropic"), ("anthropic.", "anthropic"), ("gemini-", "google"),
                         ("gemma", "google"), ("llama", "meta"), ("meta-llama/", "meta"),
                         ("mistral", "mistral"), ("mixtral", "mistral"), ("codestral", "mistral"),
                         ("qwen", "alibaba"), ("deepseek", "deepseek"), ("command-r", "cohere"),
                         ("grok-", "xai"), ("phi", "microsoft"), ("openai/", "openai"),
                         ("google/", "google"), ("amazon.", "amazon")):
        if m.startswith(prefix):
            return prov
    if re.match(r"^o[1-9]", m):
        return "openai"
    return "unknown"


def data_class(ident: str) -> str:
    if PHI_RE.search(ident):
        return "PHI"
    if FIN_RE.search(ident):
        return "financial"
    return "PII"


# --------------------------------------------------------------------------- Python analysis

def _scope_nodes(node: ast.AST):
    """Nodes that belong to this scope: not inside nested functions, classes or lambdas."""
    stack = list(ast.iter_child_nodes(node))
    while stack:
        n = stack.pop()
        yield n
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        stack.extend(ast.iter_child_nodes(n))


class Scope:
    def __init__(self, node: ast.AST, parent: "Scope | None"):
        self.node, self.parent = node, parent
        self.nodes = list(_scope_nodes(node))
        self.assigns: dict[str, list[ast.expr]] = defaultdict(list)
        self.params: set[str] = set()
        self.except_names: set[str] = set()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            a = node.args
            for x in a.posonlyargs + a.args + a.kwonlyargs + [a.vararg, a.kwarg]:
                if x is not None:
                    self.params.add(x.arg)
        for n in self.nodes:
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    self._bind(t, n.value)
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign)) and n.value is not None:
                self._bind(n.target, n.value)
            elif isinstance(n, (ast.For, ast.AsyncFor)):
                self._bind(n.target, n.iter)
            elif isinstance(n, ast.withitem) and n.optional_vars is not None:
                self._bind(n.optional_vars, n.context_expr)
            elif isinstance(n, ast.NamedExpr):
                self._bind(n.target, n.value)
            elif isinstance(n, ast.ExceptHandler) and n.name:
                self.except_names.add(n.name)
            elif (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                  and n.func.attr in ("append", "extend", "insert", "add", "appendleft")
                  and isinstance(n.func.value, ast.Name)):
                for arg in n.args:
                    self.assigns[n.func.value.id].append(arg)

    def _bind(self, target, value):
        if isinstance(target, ast.Name):
            self.assigns[target.id].append(value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._bind(elt, value)
        elif isinstance(target, ast.Starred):
            self._bind(target.value, value)
        elif isinstance(target, (ast.Subscript, ast.Attribute)):
            base = target
            while isinstance(base, (ast.Subscript, ast.Attribute)):
                base = base.value
            if isinstance(base, ast.Name):
                self.assigns[base.id].append(value)

    def lookup(self, name: str) -> tuple[list[ast.expr], "Scope | None", bool]:
        """(assigned values, scope that owns the name, is a parameter there)."""
        s = self
        while s is not None:
            if name in s.assigns or name in s.params:
                return s.assigns.get(name, []), s, name in s.params
            s = s.parent
        return [], None, False

    @property
    def name(self) -> str:
        return getattr(self.node, "name", "<module>")


def walk_skip(e: ast.AST, skip):
    """ast.walk that does not descend into nodes for which skip(node) is true."""
    stack = [e]
    while stack:
        n = stack.pop()
        if skip(n):
            continue
        yield n
        stack.extend(ast.iter_child_nodes(n))


def _is_sanitizer(n) -> bool:
    return isinstance(n, ast.Call) and bool(SANITIZER_RE.search(dotted(n.func)))


def _is_redactor(n) -> bool:
    return isinstance(n, ast.Call) and bool(REDACT_RE.search(dotted(n.func)))


ROUTE_DECOR_RE = re.compile(r"(^|\.)(route|get|post|put|patch|delete|api_route|websocket|api_view|action)$")
ROUTE_RECV_RE = re.compile(r"(app|bp|blueprint|router|api|server|web|routes|ns|application)$", re.I)


def route_info(node) -> dict | None:
    """{"path", "methods"} when `node` is a web route handler (Flask, FastAPI, Django REST, ...)."""
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    for d in node.decorator_list:
        f = d.func if isinstance(d, ast.Call) else d
        name = _clean(dotted(f))
        m = ROUTE_DECOR_RE.search(name)
        if not m:
            continue
        recv = name.rsplit(".", 1)[0] if "." in name else ""
        if m.group(2) not in ("api_view", "action") and not ROUTE_RECV_RE.search(recv.split(".")[-1] or "-"):
            continue
        path = ""
        if isinstance(d, ast.Call) and d.args and isinstance(d.args[0], ast.Constant):
            path = str(d.args[0].value)
        methods = set()
        verb = m.group(2)
        if verb in ("get", "post", "put", "patch", "delete"):
            methods.add(verb.upper())
        if isinstance(d, ast.Call):
            for k in d.keywords:
                if k.arg == "methods" and isinstance(k.value, (ast.List, ast.Tuple, ast.Set)):
                    methods |= {str(e.value).upper() for e in k.value.elts if isinstance(e, ast.Constant)}
            if verb == "api_view" and d.args and isinstance(d.args[0], (ast.List, ast.Tuple)):
                methods |= {str(e.value).upper() for e in d.args[0].elts if isinstance(e, ast.Constant)}
        if not methods:
            methods = {"GET"}
        return {"path": path, "methods": sorted(methods), "decorator": verb}
    return None


class PyFile:
    def __init__(self, auditor: "Auditor", rel: str, text: str, tree: ast.Module):
        self.a, self.rel, self.text, self.tree = auditor, rel, text, tree
        self.is_test = is_test_path(rel)
        self.parent: dict[ast.AST, ast.AST] = {}
        for n in ast.walk(tree):
            for c in ast.iter_child_nodes(n):
                self.parent[c] = n
        self.scopes: list[Scope] = []
        self._build(tree, None)
        self.funcs = {n.name: n for n in ast.walk(tree)
                      if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.route_scopes = {id(s) for s in self.scopes if route_info(s.node)}
        self.local_llm = bool(re.search(r"base_url\s*=\s*['\"]https?://(localhost|127\.0\.0\.1|0\.0\.0\.0|"
                                        r"host\.docker\.internal)", text))
        self.calls: list[tuple[ast.Call, Scope]] = [
            (n, s) for s in self.scopes for n in s.nodes if isinstance(n, ast.Call) and self.is_llm_call(n)]

    def _build(self, node, parent):
        s = Scope(node, parent)
        self.scopes.append(s)
        for n in s.nodes:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self._build(n, s)

    # ---- classification

    @staticmethod
    def is_llm_call(c: ast.Call) -> bool:
        name = _clean(dotted(c.func))
        if LLM_CALL_RE.search(name):
            return True
        if isinstance(c.func, ast.Attribute) and c.func.attr in LLM_METHODS:
            recv = _clean(dotted(c.func.value)).split(".")[-1]
            return bool(LLM_RECEIVER_RE.search(recv))
        return False

    def structured(self, c: ast.Call) -> bool:
        if dotted(c.func).endswith(".parse") or any(k.arg in STRUCTURED_KW for k in c.keywords):
            return True
        recv = c.func.value if isinstance(c.func, ast.Attribute) else None
        return recv is not None and "with_structured_output" in dotted(recv)

    def kw(self, c: ast.Call, *names):
        for k in c.keywords:
            if k.arg in names:
                return k.value
        return None

    def has_star_kwargs(self, c: ast.Call) -> bool:
        return any(k.arg is None for k in c.keywords)

    def const_str(self, e, scope: Scope, depth=0) -> str | None:
        if isinstance(e, ast.Constant) and isinstance(e.value, str):
            return e.value
        if isinstance(e, ast.Name) and depth < 3:
            vals, s, _ = scope.lookup(e.id)
            for v in vals:
                r = self.const_str(v, s or scope, depth + 1)
                if r is not None:
                    return r
        return None

    def model_of(self, c: ast.Call, scope: Scope) -> str | None:
        m = self.kw(c, "model", "model_name", "model_id", "modelId", "deployment_name")
        if m is not None:
            return self.const_str(m, scope)
        if isinstance(c.func, ast.Attribute):  # llm.invoke(...) where llm = ChatX(model="...")
            root = c.func.value
            if isinstance(root, ast.Name):
                vals, s, _ = scope.lookup(root.id)
                for v in vals:
                    if isinstance(v, ast.Call):
                        mm = self.kw(v, "model", "model_name", "model_id")
                        if mm is not None:
                            return self.const_str(mm, s or scope)
        return None

    def third_party(self, c: ast.Call, scope: Scope) -> bool:
        name = dotted(c.func)
        if name.startswith("ollama") or "Ollama" in name or self.local_llm:
            return False
        model = self.model_of(c, scope) or ""
        return not re.match(r"^(llama|qwen|mistral|gemma|phi|deepseek)[\w.-]*:", model)  # ollama tags

    # ---- taint

    def param_taint(self, name: str) -> bool:
        return bool(USER_PARAM_RE.match(name))

    def tainted(self, e, scope: Scope, depth=0, seen=None, mode="llm", sanitizer=SANITIZER_RE) -> bool:
        """Does `e` carry untrusted data? mode "llm": user-ish parameter names count (question,
        document, ...); mode "web": only route parameters and request/network sources count."""
        seen = set() if seen is None else seen
        skip = (lambda n: isinstance(n, ast.Call) and bool(sanitizer.search(dotted(n.func))))
        for n in walk_skip(e, skip):
            if isinstance(n, ast.Call):
                if SOURCE_CALL_RE.search(_clean(dotted(n.func))):
                    return True
            elif isinstance(n, (ast.Attribute, ast.Subscript)):
                if _request_data(n) or (isinstance(n, ast.Attribute) and n.attr == "page_content"):
                    return True
            elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                if self.name_tainted(n.id, scope, depth, seen, mode, sanitizer):
                    return True
        return False

    def name_tainted(self, name, scope, depth, seen, mode="llm", sanitizer=SANITIZER_RE) -> bool:
        vals, s, is_param = scope.lookup(name)
        if s is None:
            return False
        p_taint = is_param and (id(s) in self.route_scopes or
                                (mode == "llm" and self.param_taint(name)))
        key = (id(s), name, mode)
        if key in seen or depth > 6:
            return p_taint
        seen.add(key)
        if vals:
            return any(self.tainted(v, s, depth + 1, seen, mode, sanitizer) for v in vals) or \
                (p_taint and any(isinstance(x, ast.Name) and x.id == name for v in vals for x in ast.walk(v)))
        return p_taint

    def is_interpolation(self, e, scope) -> bool:
        if isinstance(e, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) for v in e.values) and \
                any(isinstance(v, ast.Constant) and str(v.value).strip() for v in e.values)
        if isinstance(e, ast.BinOp) and isinstance(e.op, (ast.Add, ast.Mod)):
            return any(self.const_str(x, scope) is not None or isinstance(x, ast.JoinedStr)
                       for x in (e.left, e.right))
        if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute):
            return e.func.attr in ("format", "format_map", "substitute", "safe_substitute",
                                   "render", "replace", "join", "format_messages", "invoke")
        return False

    def text_of(self, e, scope) -> str:
        """All constant text in an expression, including templates it formats."""
        parts = []
        for n in ast.walk(e):
            if isinstance(n, ast.Constant) and isinstance(n.value, str):
                parts.append(n.value)
            elif isinstance(n, ast.Name):
                s = self.const_str(n, scope)
                if s:
                    parts.append(s)
        return "\n".join(parts)

    # ---- prompt parts

    def prompt_parts(self, c: ast.Call, scope: Scope) -> list[tuple[str, ast.expr, Scope]]:
        out: list = []
        for k in c.keywords:
            if k.arg in SYSTEM_KW:
                out.append(("system", k.value, scope))
            elif k.arg in MSG_KW:
                self._msgs(k.value, scope, out, "user", 0)
            elif k.arg == "config" and isinstance(k.value, ast.Call):
                for kk in k.value.keywords:
                    if kk.arg in SYSTEM_KW:
                        out.append(("system", kk.value, scope))
        for arg in c.args:
            self._msgs(arg, scope, out, "user", 0)
        return out

    def _msgs(self, e, scope, out, role, depth):
        if depth > 6:
            return
        if isinstance(e, (ast.List, ast.Tuple)):
            if (isinstance(e, ast.Tuple) and len(e.elts) == 2 and isinstance(e.elts[0], ast.Constant)
                    and e.elts[0].value in ("system", "human", "user", "ai", "assistant", "developer")):
                r = "system" if e.elts[0].value in ("system", "developer") else "user"
                self._msgs(e.elts[1], scope, out, r, depth + 1)
                return
            for elt in e.elts:
                self._msgs(elt, scope, out, role, depth + 1)
        elif isinstance(e, ast.Dict):
            kv = {k.value: v for k, v in zip(e.keys, e.values) if isinstance(k, ast.Constant)}
            r = kv.get("role")
            r = r.value if isinstance(r, ast.Constant) else None
            if r in ("tool", "function"):
                return
            new_role = "system" if r in ("system", "developer") else (role if r is None else "user")
            for key in ("content", "parts", "text"):
                if key in kv:
                    self._msgs(kv[key], scope, out, new_role, depth + 1)
        elif isinstance(e, ast.Call):
            name = dotted(e.func)
            if re.search(r"(SystemMessage|SystemMessagePromptTemplate\.from_template)$", name):
                for x in list(e.args) + [k.value for k in e.keywords]:
                    self._msgs(x, scope, out, "system", depth + 1)
            elif re.search(r"(HumanMessage|UserMessage|HumanMessagePromptTemplate\.from_template)$", name):
                for x in list(e.args) + [k.value for k in e.keywords]:
                    self._msgs(x, scope, out, "user", depth + 1)
            elif re.search(r"(ToolMessage|FunctionMessage)$", name):
                return
            else:
                out.append((role, e, scope))
        elif isinstance(e, ast.Name):
            vals, s, _ = scope.lookup(e.id)
            if vals:
                for v in vals:
                    self._msgs(v, s or scope, out, role, depth + 1)
            else:
                out.append((role, e, scope))
        else:
            out.append((role, e, scope))

    # ---- checks

    def check(self):
        a = self.a
        self.check_prompt_constants()
        self.check_models()
        self.check_tools()
        if self.is_test and not a.cfg["include_tests"]:
            return
        llm_ids = {id(c) for c, _ in self.calls}
        temp_set_elsewhere = any(
            (isinstance(n, ast.Call) and id(n) not in llm_ids and self.kw(n, "temperature") is not None)
            or (isinstance(n, ast.Dict) and any(isinstance(k, ast.Constant) and k.value == "temperature"
                                                for k in n.keys))
            or (isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and "temperature" in n.id.lower())
            for n in ast.walk(self.tree))
        for c, scope in self.calls:
            self.check_injection(c, scope)
            self.check_call_reliability(c, scope, temp_set_elsewhere)
            self.check_oversized(c, scope)
            self.check_sensitive(c, scope)
        for scope in self.scopes:
            self.check_return_path(scope)
            self.check_loops(scope)
            self.check_parsing(scope)
            for n in scope.nodes:
                if isinstance(n, ast.Call):
                    for k in n.keywords:
                        if k.arg in CAP_KW and isinstance(k.value, ast.Constant):
                            v = k.value.value
                            if v is None:
                                a.add("AI005", self.rel, n.lineno, f"{k.arg}=None turns off the agent's "
                                      "iteration cap", "HIGH")
                            elif isinstance(v, (int, float)) and not isinstance(v, bool) and v > 100:
                                a.add("AI005", self.rel, n.lineno, f"{k.arg}={v} is effectively "
                                      "unbounded; cap agent loops at a small number", "MEDIUM")

    def check_injection(self, c, scope):
        for role, e, s in self.prompt_parts(c, scope):
            if isinstance(e, ast.Constant):
                continue
            if role == "system":
                if self.tainted(e, s):
                    self.a.add("AI001", self.rel, getattr(e, "lineno", c.lineno),
                               "untrusted input reaches the system prompt of this model call "
                               f"(line {c.lineno})", "HIGH")
            elif self.is_interpolation(e, s) and self.tainted(e, s):
                if not DELIM_RE.search(self.text_of(e, s)):
                    self.a.add("AI001", self.rel, getattr(e, "lineno", c.lineno),
                               "untrusted input is interpolated into prompt text with no delimiters "
                               f"(model call on line {c.lineno})", "HIGH")

    def check_call_reliability(self, c, scope, temp_set_elsewhere):
        a, star = self.a, self.has_star_kwargs(c)
        model = self.model_of(c, scope) or ""
        if (not star and self.kw(c, "temperature") is None and not temp_set_elsewhere
                and not re.match(r"^(o[1-9]|gpt-5)", model)):
            a.add("AI007", self.rel, c.lineno, "model call with no explicit temperature", "LOW")
        missing = []
        has_timeout = star or self.kw(c, "timeout", "request_timeout", "timeout_ms") is not None or \
            re.search(r"\b(timeout|request_timeout)\s*=", self.text)
        if not has_timeout:
            missing.append("timeout")
        fn = scope.node
        decorated = isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
            RETRY_RE.search(dotted(d.func if isinstance(d, ast.Call) else d)) for d in fn.decorator_list)
        guarded = self.in_try(c, scope.node) or decorated or re.search(
            r"(with_fallbacks|fallbacks\s*=|with_retry|max_retries\s*=\s*[1-9])", self.text)
        if not guarded:
            missing.append("retry or fallback (no try/except, retry decorator or fallback model)")
        if missing:
            a.add("AI009", self.rel, c.lineno, "model call with no " + " and no ".join(missing), "MEDIUM")

    def in_try(self, node, stop) -> bool:
        cur = node
        while cur in self.parent and cur is not stop:
            p = self.parent[cur]
            if isinstance(p, ast.Try) and p.handlers and any(cur is b for b in p.body):
                return True
            if getattr(ast, "TryStar", None) and isinstance(p, ast.TryStar) and any(cur is b for b in p.body):
                return True
            cur = p
        return False

    def check_oversized(self, c, scope):
        model = self.model_of(c, scope)
        if not model or not any(re.search(p, model, re.I) for p in self.a.cfg["expensive_models"]):
            return
        text = scope.name + "\n" + "\n".join(self.text_of(e, s) for _, e, s in self.prompt_parts(c, scope))
        mt = self.kw(c, "max_tokens", "max_output_tokens", "max_completion_tokens")
        tiny = isinstance(mt, ast.Constant) and isinstance(mt.value, int) and mt.value <= 20
        if TRIVIAL_RE.search(text) or tiny:
            self.a.add("AI011", self.rel, c.lineno, f"{model} is used for what looks like a "
                       "classification/routing task; a small model would do", "LOW")

    def sensitive_refs(self, e, scope, depth=0, seen=None) -> set[str]:
        seen = set() if seen is None else seen
        found: set[str] = set()
        for n in walk_skip(e, _is_redactor):
            ident = None
            if isinstance(n, ast.Name):
                ident = n.id
                vals, s, _ = scope.lookup(n.id)
                if vals and all(_is_redactor(v) for v in vals):
                    continue
                key = (id(s), n.id)
                if vals and key not in seen and depth < 4:
                    seen.add(key)
                    for v in vals:
                        found |= self.sensitive_refs(v, s or scope, depth + 1, seen)
            elif isinstance(n, ast.Attribute):
                ident = n.attr
            elif isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant) \
                    and isinstance(n.slice.value, str):
                ident = n.slice.value
            if ident and SENSITIVE_RE.search(ident):
                found.add(ident)
        return found

    def check_sensitive(self, c, scope):
        refs: set[str] = set()
        for _, e, s in self.prompt_parts(c, scope):
            refs |= self.sensitive_refs(e, s)
        if not refs:
            return
        self.a.file_data[self.rel] |= {data_class(r) for r in refs}
        if self.third_party(c, scope):
            names = ", ".join(sorted(refs)[:6])
            self.a.add("AI012", self.rel, c.lineno, f"{names} sent to a third-party model API with "
                       "no redaction step", "HIGH")

    def validated(self, e, scope, depth=0) -> bool:
        if isinstance(e, ast.Constant):
            return True
        for n in ast.walk(e):
            if isinstance(n, ast.Call) and VALIDATE_RE.search(dotted(n.func)):
                return True
        names = [n.id for n in ast.walk(e) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)]
        if names and all(x in scope.except_names for x in names):
            return True  # an error message built from an exception
        if depth < 4:
            for x in names:
                vals, s, _ = scope.lookup(x)
                if vals and all(self.validated(v, s or scope, depth + 1) for v in vals):
                    return True
        return False

    def check_return_path(self, scope):
        for n in scope.nodes:
            content = None
            if isinstance(n, ast.Dict):
                kv = {k.value: v for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant)}
                role, typ = kv.get("role"), kv.get("type")
                role = role.value if isinstance(role, ast.Constant) else None
                typ = typ.value if isinstance(typ, ast.Constant) else None
                if role in ("tool", "function") or typ in ("tool_result", "function_call_output",
                                                           "function_result", "tool_response"):
                    content = kv.get("content", kv.get("output"))
            elif isinstance(n, ast.Call) and re.search(r"(ToolMessage|FunctionMessage)$", dotted(n.func)):
                content = self.kw(n, "content") or (n.args[0] if n.args else None)
            if content is not None and not self.validated(content, scope):
                self.a.add("AI004", self.rel, n.lineno, "tool result is returned to the model "
                           "without schema validation", "MEDIUM")

    def _contains_llm(self, node) -> bool:
        for n in walk_skip(node, lambda x: isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef,
                                                          ast.Lambda, ast.ClassDef))):
            if isinstance(n, ast.Call) and self.is_llm_call(n):
                return True
        return False

    def check_loops(self, scope):
        for n in scope.nodes:
            if isinstance(n, ast.While):
                guards = [ast.get_source_segment(self.text, n.test) or ""]
            elif isinstance(n, (ast.For, ast.AsyncFor)) and re.search(
                    r"(itertools\.)?count\(\)|iter\(int", ast.get_source_segment(self.text, n.iter) or ""):
                guards = []
            else:
                continue
            if not self._contains_llm(n):
                continue
            if isinstance(n, ast.While) and not self._ordering(n.test):
                guards = []
            for x in ast.walk(n):
                if isinstance(x, ast.If) and self._ordering(x.test) and any(
                        isinstance(y, (ast.Break, ast.Return, ast.Raise)) for b in x.body for y in ast.walk(b)):
                    guards.append(ast.get_source_segment(self.text, x.test) or "")
            if not guards:
                self.a.add("AI005", self.rel, n.lineno, "agent loop calls a model with no iteration "
                           "cap, no token/cost budget and no timeout", "HIGH")
            else:
                g = " ".join(guards)
                missing = [w for w, rx in (("token/cost budget", BOUND_BUDGET), ("timeout", BOUND_TIME))
                           if not rx.search(g)]
                if len(missing) == 2 and not BOUND_CAP.search(g):
                    self.a.add("AI005", self.rel, n.lineno, "agent loop's only exit guard is "
                               f"`{guards[0][:60]}`; add a step cap, budget or timeout", "MEDIUM")

    @staticmethod
    def _ordering(test) -> bool:
        """A <, <=, >, >= comparison: what real caps, budgets and deadlines look like."""
        return any(isinstance(c, ast.Compare) and any(isinstance(o, (ast.Lt, ast.LtE, ast.Gt, ast.GtE))
                                                       for o in c.ops) for c in ast.walk(test))

    def _llm_derived(self, e, scope, depth=0, seen=None) -> list[ast.Call]:
        seen = set() if seen is None else seen
        calls = []
        for n in ast.walk(e):
            if isinstance(n, ast.Call) and self.is_llm_call(n):
                calls.append(n)
            elif isinstance(n, ast.Name) and depth < 5:
                vals, s, _ = scope.lookup(n.id)
                key = (id(s), n.id)
                if key in seen:
                    continue
                seen.add(key)
                for v in vals:
                    calls += self._llm_derived(v, s or scope, depth + 1, seen)
        return calls

    def check_parsing(self, scope):
        validates = any(isinstance(n, ast.Call) and VALIDATE_RE.search(dotted(n.func)) for n in scope.nodes)
        for n in scope.nodes:
            if not isinstance(n, ast.Call):
                continue
            name = _clean(dotted(n.func))
            how, sev, target = None, "MEDIUM", None
            if re.fullmatch(r"re\.(search|match|fullmatch|findall|finditer|split|sub)", name) and len(n.args) > 1:
                how, target = "regex", n.args[1]
            elif isinstance(n.func, ast.Attribute) and n.func.attr in ("split", "rsplit", "partition",
                                                                       "rpartition", "splitlines"):
                how, target = "string splitting", n.func.value
            elif isinstance(n.func, ast.Attribute) and n.func.attr in ("search", "match", "findall") \
                    and n.args and re.search(r"(re|pat|pattern|rx|regex)", dotted(n.func.value), re.I):
                how, target = "regex", n.args[0]
            elif name in ("json.loads", "orjson.loads") and n.args and not validates:
                how, target = "json.loads with no schema validation", n.args[0]
            elif name in ("eval", "exec") and n.args:
                how, target, sev = name + "()", n.args[0], "HIGH"
            elif name == "ast.literal_eval" and n.args:
                how, target = "ast.literal_eval", n.args[0]
            if target is None:
                continue
            src = self._llm_derived(target, scope)
            if src and not all(self.structured(c) for c in src):
                self.a.add("AI008", self.rel, n.lineno, f"model output parsed with {how}", sev)

    def prompt_constants(self) -> list[tuple[int, str, str]]:
        """[(line, name, text)] for prompt-looking string constants in this file."""
        out = []
        for s in self.scopes:
            for n in s.nodes:
                if isinstance(n, (ast.Assign, ast.AnnAssign)):
                    targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                    names = [t.id for t in targets if isinstance(t, ast.Name)]
                    if not names or not any(PROMPT_NAME_RE.search(x) for x in names):
                        continue
                    text = self._const_text(n.value)
                    if text:
                        out.append((n.lineno, names[0], text))
        for c, scope in self.calls:
            for role, e, s in self.prompt_parts(c, scope):
                if isinstance(e, ast.Constant) and isinstance(e.value, str):
                    out.append((e.lineno, f"{role} prompt", e.value))
        return out

    @staticmethod
    def _const_text(v) -> str | None:
        if isinstance(v, ast.Constant) and isinstance(v.value, str):
            return v.value
        if isinstance(v, ast.JoinedStr):
            return "".join(x.value if isinstance(x, ast.Constant) else "{}" for x in v.values)
        return None

    def check_prompt_constants(self):
        a = self.a
        for line, name, text in self.prompt_constants():
            a.prompts.append({"file": self.rel, "line": line, "name": name, "tokens": estimate_tokens(text)})
            for off, kind, sev, val in secret_hits(text):
                a.add("AI003", self.rel, line + off, f"{kind} ({val}) in prompt text `{name}`", sev)
            if self.is_test and not a.cfg["include_tests"]:
                continue
            if INLINE_NAME_RE.search(name) and (len(text) >= a.cfg["inline_prompt_chars"]
                                                or text.count("\n") >= 12):
                a.add("AI007", self.rel, line, f"`{name}` is a long prompt edited inline in code; keep "
                      "it in a versioned prompt file", "LOW")
            tokens = estimate_tokens(text)
            if tokens > a.cfg["max_prompt_tokens"]:
                a.add("AI010", self.rel, line, f"`{name}` is about {tokens} tokens, over "
                      f"max_prompt_tokens {a.cfg['max_prompt_tokens']}", "MEDIUM")

    def check_models(self):
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and MODEL_RE.match(n.value):
                self.a.model_use(n.value, self.rel, n.lineno, self.is_test)

    # ---- tools

    def check_tools(self):
        for n in ast.walk(self.tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for d in n.decorator_list:
                    f = d.func if isinstance(d, ast.Call) else d
                    if TOOL_DECOR_RE.search(_clean(dotted(f))):
                        name = n.name
                        if isinstance(d, ast.Call) and d.args and isinstance(d.args[0], ast.Constant) \
                                and isinstance(d.args[0].value, str):
                            name = d.args[0].value
                        nk = self.kw(d, "name") if isinstance(d, ast.Call) else None
                        if isinstance(nk, ast.Constant):
                            name = nk.value
                        gated_kw = isinstance(d, ast.Call) and any(
                            APPROVAL_RE.search(k.arg or "") and isinstance(k.value, ast.Constant)
                            and k.value.value is True for k in d.keywords)
                        self.a.tool(name, self.rel, n.lineno, ast.get_source_segment(self.text, n) or "",
                                    n, gated_kw, self)
                        break
            elif isinstance(n, ast.Call) and TOOL_CTOR_RE.search(_clean(dotted(n.func))):
                nk = self.kw(n, "name")
                fn = self.kw(n, "func", "fn", "function", "coroutine") or (n.args[0] if n.args else None)
                body_node = self.funcs.get(fn.id) if isinstance(fn, ast.Name) else None
                name = nk.value if isinstance(nk, ast.Constant) else (fn.id if isinstance(fn, ast.Name) else None)
                if not name:
                    continue
                desc = self.kw(n, "description")
                body = (ast.get_source_segment(self.text, body_node) or "") if body_node else ""
                if isinstance(desc, ast.Constant):
                    body += "\n" + str(desc.value)
                gated_kw = any(APPROVAL_RE.search(k.arg or "") and isinstance(k.value, ast.Constant)
                               and k.value.value is True for k in n.keywords)
                self.a.tool(name, self.rel, n.lineno, body, body_node, gated_kw, self)
            elif isinstance(n, ast.Dict):
                kv = {k.value: v for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant)}
                if "name" in kv and isinstance(kv["name"], ast.Constant) and \
                        any(k in kv for k in ("input_schema", "parameters", "inputSchema")):
                    desc = kv.get("description")
                    text = str(desc.value) if isinstance(desc, ast.Constant) else ""
                    self.a.tool(str(kv["name"].value), self.rel, n.lineno, text, None, False, self)


# --------------------------------------------------------------------------- JS / TS analysis

JS_LLM_FILE = re.compile(r"(openai|anthropic|@google/genai|generative-?ai|langchain|ollama|"
                         r"from ['\"]ai['\"]|generateText|streamText|messages\s*:)", re.I)
JS_LLM_CALL = re.compile(r"(\.(chat\.completions|messages|responses)\.(create|stream|parse)\(|"
                         r"\bgenerate(Text|Object)\(|\bstream(Text|Object)\(|\.generateContent\(|"
                         r"\.(invoke|ainvoke)\()")
JS_UNTRUSTED = re.compile(r"\$\{\s*(req|request|ctx\.request|event)\.(body|query|params|headers)|"
                          r"\$\{\s*(userInput|user_input|input|query|question|message|body|pageContent|"
                          r"html|document|searchResults?|toolOutput|context)\b")


def check_js(a: "Auditor", rel: str, text: str):
    lines = text.splitlines()
    is_test = is_test_path(rel)
    llm_file = bool(JS_LLM_FILE.search(text))
    for m in re.finditer(r"""['"`]([^'"`\s]{2,80})['"`]""", text):
        if MODEL_RE.match(m.group(1)):
            a.model_use(m.group(1), rel, text.count("\n", 0, m.start()) + 1, is_test)
    for m in re.finditer(r"""(?:const|let|var)\s+(\w*(?:prompt|system|instruction|template|persona)\w*)"""
                         r"""\s*(?::\s*\w+)?\s*=\s*(`(?:[^`\\]|\\.)*`|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')""",
                         text, re.I | re.S):
        line = text.count("\n", 0, m.start()) + 1
        body = m.group(2)[1:-1]
        a.prompts.append({"file": rel, "line": line, "name": m.group(1), "tokens": estimate_tokens(body)})
        for off, kind, sev, val in secret_hits(body):
            a.add("AI003", rel, line + off, f"{kind} ({val}) in prompt text `{m.group(1)}`", sev)
    for m in re.finditer(r"""name\s*:\s*['"]([A-Za-z_][\w-]*)['"](.{0,500}?)(input_schema|parameters|inputSchema)""",
                         text, re.S):
        a.tool(m.group(1), rel, text.count("\n", 0, m.start()) + 1, m.group(2), None, False, None)
    if is_test and not a.cfg["include_tests"]:
        return
    if not llm_file:
        return
    for i, l in enumerate(lines):
        win = "\n".join(lines[max(0, i - 3):i + 3])
        if JS_UNTRUSTED.search(l) and not DELIM_RE.search(win):
            a.add("AI001", rel, i + 1, "untrusted input is interpolated into prompt text with no "
                  "delimiters", "HIGH")
        if re.search(r"role\s*:\s*['\"]tool['\"]|type\s*:\s*['\"]tool_result['\"]", l) and \
                not re.search(r"(\.parse\(|safeParse|validate|Schema)", win):
            a.add("AI004", rel, i + 1, "tool result is returned to the model without schema validation",
                  "MEDIUM")
        if re.search(r"JSON\.parse\([^)]*(content|text|completion|choices|output)", l) and \
                not re.search(r"\b\w*(z|[Ss]chema)\.(safeParse|parse)\(", text):
            a.add("AI008", rel, i + 1, "model output parsed with JSON.parse and no schema", "MEDIUM")
        if re.search(r"\b(eval|new Function)\([^)]*(content|text|completion|output)", l):
            a.add("AI008", rel, i + 1, "model output passed to eval", "HIGH")
        if re.search(r"(content|text|completion)\S*\.split\(", l):
            a.add("AI008", rel, i + 1, "model output parsed with string splitting", "MEDIUM")
        if re.search(r"while\s*\(\s*(true|1|!\s*\w+)\s*\)|for\s*\(\s*;\s*;\s*\)", l):
            body = "\n".join(lines[i:i + 60])
            guard = re.search(r"if\s*\([^)]*[<>][^)]*\)\s*\{?\s*(break|return|throw)", body)
            if JS_LLM_CALL.search(body) and not guard:
                a.add("AI005", rel, i + 1, "agent loop calls a model with no iteration cap, no "
                      "token/cost budget and no timeout", "HIGH")
        if JS_LLM_CALL.search(l) and not re.search(r"(timeout|signal\s*:|AbortSignal)", text):
            a.add("AI009", rel, i + 1, "model call with no timeout", "MEDIUM")


# --------------------------------------------------------------------------- config / prompt files

def check_config(a: "Auditor", rel: str, text: str):
    for m in re.finditer(r"""['"]([^'"\s]{2,80})['"]|^\s*[\w.-]*model[\w.-]*\s*[:=]\s*([^\s#'",]+)""",
                         text, re.M | re.I):
        v = m.group(1) or m.group(2)
        if v and MODEL_RE.match(v):
            a.model_use(v, rel, text.count("\n", 0, m.start()) + 1, is_test_path(rel))


def check_prompt_file(a: "Auditor", rel: str, text: str):
    tokens = estimate_tokens(text)
    a.prompts.append({"file": rel, "line": 1, "name": Path(rel).name, "tokens": tokens})
    for off, kind, sev, val in secret_hits(text):
        a.add("AI003", rel, off + 1, f"{kind} ({val}) in prompt file", sev)
    if tokens > a.cfg["max_prompt_tokens"]:
        a.add("AI010", rel, 1, f"prompt is about {tokens} tokens, over max_prompt_tokens "
              f"{a.cfg['max_prompt_tokens']}", "MEDIUM")


# --------------------------------------------------------------------------- git (diff mode)

def git(root: Path, *args: str) -> str | None:
    try:
        r = subprocess.run(["git", "-c", "core.quotepath=off", "-C", str(root), *args], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def changed_files(root: Path, ref: str) -> list[str]:
    if git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}") is None:
        raise AuditError(f"--changed-from: cannot resolve {ref!r} in {root} (fetch it first)")
    out = git(root, "diff", "--name-only", "--no-renames", "--relative", ref)
    if out is None:
        raise AuditError(f"--changed-from: git diff against {ref!r} failed in {root}")
    new = git(root, "ls-files", "--others", "--exclude-standard") or ""
    return sorted({x.strip() for x in (out + "\n" + new).splitlines() if x.strip()})


def base_text(root: Path, ref: str, rel: str) -> str | None:
    return git(root, "show", f"{ref}:./{rel}")


def diff_lines(root: Path, ref: str, rel: str) -> list[str]:
    out = git(root, "diff", "-U0", "--relative", ref, "--", rel) or ""
    return [l[1:] for l in out.splitlines() if l[:1] in "+-" and not l.startswith(("+++", "---"))]


PROMPT_CHANGE_RE = re.compile(r"(prompt|system|instruction|messages|model\s*[=:]|['\"]model['\"]|"
                              r"temperature|few[_-]?shot|persona|role\s*[:=]|['\"]role['\"])", re.I)


# --------------------------------------------------------------------------- auditor

class Auditor:
    def __init__(self, root: Path, cfg: dict, changed_from: str | None = None, osv_lookup=None,
                 container: str | None = None, only_changed: bool = False):
        self.root, self.cfg, self.changed_from = root, cfg, changed_from
        if only_changed and not changed_from:
            raise AuditError("--only-changed needs --changed-from REF")
        self.scope: set[str] | None = set(changed_files(root, changed_from)) if only_changed else None
        self.out_of_scope = 0
        # These files decide how every other file is judged (tool allowlist, live routes).
        for rel in sorted(self.scope or ()):
            if rel == MANIFEST_NAME or rel == cfg.get("manifest_rel") or re.search(r"(^|/)urls(_\w+)?\.py$", rel):
                self.scope = None
                break
        self.scope_note = "" if not only_changed else (
            f"only the {len(self.scope)} file(s) changed since {changed_from} are reported" if self.scope is not None
            else f"{rel} changed, which affects other files, so all code is reported")
        self.container = container
        self.mcp_registry = None   # tests inject fakes for the MCP Registry and the Cisco scanner
        self.mcp_runner = None
        self.osv_lookup = osv_lookup
        self.findings: list[dict] = []
        self.prompts: list[dict] = []
        self.models: dict[str, dict] = {}
        self.tools: dict[str, dict] = {}
        self.file_data: dict[str, set] = defaultdict(set)
        self.files: dict[str, str] = {}
        self.notes: list[str] = []
        self.supply: dict = {}
        self._url_names: set[str] | None = None
        self._url_names_done = False
        self.eval_gate: dict = {"status": "off", "reason": "no --changed-from: the eval gate needs a diff"}

    # ---- collection

    def add(self, rule, file, line, message, severity):
        self.findings.append({"rule": rule, "name": RULES[rule][1], "category": RULES[rule][0],
                              "severity": severity, "file": file, "line": int(line or 1),
                              "message": message, "fix": RULES[rule][3],
                              "owasp": owasp.tags_for(rule)})

    def model_use(self, model, rel, line, is_test):
        m = self.models.setdefault(model, {"name": model, "provider": provider_of(model),
                                           "uses": [], "test_only": True})
        m["uses"].append({"file": rel, "line": line})
        m["test_only"] = m["test_only"] and is_test

    def tool(self, name, rel, line, body, node, gated_kw, pyfile):
        caps = set()
        name_words = re.sub(r"[_\-]", " ", re.sub(r"([a-z])([A-Z])", r"\1 \2", name))
        for cap, rx in CAPS.items():
            if rx.search(name_words) or (body and rx.search(body)):
                caps.add(cap)
        gated = gated_kw or bool(body and APPROVAL_RE.search(body))
        logged = False
        if node is not None:
            logged = any(isinstance(x, ast.Call) and AUDIT_RE.search(dotted(x.func)) for x in ast.walk(node))
        t = self.tools.setdefault(name, {"name": name, "file": rel, "line": line, "caps": set(),
                                         "gated": False, "logged": False, "has_body": False})
        t["caps"] |= caps
        t["gated"] = t["gated"] or gated
        t["logged"] = t["logged"] or logged
        t["has_body"] = t["has_body"] or node is not None

    def django_url_names(self) -> set[str] | None:
        """Every name a Django URLconf (urls.py) mentions, so an @api_view function no URL points
        to can be told apart from a live endpoint. None when the project has no urls.py: then
        nothing is known about routing and every view counts as reachable."""
        if not self._url_names_done:
            self._url_names_done = True
            names: set[str] = set()
            found = False
            for rel, p in self.iter_files():
                if not re.fullmatch(r"urls(_\w+)?\.py", p.name):
                    continue
                try:
                    tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"), filename=rel)
                except (OSError, SyntaxError, ValueError):
                    continue
                found = True
                for n in ast.walk(tree):
                    if isinstance(n, ast.Name):
                        names.add(n.id)
                    elif isinstance(n, ast.Attribute):
                        names.add(n.attr)
                    elif isinstance(n, ast.alias):
                        names.add((n.asname or n.name).rsplit(".", 1)[-1])
                    elif isinstance(n, ast.Constant) and isinstance(n.value, str):
                        names.add(n.value.rsplit(".", 1)[-1])  # "app.views.name" string routes
            self._url_names = names if found else None
        return self._url_names

    # ---- walk

    def excluded(self, rel: str) -> bool:
        return any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(rel, g.rstrip("/") + "/*")
                   for g in self.cfg["exclude"])

    def iter_files(self):
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")
                                 or d in (".github", ".vscode", ".cursor", ".gemini", ".claude"))
            for f in sorted(filenames):
                p = Path(dirpath) / f
                rel = p.relative_to(self.root).as_posix()
                if self.excluded(rel):
                    continue
                try:
                    if p.stat().st_size > MAX_FILE:
                        continue
                except OSError:
                    continue
                yield rel, p

    def run(self) -> dict:
        n = 0
        for rel, p in self.iter_files():
            ext = p.suffix.lower()
            infra = (p.name.startswith(("Dockerfile", "Containerfile")) or ext in (".sh", ".bash")
                     or p.name.endswith(".Dockerfile"))
            kind = ("py" if ext in CODE_PY else "js" if ext in CODE_JS else
                    "prompt" if is_prompt_file(rel) else
                    "config" if ext in CONFIG_EXT and p.name not in LOCK_NAMES and p.name != MANIFEST_NAME
                    else "infra" if infra else None)
            if kind is None:
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            self.files[rel] = text
            n += 1
            if kind == "py":
                try:
                    tree = ast.parse(text, filename=rel)
                except (SyntaxError, ValueError) as e:
                    self.notes.append(f"{rel}: not parsed ({e.__class__.__name__}); skipped")
                    continue
                pf = PyFile(self, rel, text, tree)
                pf.check()
                appsec.check_python(pf)
            elif kind == "js":
                check_js(self, rel, text)
                appsec.check_js(self, rel, text)
            elif kind == "infra":
                appsec.check_text(self, rel, text)
            elif kind == "prompt":
                check_prompt_file(self, rel, text)
                if p.suffix.lower() in CONFIG_EXT:
                    check_config(self, rel, text)
            else:
                check_config(self, rel, text)
                appsec.check_text(self, rel, text)
        self.files_scanned = n
        self.finish_tools()
        self.finish_models()
        if self.changed_from:
            self.diff_checks()
        self.mcp_data = {}
        if self.scope is not None and not self.scope & set(self.files):
            self.cfg["mcp"] = False  # no audited file changed, so no MCP server or tool did
        if self.cfg.get("mcp", True):
            self.mcp_data = mcpaudit.check(self.root, self, self.cfg, registry=self.mcp_registry,
                                           runner=self.mcp_runner)
        if self.cfg.get("supply_chain", True):
            import supplychain
            self.supply = supplychain.check(self.root, self, use_osv=self.cfg.get("osv", True),
                                            lookup=self.osv_lookup)
        return self.finish()

    # ---- whole-repo rules

    def finish_tools(self):
        allow = self.cfg.get("tools")
        for name, t in sorted(self.tools.items()):
            risky = sorted(t["caps"] & RISKY)
            entry = (allow or {}).get(name) if isinstance(allow, dict) else None
            approval = bool(entry and entry.get("approval")) or t["gated"]
            if entry is None:
                if risky and not approval:
                    self.add("AI002", t["file"], t["line"], f"tool `{name}` can {'/'.join(risky)} and has "
                             "no allowlist entry and no human approval gate", "HIGH")
                else:
                    self.add("AI002", t["file"], t["line"], f"tool `{name}` has no allowlist entry "
                             "with a scope", "MEDIUM")
            else:
                scope = str(entry.get("scope", "")).lower()
                if not scope:
                    self.add("AI002", t["file"], t["line"], f"allowlist entry for `{name}` has no scope",
                             "MEDIUM")
                if scope in ("read", "read-only", "readonly") and (t["caps"] & MUTATING):
                    self.add("AI002", t["file"], t["line"], f"tool `{name}` is declared read-only but can "
                             f"{'/'.join(sorted(t['caps'] & MUTATING))}", "HIGH")
                elif risky and not approval:
                    self.add("AI002", t["file"], t["line"], f"tool `{name}` can {'/'.join(risky)} with no "
                             "human approval (set \"approval\": true and enforce it)", "HIGH")
                elif entry.get("approval") and not t["gated"] and t["has_body"]:
                    self.add("AI002", t["file"], t["line"], f"allowlist says `{name}` needs approval, but "
                             "its code never asks for it", "MEDIUM")
            if t["has_body"] and (t["caps"] & MUTATING) and not t["logged"] \
                    and not (is_test_path(t["file"]) and not self.cfg["include_tests"]):
                self.add("AI013", t["file"], t["line"], f"tool `{name}` can "
                         f"{'/'.join(sorted(t['caps'] & MUTATING))} but writes no audit log record",
                         "MEDIUM")

    def finish_models(self):
        declared = self.cfg.get("models")
        names = set()
        if isinstance(declared, list):
            for d in declared:
                names.add(d if isinstance(d, str) else str(d.get("name", "")))
        floating_extra = [x.lower() for x in self.cfg.get("floating_models", [])]
        prod = {k: v for k, v in self.models.items() if not v["test_only"] or self.cfg["include_tests"]}
        for model, info in sorted(prod.items()):
            first = next((u for u in info["uses"] if not is_test_path(u["file"])), info["uses"][0])
            if FLOATING_RE.search(model) or model.lower() in floating_extra:
                self.add("AI007", first["file"], first["line"], f"model `{model}` is a floating alias; "
                         "pin an exact version", "MEDIUM")
            elif OPENAI_UNDATED_RE.match(model):
                self.add("AI007", first["file"], first["line"], f"model `{model}` points at whatever "
                         "snapshot the provider serves; pin a dated snapshot", "LOW")
            if declared is not None and model not in names:
                self.add("AI014", first["file"], first["line"], f"model `{model}` is used but not declared "
                         "in the model inventory", "MEDIUM")
        if declared is None and prod:
            uses = [u for v in sorted(prod.values(), key=lambda v: v["name"]) for u in v["uses"]]
            first = next((u for u in uses if not is_test_path(u["file"])), uses[0])
            self.add("AI014", first["file"], first["line"], f"{len(prod)} model(s) in use and no model "
                     "inventory (\"models\" in .redredoak-ai.json); ai-inventory.json lists them", "LOW")

    def diff_checks(self):
        ref = self.changed_from
        changed = [c for c in changed_files(self.root, ref) if not self.excluded(c)]
        self.changed = changed
        relevant = []
        for rel in changed:
            path = self.root / rel
            ext = Path(rel).suffix.lower()
            if is_prompt_file(rel):
                relevant.append(rel)
                new = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
                old = base_text(self.root, ref, rel)
                self._growth(rel, 1, Path(rel).name, old, new)
            elif ext in CODE_PY | CODE_JS and path.exists() and not is_test_path(rel):
                new_text = path.read_text(encoding="utf-8", errors="replace")
                touched = any(PROMPT_CHANGE_RE.search(l) for l in diff_lines(self.root, ref, rel))
                if ext == ".py":
                    old_text = base_text(self.root, ref, rel)
                    new_p, old_p = self._py_prompts(rel, new_text), self._py_prompts(rel, old_text or "")
                    for name, (line, text) in new_p.items():
                        old = old_p.get(name)
                        self._growth(rel, line, name, old[1] if old else None, text)
                    touched = touched or new_p != old_p or \
                        {m for m in MODEL_STR.findall(new_text)} != {m for m in MODEL_STR.findall(old_text or "")}
                if touched and (JS_LLM_FILE.search(new_text) or PROMPT_NAME_RE.search(new_text)):
                    relevant.append(rel)
        self.changed_prompts = relevant
        if not relevant:
            self.eval_gate = {"status": "not needed", "reason": f"no prompt or model change vs {ref}"}
            return
        ok, why = self.eval_evidence(changed, relevant)
        if ok == "missing" and not self.cfg.get("require_eval"):
            self.eval_gate = {"status": "skipped", "reason": why}
            self.notes.append(f"eval gate skipped: {why}. {len(relevant)} prompt/model change(s) were not "
                              "evaluated; set require_eval to make this fail")
            return
        self.eval_gate = {"status": "passed" if ok is True else "failed", "reason": why}
        if ok is not True:
            for rel in relevant:
                self.add("AI006", rel, 1, f"prompt/model change (vs {ref}) with no passing eval run: {why}",
                         "HIGH")

    def base_text(self, rel: str) -> str | None:
        return base_text(self.root, self.changed_from, rel)

    def _py_prompts(self, rel, text) -> dict[str, tuple[int, str]]:
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            return {}
        dummy = Auditor(self.root, self.cfg)
        pf = PyFile(dummy, rel, text, tree)
        out = {}
        for line, name, t in pf.prompt_constants():
            out[name] = (line, out.get(name, (line, ""))[1] + t)
        return out

    def _growth(self, rel, line, name, old, new):
        if not old:
            return
        o, n = estimate_tokens(old), estimate_tokens(new)
        pct = (n - o) * 100 / max(o, 1)
        if pct > self.cfg["prompt_growth_pct"] and n - o >= self.cfg["prompt_growth_min_tokens"]:
            self.add("AI010", rel, line, f"`{name}` grew {pct:.0f}% ({o} -> {n} tokens) vs "
                     f"{self.changed_from}; limit {self.cfg['prompt_growth_pct']}%", "MEDIUM")

    def eval_evidence(self, changed, relevant) -> tuple[bool | str, str]:
        """(True, "") when a fresh passing result exists, ("missing", why) when there is no eval
        data at all (no suite configured, or no results file / an empty one), (False, why) when the
        data exists but fails: invalid, below the threshold or older than the change."""
        ev = self.cfg.get("eval")
        if not isinstance(ev, dict) or not ev.get("results"):
            return "missing", "no eval suite configured (set eval.results in .redredoak-ai.json)"
        rel = str(ev["results"])
        path = self.root / rel
        if not path.exists() or path.stat().st_size == 0:
            return "missing", f"no eval results recorded ({rel} not found or empty)"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False, f"eval results file {rel} is not valid JSON"
        metric = ev.get("metric", "score")
        score = data.get(metric, data.get("pass_rate"))
        if score is None and data.get("total"):
            score = data.get("passed", 0) / data["total"]
        if not isinstance(score, (int, float)):
            return False, f"{rel} has no numeric `{metric}`, `pass_rate` or passed/total"
        threshold = float(ev.get("threshold", 0.0))
        if score < threshold:
            return False, f"eval score {score:g} is below the threshold {threshold:g}"
        head = (git(self.root, "rev-parse", "HEAD") or "").strip()
        fresh = rel in changed or (data.get("commit") and head and str(data["commit"]) == head)
        if not fresh:
            newest = max((self.root / r).stat().st_mtime for r in relevant if (self.root / r).exists())
            fresh = path.stat().st_mtime >= newest
        if not fresh:
            return False, f"{rel} predates the prompt change (re-run the evals)"
        return True, ""

    # ---- result

    def suppressed_inline(self, f) -> bool:
        text = self.files.get(f["file"])
        if text is None:
            return False
        lines = text.splitlines()
        for i in (f["line"] - 1, f["line"] - 2):
            if 0 <= i < len(lines):
                m = re.search(r"redredoak:\s*ignore(\[([\w, ]+)\])?", lines[i])
                if m and (not m.group(2) or f["rule"] in re.split(r"[,\s]+", m.group(2))):
                    return True
        return False

    def ignore_entry(self, f, today) -> dict | None:
        for ig in self.cfg.get("ignore", []):
            if ig.get("rule") not in (None, f["rule"], "*"):
                continue
            if ig.get("path") and not fnmatch.fnmatch(f["file"], ig["path"]):
                continue
            exp = ig.get("expires")
            if exp:
                try:
                    if dt.date.fromisoformat(str(exp)) < today:
                        continue
                except ValueError:
                    continue
            return ig
        return None

    def result(self) -> dict:
        today = dt.date.today()
        if self.scope is not None:
            # The whole project is still read, because a changed file is judged in its context.
            shown = [f for f in self.findings if f["file"] in self.scope]
            self.out_of_scope = len({(f["rule"], f["file"], f["line"], f["message"]) for f in self.findings
                                     if f["file"] not in self.scope and not self.suppressed_inline(f)
                                     and not self.ignore_entry(f, today)})
            self.findings = shown
        if self.scope_note:
            self.notes.append(f"changed files only: {self.scope_note}" + (
                f"; {self.out_of_scope} finding(s) in unchanged files left out" if self.out_of_scope else ""))
        seen, kept, supp = set(), [], []
        for f in sorted(self.findings, key=lambda x: (-RANK[x["severity"]], x["rule"], x["file"], x["line"])):
            key = (f["rule"], f["file"], f["line"], f["message"])
            if key in seen:
                continue
            seen.add(key)
            ig = self.ignore_entry(f, today)
            if self.suppressed_inline(f):
                supp.append({**f, "suppressed_by": "inline comment"})
            elif ig:
                supp.append({**f, "suppressed_by": ig.get("reason", "ignore list")})
            else:
                kept.append(f)
        fail = RANK[self.cfg["fail_on"]]
        blocking = [f for f in kept if RANK[f["severity"]] >= fail]
        declared = {}
        for d in self.cfg.get("models") or []:
            d = {"name": d} if isinstance(d, str) else d
            declared[str(d.get("name"))] = d
        inventory = []
        for m in sorted(self.models.values(), key=lambda v: v["name"]):
            files = sorted({u["file"] for u in m["uses"]})
            data = sorted(set().union(*(self.file_data.get(x, set()) for x in files)) |
                          set(declared.get(m["name"], {}).get("data", [])))
            inventory.append({"name": m["name"], "provider": declared.get(m["name"], {}).get("provider", m["provider"]),
                              "version": declared.get(m["name"], {}).get("version", m["name"]),
                              "declared": m["name"] in declared, "files": files, "data": data,
                              "test_only": m["test_only"]})
        counts = {s: sum(1 for f in kept if f["severity"] == s) for s in reversed(SEVERITIES)}
        return {
            "schema": SCHEMA, "tool": "redredoak ai-audit", "root": str(self.root),
            "generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "files_scanned": getattr(self, "files_scanned", 0), "fail_on": self.cfg["fail_on"],
            "status": "blocked" if blocking else "pass", "blocking": len(blocking),
            "counts": counts, "by_rule": {r: sum(1 for f in kept if f["rule"] == r) for r in RULES},
            "findings": kept, "suppressed": supp, "inventory": inventory,
            "tools": [{"name": t["name"], "file": t["file"], "line": t["line"], "caps": sorted(t["caps"]),
                       "approval": t["gated"], "audit_log": t["logged"]} for t in self.tools.values()],
            "prompts": self.prompts, "changed_from": self.changed_from,
            "only_changed": self.scope_note or None, "out_of_scope": self.out_of_scope,
            "changed_prompt_files": getattr(self, "changed_prompts", []),
            "supply_chain": self.supply, "notes": self.notes, "eval_gate": self.eval_gate,
            "owasp": None, "mcp": None,
        }

    def finish(self) -> dict:
        r = self.result()
        r["owasp"] = owasp.build(r, self.container)
        if self.cfg.get("mcp", True):
            r["mcp"] = mcpaudit.build(r, self.mcp_data)
        return r


MODEL_STR = re.compile(r"""['"]((?:gpt|claude|gemini|o[1-9]|llama|mistral|qwen|deepseek)[\w.:@/-]*)['"]""")


# --------------------------------------------------------------------------- manifest / API

def load_manifest(root: Path, path: str | None = None) -> dict:
    cfg = json.loads(json.dumps(DEFAULTS))
    p = Path(path) if path else root / MANIFEST_NAME
    if path and not p.is_absolute() and not p.exists():
        p = root / path
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except ValueError as e:
            raise AuditError(f"{p}: not valid JSON ({e})")
        if not isinstance(data, dict):
            raise AuditError(f"{p}: must be a JSON object")
        cfg.update(data)
        cfg["manifest"] = str(p)
        try:
            cfg["manifest_rel"] = p.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            pass  # outside the audited folder
    elif path:
        raise AuditError(f"manifest not found: {path}")
    cfg["fail_on"] = str(cfg["fail_on"]).upper()
    if cfg["fail_on"] not in RANK:
        raise AuditError(f"fail_on must be one of {SEVERITIES}, got {cfg['fail_on']!r}")
    if cfg.get("tools") is not None and not isinstance(cfg["tools"], dict):
        raise AuditError("\"tools\" must be an object: {\"tool_name\": {\"scope\": ..., \"approval\": ...}}")
    return cfg


def audit(root, manifest: dict | None = None, changed_from: str | None = None, osv_lookup=None,
          container: str | None = None, mcp_registry=None, mcp_runner=None, only_changed: bool = False) -> dict:
    root = Path(root).resolve()
    cfg = manifest if manifest is not None else load_manifest(root)
    for k, v in DEFAULTS.items():
        cfg.setdefault(k, v)
    a = Auditor(root, cfg, changed_from, osv_lookup, container, only_changed)
    a.mcp_registry, a.mcp_runner = mcp_registry, mcp_runner
    return a.run()


# --------------------------------------------------------------------------- output

def format_text(r: dict, verbose: bool = False) -> str:
    c = r["counts"]
    out = [f"AI audit of {r['root']}: {r['files_scanned']} file(s), {len(r['findings'])} finding(s) "
           f"({', '.join(f'{k} {v}' for k, v in c.items() if v) or 'none'}); fail on {r['fail_on']}"]
    sc = r.get("supply_chain") or {}
    if sc:
        out.append(f"supply chain: {sc.get('packages', 0)} package(s) from {len(sc.get('sources', []))} "
                   f"file(s); OSV {sc.get('osv', 'off')}")
    eg = r.get("eval_gate") or {}
    if eg.get("status") not in (None, "off"):
        out.append(f"eval gate: {eg['status']}" + (f" ({eg['reason']})" if eg.get("reason") else ""))
    out.append(f"[{'BLOCKED' if r['blocking'] else 'PASS'}] {r['blocking']} blocking finding(s)")
    shown = r["findings"] if verbose else r["findings"][:60]
    for f in shown:
        out.append(f"\n{f['severity']:<8} {f['rule']} {f['name']:<22} {f['file']}:{f['line']}")
        out.append(f"         {f['message']}")
        if f.get("alternatives"):
            out.append(f"         alternatives: {', '.join(f['alternatives'])}")
        if verbose or RANK[f["severity"]] >= RANK[r["fail_on"]]:
            out.append(f"         fix: {f.get('remedy') or f['fix']}")
    if len(r["findings"]) > len(shown):
        out.append(f"\n... and {len(r['findings']) - len(shown)} more (-v for all, or see the JSON report)")
    if r["suppressed"]:
        out.append(f"\n{len(r['suppressed'])} finding(s) suppressed (inline comments / ignore list)")
    for n in r["notes"]:
        out.append(f"note: {n}")
    if r.get("owasp"):
        out.append("\n" + format_owasp(r["owasp"]))
    if r.get("mcp"):
        out.append("\n" + format_mcp(r["mcp"]))
    return "\n".join(out)


def format_mcp(rep: dict) -> str:
    sv = rep["services"]
    out = [f"MCP server report: {rep['status'].upper()} - {len(rep['servers'])} server(s) called, "
           f"{len(rep['tools'])} tool(s) served, {len(rep['findings'])} finding(s); Cisco MCP Scanner "
           f"{sv.get('cisco')}, MCP Registry {sv.get('registry')}"]
    for s in rep["servers"]:
        what = s["url"] or (f"{s['package']}@{s['version'] or 'unpinned'}" if s["package"] else "local")
        out.append(f"    {s['name'][:28]:<28} {what[:52]:<52} registry: {s['registry']:<14} "
                   f"{len(s['findings'])} finding(s)")
    return "\n".join(out)


def format_owasp(rep: dict) -> str:
    out = [f"OWASP report: {'FAIL' if rep['failing'] else 'PASS'}"
           + (f" (failing: {', '.join(rep['failing'])})" if rep["failing"] else "")]
    for s in rep["standards"]:
        out.append(f"  {s['title']}: {len(s['fail'])} fail, {len(s['warn'])} warn, {len(s['pass'])} pass")
        for c in s["categories"]:
            out.append(f"    {c['status'].upper():<4} {c['id']:<11} {c['name']:<42} {c['findings']:>3} finding(s)"
                       f"  [{c['coverage']}]")
    return "\n".join(out)


def to_sarif(r: dict) -> dict:
    level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    rules = [{"id": rid, "name": name, "shortDescription": {"text": title}, "help": {"text": fix},
              "properties": {"category": cat, "tags": ["security" if cat in ("security", "supply-chain") else cat]
                             + ["OWASP-" + t for t in owasp.tags_for(rid)]}}
             for rid, (cat, name, title, fix) in RULES.items()]
    results = []
    for f in r["findings"]:
        msg = f["message"] + (f" Alternatives: {', '.join(f['alternatives'])}." if f.get("alternatives") else "")
        results.append({"ruleId": f["rule"], "level": level[f["severity"]], "message": {"text": msg},
                        "properties": {"severity": f["severity"],
                                       "tags": ["OWASP-" + t for t in f.get("owasp", [])]},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]},
                                                            "region": {"startLine": max(1, f["line"])}}}]})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Red Red Oak AI audit",
                                          "informationUri": "https://github.com/kingQueue/Red-Red-Oak",
                                          "rules": rules}},
                      "results": results}]}


def to_markdown(r: dict) -> str:
    icon = "🔴" if r["blocking"] else "🟢"
    out = [f"## {icon} Red Red Oak AI audit: {'BLOCKED' if r['blocking'] else 'PASS'}", "",
           f"{r['files_scanned']} file(s) scanned, {len(r['findings'])} finding(s), "
           f"{r['blocking']} blocking (fail on {r['fail_on']}).", ""]
    if r.get("only_changed"):
        left = f" {r['out_of_scope']} finding(s) in unchanged files left out." if r["out_of_scope"] else ""
        out += [f"Changed files only: {r['only_changed']}.{left}", ""]
    eg = r.get("eval_gate") or {}
    if eg.get("status") == "skipped":
        out += [f"Eval gate skipped: {eg['reason']}. Prompt/model changes were not evaluated "
                "(set `require_eval` to make this fail).", ""]
    elif eg.get("status") in ("passed", "failed"):
        out += [f"Eval gate {eg['status']}" + (f": {eg['reason']}" if eg.get("reason") else "") + ".", ""]
    if r["findings"]:
        out += ["| Severity | Rule | Where | Finding |", "|---|---|---|---|"]
        for f in r["findings"][:50]:
            msg = f["message"].replace("|", "\\|")
            if f.get("alternatives"):
                msg += " — alternatives: " + ", ".join(f["alternatives"])
            out.append(f"| {f['severity']} | {f['rule']} {f['name']} | `{f['file']}:{f['line']}` | {msg} |")
        if len(r["findings"]) > 50:
            out.append(f"\n…and {len(r['findings']) - 50} more in ai-audit.json.")
    if r["inventory"]:
        out += ["", "### Model inventory", "", "| Model | Provider | Declared | Data |", "|---|---|---|---|"]
        for m in r["inventory"]:
            out.append(f"| `{m['name']}` | {m['provider']} | {'yes' if m['declared'] else 'no'} | "
                       f"{', '.join(m['data']) or '-'} |")
    return "\n".join(out) + "\n"


def write_reports(r: dict, out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {"report": out_dir / "ai-audit.json", "inventory": out_dir / "ai-inventory.json",
             "sarif": out_dir / "ai-audit.sarif"}
    paths["report"].write_text(json.dumps(r, indent=2, default=list), encoding="utf-8")
    paths["inventory"].write_text(json.dumps({"generated": r["generated"], "root": r["root"],
                                              "models": r["inventory"], "tools": r["tools"]},
                                             indent=2), encoding="utf-8")
    paths["sarif"].write_text(json.dumps(to_sarif(r), indent=2), encoding="utf-8")
    if r.get("owasp"):
        paths["owasp_md"] = out_dir / "owasp-report.md"
        paths["owasp_html"] = out_dir / "owasp-report.html"
        paths["owasp_json"] = out_dir / "owasp-report.json"
        paths["owasp_md"].write_text(owasp.to_markdown(r["owasp"], "#"), encoding="utf-8")
        paths["owasp_html"].write_text(owasp.to_html(r["owasp"]), encoding="utf-8")
        paths["owasp_json"].write_text(owasp.to_json(r["owasp"]), encoding="utf-8")
    if r.get("mcp"):
        paths["mcp_md"] = out_dir / "mcp-report.md"
        paths["mcp_html"] = out_dir / "mcp-report.html"
        paths["mcp_json"] = out_dir / "mcp-report.json"
        paths["mcp_md"].write_text(mcpaudit.to_markdown(r["mcp"], "#"), encoding="utf-8")
        paths["mcp_html"].write_text(mcpaudit.to_html(r["mcp"]), encoding="utf-8")
        paths["mcp_json"].write_text(json.dumps(r["mcp"], indent=2), encoding="utf-8")
    return paths


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("path", nargs="?", default=".", help="folder to audit (default: here)")
    p.add_argument("--manifest", help=f"policy/allowlist/inventory file (default: PATH/{MANIFEST_NAME})")
    p.add_argument("--changed-from", metavar="REF",
                   help="git ref to diff against: turns on the eval gate (AI006) and prompt growth (AI010)")
    p.add_argument("--only-changed", action="store_true",
                   help="report only files changed since --changed-from, and only dependencies added or updated since")
    p.add_argument("--fail-on", type=str.upper, choices=SEVERITIES, help="lowest severity that blocks")
    p.add_argument("--include-tests", action="store_true", help="also apply every rule to test files")
    p.add_argument("--no-supply-chain", action="store_true", help="skip the dependency check (SC001/SC002)")
    p.add_argument("--offline", action="store_true", help="no OSV lookup: bundled incident list only")
    p.add_argument("--out", help="folder for ai-audit.json, ai-inventory.json and ai-audit.sarif "
                                 "(default: the reports folder)")
    p.add_argument("--sarif", help="also copy the SARIF report to this path")
    p.add_argument("--summary", action="store_true",
                   help="write a Markdown summary to $GITHUB_STEP_SUMMARY (or stdout)")
    p.add_argument("--json", action="store_true", help="print the JSON report instead of text")
    p.add_argument("--no-mcp", action="store_true", help="skip the MCP server checks (MCP001-MCP009)")
    p.add_argument("--no-mcp-registry", action="store_true", help="don't look MCP servers up in the official MCP Registry")
    p.add_argument("--mcp-connect-remote", action="store_true",
                   help="let the Cisco MCP Scanner connect to the remote (https) MCP servers the code calls")
    p.add_argument("--require-eval", action="store_true",
                   help="fail a prompt/model change that has no eval data (default: skip the eval gate)")
    p.add_argument("--container-status", metavar="STATUS",
                   help="result of the container scan (pass, blocked, fixed, not-fixed) for A03/LLM04 of the "
                        "OWASP report")
    p.add_argument("-v", "--verbose", action="store_true")


def cmd_ai_audit(a, cfg: dict | None = None) -> int:
    root = Path(a.path).resolve()
    if not root.is_dir():
        print(f"[ERROR] not a folder: {root}", file=sys.stderr)
        return 2
    try:
        m = load_manifest(root, a.manifest)
        if a.fail_on:
            m["fail_on"] = a.fail_on
        if a.include_tests:
            m["include_tests"] = True
        if a.no_supply_chain:
            m["supply_chain"] = False
        if a.offline:
            m["osv"] = False
        if getattr(a, "no_mcp", False):
            m["mcp"] = False
        if getattr(a, "no_mcp_registry", False):
            m["mcp_registry"] = False
        if getattr(a, "mcp_connect_remote", False):
            m["mcp_connect_remote"] = True
        if getattr(a, "require_eval", False):
            m["require_eval"] = True
        r = audit(root, m, a.changed_from, container=getattr(a, "container_status", None),
                  only_changed=getattr(a, "only_changed", False))
    except AuditError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 2
    if a.out:
        out = Path(a.out)
    elif cfg and "reports_dir" in cfg:
        out = Path(cfg["reports_dir"])
        if not out.is_absolute():
            out = Path(__file__).resolve().parent / out
    else:
        out = Path("reports")
    paths = write_reports(r, out)
    if a.sarif:
        Path(a.sarif).parent.mkdir(parents=True, exist_ok=True)
        Path(a.sarif).write_text(paths["sarif"].read_text(encoding="utf-8"), encoding="utf-8")
    if a.summary:
        md = to_markdown(r) + ("\n" + owasp.to_markdown(r["owasp"]) if r.get("owasp") else "") + \
            ("\n" + mcpaudit.to_markdown(r["mcp"]) if r.get("mcp") else "")
        target = os.environ.get("GITHUB_STEP_SUMMARY")
        if target:
            with open(target, "a", encoding="utf-8") as fh:
                fh.write(md)
        elif not a.json:
            print(md)
    if a.json:
        print(json.dumps(r, indent=2, default=list))
    else:
        print(format_text(r, a.verbose))
        print(f"\nreports: {paths['report']}  {paths['inventory']}  {paths['sarif']}")
        if "owasp_md" in paths:
            print(f"OWASP report: {paths['owasp_md']}  {paths['owasp_html']}  {paths['owasp_json']}")
        if "mcp_md" in paths:
            print(f"MCP report:   {paths['mcp_md']}  {paths['mcp_html']}  {paths['mcp_json']}")
    return 1 if r["blocking"] else 0


if __name__ == "__main__":  # appsec/owasp `import aiaudit`: make that this module
    sys.modules.setdefault("aiaudit", sys.modules[__name__])
import appsec  # noqa: E402
import mcpaudit  # noqa: E402
import owasp  # noqa: E402

RULES.update(appsec.RULES)
RULES.update(mcpaudit.RULES)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="aiaudit", description=__doc__.split("\n")[0])
    add_arguments(p)
    return cmd_ai_audit(p.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
