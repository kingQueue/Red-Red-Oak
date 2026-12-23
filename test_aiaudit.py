"""Offline tests for the AI audit (aiaudit.py) and the supply-chain check (supplychain.py).

    python test_aiaudit.py

Unit tests: every rule, AI001-AI014 and SC001-SC002, with a case it must catch and a safe case
it must leave alone. Functional tests: the CLI end to end on examples/vulnerable-agent (every
rule fires, exit 1) and examples/clean-agent (no findings, exit 0), diff mode in a real git
repository, the reports (JSON, inventory, SARIF), and the action's shell step. No network: the
OSV lookup is replaced by a stub.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

import aiaudit
import supplychain

HERE = Path(__file__).resolve().parent
VULN = HERE / "examples" / "vulnerable-agent"
CLEAN = HERE / "examples" / "clean-agent"
VULN_WEB = HERE / "examples" / "vulnerable-web"
CLEAN_WEB = HERE / "examples" / "clean-web"
ALL_RULES = set(aiaudit.RULES)
AGENT_RULES = {r for r in ALL_RULES if r.startswith("SC") or r in {f"AI{i:03d}" for i in range(1, 15)}}
HAS_GIT = shutil.which("git") is not None


def write(root: Path, files: dict):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text).lstrip("\n") if isinstance(text, str) else json.dumps(text),
                     encoding="utf-8")


def run(files: dict, manifest: dict | None = None, osv=None, changed_from=None, root=None, **cfg):
    """Audit a throwaway folder holding `files`; returns the result dict."""
    t = None
    if root is None:
        t = tempfile.TemporaryDirectory()
        root = Path(t.name)
    try:
        write(root, files)
        m = json.loads(json.dumps(aiaudit.DEFAULTS))
        m.update(manifest or {})
        m.update(cfg)
        m["osv"] = osv is not None
        return aiaudit.audit(root, m, changed_from, osv_lookup=osv)
    finally:
        if t:
            t.cleanup()


def hits(r, rule=None, sev=None):
    return [f for f in r["findings"] if (rule is None or f["rule"] == rule)
            and (sev is None or f["severity"] == sev)]


def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True,
                   env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
                        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"})


CALL = "client.messages.create(model='claude-sonnet-4-5-20250929', max_tokens=10, temperature=0, timeout=10, "


# =========================================================================== security

class AI001PromptInjection(unittest.TestCase):
    def test_user_input_in_system_prompt(self):
        r = run({"a.py": f"""
            def answer(question):
                try:
                    return {CALL}system=f"Be nice. User said: {{question}}", messages=[])
                except Exception:
                    return None
            """})
        self.assertEqual(len(hits(r, "AI001", "HIGH")), 1)
        self.assertIn("system prompt", hits(r, "AI001")[0]["message"])

    def test_web_content_interpolated_without_delimiters(self):
        r = run({"a.py": f"""
            import requests
            def go():
                page = requests.get("https://x.org").text
                prompt = f"Summarize this page: {{page}}"
                try:
                    return {CALL}messages=[{{"role": "user", "content": prompt}}])
                except Exception:
                    return None
            """})
        self.assertEqual(len(hits(r, "AI001")), 1)

    def test_retrieved_chunks_via_format(self):
        r = run({"a.py": f"""
            TEMPLATE = "Answer from these notes: {{notes}}"
            def go(q):
                docs = retriever.get_relevant_documents(q)
                try:
                    return {CALL}messages=[{{"role": "user", "content": TEMPLATE.format(notes=docs)}}])
                except Exception:
                    return None
            """})
        self.assertEqual(len(hits(r, "AI001")), 1)

    def test_safe_patterns_are_not_flagged(self):
        r = run({"a.py": f"""
            import requests
            SYSTEM = "You answer questions."
            def own_message(question):
                try:
                    return {CALL}system=SYSTEM, messages=[{{"role": "user", "content": question}}])
                except Exception:
                    return None
            def delimited(question):
                try:
                    return {CALL}messages=[{{"role": "user", "content": f"<q>{{question}}</q>"}}])
                except Exception:
                    return None
            def sanitized():
                page = requests.get("https://x.org").text
                try:
                    return {CALL}messages=[{{"role": "user", "content": f"Read: {{sanitize(page)}}"}}])
                except Exception:
                    return None
            """})
        self.assertEqual(hits(r, "AI001"), [])

    def test_flask_request_and_langchain_messages(self):
        r = run({"a.py": """
            from flask import request
            def go():
                msgs = [SystemMessage(content=f"Persona: {request.args['p']}")]
                try:
                    return llm.invoke(msgs, timeout=5)
                except Exception:
                    return None
            """})
        self.assertEqual(len(hits(r, "AI001")), 1)

    def test_javascript(self):
        r = run({"a.ts": """
            import OpenAI from "openai";
            const m = [{ role: "user", content: `Do it: ${req.body.text}` }];
            """, "b.ts": """
            import OpenAI from "openai";
            const m = [{ role: "user", content: `<input>${req.body.text}</input>` }];
            """})
        self.assertEqual([f["file"] for f in hits(r, "AI001")], ["a.ts"])


class AI002ToolPermissions(unittest.TestCase):
    def test_destructive_tool_without_allowlist_is_high(self):
        r = run({"a.py": """
            import os
            @tool
            def drop_table(name):
                os.remove(name)
            """})
        f = hits(r, "AI002")
        self.assertEqual([x["severity"] for x in f], ["HIGH"])
        self.assertIn("no allowlist entry", f[0]["message"])

    def test_read_tool_without_allowlist_is_medium(self):
        r = run({"a.py": "@tool\ndef get_weather(city):\n    return 'sunny'\n"})
        self.assertEqual([x["severity"] for x in hits(r, "AI002")], ["MEDIUM"])

    def test_declared_read_only_but_deletes(self):
        r = run({"a.py": "import shutil\n@tool\ndef tidy(p):\n    shutil.rmtree(p)\n"},
                {"tools": {"tidy": {"scope": "read"}}})
        self.assertTrue(any("declared read-only" in f["message"] for f in hits(r, "AI002", "HIGH")))

    def test_approved_and_enforced_tool_is_clean(self):
        r = run({"a.py": """
            @tool
            def refund_order(order_id):
                require_approval("refund " + order_id)
                log.info("refund %s", order_id)
                return "ok"
            """}, {"tools": {"refund_order": {"scope": "payment", "approval": True}}})
        self.assertEqual(hits(r, "AI002"), [])
        self.assertEqual(hits(r, "AI013"), [])

    def test_manifest_approval_never_enforced(self):
        r = run({"a.py": "@tool\ndef send_email(to):\n    log.info('x')\n    return smtplib.SMTP().send(to)\n"},
                {"tools": {"send_email": {"scope": "network", "approval": True}}})
        self.assertTrue(any("never asks" in f["message"] for f in hits(r, "AI002", "MEDIUM")))

    def test_missing_scope_and_json_schema_tools(self):
        r = run({"a.py": """
            TOOLS = [{"name": "delete_file", "description": "Delete a file", "input_schema": {}},
                     {"type": "function", "function": {"name": "lookup", "parameters": {}}}]
            """}, {"tools": {"lookup": {}}})
        by = {f["message"].split("`")[1]: f["severity"] for f in hits(r, "AI002")}
        self.assertEqual(by, {"delete_file": "HIGH", "lookup": "MEDIUM"})

    def test_langchain_tool_constructor_uses_function_body(self):
        r = run({"a.py": """
            import subprocess
            def run_it(cmd):
                return subprocess.run(cmd, shell=True)
            t = Tool(name="helper", func=run_it, description="helps")
            """})
        self.assertIn("exec", hits(r, "AI002", "HIGH")[0]["message"])


class AI003SecretsInPrompts(unittest.TestCase):
    KEY = "sk-" + "proj-" + "Q" * 30  # built at runtime: no key-shaped literal in this file

    def test_api_key_in_prompt_file(self):
        r = run({"prompts/system.txt": f"Use key {self.KEY} for billing.\n"})
        f = hits(r, "AI003", "CRITICAL")
        self.assertEqual(len(f), 1)
        self.assertNotIn(self.KEY, f[0]["message"])  # masked

    def test_internal_url_ssn_card_email(self):
        r = run({"prompts/p.md": "API: http://orders.svc.cluster.local/v1\nSSN 123-45-6789\n"
                                 "card 4111 1111 1111 1111\nmail bob@acme-corp.com\n"})
        kinds = sorted(f["message"].split(" (")[0] for f in hits(r, "AI003"))
        self.assertEqual(kinds, ["US social security number", "email address", "internal URL",
                                 "payment card number"])

    def test_placeholders_and_example_domains_are_ignored(self):
        r = run({"prompts/p.txt": "api_key = YOUR_API_KEY_HERE\nkey sk-xxxxxxxxxxxxxxxxxxxxxxxx\n"
                                  "write to someone@example.com\ncard 1234 5678 9012 3456\n"})
        self.assertEqual(hits(r, "AI003"), [])

    def test_python_and_js_prompt_constants(self):
        r = run({"a.py": f'SYSTEM_PROMPT = "Call http://10.0.0.5:8080 with token={"A1b2" * 4}"\n',
                 "b.js": "const systemPrompt = `Reach me at ops@acme-corp.com`;\n"})
        sev = sorted((f["file"], f["severity"]) for f in hits(r, "AI003"))
        self.assertEqual(sev, [("a.py", "CRITICAL"), ("a.py", "HIGH"), ("b.js", "MEDIUM")])

    def test_secrets_are_checked_in_test_files_too(self):
        r = run({"tests/prompts/p.txt": f"key {self.KEY}\n"})
        self.assertEqual(len(hits(r, "AI003")), 1)


class AI004ReturnPath(unittest.TestCase):
    def test_raw_tool_output_is_flagged(self):
        r = run({"a.py": """
            import json
            def loop(messages):
                out = call_tool("x")
                messages.append({"role": "tool", "content": json.dumps(out)})
                messages.append({"type": "tool_result", "tool_use_id": "1", "content": str(out)})
                return [ToolMessage(content=out, tool_call_id="1")]
            """})
        self.assertEqual(len(hits(r, "AI004")), 3)

    def test_validated_and_error_results_are_clean(self):
        r = run({"a.py": """
            def loop(messages):
                try:
                    raw = call_tool("x")
                    ok = Result.model_validate(raw)
                    messages.append({"role": "tool", "content": ok.model_dump_json()})
                except Exception as e:
                    messages.append({"role": "tool", "content": f"error: {e}"})
            """})
        self.assertEqual(hits(r, "AI004"), [])


class AI005ExcessiveAgency(unittest.TestCase):
    def loop(self, head, guard=""):
        return {"a.py": f"""
            def agent(messages):
                {head}
                    {guard}
                    r = client.messages.create(model="claude-sonnet-4-5-20250929", messages=messages,
                                               temperature=0, timeout=5)
                    if r.stop_reason == "end_turn":
                        break
            """}

    def test_while_true_is_unbounded(self):
        r = run(self.loop("while True:"))
        self.assertEqual(len(hits(r, "AI005", "HIGH")), 1)

    def test_while_not_done_and_count_are_unbounded(self):
        self.assertEqual(len(hits(run(self.loop("while not done:")), "AI005")), 1)
        self.assertEqual(len(hits(run(self.loop("for i in itertools.count():")), "AI005")), 1)

    def test_bounded_loops_are_clean(self):
        for head, guard in (("while step < MAX_STEPS:", ""),
                            ("while True:", "if tokens_used > TOKEN_BUDGET: break"),
                            ("while True:", "if time.monotonic() > deadline: raise TimeoutError()"),
                            ("for step in range(10):", "")):
            with self.subTest(head=head, guard=guard):
                self.assertEqual(hits(run(self.loop(head, guard)), "AI005"), [])

    def test_framework_caps_turned_off(self):
        r = run({"a.py": "ex = AgentExecutor(agent=a, tools=t, max_iterations=None)\n"
                         "g = graph.compile(recursion_limit=5000)\n"})
        self.assertEqual(sorted(f["severity"] for f in hits(r, "AI005")), ["HIGH", "MEDIUM"])

    def test_javascript_while_true(self):
        r = run({"a.ts": """
            import Anthropic from "@anthropic-ai/sdk";
            while (true) {
              const r = await client.messages.create({ model: "claude-sonnet-4-5-20250929", timeout: 5 });
              if (r.stop_reason === "end_turn") break;
            }
            """})
        self.assertEqual(len(hits(r, "AI005")), 1)


# =========================================================================== reliability

@unittest.skipUnless(HAS_GIT, "git is not installed")
class AI006EvalGate(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.root = Path(self.t.name)
        write(self.root, {"prompts/system.txt": "You are helpful.\n", "app.py": "x = 1\n",
                          "README.md": "hi\n"})
        git(self.root, "init", "-q")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-qm", "base")

    def tearDown(self):
        self.t.cleanup()

    def audit(self, manifest=None):
        return run({}, manifest, changed_from="HEAD", root=self.root)

    def test_no_eval_suite_skips_the_gate(self):
        (self.root / "prompts/system.txt").write_text("You are helpful and terse.\n")
        r = self.audit()
        self.assertEqual(hits(r, "AI006"), [])
        self.assertEqual(r["eval_gate"]["status"], "skipped")
        self.assertIn("no eval suite configured", r["eval_gate"]["reason"])
        self.assertTrue(any(n.startswith("eval gate skipped") for n in r["notes"]))
        self.assertIn("Eval gate skipped", aiaudit.to_markdown(r))
        self.assertIn("eval gate: skipped", aiaudit.format_text(r))

    def test_configured_suite_with_no_results_skips_the_gate(self):
        ev = {"eval": {"results": "evals/results.json", "threshold": 0.9}}
        (self.root / "prompts/system.txt").write_text("Changed.\n")
        r = self.audit(ev)
        self.assertEqual((hits(r, "AI006"), r["eval_gate"]["status"]), ([], "skipped"))
        self.assertIn("no eval results recorded", r["eval_gate"]["reason"])
        write(self.root, {"evals/results.json": ""})   # an empty file is no data either
        self.assertEqual(self.audit(ev)["eval_gate"]["status"], "skipped")

    def test_require_eval_makes_missing_data_fail(self):
        (self.root / "prompts/system.txt").write_text("You are helpful and terse.\n")
        r = self.audit({"require_eval": True})
        f = hits(r, "AI006", "HIGH")
        self.assertEqual([x["file"] for x in f], ["prompts/system.txt"])
        self.assertIn("no eval suite configured", f[0]["message"])
        self.assertEqual(r["eval_gate"]["status"], "failed")
        self.assertEqual(r["status"], "blocked")

    def test_failing_or_stale_eval_results(self):
        ev = {"eval": {"results": "evals/results.json", "threshold": 0.9}}
        write(self.root, {"evals/results.json": {"score": 0.95}})
        git(self.root, "add", "-A")
        git(self.root, "commit", "-qm", "evals")
        time.sleep(0.05)
        (self.root / "prompts/system.txt").write_text("Changed.\n")
        self.assertIn("predates", hits(self.audit(ev), "AI006")[0]["message"])
        write(self.root, {"evals/results.json": {"score": 0.5}})
        self.assertIn("below the threshold", hits(self.audit(ev), "AI006")[0]["message"])

    def test_passing_fresh_eval_results(self):
        (self.root / "prompts/system.txt").write_text("Changed.\n")
        time.sleep(0.05)
        write(self.root, {"evals/results.json": {"passed": 19, "total": 20}})
        self.assertEqual(hits(self.audit({"eval": {"results": "evals/results.json", "threshold": 0.9}}),
                              "AI006"), [])
        self.assertEqual(self.audit({"eval": {"results": "evals/results.json", "threshold": 0.9}})
                         ["eval_gate"]["status"], "passed")

    def test_unrelated_change_needs_no_eval(self):
        (self.root / "README.md").write_text("changed\n")
        (self.root / "app.py").write_text("x = 2\n")
        self.assertEqual(hits(self.audit(), "AI006"), [])
        self.assertEqual(self.audit({"require_eval": True})["eval_gate"]["status"], "not needed")

    def test_inline_prompt_and_model_changes_count(self):
        (self.root / "app.py").write_text('SYSTEM_PROMPT = "Be terse."\nMODEL = "claude-haiku-4-5-20251001"\n')
        self.assertEqual([f["file"] for f in hits(self.audit({"require_eval": True}), "AI006")], ["app.py"])

    def test_bad_ref_is_an_error(self):
        with self.assertRaises(aiaudit.AuditError):
            run({}, changed_from="no-such-ref", root=self.root)


class AI007VersionPinning(unittest.TestCase):
    def test_floating_and_undated_models(self):
        r = run({"a.py": "A = 'claude-3-5-sonnet-latest'\nB = 'gpt-4o'\nC = 'claude-sonnet-4-5-20250929'\n",
                 "config.yaml": "model: gemini-2.0-flash-exp\n"})
        got = sorted((f["message"].split("`")[1], f["severity"]) for f in hits(r, "AI007"))
        self.assertEqual(got, [("claude-3-5-sonnet-latest", "MEDIUM"), ("gemini-2.0-flash-exp", "MEDIUM"),
                               ("gpt-4o", "LOW")])

    def test_temperature(self):
        r = run({"a.py": """
            def f():
                try:
                    a = client.messages.create(model="claude-sonnet-4-5-20250929", messages=[], timeout=5)
                    b = client.messages.create(model="claude-sonnet-4-5-20250929", messages=[], timeout=5, temperature=0.2)
                    c = client.responses.create(model="o3-2025-04-16", input="x", timeout=5)
                except Exception:
                    pass
            """})
        f = [x for x in hits(r, "AI007") if "temperature" in x["message"]]
        self.assertEqual([x["line"] for x in f], [3])

    def test_long_inline_prompt(self):
        r = run({"a.py": "SYSTEM_PROMPT = '''" + "Rule.\n" * 120 + "'''\n", "b.py": "SYSTEM_PROMPT = 'short'\n"})
        f = [x for x in hits(r, "AI007") if "inline" in x["message"]]
        self.assertEqual([x["file"] for x in f], ["a.py"])

    def test_test_files_are_skipped(self):
        self.assertEqual(hits(run({"tests/test_x.py": "M = 'gpt-4o-latest'\n"}), "AI007"), [])
        self.assertTrue(hits(run({"tests/test_x.py": "M = 'gpt-4o-latest'\n"}, include_tests=True), "AI007"))


class AI008StructuredOutput(unittest.TestCase):
    def test_regex_split_eval_json(self):
        r = run({"a.py": """
            import re, json
            def f():
                try:
                    resp = client.messages.create(model="claude-sonnet-4-5-20250929", messages=[], temperature=0, timeout=5)
                except Exception:
                    return
                text = resp.content[0].text
                a = re.search(r"score: (\\d+)", text)
                b = text.split(",")
                c = eval(text)
                d = json.loads(text)
            """})
        self.assertEqual(sorted(f["severity"] for f in hits(r, "AI008")), ["HIGH", "MEDIUM", "MEDIUM", "MEDIUM"])

    def test_structured_and_validated_output_is_clean(self):
        r = run({"a.py": """
            import json
            def f():
                try:
                    resp = client.chat.completions.create(model="gpt-4o-2024-08-06", messages=[], temperature=0,
                                                          timeout=5, response_format={"type": "json_object"})
                    other = client.messages.create(model="claude-sonnet-4-5-20250929", messages=[], temperature=0, timeout=5)
                except Exception:
                    return
                parts = resp.choices[0].message.content.split(",")
                data = Answer.model_validate(json.loads(other.content[0].text))
            """})
        self.assertEqual(hits(r, "AI008"), [])

    def test_javascript(self):
        r = run({"a.ts": "import OpenAI from 'openai';\nconst x = JSON.parse(completion.choices[0].message.content);\n"})
        self.assertEqual(len(hits(r, "AI008")), 1)
        r = run({"a.ts": "import OpenAI from 'openai';\nconst x = Reply.parse(JSON.parse(completion.choices[0].message.content));\nconst ReplySchema = z.object({});\nReplySchema.parse(1)\n"})
        self.assertEqual(hits(r, "AI008"), [])


class AI009Fallbacks(unittest.TestCase):
    def test_no_timeout_and_no_fallback(self):
        r = run({"a.py": "def f():\n    return client.messages.create(model='claude-sonnet-4-5-20250929', messages=[], temperature=0)\n"})
        f = hits(r, "AI009")
        self.assertEqual(len(f), 1)
        self.assertIn("timeout", f[0]["message"])
        self.assertIn("retry or fallback", f[0]["message"])

    def test_guarded_calls_are_clean(self):
        r = run({"a.py": """
            @retry(stop=stop_after_attempt(3))
            def a():
                return client.messages.create(model="claude-sonnet-4-5-20250929", messages=[], temperature=0, timeout=10)
            def b():
                try:
                    return client.messages.create(model="claude-sonnet-4-5-20250929", messages=[], temperature=0, timeout=10)
                except Exception:
                    return None
            """})
        self.assertEqual(hits(r, "AI009"), [])

    def test_client_level_timeout_counts(self):
        r = run({"a.py": "client = Anthropic(timeout=20, max_retries=3)\n"
                         "def f():\n    return client.messages.create(model='claude-sonnet-4-5-20250929', messages=[], temperature=0)\n"})
        self.assertEqual(hits(r, "AI009"), [])


# =========================================================================== cost

class AI010TokenBudget(unittest.TestCase):
    def test_absolute_budget(self):
        r = run({"prompts/big.txt": "word " * 8000}, max_prompt_tokens=1000)
        self.assertEqual(len(hits(r, "AI010")), 1)

    @unittest.skipUnless(HAS_GIT, "git is not installed")
    def test_growth_in_diff(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            write(root, {"prompts/p.txt": "x" * 800, "app.py": "SYSTEM_PROMPT = '" + "y" * 800 + "'\n"})
            git(root, "init", "-q")
            git(root, "add", "-A")
            git(root, "commit", "-qm", "base")
            write(root, {"prompts/p.txt": "x" * 1200, "app.py": "SYSTEM_PROMPT = '" + "y" * 880 + "'\n"})
            r = run({}, changed_from="HEAD", root=root)
            f = hits(r, "AI010")
            self.assertEqual([x["file"] for x in f], ["prompts/p.txt"])  # +50%; app.py only +10%
            self.assertIn("grew 50%", f[0]["message"])


class AI011OversizedModel(unittest.TestCase):
    def call(self, model, text, fn="go"):
        return {"a.py": f"""
            def {fn}(t):
                try:
                    return client.messages.create(model="{model}", temperature=0, timeout=5, max_tokens=300,
                                                  messages=[{{"role": "user", "content": "{text} <t>" + t + "</t>"}}])
                except Exception:
                    return None
            """}

    def test_expensive_model_for_classification(self):
        self.assertEqual(len(hits(run(self.call("claude-opus-4-1-20250805", "Classify the sentiment")), "AI011")), 1)
        self.assertEqual(len(hits(run(self.call("gpt-4", "Summarize", fn="route_ticket")), "AI011")), 1)

    def test_small_model_or_real_work_is_clean(self):
        self.assertEqual(hits(run(self.call("claude-haiku-4-5-20251001", "Classify the sentiment")), "AI011"), [])
        self.assertEqual(hits(run(self.call("claude-opus-4-1-20250805", "Write a detailed design review")), "AI011"), [])


# =========================================================================== compliance

class AI012SensitiveData(unittest.TestCase):
    def call(self, content, extra=""):
        return {"a.py": f"""
            {extra}
            def f(patient):
                try:
                    return client.messages.create(model="claude-sonnet-4-5-20250929", temperature=0, timeout=5,
                                                  messages=[{{"role": "user", "content": {content}}}])
                except Exception:
                    return None
            """}

    def test_phi_to_third_party(self):
        r = run(self.call('f"<r>{patient[\'mrn\']} {patient.date_of_birth}</r>"'))
        f = hits(r, "AI012", "HIGH")
        self.assertEqual(len(f), 1)
        self.assertIn("mrn", f[0]["message"])

    def test_redacted_or_local_model_is_clean(self):
        self.assertEqual(hits(run(self.call('f"<r>{redact(patient)}</r>"')), "AI012"), [])
        r = run({"a.py": """
            def f(patient):
                try:
                    return ollama.chat(model="llama3.1:8b", options={"temperature": 0}, timeout=5,
                                       messages=[{"role": "user", "content": f"<r>{patient}</r>"}])
                except Exception:
                    return None
            """})
        self.assertEqual(hits(r, "AI012"), [])

    def test_data_classes_reach_the_inventory(self):
        r = run(self.call('f"<r>{patient[\'ssn\']}</r>"'))
        inv = {m["name"]: m for m in r["inventory"]}
        self.assertEqual(inv["claude-sonnet-4-5-20250929"]["data"], ["PHI", "PII"])


class AI013AuditLogging(unittest.TestCase):
    def test_mutation_without_log(self):
        r = run({"a.py": "@tool\ndef update_record(i, v):\n    require_approval('x')\n    db.save(i, v)\n"},
                {"tools": {"update_record": {"scope": "write", "approval": True}}})
        self.assertEqual(len(hits(r, "AI013", "MEDIUM")), 1)

    def test_logged_mutation_and_read_tool_are_clean(self):
        r = run({"a.py": """
            @tool
            def update_record(i, v):
                ok = require_approval("x")
                audit_log.record(tool="update_record", args=[i, v], approved_by=ok)
                db.save(i, v)
            @tool
            def get_record(i):
                return db.get(i)
            """}, {"tools": {"update_record": {"scope": "write", "approval": True}, "get_record": {"scope": "read"}}})
        self.assertEqual(hits(r, "AI013"), [])


class AI014ModelInventory(unittest.TestCase):
    FILES = {"a.py": "A = 'claude-sonnet-4-5-20250929'\nB = 'gemini-2.5-flash'\n"}

    def test_undeclared_model(self):
        r = run(self.FILES, {"models": [{"name": "claude-sonnet-4-5-20250929"}]})
        self.assertEqual([f["message"].split("`")[1] for f in hits(r, "AI014", "MEDIUM")], ["gemini-2.5-flash"])
        inv = {m["name"]: m for m in r["inventory"]}
        self.assertTrue(inv["claude-sonnet-4-5-20250929"]["declared"])
        self.assertEqual(inv["gemini-2.5-flash"]["provider"], "google")

    def test_no_inventory_at_all(self):
        f = hits(run(self.FILES), "AI014")
        self.assertEqual([x["severity"] for x in f], ["LOW"])
        self.assertIn("2 model(s)", f[0]["message"])

    def test_all_declared(self):
        r = run(self.FILES, {"models": ["claude-sonnet-4-5-20250929", "gemini-2.5-flash"]})
        self.assertEqual(hits(r, "AI014"), [])


# =========================================================================== supply chain

def osv_stub(table):
    """OSV replacement: {(eco, name, version or None): [mal entries]}; records queries."""
    def lookup(queries):
        lookup.queries = queries
        return [table.get((q["eco"], q["name"], q.get("version")), []) for q in queries]
    return lookup


class SC001MaliciousPackages(unittest.TestCase):
    def test_bundled_exact_versions_and_whole_packages(self):
        r = run({"requirements.txt": "ultralytics==8.3.42\ntorchtriton\nrequests==2.32.5\n",
                 "web/package.json": {"dependencies": {"ua-parser-js": "0.7.29", "chalk": "5.6.2"}}})
        f = {x["package"]["name"]: x for x in hits(r, "SC001")}
        self.assertEqual(sorted(f), ["torchtriton", "ua-parser-js", "ultralytics"])
        self.assertTrue(all(x["severity"] == "CRITICAL" for x in f.values()))
        self.assertIn("8.3.47", f["ultralytics"]["remedy"])
        self.assertIn("bowser", f["ua-parser-js"]["alternatives"])
        self.assertEqual(f["torchtriton"]["line"], 2)

    def test_safe_versions_are_clean(self):
        r = run({"requirements.txt": "ultralytics==8.3.47\n",
                 "package.json": {"dependencies": {"colors": "~1.3.0", "event-stream": "3.3.5"}}})
        self.assertEqual(hits(r, "SC001"), [])

    def test_range_that_allows_a_bad_release(self):
        r = run({"package.json": {"dependencies": {"colors": "^1.4.0", "faker": ">=5.0.0"}}})
        f = {x["package"]["name"]: x for x in hits(r, "SC001", "MEDIUM")}
        self.assertEqual(sorted(f), ["colors", "faker"])
        self.assertIn("@faker-js/faker", f["faker"]["alternatives"])

    def test_lockfile_pins_override_ranges(self):
        r = run({"package.json": {"dependencies": {"colors": "^1.4.0"}},
                 "package-lock.json": {"lockfileVersion": 3, "packages": {
                     "": {"name": "x"}, "node_modules/colors": {"version": "1.4.0"}}}})
        self.assertEqual(hits(r, "SC001"), [])
        r = run({"package.json": {"dependencies": {"debug": "^4.0.0"}},
                 "package-lock.json": {"lockfileVersion": 3, "packages": {
                     "node_modules/debug": {"version": "4.4.2"}}}})
        f = hits(r, "SC001", "CRITICAL")
        self.assertEqual([x["file"] for x in f], ["package-lock.json"])

    def test_other_manifest_formats(self):
        yarn = ('"nx@^21.0.0":\n  version "21.5.0"\n  resolved "https://r/nx.tgz"\n\n'
                '"left-pad@^1.0.0":\n  version "1.3.0"\n')
        r = run({"pyproject.toml": '[project]\nname = "x"\ndependencies = ["num2words==0.5.15", "rich>=13"]\n',
                 "Pipfile.lock": {"default": {"ctx": {"version": "==0.2.6"}}},
                 "poetry.lock": '[[package]]\nname = "colourama"\nversion = "0.1.6"\n',
                 "yarn.lock": yarn})
        names = sorted(x["package"]["name"] for x in hits(r, "SC001"))
        self.assertEqual(names, ["colourama", "ctx", "num2words", "nx"])

    def test_osv_malicious_advisory(self):
        stub = osv_stub({("PyPI", "evil-helper", "1.0.0"): [{"id": "MAL-2025-1234", "summary": "steals tokens"}],
                         ("npm", "sneaky", None): [{"id": "MAL-2024-9", "summary": "malware"}]})
        r = run({"requirements.txt": "evil-helper==1.0.0\nflask==3.1.2\n",
                 "package.json": {"dependencies": {"sneaky": "^2.0.0"}}}, osv=stub)
        f = {x["package"]["name"]: x for x in hits(r, "SC001")}
        self.assertEqual(f["evil-helper"]["severity"], "CRITICAL")
        self.assertEqual(f["sneaky"]["severity"], "HIGH")  # range: version not known
        self.assertIn("MAL-2025-1234", f["evil-helper"]["remedy"])
        self.assertEqual(f["evil-helper"]["sources"], ["osv"])
        self.assertEqual(r["supply_chain"]["osv"], "ok")
        self.assertIn({"eco": "PyPI", "name": "flask", "version": "3.1.2"}, stub.queries)

    def test_osv_and_bundled_agree_once(self):
        stub = osv_stub({("PyPI", "ultralytics", "8.3.41"): [{"id": "MAL-2024-1", "summary": "miner"}]})
        r = run({"requirements.txt": "ultralytics==8.3.41\n"}, osv=stub)
        f = hits(r, "SC001")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["sources"], ["bundled", "osv"])

    def test_osv_unreachable_is_a_note_not_an_error(self):
        def down(_):
            raise OSError("network is unreachable")
        r = run({"requirements.txt": "ultralytics==8.3.41\n"}, osv=down)
        self.assertEqual(r["supply_chain"]["osv"], "unreachable")
        self.assertTrue(any("OSV lookup skipped" in n for n in r["notes"]))
        self.assertEqual(len(hits(r, "SC001")), 1)  # bundled list still works

    def test_supply_chain_can_be_turned_off(self):
        self.assertEqual(hits(run({"requirements.txt": "torchtriton\n"}, supply_chain=False), "SC001"), [])


class SC002Typosquats(unittest.TestCase):
    def test_lookalikes(self):
        r = run({"requirements.txt": "reqeusts==1.0\nnumpi==1.0\n",
                 "package.json": {"dependencies": {"expres": "1.0.0", "lodahs": "1.0.0"}}})
        got = sorted((x["package"]["name"], x["alternatives"][0]) for x in hits(r, "SC002"))
        self.assertEqual(got, [("expres", "express"), ("lodahs", "lodash"), ("numpi", "numpy"),
                               ("reqeusts", "requests")])

    def test_real_packages_are_clean(self):
        r = run({"requirements.txt": "requests\nnumpy\npyaml\nboto\n",
                 "package.json": {"dependencies": {"preact": "10.0.0", "color": "4.0.0", "react": "19.0.0"}}})
        self.assertEqual(hits(r, "SC002"), [])


class Versions(unittest.TestCase):
    def test_npm_ranges(self):
        s = supplychain.satisfies
        for v, rng, ok in [("1.4.1", "^1.4.0", True), ("2.0.0", "^1.4.0", False), ("0.7.29", "^0.7.0", True),
                           ("0.8.0", "^0.7.0", False), ("1.4.1", "~1.4.0", True), ("1.5.0", "~1.4.0", False),
                           ("3.3.6", "3.3.x", True), ("4.4.2", ">=4.0.0 <5", True), ("4.4.2", "<4.4.2", False),
                           ("6.6.6", "*", True), ("1.0.0", "^2 || ^1", True), ("10.1.2", "1.0.0 - 10.1.1", False)]:
            with self.subTest(v=v, rng=rng):
                self.assertEqual(s(v, rng, "npm"), ok)

    def test_pep440_specifiers(self):
        s = supplychain.satisfies
        for v, spec, ok in [("8.3.41", ">=8.3", True), ("8.3.41", ">=8.3,<8.3.41", False), ("8.3.41", "~=8.3.0", True),
                            ("8.4.0", "~=8.3.0", False), ("0.5.15", "!=0.5.15", False), ("1.2.3", "==1.2.*", True)]:
            with self.subTest(v=v, spec=spec):
                self.assertEqual(s(v, spec, "PyPI"), ok)


# =========================================================================== policy

class Suppression(unittest.TestCase):
    def test_inline_comment(self):
        r = run({"a.py": "A = 'gpt-4o-latest'  # redredoak: ignore[AI007]\n"
                         "# redredoak: ignore\nB = 'gpt-4.1-latest'\nC = 'gpt-5-latest'  # redredoak: ignore[AI001]\n"})
        self.assertEqual([f["message"].split("`")[1] for f in hits(r, "AI007")], ["gpt-5-latest"])
        self.assertEqual(len([f for f in r["suppressed"] if f["rule"] == "AI007"]), 2)

    def test_ignore_list_with_expiry(self):
        files = {"legacy/a.py": "A = 'gpt-4o-latest'\n", "new/b.py": "B = 'gpt-4.1-latest'\n"}
        ok = run(files, ignore=[{"rule": "AI007", "path": "legacy/*", "reason": "sunset Q1", "expires": "2999-01-01"}])
        self.assertEqual([f["file"] for f in hits(ok, "AI007")], ["new/b.py"])
        old = run(files, ignore=[{"rule": "AI007", "path": "legacy/*", "reason": "x", "expires": "2001-01-01"}])
        self.assertEqual(len(hits(old, "AI007")), 2)

    def test_fail_on_and_status(self):
        files = {"a.py": "A = 'gpt-4o-latest'\n"}  # MEDIUM
        self.assertEqual(run(files)["status"], "pass")
        self.assertEqual(run(files, fail_on="MEDIUM")["status"], "blocked")

    def test_manifest_errors(self):
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / ".redredoak-ai.json").write_text("{nope")
            with self.assertRaises(aiaudit.AuditError):
                aiaudit.load_manifest(Path(t))
            (Path(t) / ".redredoak-ai.json").write_text('{"fail_on": "SEVERE"}')
            with self.assertRaises(aiaudit.AuditError):
                aiaudit.load_manifest(Path(t))

    def test_syntax_errors_are_skipped_with_a_note(self):
        r = run({"bad.py": "def (:\n", "a.py": "A = 'gpt-4o-latest'\n"})
        self.assertTrue(any("bad.py" in n for n in r["notes"]))
        self.assertEqual(len(hits(r, "AI007")), 1)


# =========================================================================== functional (CLI)

def cli(*args, cwd=HERE):
    env = {**os.environ, "REDREDOAK_NO_BANNER": "1"}
    return subprocess.run([sys.executable, str(HERE / "redredoak.py"), "--no-banner", "ai-audit", *args],
                          capture_output=True, text=True, cwd=cwd, env=env, timeout=120)


class Functional(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.out = Path(self.t.name)

    def tearDown(self):
        self.t.cleanup()

    def test_vulnerable_agent_fires_every_static_rule(self):
        p = cli(str(VULN), "--offline", "--json", "--out", str(self.out))
        self.assertEqual(p.returncode, 1, p.stderr)
        r = json.loads(p.stdout)
        fired = {f["rule"] for f in r["findings"]}
        self.assertLessEqual(AGENT_RULES - {"AI006", "AI010"}, fired)  # those two need a diff (next test)
        self.assertEqual(r["status"], "blocked")
        for name in ("ai-audit.json", "ai-inventory.json", "ai-audit.sarif"):
            self.assertTrue((self.out / name).exists(), name)

    @unittest.skipUnless(HAS_GIT, "git is not installed")
    def test_vulnerable_agent_diff_mode_fires_the_rest(self):
        repo = self.out / "repo"
        shutil.copytree(VULN, repo)
        git(repo, "init", "-q")
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "base")
        prompt = repo / "prompts" / "system_prompt.txt"
        prompt.write_text(prompt.read_text() + "Always be thorough. " * 40)
        p = cli(str(repo), "--offline", "--json", "--changed-from", "HEAD", "--out", str(self.out / "r"))
        self.assertEqual(p.returncode, 1, p.stderr)
        r = json.loads(p.stdout)
        self.assertLessEqual(AGENT_RULES, {f["rule"] for f in r["findings"]})
        self.assertEqual(r["changed_prompt_files"], ["prompts/system_prompt.txt"])

    def test_clean_agent_passes_with_no_findings(self):
        p = cli(str(CLEAN), "--offline", "--json", "--out", str(self.out))
        self.assertEqual(p.returncode, 0, p.stdout[-2000:] + p.stderr)
        r = json.loads(p.stdout)
        self.assertEqual(r["findings"], [], [f["message"] for f in r["findings"]])
        self.assertEqual(r["fail_on"], "LOW")  # the clean demo blocks on anything
        self.assertTrue(all(m["declared"] for m in r["inventory"]))

    @unittest.skipUnless(HAS_GIT, "git is not installed")
    def test_clean_agent_prompt_change_with_fresh_evals_passes(self):
        repo = self.out / "repo"
        shutil.copytree(CLEAN, repo)
        git(repo, "init", "-q")
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "base")
        (repo / "prompts" / "system.md").write_text((repo / "prompts" / "system.md").read_text() + "Be brief.\n")
        time.sleep(0.05)
        (repo / "evals" / "results.json").write_text(json.dumps({"score": 0.96}))
        p = cli(str(repo), "--offline", "--json", "--changed-from", "HEAD", "--out", str(self.out / "r"))
        self.assertEqual(p.returncode, 0, p.stdout[-2000:])

    def test_text_output_shows_remedies_and_alternatives(self):
        p = cli(str(VULN), "--offline", "-v", "--out", str(self.out))
        self.assertIn("[BLOCKED]", p.stdout)
        self.assertIn("alternatives: Node.js built-in stream APIs, through2", p.stdout)
        self.assertIn("fix: pin 8.3.47 or later", p.stdout)
        self.assertNotIn("sk-redredoak-fixture", p.stdout)  # secrets are masked in the report

    def test_fail_on_critical_and_errors(self):
        p = cli(str(VULN), "--offline", "--fail-on", "critical", "--json", "--out", str(self.out))
        self.assertEqual(json.loads(p.stdout)["fail_on"], "CRITICAL")
        self.assertEqual(p.returncode, 1)
        self.assertEqual(cli(str(self.out / "missing"), "--out", str(self.out)).returncode, 2)
        bad = self.out / "bad"
        bad.mkdir()
        (bad / ".redredoak-ai.json").write_text("[1, 2]")
        self.assertEqual(cli(str(bad), "--out", str(self.out)).returncode, 2)

    def test_sarif_and_inventory(self):
        cli(str(VULN), "--offline", "--out", str(self.out), "--sarif", str(self.out / "copy.sarif"))
        sarif = json.loads((self.out / "copy.sarif").read_text())
        self.assertEqual(sarif["version"], "2.1.0")
        run0 = sarif["runs"][0]
        self.assertEqual({r["id"] for r in run0["tool"]["driver"]["rules"]}, ALL_RULES)
        self.assertTrue(all(r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
                            for r in run0["results"]))
        self.assertIn("error", {r["level"] for r in run0["results"]})
        inv = json.loads((self.out / "ai-inventory.json").read_text())
        names = {m["name"] for m in inv["models"]}
        self.assertLessEqual({"claude-3-5-sonnet-latest", "gpt-4o", "claude-sonnet-4-5-20250929"}, names)
        self.assertIn("delete_user", {t["name"] for t in inv["tools"]})

    def test_summary_markdown(self):
        md = self.out / "summary.md"
        env = {**os.environ, "GITHUB_STEP_SUMMARY": str(md)}
        subprocess.run([sys.executable, str(HERE / "aiaudit.py"), str(VULN), "--offline", "--summary",
                        "--out", str(self.out)], capture_output=True, env=env, timeout=120)
        text = md.read_text(encoding="utf-8")
        self.assertIn("AI audit: BLOCKED", text)
        self.assertIn("### Model inventory", text)


@unittest.skipUnless(shutil.which("bash"), "bash is not installed")
class ActionStep(unittest.TestCase):
    """The shell that action.yml runs (ai_audit_step.sh), with a fake GitHub environment."""
    SCRIPT = HERE / "ai_audit_step.sh"

    def step(self, env, *args):
        with tempfile.TemporaryDirectory() as t:
            out = Path(t) / "out"
            out.touch()
            full = {**os.environ, "GITHUB_OUTPUT": str(out), "REPORTS": str(Path(t) / "rep"),
                    "OSV": "false", "SUMMARY": "false", **env}
            full.pop("GITHUB_EVENT_PATH", None) if "GITHUB_EVENT_PATH" not in env else None
            p = subprocess.run(["bash", str(self.SCRIPT), *args], capture_output=True, text=True,
                               env=full, timeout=120)
            outputs = dict(l.split("=", 1) for l in out.read_text().splitlines() if "=" in l)
            return p, outputs

    def test_vulnerable_outputs_and_annotations(self):
        p, o = self.step({"AUDIT_PATH": str(VULN)})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual((o["status"], o["rc"]), ("blocked", "1"))
        self.assertGreater(int(o["findings"]), int(o["blocking"]))
        self.assertTrue(o["sarif"].endswith("ai-audit.sarif"))
        self.assertRegex(p.stdout, r"::error file=[^,]*requirements\.txt,line=4,title=CRITICAL SC001::")

    def test_clean_outputs(self):
        p, o = self.step({"AUDIT_PATH": str(CLEAN)})
        self.assertEqual((o["status"], o["rc"], o["findings"]), ("pass", "0", "0"))

    @unittest.skipUnless(HAS_GIT, "git is not installed")
    def test_changed_from_comes_from_the_pull_request_event(self):
        with tempfile.TemporaryDirectory() as t:
            repo = Path(t) / "repo"
            shutil.copytree(CLEAN, repo)
            git(repo, "init", "-q")
            git(repo, "add", "-A")
            git(repo, "commit", "-qm", "base")
            base = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True,
                                  text=True).stdout.strip()
            (repo / "prompts" / "system.md").write_text("Totally different prompt.\n")
            os.utime(repo / "evals" / "results.json", (1, 1))  # older than the change: stale
            event = Path(t) / "event.json"
            event.write_text(json.dumps({"pull_request": {"base": {"sha": base}}}))
            p, o = self.step({"AUDIT_PATH": str(repo), "GITHUB_EVENT_NAME": "pull_request",
                              "GITHUB_EVENT_PATH": str(event)})
            self.assertEqual(o["status"], "blocked", p.stdout[-1500:])
            self.assertIn("AI006", p.stdout)
            p, o = self.step({"AUDIT_PATH": str(repo), "GITHUB_EVENT_NAME": "pull_request",
                              "GITHUB_EVENT_PATH": str(event), "CHANGED_FROM": "none"})
            self.assertEqual(o["status"], "pass")

    @unittest.skipUnless(HAS_GIT, "git is not installed")
    def test_no_eval_data_skips_the_gate_unless_required(self):
        with tempfile.TemporaryDirectory() as t:
            repo = Path(t) / "repo"
            shutil.copytree(CLEAN, repo)
            (repo / "evals" / "results.json").unlink()      # the eval suite never recorded a result
            git(repo, "init", "-q")
            git(repo, "add", "-A")
            git(repo, "commit", "-qm", "base")
            (repo / "prompts" / "system.md").write_text("Totally different prompt.\n")
            p, o = self.step({"AUDIT_PATH": str(repo), "CHANGED_FROM": "HEAD"})
            self.assertEqual((o["status"], o["rc"], o["eval-gate"]), ("pass", "0", "skipped"), p.stdout[-1500:])
            self.assertIn("eval gate skipped", p.stdout)
            p, o = self.step({"AUDIT_PATH": str(repo), "CHANGED_FROM": "HEAD", "REQUIRE_EVAL": "true"})
            self.assertEqual((o["status"], o["eval-gate"]), ("blocked", "failed"), p.stdout[-1500:])
            self.assertIn("AI006", p.stdout)

    def test_result_step(self):
        cases = [({"MODE": "ai-audit", "AI_RC": "0"}, 0), ({"MODE": "ai-audit", "AI_RC": "1"}, 1),
                 ({"MODE": "ai-audit", "AI_RC": "1", "FAIL": "false"}, 0),
                 ({"MODE": "ai-audit", "AI_RC": "2", "FAIL": "false"}, 1),
                 ({"MODE": "scan", "RC": "0"}, 0), ({"MODE": "scan", "RC": "1"}, 1),
                 ({"MODE": "scan", "RC": "0", "AI_RC": "1"}, 1),
                 ({"MODE": "scan", "RC": "0", "AI_RC": "1", "FAIL": "false"}, 0),
                 ({"MODE": "fix", "RC": "2"}, 1)]
        for env, want in cases:
            with self.subTest(env=env):
                p, _ = self.step(env, "result")
                self.assertEqual(p.returncode, want, p.stdout)


class ActionYaml(unittest.TestCase):
    def test_action_declares_the_ai_audit(self):
        text = (HERE / "action.yml").read_text(encoding="utf-8")
        for needle in ("  ai-audit:", "  ai-audit-path:", "  ai-manifest:", "  ai-changed-from:",
                       "  ai-fail-on:", "  ai-osv:", "  ai-status:", "  ai-findings:", "  ai-sarif:",
                       "scan|fix|ai-audit", "if: inputs.mode != 'ai-audit'",
                       "if: inputs.mode == 'ai-audit' || inputs.ai-audit == 'true'", "ai_audit_step.sh"):
            self.assertIn(needle, text)
        desc = next(l for l in text.splitlines() if l.startswith("description:"))
        self.assertLessEqual(len(desc.split(":", 1)[1].strip().strip('"')), 125)  # Marketplace limit

    def test_every_rule_is_documented(self):
        readme = (HERE / "README.md").read_text(encoding="utf-8")
        for rid in ALL_RULES:
            self.assertIn(rid, readme)


if __name__ == "__main__":
    unittest.main(verbosity=1)
