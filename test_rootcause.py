"""Offline tests for root-cause analysis, model providers and the CLI model flags:
python test_rootcause.py  (no Docker, Ollama or network needed)."""
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import banner
import fixer
import llm
import rootcause
import redredoak


def finding(id_, pkg, installed, fixed, layer, sev="HIGH", klass="os", ptype="debian", path=""):
    return {"id": id_, "package": pkg, "installed": installed, "fixed": fixed, "severity": sev,
            "cvss": 7.5, "pkg_class": klass, "pkg_type": ptype, "target": "t", "path": path,
            "title": f"{pkg} bug", "url": f"https://avd.aquasec.com/nvd/{id_.lower()}",
            "status": "fixed", "layer": layer, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cvss_source": "nvd", "cwe": ["CWE-79"], "published": "2024-01-02",
            "source": "Debian Security Tracker", "description": "A long description."}


HISTORY = [
    {"created_by": "/bin/sh -c #(nop) ADD file:abc in /", "empty": False, "diff_id": "sha256:b1"},
    {"created_by": "/bin/sh -c #(nop) CMD [\"python3\"]", "empty": True, "diff_id": ""},
    {"created_by": "WORKDIR /app", "empty": False, "diff_id": "sha256:a1"},
    {"created_by": "COPY requirements.txt . # buildkit", "empty": False, "diff_id": "sha256:a2"},
    {"created_by": "RUN /bin/sh -c pip install --no-cache-dir -r requirements.txt # buildkit",
     "empty": False, "diff_id": "sha256:a3"},
    {"created_by": "CMD [\"python\" \"app.py\"]", "empty": True, "diff_id": ""},
]


class Helpers(unittest.TestCase):
    def test_explain_vector(self):
        t = rootcause.explain_vector("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N")
        self.assertIn("attack vector network", t)
        self.assertIn("complexity high", t)
        self.assertIn("user interaction required", t)
        self.assertIn("C:high I:low A:none", t)

    def test_needed_fix(self):
        self.assertEqual(rootcause.needed_fix("1.26.5", ["1.26.17", "2.0.6, 1.26.18"]), "1.26.18")
        self.assertEqual(rootcause.needed_fix("1.26.5", ["1.26.17", "2.2.2"]), "2.2.2")
        self.assertEqual(rootcause.needed_fix("3.0.11-1~deb12u1", ["3.0.11-1~deb12u2"]),
                         "3.0.11-1~deb12u2")
        self.assertEqual(rootcause.needed_fix("1.0", []), "")

    def test_parse_dockerfile(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Dockerfile"
            p.write_text("ARG PY=3.11\nFROM python:${PY}-slim AS build\nRUN pip wheel . \\\n"
                         "  -w /w\nFROM build AS final\n# comment\nCOPY . .\nRUN echo hi\n")
            st = rootcause.parse_dockerfile(p)
            self.assertEqual([s["from"] for s in st], ["python:3.11-slim", "build"])
            self.assertEqual(st[0]["instructions"][0], (3, "RUN pip wheel . -w /w"))
            base, instrs = rootcause._final_base(st)
            self.assertEqual(base, "python:3.11-slim")  # follows FROM <stage>
            self.assertEqual(len(instrs), 3)

    def test_heuristic_boundary(self):
        n, how = rootcause.base_boundary(HISTORY, "")
        self.assertEqual(n, 1)
        self.assertIn("estimated", how)

    def test_declarations(self):
        hits = rootcause.find_declarations("MarkupSafe", {"requirements.txt":
                                                          "# markupsafe pinned\nmarkupsafe==2.0.1\njinja2==2.11.2\n"})
        self.assertEqual(hits, [("requirements.txt", 2, "markupsafe==2.0.1")])
        self.assertEqual(rootcause.find_declarations("six", {"r.txt": "sixty==1\n"}), [])


class Analyze(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = d = Path(tmp.name)
        (d / "Dockerfile").write_text("FROM python:3.11.4-slim\nWORKDIR /app\nCOPY requirements.txt .\n"
                                      "RUN pip install --no-cache-dir -r requirements.txt\n"
                                      "CMD [\"python\", \"app.py\"]\n")
        (d / "requirements.txt").write_text("requests==2.25.0\n")
        self.blocking = [
            finding("CVE-1", "openssl", "3.0.11", "3.0.13", "sha256:b1", "CRITICAL"),
            finding("CVE-2", "openssl", "3.0.11", "3.0.14", "sha256:b1"),
            finding("CVE-3", "requests", "2.25.0", "2.31.0", "sha256:a3", klass="language",
                    ptype="python-pkg", path="usr/local/lib/python3.11/site-packages/requests-2.25.0.dist-info/METADATA"),
            finding("CVE-4", "idna", "2.10", "3.7", "sha256:a3", klass="language", ptype="python-pkg",
                    path="x/idna-2.10.dist-info/METADATA"),
            finding("CVE-5", "setuptools", "70.3.0", "78.1.1", "sha256:b1", klass="language",
                    ptype="python-pkg"),
            finding("CVE-6", "jaraco.context", "5.3.0", "6.1.0", "sha256:b1", klass="language",
                    ptype="python-pkg", path="usr/local/lib/python3.11/site-packages/setuptools/"
                                             "_vendor/jaraco.context-5.3.0.dist-info/METADATA"),
        ]
        rp = d / "report.json"
        rp.write_text(json.dumps({"schema": 2, "history": HISTORY, "findings": self.blocking}))
        self.scan = {"image": "app:1", "image_id": "sha256:deadbeef", "blocking": self.blocking,
                     "os": {"family": "debian", "version": "12.1", "eol": False},
                     "policy": "block on HIGH+", "report": str(rp)}
        self.cfg = {**redredoak.DEFAULTS, "reports_dir": str(d / "reports")}

    def run_analyze(self):
        inspect = SimpleNamespace(returncode=0, stdout=json.dumps(["sha256:b1"]), stderr="")
        with mock.patch.object(redredoak, "_run", return_value=inspect):
            return rootcause.analyze(self.scan, self.cfg, self.d / "Dockerfile", self.d,
                                     vendored={"setuptools": "70.3.0"})

    def test_causes(self):
        a = self.run_analyze()
        self.assertEqual(a["base_layers"], 1)
        self.assertIn("matched python:3.11.4-slim", a["base_how"])
        c = {x["package"]: x for x in a["causes"]}
        self.assertEqual(c["openssl"]["kind"], "base-os")
        self.assertEqual(c["openssl"]["count"], 2)
        self.assertEqual(c["openssl"]["fix_to"], "3.0.14")
        self.assertIn("apt-get upgrade", c["openssl"]["action"])
        self.assertEqual(c["requests"]["kind"], "direct")
        self.assertEqual(c["requests"]["declared"][0][:2], ("requirements.txt", 1))
        self.assertEqual(c["requests"]["layer"]["dockerfile_line"], 4)
        self.assertEqual(c["idna"]["kind"], "transitive")
        self.assertEqual(c["setuptools"]["kind"], "pip-vendored")
        self.assertEqual(a["by_origin"]["base image"], 2)
        self.assertEqual(a["by_origin"]["your Dockerfile"], 2)
        self.assertEqual(c["jaraco.context"]["kind"], "setuptools-vendored")
        self.assertIn("pip install --upgrade setuptools", c["jaraco.context"]["action"])
        self.assertEqual(a["by_origin"]["pip (vendored)"], 2)
        plan = "\n".join(a["plan"])
        self.assertIn("requirements.txt: raise requests>=2.31.0", plan)
        self.assertIn("idna>=3.7", plan)
        self.assertIn("pip uninstall -y pip", plan)
        self.assertIn("vendored inside setuptools", plan)

    def test_report_text_and_save(self):
        a = self.run_analyze()
        text = rootcause.format_report(a, details=3)
        for s in ("ROOT CAUSE REPORT  app:1", "no AI", "WHERE THEY COME FROM", "ROOT CAUSES",
                  "declared: requirements.txt:1", "TOP FINDINGS", "attack vector network",
                  "CWE-79", "RECOMMENDED FIX PLAN", "Dockerfile line 4"):
            self.assertIn(s, text)
        p = rootcause.save(a, self.cfg, text)
        self.assertTrue(p.exists() and p.with_suffix(".txt").exists())
        self.assertIn("openssl", rootcause.format_brief(a))
        self.assertIn("needs >= 2.31.0", rootcause.prompt_summary(a))

    def test_no_report_file_still_works(self):
        a = rootcause.analyze({"blocking": self.blocking[:1], "os": {}}, self.cfg)
        self.assertEqual(a["causes"][0]["layer"], None)
        self.assertIn("layer unknown", rootcause.format_report(a))


class Providers(unittest.TestCase):
    def cfg(self, **kw):
        return {**redredoak.DEFAULTS, **kw}

    def test_anthropic_needs_key_and_defaults_model(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(redredoak.ScanError):
                llm.from_config(self.cfg(fix_provider="anthropic"))
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-test"}, clear=True):
            c = llm.from_config(self.cfg(fix_provider="anthropic"))
        self.assertEqual(c.model, "claude-opus-5-5")
        self.assertTrue(c.cloud)
        self.assertNotIn("sk-test", repr(c) + str(c) + c.describe())
        self.assertIn("$ANTHROPIC_API_KEY", c.describe())

    def test_openai_needs_model_custom_env_and_local_server_needs_no_key(self):
        with mock.patch.dict(os.environ, {"MY_KEY": "k"}, clear=True):
            with self.assertRaises(redredoak.ScanError):
                llm.from_config(self.cfg(fix_provider="openai"))
            c = llm.from_config(self.cfg(fix_provider="openai", fix_model="gpt-x",
                                         fix_api_key_env="MY_KEY"))
            self.assertEqual(c.base_url, "https://api.openai.com/v1")
            self.assertEqual(c.key_source, "$MY_KEY")
            local = llm.from_config(self.cfg(fix_provider="openai", fix_model="qwen",
                                             fix_base_url="http://localhost:1234/v1"))
            self.assertFalse(local.cloud)

    def test_cli_key_wins(self):
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "env"}, clear=True):
            c = llm.from_config(self.cfg(fix_provider="openai", fix_model="m", _api_key="cli"))
        self.assertEqual((c._key, c.key_source), ("cli", "--api-key"))

    def test_ollama_model_must_be_installed(self):
        with mock.patch.object(llm, "_ollama_models", return_value={"qwen3-coder:30b"}):
            self.assertEqual(llm.from_config(self.cfg()).model, "qwen3-coder:30b")
            self.assertEqual(llm.from_config(self.cfg(fix_model="qwen3-coder:30b")).model,
                             "qwen3-coder:30b")
            with self.assertRaises(redredoak.ScanError):
                llm.from_config(self.cfg(fix_model="llama9"))

    def test_anthropic_tool_use_reply(self):
        c = llm.ModelClient("anthropic", "claude-x", "https://api.anthropic.com/v1", "k")
        calls = []

        def post(url, body, headers=None, timeout=None):
            calls.append((url, body, headers))
            return {"stop_reason": "tool_use", "content": [
                {"type": "tool_use", "name": "submit_result", "input": {"analysis": "a", "files": []}}]}
        with mock.patch.object(c, "_post", side_effect=post):
            r = c.ask("sys", "prompt", fixer.RESPONSE_SCHEMA)
        self.assertEqual(r, {"analysis": "a", "files": []})
        url, body, headers = calls[0]
        self.assertEqual(url, "https://api.anthropic.com/v1/messages")
        self.assertEqual(body["tool_choice"], {"type": "tool", "name": "submit_result"})
        self.assertEqual(headers["x-api-key"], "k")

    def test_openai_falls_back_when_json_schema_rejected(self):
        c = llm.ModelClient("openai", "m", "http://localhost:8000/v1", "")
        seen = []

        def post(url, body, headers=None, timeout=None):
            seen.append(body.get("response_format"))
            if (body.get("response_format") or {}).get("type") == "json_schema":
                raise llm.ModelHTTPError(400, "response_format json_schema unsupported", url)
            return {"choices": [{"finish_reason": "stop",
                                 "message": {"content": "```json\n{\"ok\": true}\n```"}}]}
        with mock.patch.object(c, "_post", side_effect=post):
            self.assertEqual(c.ask("s", "p", {"type": "object"}), {"ok": True})
        self.assertEqual(seen[-1], {"type": "json_object"})

    def test_gemini_uses_openai_protocol_and_defaults(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(redredoak.ScanError):
                llm.from_config(self.cfg(fix_provider="gemini"))
        with mock.patch.dict(os.environ, {"GEMINI_API_KEY": "g-test"}, clear=True):
            c = llm.from_config(self.cfg(fix_provider="gemini"))
        self.assertEqual(c.model, "gemini-3.5-flash-lite")
        self.assertEqual(c.base_url, "https://generativelanguage.googleapis.com/v1beta/openai")
        self.assertTrue(c.cloud)
        self.assertNotIn("g-test", repr(c) + str(c) + c.describe())
        calls = []

        def post(url, body, headers=None, timeout=None):
            calls.append((url, headers))
            return {"choices": [{"finish_reason": "stop", "message": {"content": '{"ok": true}'}}]}
        with mock.patch.object(c, "_post", side_effect=post):
            self.assertEqual(c.ask("s", "p", {"type": "object"}), {"ok": True})
        self.assertEqual(calls[0][0], "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions")
        self.assertEqual(calls[0][1]["Authorization"], "Bearer g-test")

    def test_auth_errors_are_not_retried(self):
        c = llm.ModelClient("openai", "m", "https://api.openai.com/v1", "k")
        with mock.patch.object(c, "_post", side_effect=llm.ModelHTTPError(401, "bad key", "u")) as p:
            with self.assertRaises(llm.ModelHTTPError):
                c.ask("s", "p", {})
        self.assertEqual(p.call_count, 1)


class Cli(unittest.TestCase):
    def test_model_flags_override_config(self):
        a = redredoak._model_parser().parse_args(
            ["--provider", "anthropic", "--model", "claude-sonnet-5-5", "--api-key-env", "K",
             "--max-tokens", "8000", "--temperature", "0"])
        cfg = {**redredoak.DEFAULTS, "fix_base_url": "http://old"}
        redredoak.apply_model_args(a, cfg)
        self.assertEqual((cfg["fix_provider"], cfg["fix_model"], cfg["fix_api_key_env"],
                          cfg["fix_max_tokens"], cfg["fix_temperature"], cfg["fix_base_url"]),
                         ("anthropic", "claude-sonnet-5-5", "K", 8000, 0.0, ""))
        self.assertNotIn("_api_key", cfg)

    def test_fix_and_model_check_accept_flags(self):
        seen = {}
        with mock.patch.object(fixer, "cmd_fix", side_effect=lambda a, c: seen.setdefault("a", a) and 0), \
             mock.patch.object(redredoak, "load_config", return_value=dict(redredoak.DEFAULTS)):
            redredoak.main(["--no-banner", "fix", "img:1", "-f", "Dockerfile", "--provider", "openai",
                           "--base-url", "http://localhost:1234/v1", "--model", "m",
                           "--api-key", "x", "--report-only"])
        a = seen["a"]
        self.assertEqual((a.provider, a.base_url, a.model, a.api_key, a.report_only),
                         ("openai", "http://localhost:1234/v1", "m", "x", True))

    def test_banner(self):
        buf = io.StringIO()
        banner.show(buf)
        out = buf.getvalue()
        self.assertIn("|_| \\_\\", out)       # big R
        self.assertIn("(o_o)", out)           # person for scale
        self.assertNotIn("\033[", out)        # no colour when not a terminal
        self.assertIn("at your own risk", out)
        self.assertIn("production-level security", out)


class RepairOrder(unittest.TestCase):
    """The root-cause report is printed before any model is contacted."""

    def test_report_before_model_and_report_only(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "Dockerfile").write_text("FROM debian:12.0\n")
            cfg = {**redredoak.DEFAULTS, "reports_dir": str(d / "r"), "fix_rules": False}
            base = {"passed": False, "image": "app:1", "image_id": "x", "policy": "p",
                    "blocking": [finding("CVE-1", "openssl", "3.0.11", "3.0.13", "")],
                    "eol_block": False, "os": {"family": "debian", "version": "12.0"}}
            events = []

            def model(_cfg):
                events.append("model")
                raise redredoak.ScanError("stop here")
            with mock.patch.object(redredoak, "scan", return_value=base), \
                 mock.patch.object(fixer, "pip_vendored", return_value={}), \
                 mock.patch.object(fixer, "pick_model", side_effect=model):
                with self.assertRaises(redredoak.ScanError):
                    fixer.repair("app:1", d / "Dockerfile", d, cfg,
                                 log=lambda m: events.append("report" if "ROOT CAUSE REPORT" in m else m))
                self.assertLess(events.index("report"), events.index("model"))

                events.clear()
                s = fixer.repair("app:1", d / "Dockerfile", d, {**cfg, "_report_only": True},
                                 log=lambda m: events.append(m))
            self.assertEqual(s["status"], "report_only")
            self.assertNotIn("model", events)
            self.assertTrue(Path(s["rootcause_report"]).exists())


if __name__ == "__main__":
    unittest.main(verbosity=1)
