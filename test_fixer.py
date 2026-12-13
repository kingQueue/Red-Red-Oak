"""Offline tests for the auto-repair loop: python test_fixer.py (no Docker/Ollama needed)."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import fixer
import redredoak

F = lambda id_, pkg, sev="HIGH", fixed="2.0": {  # noqa: E731
    "id": id_, "package": pkg, "installed": "1.0", "fixed": fixed, "severity": sev,
    "cvss": 7.5, "pkg_class": "os", "pkg_type": "debian", "target": "img", "path": "",
    "title": "", "url": "", "status": ""}


class Helpers(unittest.TestCase):
    def test_group_findings(self):
        g = fixer.group_findings([F("CVE-1", "openssl", "CRITICAL", "3.1"),
                                  F("CVE-2", "openssl", "HIGH", "3.0, 3.2"),
                                  F("CVE-3", "zlib")])
        self.assertEqual(g[0]["package"], "openssl")
        self.assertEqual(g[0]["count"], 2)
        self.assertEqual(g[0]["severity"], "CRITICAL")
        self.assertEqual(g[0]["fixed_in"], ["3.1", "3.2"])

    def test_pip_bundled_detection_and_prompt(self):
        st = {**F("CVE-2025-47273", "setuptools", fixed="78.1.1"), "installed": "70.3.0",
              "pkg_class": "language", "pkg_type": "python-pkg", "target": "Python"}
        app = {**st, "id": "CVE-9", "package": "urllib3", "installed": "1.26.5"}
        vend = {"setuptools": "70.3.0", "urllib3": "1.26.20"}  # urllib3 version differs
        self.assertTrue(fixer.is_pip_bundled(st, vend))
        self.assertFalse(fixer.is_pip_bundled(app, vend))
        self.assertFalse(fixer.is_pip_bundled({**st, "path": "x/METADATA"}, vend))
        groups = fixer.group_findings([st, app], vend)
        bundled = [g for g in groups if g["pip_bundled"]]
        self.assertEqual([g["package"] for g in bundled], ["setuptools"])
        self.assertIn("BUNDLED INSIDE pip", fixer.format_groups(groups))
        on = fixer.build_prompt("i", {}, {}, groups, "", "", remove_pip=True)
        off = fixer.build_prompt("i", {}, {}, groups, "", "", remove_pip=False)
        self.assertIn("pip uninstall -y pip", on)
        self.assertNotIn("pip uninstall -y pip", off)
        self.assertIn("ignore-list", off)
        plain = fixer.build_prompt("i", {}, {}, fixer.group_findings([app], {}), "", "")
        self.assertNotIn("BUNDLED", plain)

    def test_manifests_and_edit_guard(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "Dockerfile").write_text("FROM python:3.11.4-slim\n")
            (d / "requirements.txt").write_text("requests==2.25.0\n")
            (d / "node_modules").mkdir()
            (d / "node_modules" / "package.json").write_text("{}")
            (d / "app.py").write_text("print(1)\n")
            names = [p.relative_to(d).as_posix() for p in fixer.find_manifests(d)]
            self.assertEqual(names, ["requirements.txt"])

            allowed = {"Dockerfile": d / "Dockerfile", "requirements.txt": d / "requirements.txt"}
            changed = fixer.apply_edits({"files": [
                {"path": "requirements.txt", "content": "requests==2.32.3"}]}, allowed)
            self.assertEqual(changed, ["requirements.txt"])
            self.assertEqual((d / "requirements.txt").read_text(), "requests==2.32.3\n")

            notes = []
            fixer.apply_edits({"files": [{"path": "Dockerfile", "content":
                "FROM python:3.11-slim\nRUN pip install --upgrade setuptools>=83.0.0\n"}]}, allowed, notes)
            self.assertIn("'setuptools>=83.0.0'", (d / "Dockerfile").read_text())
            self.assertIn("setuptools>=83.0.0", notes[0])

            with self.assertRaises(redredoak.ScanError):  # not a given file
                fixer.apply_edits({"files": [{"path": "app.py", "content": "x"}]}, allowed)
            with self.assertRaises(redredoak.ScanError):  # path escape
                fixer.apply_edits({"files": [{"path": "../evil", "content": "x"}]}, allowed)
            with self.assertRaises(redredoak.ScanError):  # Dockerfile without FROM
                fixer.apply_edits({"files": [{"path": "Dockerfile", "content": "RUN x"}]}, allowed)


    def test_find_sources(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "app.py").write_text("print(1)\n")
            (d / "src").mkdir()
            (d / "src" / "server.js").write_text("x\n")
            (d / "README.md").write_text("x\n")
            for skip in ("node_modules", ".venv", ".redredoak-backup", ".hidden"):
                (d / skip).mkdir()
                (d / skip / "lib.py").write_text("x\n")
            names = [p.relative_to(d).as_posix() for p in fixer.find_sources(d)]
            self.assertEqual(names, ["app.py", "src/server.js"])


class LoopBase(unittest.TestCase):
    """Drive repair() with a scripted model, build and scanner."""

    def run_repair(self, model_replies, build_ok, candidate_findings, attempts=3, smokes=None,
                   rules=False, rules_only=False, cfg_extra=None, files=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        (d / "Dockerfile").write_text("FROM debian:12.0\n")
        for name, text in (files or {}).items():
            (d / name).write_text(text)
        reports = d / "reports"
        cfg = {**redredoak.DEFAULTS, "reports_dir": str(reports), "fix_rules": rules, **(cfg_extra or {})}
        if rules_only:
            cfg["_rules_only"] = True
        self.picked = []

        base = {"passed": False, "blocking": [F("CVE-1", "openssl"), F("CVE-2", "zlib")],
                "eol_block": False, "os": {"family": "debian", "version": "12.0"}}
        scans = iter(candidate_findings)

        def fake_scan(image, cfg_, use_cache=True, sbom=None):
            if not image.startswith("redredoak-fix/"):
                return base
            findings = next(scans)
            rp = d / f"cand{len(list(d.glob('cand*')))}.json"
            rp.write_text(json.dumps({"findings": findings, "os": {}}))
            return {"report": str(rp)}

        replies = iter(model_replies)
        builds = iter(build_ok)
        tagged = []
        smoke_iter = iter(smokes or [])
        smoke_calls = []

        def fake_smoke(image, cfg_):
            smoke_calls.append(image)
            return next(smoke_iter, (True, ""))
        with mock.patch.object(redredoak, "scan", side_effect=fake_scan), \
             mock.patch.object(fixer, "pick_model",
                               side_effect=lambda c: self.picked.append(1) or "fake-coder"), \
             mock.patch.object(fixer, "ask_model", side_effect=lambda *a: next(replies)), \
             mock.patch.object(fixer, "docker_build", side_effect=lambda *a: (next(builds), "boom")), \
             mock.patch.object(fixer, "image_history", return_value="FROM debian"), \
             mock.patch.object(fixer, "pip_vendored", return_value={}), \
             mock.patch.object(fixer, "smoke", side_effect=fake_smoke), \
             mock.patch.object(redredoak, "_run", side_effect=lambda cmd, *a: tagged.append(cmd)):
            s = fixer.repair("app:1", d / "Dockerfile", d, cfg, max_attempts=attempts, log=lambda *a: None)
        self.smoke_calls = smoke_calls
        return s, d, tagged

    def edit(self, text):
        return {"analysis": "bump", "files": [{"path": "Dockerfile", "content": text}]}


class Loop(LoopBase):
    """The model loop on its own (rules off)."""

    def test_fixed_first_try_and_retagged(self):
        s, d, tagged = self.run_repair([self.edit("FROM debian:12.9\n")], [True], [[]])
        self.assertEqual(s["status"], "fixed")
        self.assertIn("FROM debian:12.9", (d / "Dockerfile").read_text())
        self.assertIn(["docker", "tag", "redredoak-fix/app_1:candidate", "app:1"], tagged)
        self.assertIn("+FROM debian:12.9", s["diff"])
        self.assertTrue(Path(s["fix_report"]).exists())

    def test_build_failure_reverts_then_succeeds(self):
        s, d, _ = self.run_repair([self.edit("FROM debian:99\n"), self.edit("FROM debian:12.9\n")],
                                  [False, True], [[]])
        self.assertEqual(s["status"], "fixed")
        self.assertEqual(s["attempts"][0]["error"], "build failed")

    def test_partial_progress_kept(self):
        s, d, tagged = self.run_repair(
            [self.edit("FROM debian:12.5\n"), self.edit("FROM debian:12.5\nRUN true\n")],
            [True, True], [[F("CVE-2", "zlib")], [F("CVE-2", "zlib")]], attempts=2)
        self.assertEqual(s["status"], "partial")
        self.assertEqual((d / "Dockerfile").read_text(), "FROM debian:12.5\n")  # 2nd reverted
        self.assertFalse(any(c[:2] == ["docker", "tag"] for c in tagged))  # not retagged

    def test_no_progress_restores_original(self):
        s, d, _ = self.run_repair([self.edit("FROM debian:12.1\n")], [True],
                                  [[F("CVE-1", "openssl"), F("CVE-2", "zlib")]], attempts=1)
        self.assertEqual(s["status"], "failed")
        self.assertEqual((d / "Dockerfile").read_text(), "FROM debian:12.0\n")

    def test_broken_app_is_reverted_then_fixed(self):
        s, d, tagged = self.run_repair(
            [self.edit("FROM debian:12.9\nRUN break-app\n"), self.edit("FROM debian:12.9\n")],
            [True, True], [[]], smokes=[(True, ""), (False, "ImportError: soft_unicode"), (True, "")])
        self.assertEqual(s["status"], "fixed")
        self.assertEqual(s["attempts"][0]["error"], "runtime check failed")
        self.assertIn("soft_unicode", s["attempts"][0]["smoke_log_tail"])
        self.assertEqual((d / "Dockerfile").read_text(), "FROM debian:12.9\n")
        self.assertEqual(s["runtime_check"], "on")
        self.assertEqual(self.smoke_calls[0], "app:1")  # baseline checked first

    def test_runtime_check_off_when_original_is_broken(self):
        s, d, _ = self.run_repair([self.edit("FROM debian:12.9\n")], [True], [[]],
                                  smokes=[(False, "crash")])
        self.assertEqual(s["status"], "fixed")
        self.assertTrue(s["runtime_check"].startswith("off"))
        self.assertEqual(len(self.smoke_calls), 1)  # candidates not judged

    def test_stops_after_two_idle_replies(self):
        same = {"analysis": "nothing to do", "files": []}
        s, d, _ = self.run_repair([same, same, same], [], [], attempts=4)
        self.assertEqual(len(s["attempts"]), 2)

    def test_rejected_edit_does_not_touch_files(self):
        bad = {"analysis": "x", "files": [{"path": "/etc/passwd", "content": "x"}]}
        s, d, _ = self.run_repair([bad], [], [], attempts=1)
        self.assertEqual(s["status"], "failed")
        self.assertIn("wasn't given", s["attempts"][0]["error"])


class CodeEdits(LoopBase):
    APP = {"app.py": "from jinja2 import Markup\n"}
    FIX = {"analysis": "Markup moved to markupsafe",
           "files": [{"path": "app.py", "content": "from markupsafe import Markup\n"}]}

    def test_code_edit_rejected_by_default(self):
        s, d, _ = self.run_repair([self.FIX, self.FIX], [], [], attempts=2, files=self.APP)
        self.assertEqual(s["status"], "failed")
        self.assertIn("wasn't given", s["attempts"][0]["error"])
        self.assertEqual((d / "app.py").read_text(), "from jinja2 import Markup\n")

    def test_code_edit_allowed_with_flag(self):
        s, d, _ = self.run_repair([self.FIX], [True], [[]], attempts=2, files=self.APP,
                                  cfg_extra={"fix_allow_code": True})
        self.assertEqual(s["status"], "fixed")
        self.assertEqual((d / "app.py").read_text(), "from markupsafe import Markup\n")
        self.assertIn("b/app.py", s["diff"])

    def test_cli_flag_sets_config(self):
        from types import SimpleNamespace
        a = SimpleNamespace(dockerfile="Dockerfile", context=None, report_only=False, details=None,
                            smoke_cmd=None, no_smoke=False, no_rules=False, rules_only=False,
                            allow_code_edits=True)
        cfg = dict(redredoak.DEFAULTS)
        self.assertFalse(cfg["fix_allow_code"])
        with mock.patch.object(redredoak, "apply_model_args"):
            fixer.fix_options(a, cfg)
        self.assertTrue(cfg["fix_allow_code"])


class RulesFirst(LoopBase):
    """The rule-based pass runs before the model and can make the model unnecessary."""

    def test_rules_fix_everything_without_a_model(self):
        s, d, tagged = self.run_repair([], [True], [[]], rules=True)
        self.assertEqual(s["status"], "fixed")
        self.assertEqual(self.picked, [])  # no model was even created
        self.assertTrue(s["model"].startswith("none"))
        self.assertEqual(s["rules"]["result"], "fixed everything")
        self.assertEqual(s["attempts"][0]["by"], "rules")
        self.assertIn("apt-get upgrade -y", (d / "Dockerfile").read_text())
        self.assertIn(["docker", "tag", "redredoak-fix/app_1:candidate", "app:1"], tagged)

    def test_rules_partial_then_model_finishes(self):
        s, d, _ = self.run_repair([self.edit("FROM debian:12.9\nRUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*\n")],
                                  [True, True], [[F("CVE-2", "zlib")], []], rules=True)
        self.assertEqual(s["status"], "fixed")
        self.assertEqual(self.picked, [1])
        self.assertEqual(s["rules"]["result"], "partial: kept")
        self.assertEqual([a["by"] for a in s["attempts"]], ["rules", "model"])

    def test_rules_build_failure_is_reverted_and_told_to_model(self):
        prompts = []
        orig = fixer.build_prompt

        def spy(*a, **k):
            prompts.append(orig(*a, **k))
            return prompts[-1]
        with mock.patch.object(fixer, "build_prompt", side_effect=spy):
            s, d, _ = self.run_repair([self.edit("FROM debian:12.9\n")], [False, True], [[]], rules=True)
        self.assertEqual(s["status"], "fixed")
        self.assertEqual(s["rules"]["result"], "reverted: build failed")
        self.assertIn("rule-based edit was tried first and reverted", prompts[0])
        self.assertEqual((d / "Dockerfile").read_text(), "FROM debian:12.9\n")

    def test_rules_only_never_contacts_a_model(self):
        s, d, _ = self.run_repair([], [True], [[F("CVE-2", "zlib")]], rules=True, rules_only=True)
        self.assertEqual(s["status"], "partial")
        self.assertEqual(self.picked, [])
        self.assertIn("apt-get upgrade", (d / "Dockerfile").read_text())  # partial edit kept


if __name__ == "__main__":
    unittest.main(verbosity=1)
