"""Offline tests for the auto-repair loop: python test_fixer.py (no Docker/Ollama needed)."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import fixer
import vulnscan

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

            with self.assertRaises(vulnscan.ScanError):  # not a given file
                fixer.apply_edits({"files": [{"path": "app.py", "content": "x"}]}, allowed)
            with self.assertRaises(vulnscan.ScanError):  # path escape
                fixer.apply_edits({"files": [{"path": "../evil", "content": "x"}]}, allowed)
            with self.assertRaises(vulnscan.ScanError):  # Dockerfile without FROM
                fixer.apply_edits({"files": [{"path": "Dockerfile", "content": "RUN x"}]}, allowed)


class Loop(unittest.TestCase):
    """Drive repair() with a scripted model, build and scanner."""

    def run_repair(self, model_replies, build_ok, candidate_findings, attempts=3):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        (d / "Dockerfile").write_text("FROM debian:12.0\n")
        reports = d / "reports"
        cfg = {**vulnscan.DEFAULTS, "reports_dir": str(reports)}

        base = {"passed": False, "blocking": [F("CVE-1", "openssl"), F("CVE-2", "zlib")],
                "eol_block": False, "os": {"family": "debian", "version": "12.0"}}
        scans = iter(candidate_findings)

        def fake_scan(image, cfg_, use_cache=True, sbom=None):
            if not image.startswith("vulnscan-fix/"):
                return base
            findings = next(scans)
            rp = d / f"cand{len(list(d.glob('cand*')))}.json"
            rp.write_text(json.dumps({"findings": findings, "os": {}}))
            return {"report": str(rp)}

        replies = iter(model_replies)
        builds = iter(build_ok)
        tagged = []
        with mock.patch.object(vulnscan, "scan", side_effect=fake_scan), \
             mock.patch.object(fixer, "pick_model", return_value="fake-coder"), \
             mock.patch.object(fixer, "ask_model", side_effect=lambda *a: next(replies)), \
             mock.patch.object(fixer, "docker_build", side_effect=lambda *a: (next(builds), "boom")), \
             mock.patch.object(fixer, "image_history", return_value="FROM debian"), \
             mock.patch.object(vulnscan, "_run", side_effect=lambda cmd, *a: tagged.append(cmd)):
            s = fixer.repair("app:1", d / "Dockerfile", d, cfg, max_attempts=attempts, log=lambda *a: None)
        return s, d, tagged

    def edit(self, text):
        return {"analysis": "bump", "files": [{"path": "Dockerfile", "content": text}]}

    def test_fixed_first_try_and_retagged(self):
        s, d, tagged = self.run_repair([self.edit("FROM debian:12.9\n")], [True], [[]])
        self.assertEqual(s["status"], "fixed")
        self.assertIn("FROM debian:12.9", (d / "Dockerfile").read_text())
        self.assertIn(["docker", "tag", "vulnscan-fix/app_1:candidate", "app:1"], tagged)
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

    def test_stops_after_two_idle_replies(self):
        same = {"analysis": "nothing to do", "files": []}
        s, d, _ = self.run_repair([same, same, same], [], [], attempts=4)
        self.assertEqual(len(s["attempts"]), 2)

    def test_rejected_edit_does_not_touch_files(self):
        bad = {"analysis": "x", "files": [{"path": "/etc/passwd", "content": "x"}]}
        s, d, _ = self.run_repair([bad], [], [], attempts=1)
        self.assertEqual(s["status"], "failed")
        self.assertIn("wasn't given", s["attempts"][0]["error"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
