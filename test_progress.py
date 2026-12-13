"""Tests for the status bar (progress.py) and the one-command `run` pipeline."""
from __future__ import annotations

import io
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import ci_summary
import fixer
import progress
import rootcause
import redredoak


class Tty(io.StringIO):
    def isatty(self):
        return True


class StatusBarTests(unittest.TestCase):
    def test_stage_ranges_and_monotonic(self):
        bar = progress.StatusBar(stream=io.StringIO(), enabled=False)
        seen = []
        for key in ("preflight", "db", "scan", "report", "model"):
            bar.stage(key)
            seen.append(bar.percent())
            lo, hi = progress.STAGES[key][1:3]
            self.assertTrue(lo <= bar.percent() < hi or lo == hi)
        bar.stage("repair", attempt=2, of=4, step="build")
        lo, hi = progress.STAGES["repair"][1:3]
        span = (hi - lo) / 4
        self.assertAlmostEqual(bar.lo, lo + span * 1.5)
        self.assertIn("attempt 2/4: building the candidate", bar.label)
        seen.append(bar.percent())
        bar.stage("scan")  # going back to an earlier stage never lowers the percent
        seen.append(bar.percent())
        self.assertEqual(seen, sorted(seen))
        bar.done("ok")
        self.assertEqual(bar.percent(), 100.0)

    def test_creep_stays_inside_stage(self):
        bar = progress.StatusBar(stream=io.StringIO(), enabled=False)
        bar.stage("scan")
        bar.stage_t0 -= 10_000  # far past the typical duration
        self.assertLess(bar.percent(), progress.STAGES["scan"][2])
        self.assertGreater(bar.percent(), progress.STAGES["scan"][2] - 2)

    def test_plain_mode_prints_one_line_per_stage(self):
        out = io.StringIO()
        bar = progress.StatusBar(stream=out)  # not a terminal -> plain lines
        with bar:
            bar.stage("scan", "app:1")
            bar.done("PASS")
        lines = out.getvalue().splitlines()
        self.assertTrue(lines[0].startswith("[ 20%] stage 4/9: scanning the image"))
        self.assertIn("app:1", lines[0])
        self.assertTrue(lines[1].startswith("[100%] PASS"))

    def test_live_bar_and_log_above_it(self):
        err, out = Tty(), io.StringIO()
        bar = progress.StatusBar(stream=err, interval=0.01)
        with bar:
            bar.stage("report")
            bar.log("hello", file=out)
            line = bar.line()
        self.assertEqual(out.getvalue(), "hello\n")
        self.assertIn("% [", line)
        self.assertIn("stage 5/9", line)
        self.assertIn("root-cause analysis", line)
        self.assertIn("\r\x1b[2K", err.getvalue())

    def test_disabled(self):
        out = io.StringIO()
        bar = progress.StatusBar(stream=out, enabled=False)
        bar.stage("scan")
        bar.done()
        self.assertEqual(out.getvalue(), "")


class RunCommandTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dockerfile = Path(self.tmp.name) / "Dockerfile"
        self.dockerfile.write_text("FROM alpine:3.20\n", encoding="utf-8")
        self.cfg = redredoak.load_config(Path(self.tmp.name) / "none.json")

    def tearDown(self):
        self.tmp.cleanup()

    def _args(self, **kw):
        base = dict(image="app:1", dockerfile=str(self.dockerfile), context=None, build=False,
                    skip_db_update=False, report_only=False, details=None, attempts=None,
                    smoke_cmd=None, no_smoke=False, no_retag=False, no_progress=False,
                    provider=None, model=None, base_url=None, api_key=None, api_key_env=None,
                    num_ctx=None, max_tokens=None, temperature=None, model_timeout=None)
        base.update(kw)
        return SimpleNamespace(**base)

    def _run(self, args, image_exists=True, status="fixed"):
        calls = []

        def fake_run(cmd, timeout, what):
            calls.append(what)
            rc = 0 if (what != "docker image inspect" or image_exists) else 1
            return SimpleNamespace(returncode=rc, stdout="", stderr="")

        def fake_repair(image, dockerfile, context, cfg, *, max_attempts, retag, log, stage):
            stage("scan", image)
            stage("report")
            log("ROOT CAUSE REPORT")
            stage("model")
            stage("rules")
            stage("repair", attempt=1, of=2, step="ask")
            stage("repair", attempt=1, of=2, step="rescan")
            stage("finish")
            return {"status": status, "image": image, "diff": "", "remaining": [],
                    "backup": "b", "fix_report": "r"}

        err, out = io.StringIO(), io.StringIO()
        with mock.patch.object(redredoak, "docker_ok", return_value=(True, "29.0")), \
             mock.patch.object(redredoak, "pick_engine", return_value="docker"), \
             mock.patch.object(redredoak, "_run", side_effect=fake_run), \
             mock.patch.object(fixer, "repair", side_effect=fake_repair), \
             mock.patch.object(fixer, "docker_build", return_value=(True, "")) as build, \
             mock.patch("sys.stderr", err), mock.patch("sys.stdout", out):
            rc = redredoak.cmd_run(args, self.cfg)
        return rc, err.getvalue(), out.getvalue(), calls, build

    def test_all_stages_in_order(self):
        rc, err, out, calls, build = self._run(self._args())
        self.assertEqual(rc, 0)
        stages = [l for l in err.splitlines() if l.startswith("[")]
        names = ["checking Docker", "updating vulnerability", "scanning the image",
                 "root-cause analysis", "preparing the repair", "rule-based fixes", "attempt 1/2: asking",
                 "attempt 1/2: rescanning", "writing the summary", "FIXED"]
        self.assertEqual(len(stages), len(names))
        for line, name in zip(stages, names):
            self.assertIn(name, line)
        pcts = [int(l[1:4]) for l in stages]
        self.assertEqual(pcts, sorted(pcts))
        self.assertEqual(pcts[-1], 100)
        self.assertIn("ROOT CAUSE REPORT", out)
        self.assertIn("[FIXED]", out)
        self.assertEqual(calls.count("trivy db update"), 2)
        build.assert_not_called()

    def test_missing_image_is_built_and_db_update_can_be_skipped(self):
        rc, err, _, calls, build = self._run(self._args(skip_db_update=True), image_exists=False)
        build.assert_called_once()
        self.assertNotIn("trivy db update", calls)
        self.assertIn("building the image", err)

    def test_exit_codes(self):
        self.assertEqual(self._run(self._args(), status="partial")[0], 1)
        self.assertEqual(self._run(self._args(), status="nothing_to_fix")[0], 0)
        self.assertEqual(self._run(self._args(report_only=True), status="report_only")[0], 1)

    def test_missing_dockerfile(self):
        with self.assertRaises(redredoak.ScanError):
            self._run(self._args(dockerfile=os.path.join(self.tmp.name, "nope")))

    def test_cli_parses_run_and_alias(self):
        with mock.patch.object(redredoak, "cmd_run", return_value=0) as m, \
             mock.patch("banner.show"), mock.patch("banner.show_advisory"):
            redredoak.main(["run", "app:1", "--provider", "anthropic", "--skip-db-update"])
            redredoak.main(["all", "app:1", "--report-only"])
        self.assertEqual(m.call_count, 2)


class RemainingSummaryTests(unittest.TestCase):
    F = [{"id": "CVE-1", "severity": "HIGH", "cvss": 7.5, "package": "urllib3", "installed": "1.26.5",
          "fixed": "2.6.0", "pkg_type": "python-pkg", "path": "site-packages/urllib3",
          "title": "decompression bomb", "url": "https://x/cve-1", "cwe": ["CWE-409"],
          "published": "2025-12-05", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"},
         {"id": "CVE-2", "severity": "CRITICAL", "cvss": 9.1, "package": "urllib3",
          "installed": "1.26.5", "fixed": "2.8.0", "title": "proxy TLS override"},
         {"id": "CVE-3", "severity": "HIGH", "cvss": None, "package": "setuptools",
          "installed": "70.3.0", "fixed": "78.1.1", "title": "path traversal"}]

    def summary(self, status, remaining):
        return {"status": status, "image": "app:1", "remaining": remaining, "nonblocking": 12,
                "scan_report": "r.json", "diff": "", "backup": "b", "fix_report": "f",
                "causes": [{"package": "urllib3", "installed": "1.26.5", "cause": "direct dependency",
                            "action": "raise urllib3>=2.8.0", "fix_to": "2.8.0"}]}

    def test_details_grouped_by_package(self):
        text = fixer.remaining_text(self.summary("partial", self.F))
        self.assertIn("VULNERABILITIES STILL LEFT  app:1", text)
        self.assertIn("3 blocking finding(s) (CRITICAL 1, HIGH 2) in 2 package(s)", text)
        self.assertLess(text.index("urllib3 1.26.5"), text.index("setuptools 70.3.0"))
        self.assertLess(text.index("CVE-2"), text.index("CVE-1"))  # worst first
        for want in ("upgrade to >= 2.8.0", "why:  direct dependency", "fix:  raise urllib3>=2.8.0",
                     "decompression bomb", "https://x/cve-1", "CWE-409", "published 2025-12-05",
                     "attack vector network", "plus 12 lower-severity", "full list: r.json"):
            self.assertIn(want, text)

    def test_truncates_long_lists(self):
        many = [dict(self.F[0], id=f"CVE-{i}") for i in range(30)]
        text = rootcause.format_remaining("app:1", many, per_pkg=3)
        self.assertIn("... 27 more CVE(s) in urllib3", text)

    def test_none_left(self):
        text = fixer.remaining_text(self.summary("fixed", []))
        self.assertIn("none blocking the policy", text)
        self.assertIn("12 lower-severity", text)

    def test_printed_last_for_every_outcome(self):
        for status, rem, rc in (("fixed", [], 0), ("partial", self.F, 1), ("failed", self.F, 1),
                                ("report_only", self.F, 1), ("nothing_to_fix", [], 0)):
            lines = []
            got = fixer.print_summary(self.summary(status, rem), out=lambda *a: lines.append(" ".join(map(str, a))))
            text = "\n".join(lines)
            self.assertEqual(got, rc, status)
            self.assertIn("VULNERABILITIES STILL LEFT", text, status)
            self.assertTrue(text.rstrip().endswith("=" * 78), status)


class CiSummaryTests(unittest.TestCase):
    BLOCK = "\n".join(["=" * 78, "VULNERABILITIES STILL LEFT  app:1", "  2 blocking finding(s)", "=" * 78,
                       "", "  urllib3 1.26.5", "    - HIGH 7.5 CVE-1", "", "=" * 78])

    def test_extracts_whole_block(self):
        log = "[BLOCKED] app:1\nnoise\n" + self.BLOCK + "\n[100%] BLOCKED (00:10)\n"
        b = ci_summary.remaining_block(log)
        self.assertTrue(b.startswith("=" * 78))
        self.assertIn("CVE-1", b)
        self.assertNotIn("[100%]", b)

    def test_fixed_by_line(self):
        self.assertEqual(ci_summary.fixed_by("Rule-based fixes (no AI): fixed everything\n"),
                         "rules only, no AI (fixed everything)")
        self.assertEqual(ci_summary.fixed_by("Rule-based fixes (no AI): partial: kept; then model gemini x\n"),
                         "rules (no AI), then model gemini x")
        self.assertTrue(ci_summary.fixed_by(
            "Rule-based fixes (no AI): reverted: build failed; then model g\n").startswith("model g"))
        self.assertEqual(ci_summary.fixed_by("nothing here"), "")

    def test_decisions(self):
        blocked = ci_summary.render("scan", "[BLOCKED] app:1\n" + self.BLOCK, 1, "app:1", True)
        self.assertIn("**BLOCKED", blocked)
        self.assertIn("redredoak-fix", blocked)
        self.assertNotIn("redredoak-push", blocked)
        self.assertIn("CVE-1", blocked)
        clean = ci_summary.render("scan", "[PASS] app:1", 0, "app:1", True)
        self.assertIn("redredoak-push", clean)
        self.assertNotIn("redredoak-fix", clean)
        self.assertIn("Pushing is off", ci_summary.render("scan", "", 0, "app:1", False))
        log = ("Changes kept (review before committing):\n--- a/Dockerfile\n+RUN x\nbackup: b\n"
               + self.BLOCK)
        fixed = ci_summary.render("fix", log, 0, "app:1", True, "redredoak/fix-9")
        self.assertIn("**FIXED", fixed)
        self.assertIn("+RUN x", fixed)
        self.assertIn("redredoak/fix-9", fixed)
        self.assertIn("ERROR (exit 2)", ci_summary.render("scan", "", 2, "app:1", True))


if __name__ == "__main__":
    unittest.main()
