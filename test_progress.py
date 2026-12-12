"""Tests for the status bar (progress.py) and the one-command `run` pipeline."""
from __future__ import annotations

import io
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import fixer
import progress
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
        self.assertTrue(lines[0].startswith("[ 20%] stage 4/8: scanning the image"))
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
        self.assertIn("stage 5/8", line)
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
                 "root-cause analysis", "preparing the repair model", "attempt 1/2: asking",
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


if __name__ == "__main__":
    unittest.main()
