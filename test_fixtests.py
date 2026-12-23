"""Offline tests for generated dependency tests (fixtests.py) and their gate in the repair loop:
python test_fixtests.py   (no Docker, Trivy or model needed)

Unit tests: changed-library detection, call-site search, test validation, output parsing, running
tests in an image, generating tests that must pass on the original image. Loop tests: tests are written
when the model upgrades a library, run before every rescan, revert edits that break them, and a fix
without passing tests is UNTESTED, not FIXED. Functional tests: real unittest files run for real
against two versions of a real library (one breaking, one compatible), through a stand-in for
`docker run`; and verify-fix reruns the tests, then rescans.
"""
from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import fixer
import fixtests
import redredoak

F = lambda id_, pkg: {"id": id_, "package": pkg, "installed": "1.0", "fixed": "2.0", "severity": "HIGH",  # noqa: E731
                      "cvss": 7.5, "pkg_class": "language", "pkg_type": "python-pkg", "target": "img",
                      "path": "", "title": "", "url": "", "status": ""}

APP = textwrap.dedent('''
    import tinylib


    def slug(title):
        return tinylib.slugify(title)


    def main(argv):
        print(slug(argv[0]))
        return 0
''').lstrip()

LIB = {  # version -> tinylib/__init__.py ; 2.0 changes behaviour, 2.1 keeps it
    "1.0": "def slugify(s):\n    return '-'.join(s.lower().split())\n",
    "2.0": "def slugify(s):\n    return '_'.join(s.lower().split())\n",
    "2.1": "def slugify(s):\n    return '-'.join(s.strip().lower().split())\n",
}

GOOD_TESTS = {"analysis": "covers slug() and main()", "files": [
    {"path": "tests/redredoak/test_slug_unit.py", "kind": "unit", "content": textwrap.dedent('''
        import unittest
        import app


        class Slug(unittest.TestCase):
            def test_slug(self):
                self.assertEqual(app.slug("Hello World"), "hello-world")
    ''').lstrip()},
    {"path": "tests/redredoak/test_cli_functional.py", "kind": "functional", "content": textwrap.dedent('''
        import io
        import unittest
        from contextlib import redirect_stdout
        import app


        class Cli(unittest.TestCase):
            def test_main_prints_slug(self):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertEqual(app.main(["Red Red Oak"]), 0)
                self.assertEqual(buf.getvalue().strip(), "red-red-oak")
    ''').lstrip()}]}


class FakeModel:
    """Scripted model: .ask() returns the next test proposal."""
    def __init__(self, replies):
        self.replies, self.prompts = list(replies), []

    def ask(self, system, prompt, schema):
        self.prompts.append(prompt)
        return self.replies.pop(0)


def make_app(d: Path, version="1.0"):
    (d / "app.py").write_text(APP)
    (d / "requirements.txt").write_text(f"tinylib=={version}\n")
    (d / "Dockerfile").write_text("FROM python:3.12-slim\nCOPY . /app\n")


def lib_sites(root: Path) -> dict[str, Path]:
    out = {}
    for v, code in LIB.items():
        site = root / f"site-{v}"
        (site / "tinylib").mkdir(parents=True)
        (site / "tinylib" / "__init__.py").write_text(code)
        out[v] = site
    return out


def local_docker(context: Path, sites: dict[str, Path], calls: list):
    """Stand-in for redredoak._run: `docker run IMAGE sh -c CMD` runs CMD here, with the tinylib version
    the image would have (the original image: 1.0; the candidate: what requirements.txt now pins)."""
    def run(cmd, timeout=0, label=""):
        calls.append(("run", cmd))
        if cmd[:2] != ["docker", "run"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        sh = cmd[cmd.index("-c") + 1]
        image = cmd[cmd.index("-c") - 1]
        if "-v" in cmd:
            host, mnt = cmd[cmd.index("-v") + 1].split(":")[:2]
            sh = sh.replace(mnt, host)
        sh = re.sub(r"^python\b", sys.executable, sh)  # the image's python is this one
        version = "1.0" if not image.startswith("redredoak-fix/") else \
            re.search(r"tinylib==([\d.]+)", (context / "requirements.txt").read_text()).group(1)
        return subprocess.run(["sh", "-c", sh], cwd=context, capture_output=True, text=True, timeout=120,
                              env={**os.environ, "PYTHONPATH": f"{context}{os.pathsep}{sites[version]}"})
    return run


# =========================================================================== units

class ChangedLibraries(unittest.TestCase):
    def test_requirements_and_package_json(self):
        before = {"requirements.txt": "flask==2.0.1\nrequests==2.25.0\nnumpy==1.26.0\n",
                  "package.json": json.dumps({"dependencies": {"axios": "1.6.0", "lodash": "4.17.20"}})}
        after = {"requirements.txt": "flask==3.1.2\nrequests==2.25.0\nwerkzeug==3.1.3\n",
                 "package.json": json.dumps({"dependencies": {"axios": "1.12.0", "lodash": "4.17.20"}})}
        got = {(l["name"], l["old"], l["new"]) for l in fixtests.changed_libraries(before, after)}
        self.assertEqual(got, {("flask", "2.0.1", "3.1.2"), ("numpy", "1.26.0", "(removed)"),
                               ("werkzeug", "(absent)", "3.1.3"), ("axios", "1.6.0", "1.12.0")})

    def test_dockerfile_only_changes_no_libraries(self):
        self.assertEqual(fixtests.changed_libraries({"Dockerfile": "FROM a"}, {"Dockerfile": "FROM b"}), [])

    def test_import_names(self):
        n = lambda name, eco="PyPI": fixtests.import_names({"name": name, "ecosystem": eco})  # noqa: E731
        self.assertEqual(n("PyYAML"), ["yaml"])
        self.assertEqual(n("python-dateutil"), ["dateutil"])
        self.assertIn("requests", n("requests"))
        self.assertIn("flask_cors", n("Flask-Cors"))
        self.assertEqual(n("@scope/pkg", "npm"), ["@scope/pkg"])


class CallSites(unittest.TestCase):
    def test_python_and_js(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "svc.py").write_text("import yaml as y\nfrom jwt import decode\n\ndef load(s):\n    return y.safe_load(s)\n"
                                      "def check(t):\n    return decode(t, 'k', algorithms=['HS256'])\n# y.thing in a comment\n")
            (d / "web.js").write_text("const axios = require('axios');\nexport async function go(){ return axios.get('/x'); }\n")
            (d / "other.py").write_text("import json\n")
            (d / "tests" / "redredoak").mkdir(parents=True)
            (d / "tests" / "redredoak" / "test_x.py").write_text("import yaml\n")
            libs = [{"name": "PyYAML", "ecosystem": "PyPI"}, {"name": "pyjwt", "ecosystem": "PyPI"},
                    {"name": "axios", "ecosystem": "npm"}]
            files = [d / "svc.py", d / "web.js", d / "other.py", d / "tests" / "redredoak" / "test_x.py"]
            sites = fixtests.call_sites(d, libs, files)
        got = sorted((s["library"], s["file"], s["line"]) for s in sites)
        self.assertEqual(got, [("PyYAML", "svc.py", 1), ("PyYAML", "svc.py", 5), ("axios", "web.js", 1),
                               ("axios", "web.js", 2), ("pyjwt", "svc.py", 2), ("pyjwt", "svc.py", 7)])
        self.assertEqual(fixtests.languages(sites), {"python", "node"})


class Validate(unittest.TestCase):
    SITES = [{"library": "tinylib", "file": "app.py", "line": 1, "code": "import tinylib"}]
    LIBS = [{"name": "tinylib", "ecosystem": "PyPI", "old": "1.0", "new": "2.1", "manifest": "requirements.txt"}]

    def v(self, files):
        return fixtests.validate({"files": files}, "tests/redredoak", self.SITES, self.LIBS)

    def test_good(self):
        got = self.v(GOOD_TESTS["files"])
        self.assertEqual({f["kind"] for f in got}, {"unit", "functional"})

    def test_rejections(self):
        good_unit, good_func = GOOD_TESTS["files"]
        cases = {
            "outside": [{**good_unit, "path": "app.py"}, good_func],
            "dotdot": [{**good_unit, "path": "tests/redredoak/../../app_test.py"}, good_func],
            "pytest": [{**good_unit, "content": "import pytest\nimport app\ndef test_x():\n    assert app\n"}, good_func],
            "no unittest": [{**good_unit, "content": "import app\ndef test_x():\n    assert app\n"}, good_func],
            "syntax": [{**good_unit, "content": "import unittest\ndef (:\n"}, good_func],
            "one kind": [good_unit, {**good_unit, "path": "tests/redredoak/test_two.py"}],
            "unrelated": [{**good_unit, "content": "import unittest\nclass T(unittest.TestCase):\n    def test_a(self):\n"
                                                   "        self.assertTrue(True)\n"}, good_func],
            "name": [{**good_unit, "path": "tests/redredoak/slug.py"}, good_func],
            "kind": [{**good_unit, "kind": "integration"}, good_func],
        }
        for label, files in cases.items():
            with self.subTest(label):
                with self.assertRaises(redredoak.ScanError):
                    self.v(files)

    def test_javascript(self):
        files = [{"path": "tests/redredoak/a.test.mjs", "kind": "unit",
                  "content": "import test from 'node:test';\ntest('x', () => {});\n"},
                 {"path": "tests/redredoak/b.test.mjs", "kind": "functional",
                  "content": "import test from 'node:test';\ntest('y', () => {});\n"}]
        self.assertEqual(len(self.v(files)), 2)
        with self.assertRaises(redredoak.ScanError):
            self.v([{**files[0], "content": "import assert from 'assert';\n"}, files[1]])


class RunTests(unittest.TestCase):
    def test_parsing(self):
        self.assertEqual(fixtests._summary("Ran 4 tests in 0.1s\n\nOK\n"), {"ran": 4, "failed": 0})
        self.assertEqual(fixtests._summary("Ran 5 tests in 0.1s\n\nFAILED (failures=1, errors=2)\n"),
                         {"ran": 5, "failed": 3})
        self.assertEqual(fixtests._summary("# tests 3\n# pass 2\n# fail 1\n"), {"ran": 3, "failed": 1})

    def test_commands(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "tests" / "redredoak").mkdir(parents=True)
            (d / "tests" / "redredoak" / "test_a.py").write_text("x")
            (d / "tests" / "redredoak" / "a.test.mjs").write_text("x")
            calls = []
            ok = subprocess.CompletedProcess([], 0, "Ran 2 tests\n\nOK\n", "")
            with mock.patch.object(redredoak, "_run", side_effect=lambda c, *a: calls.append(c) or ok):
                r = fixtests.run_tests("img:1", d, {"fix_test_cmd": "make test"})
            self.assertTrue(r["ok"])
            self.assertEqual(r["runs"], ["generated Python tests", "generated JavaScript tests", "fix_test_cmd"])
            for c in calls:
                self.assertEqual(c[:4], ["docker", "run", "--rm", "--network"])
                self.assertEqual(c[4], "none")
            self.assertIn(f"{(d / 'tests' / 'redredoak').resolve()}:{fixtests.MOUNT}:ro", calls[0])
            self.assertIn("unittest discover", calls[0][-1])
            self.assertEqual(calls[2][-1], "make test")
            bad = subprocess.CompletedProcess([], 1, "Ran 2 tests\n\nFAILED (failures=1)\n", "")
            with mock.patch.object(redredoak, "_run", return_value=bad):
                r = fixtests.run_tests("img:1", d, {}, only_generated=True)
            self.assertFalse(r["ok"])
            self.assertEqual(r["failed"], 2)  # once per run (python + js)
            with mock.patch.object(redredoak, "_run") as m:
                self.assertTrue(fixtests.run_tests("img:1", Path(t) / "nope", {})["empty"])
                m.assert_not_called()


class Generate(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.d = Path(self.t.name) / "app"
        self.d.mkdir()
        make_app(self.d)
        self.sites = lib_sites(Path(self.t.name))
        self.libs = [{"name": "tinylib", "ecosystem": "PyPI", "old": "1.0", "new": "2.1", "manifest": "requirements.txt"}]
        self.calls = []

    def tearDown(self):
        self.t.cleanup()

    def gen(self, replies, **cfg):
        model = FakeModel(replies)
        sites = fixtests.call_sites(self.d, self.libs, [self.d / "app.py"])
        with mock.patch.object(redredoak, "_run", side_effect=local_docker(self.d, self.sites, self.calls)):
            state = fixtests.generate(model, "app:1", self.d, self.libs, sites, cfg, log=lambda *a: None)
        return state, model

    def test_ready_when_tests_pass_on_the_original_image(self):
        state, model = self.gen([GOOD_TESTS])
        self.assertEqual(state["status"], "ready")
        self.assertEqual(state["baseline"]["ran"], 2)
        self.assertEqual(sorted(state["kinds"].values()), ["functional", "unit"])
        self.assertTrue((self.d / "tests/redredoak/test_slug_unit.py").exists())
        self.assertIn("app.py:5  [tinylib]  return tinylib.slugify(title)", model.prompts[0])
        self.assertIn("tinylib (PyPI): 1.0 -> 2.1", model.prompts[0])
        self.assertIn("=== FILE: app.py ===", model.prompts[0])
        original_runs = [c for _, c in self.calls if c[:2] == ["docker", "run"]]
        self.assertTrue(all(c[c.index("-c") - 1] == "app:1" for c in original_runs))

    def test_tests_wrong_for_the_original_are_sent_back(self):
        wrong = json.loads(json.dumps(GOOD_TESTS))
        wrong["files"][0]["content"] = wrong["files"][0]["content"].replace('"hello-world"', '"hello_world"')
        state, model = self.gen([wrong, GOOD_TESTS])
        self.assertEqual(state["status"], "ready")
        self.assertEqual(state["attempts"], 2)
        self.assertIn("FAIL on the original image", model.prompts[1])
        self.assertIn("hello_world", model.prompts[1])

    def test_gives_up_and_cleans_up(self):
        bad = {"analysis": "", "files": [GOOD_TESTS["files"][0]]}  # unit only
        state, model = self.gen([bad, bad, bad])
        self.assertEqual(state["status"], "failed")
        self.assertIn("need both unit and functional", model.prompts[1])
        self.assertEqual(fixtests.generated_files(self.d, "tests/redredoak"), [])


# =========================================================================== the repair loop

class Loop(unittest.TestCase):
    """repair() with a scripted repair model, a scripted test writer, and tests that really run."""

    def run_repair(self, edits, test_replies, files_extra=None, cfg_extra=None, scans=None, version="1.0"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        d = root / "app"
        d.mkdir()
        make_app(d, version)
        for name, text in (files_extra or {}).items():
            (d / name).write_text(text)
        sites = lib_sites(root)
        cfg = {**redredoak.DEFAULTS, "reports_dir": str(root / "reports"), "fix_rules": False, **(cfg_extra or {})}
        base = {"passed": False, "blocking": [F("CVE-1", "tinylib")], "eol_block": False,
                "os": {"family": "debian", "version": "12"}}
        scan_results = iter(scans or [[]] * 5)
        self.events = []

        def fake_scan(image, cfg_, use_cache=True, sbom=None):
            if not image.startswith("redredoak-fix/"):
                return base
            self.events.append("rescan")
            rp = root / f"cand{len(self.events)}.json"
            rp.write_text(json.dumps({"findings": next(scan_results), "os": {}}))
            return {"report": str(rp)}

        calls = []
        docker = local_docker(d, sites, calls)

        def run(cmd, *a):
            if cmd[:2] == ["docker", "run"] and "-c" in cmd:
                self.events.append("tests:" + cmd[cmd.index("-c") - 1])
            return docker(cmd, *a)
        replies = iter(edits)
        self.test_model = FakeModel(test_replies)
        with mock.patch.object(redredoak, "scan", side_effect=fake_scan), \
             mock.patch.object(fixer, "pick_model", return_value=self.test_model), \
             mock.patch.object(fixer, "ask_model", side_effect=lambda *a: next(replies)), \
             mock.patch.object(fixer, "docker_build", side_effect=lambda *a: (True, "")), \
             mock.patch.object(fixer, "image_history", return_value="FROM python"), \
             mock.patch.object(fixer, "pip_vendored", return_value={}), \
             mock.patch.object(fixer, "smoke", return_value=(True, "")), \
             mock.patch.object(redredoak, "_run", side_effect=run):
            s = fixer.repair("app:1", d / "Dockerfile", d, cfg, max_attempts=3, log=lambda *a: None)
        self.calls = calls
        return s, d

    @staticmethod
    def bump(v):
        return {"analysis": f"tinylib {v}", "files": [{"path": "requirements.txt", "content": f"tinylib=={v}\n"}]}

    def test_compatible_upgrade_gets_tests_then_rescan(self):
        s, d = self.run_repair([self.bump("2.1")], [GOOD_TESTS])
        self.assertEqual(s["status"], "fixed")
        # tests on the original image, then on the candidate, and only then the rescan
        self.assertEqual(self.events, ["tests:app:1", "tests:redredoak-fix/app_1:candidate", "rescan"])
        t = s["tests"]
        self.assertEqual(t["status"], "ready")
        self.assertEqual(t["baseline"]["ran"], 2)
        self.assertTrue(t["candidate"]["ok"])
        self.assertEqual(t["candidate"]["ran"], 2)
        self.assertIn("+++ b/tests/redredoak/test_slug_unit.py", s["diff"])  # ships in the fix branch
        self.assertIn("+tinylib==2.1", s["diff"])
        self.assertTrue((d / "tests/redredoak/test_cli_functional.py").exists())
        self.assertIn(["docker", "tag", "redredoak-fix/app_1:candidate", "app:1"], [c for _, c in self.calls])
        out = io.StringIO()
        with redirect_stdout(out):
            rc = fixer.print_summary(s)
        self.assertEqual(rc, 0)
        self.assertIn("Tests for the changed libraries: ready (tinylib 1.0 -> 2.1)", out.getvalue())
        self.assertIn("repaired image: 2 test(s), 0 failing", out.getvalue())

    def test_breaking_upgrade_is_reverted_and_the_model_is_told(self):
        prompts = []
        with mock.patch.object(fixer, "build_prompt", side_effect=lambda *a, **k: prompts.append(a[5]) or "p"):
            s, d = self.run_repair([self.bump("2.0"), self.bump("2.1")], [GOOD_TESTS])
        self.assertEqual(s["status"], "fixed")
        self.assertEqual(s["attempts"][0]["error"], "tests failed")
        self.assertIn("tests of the code that calls the upgraded libraries now fail", prompts[1])
        self.assertIn("hello_world", prompts[1])  # the real assertion failure from the real test run
        self.assertIn("tinylib==2.1", (d / "requirements.txt").read_text())
        # the breaking candidate never reached the rescan
        self.assertEqual(self.events.count("rescan"), 1)
        self.assertEqual(len(self.test_model.prompts), 1)  # tests written once, reused

    def test_no_passing_tests_means_untested_not_fixed(self):
        bad = {"analysis": "", "files": [GOOD_TESTS["files"][0]]}
        s, d = self.run_repair([self.bump("2.1")], [bad, bad, bad])
        self.assertEqual(s["status"], "untested")
        self.assertEqual(s["tests"]["status"], "failed")
        self.assertNotIn(["docker", "tag", "redredoak-fix/app_1:candidate", "app:1"], [c for _, c in self.calls])
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(fixer.print_summary(s), 1)
        self.assertIn("[UNTESTED]", out.getvalue())

    def test_unused_library_needs_no_generated_tests(self):
        edit = {"analysis": "pin", "files": [{"path": "requirements.txt", "content": "tinylib==1.0\nidna==3.10\n"}]}
        s, d = self.run_repair([edit], [], files_extra={"requirements.txt": "tinylib==1.0\nidna==3.4\n"})
        self.assertEqual(s["status"], "fixed")
        self.assertEqual(s["tests"]["status"], "no call sites")
        self.assertEqual(self.test_model.prompts, [])

    def test_fix_test_cmd_runs_before_the_rescan_even_without_library_changes(self):
        edit = {"analysis": "base", "files": [{"path": "Dockerfile", "content": "FROM python:3.12.9-slim\nCOPY . /app\n"}]}
        s, d = self.run_repair([edit], [], cfg_extra={"fix_test_cmd": "python -c 'import app; assert app.slug(\"A B\") == \"a-b\"'"})
        self.assertEqual(s["status"], "fixed")
        self.assertEqual(self.events, ["tests:redredoak-fix/app_1:candidate", "rescan"])
        self.assertEqual(s["tests"]["status"], "existing tests only")
        self.assertEqual(self.test_model.prompts, [])

    def test_generation_can_be_turned_off(self):
        s, d = self.run_repair([self.bump("2.1")], [], cfg_extra={"fix_generate_tests": False})
        self.assertEqual(s["status"], "fixed")
        self.assertIsNone(s["tests"])

    def test_failed_repair_removes_the_tests_it_wrote(self):
        s, d = self.run_repair([self.bump("2.0"), self.bump("2.0"), self.bump("2.0")], [GOOD_TESTS])
        self.assertEqual(s["status"], "failed")
        self.assertEqual(fixtests.generated_files(d, "tests/redredoak"), [])
        self.assertEqual((d / "requirements.txt").read_text(), "tinylib==1.0\n")


# =========================================================================== verify-fix (what CI runs before pushing)

class VerifyFix(unittest.TestCase):
    def run_verify(self, version, scan_passed=True, test_cmd=None):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            d = root / "app"
            d.mkdir()
            make_app(d, version)
            (d / "tests" / "redredoak").mkdir(parents=True)
            for f in GOOD_TESTS["files"]:
                (d / f["path"]).write_text(f["content"])
            sites = lib_sites(root)
            order = []

            def run(cmd, *a):
                order.append("tests")
                # verify-fix runs on the FIXED image: give it the version the manifest pins
                cmd = [c if c != "app:1" else "redredoak-fix/app:fixed" for c in cmd]
                return local_docker(d, sites, [])(cmd, *a)

            def scan(*a, **k):
                order.append("rescan")
                return {"passed": scan_passed, "blocking": [] if scan_passed else [F("CVE-1", "x")]}
            out = io.StringIO()
            with mock.patch.object(redredoak, "_run", side_effect=run), \
                 mock.patch.object(redredoak, "scan", side_effect=scan), redirect_stdout(out):
                rc = fixtests.cmd_verify_fix(SimpleNamespace(image="app:1", context=str(d), test_cmd=test_cmd),
                                             dict(redredoak.DEFAULTS))
            return rc, order, out.getvalue()

    def test_tests_then_rescan(self):
        rc, order, out = self.run_verify("2.1")
        self.assertEqual(rc, 0)
        self.assertEqual(order, ["tests", "rescan"])
        self.assertIn("[VERIFIED] tests pass (2 test(s)) and the rescan passes the policy", out)

    def test_failing_tests_stop_before_the_rescan(self):
        rc, order, out = self.run_verify("2.0")
        self.assertEqual(rc, 1)
        self.assertEqual(order, ["tests"])
        self.assertIn("[FAILED] the tests fail on the fixed image", out)

    def test_rescan_still_blocked(self):
        rc, order, out = self.run_verify("2.1", scan_passed=False)
        self.assertEqual((rc, order), (1, ["tests", "rescan"]))
        self.assertIn("[BLOCKED] tests pass", out)

    def test_cli_is_registered(self):
        p = subprocess.run([sys.executable, str(Path(__file__).with_name("redredoak.py")), "--no-banner",
                            "verify-fix", "--help"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0)
        self.assertIn("--test-cmd", p.stdout)

    def test_ci_summary_shows_the_tests(self):
        import ci_summary
        log = ("[FIXED] all blocking findings verified gone\nTests for the changed libraries: ready (tinylib 1.0 -> 2.1)\n"
               "  written: tests/redredoak/test_slug_unit.py [unit]\n  repaired image: 2 test(s), 0 failing (generated Python tests) -> PASS\n"
               "      PASSED: 2 test(s), 0 failing (generated Python tests)\n[VERIFIED] tests pass (2 test(s)) and the rescan passes the policy\n")
        md = ci_summary.render("fix", log, 0, "app:1", False, decision=False)
        self.assertIn("### Tests (run before every rescan)", md)
        self.assertIn("- verify-fix: PASSED: 2 test(s)", md)
        self.assertIn("- [VERIFIED] tests pass", md)
        self.assertIn("the tests pass on the fixed image and the rescan confirms", md)


class Workflows(unittest.TestCase):
    def test_action_and_scan_gate_verify_before_pushing(self):
        here = Path(__file__).parent
        action = (here / "action.yml").read_text()
        self.assertIn("verify-fix", action)
        self.assertIn("  test-cmd:", action)
        self.assertIn("  generated-tests:", action)
        gate = (here / ".github/workflows/scan-gate.yml").read_text()
        v, push = gate.index("Rerun the tests on the fixed image, then rescan to confirm"), gate.index("Push the changed files to a branch")
        self.assertLess(v, push)
        self.assertIn("rc: ${{ steps.verify.outputs.rc || steps.fix.outputs.rc }}", gate)
        self.assertIn("if: steps.verify.outputs.rc == '0'", gate)



def workflow_step(path: Path, name: str) -> str:
    """The `run: |` script of the step called `name` in a workflow file (no YAML library needed)."""
    lines = path.read_text().splitlines()
    i = next(n for n, l in enumerate(lines) if l.strip() == f"- name: {name}")
    while lines[i].strip() != "run: |":
        i += 1
    indent = len(lines[i]) - len(lines[i].lstrip()) + 2
    body = []
    for l in lines[i + 1:]:
        if l.strip() and len(l) - len(l.lstrip()) < indent:
            break
        body.append(l[indent:])
    return "\n".join(body) + "\n"


class ExpiredImageArtifact(unittest.TestCase):
    """A late approval finds the scan job's image artifact deleted: the fix job rebuilds the
    image (it rescans everything it builds); a push job pushes nothing and says why."""
    GATE = Path(__file__).parent / ".github/workflows/scan-gate.yml"

    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.dir = Path(self.t.name)
        bin_ = self.dir / "bin"
        bin_.mkdir()
        (bin_ / "docker").write_text('#!/bin/sh\ncat >/dev/null 2>&1 <&0 &\necho "docker $*" >> "$CALLS"\n')
        (bin_ / "docker").chmod(0o755)
        self.calls = self.dir / "calls"
        self.summary = self.dir / "summary"

    def tearDown(self):
        self.t.cleanup()

    def run_step(self, name, archive=None):
        if archive:
            subprocess.run(["sh", "-c", f"echo image | gzip > {archive}"], cwd=self.dir, check=True)
        env = dict(os.environ, PATH=f"{self.dir / 'bin'}:{os.environ['PATH']}", CALLS=str(self.calls),
                   IMAGE="registry.example/app:abc", DOCKERFILE="app/Dockerfile", CONTEXT="",
                   GITHUB_SHA="abc123", GITHUB_STEP_SUMMARY=str(self.summary))
        p = subprocess.run(["bash", "-e", "-c", workflow_step(self.GATE, name)], cwd=self.dir, env=env,
                           capture_output=True, text=True)
        calls = self.calls.read_text().splitlines() if self.calls.exists() else []
        return p, calls

    def test_fix_loads_the_saved_image(self):
        p, calls = self.run_step("Load the scanned image (rebuild it if the artifact expired)", "image.tar.gz")
        self.assertEqual((p.returncode, calls), (0, ["docker load"]), p.stderr)
        self.assertFalse((self.dir / "image.tar.gz").exists())

    def test_fix_rebuilds_when_the_artifact_expired(self):
        p, calls = self.run_step("Load the scanned image (rebuild it if the artifact expired)")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(calls, ["docker build -f app/Dockerfile -t registry.example/app:abc app"])
        self.assertIn("::warning::The scanned image artifact has expired", p.stdout)
        self.assertIn("rebuilt from `abc123`", self.summary.read_text())

    def test_push_jobs_stop_when_the_artifact_expired(self):
        for step, what in (("Load the scanned image", "scanned image"), ("Load the fixed image", "fixed image")):
            with self.subTest(step):
                p, calls = self.run_step(step)
                self.assertEqual((p.returncode, calls), (1, []))
                self.assertIn(f"::error::The {what} artifact has expired", p.stdout)
                self.assertIn("nothing was pushed", p.stdout)

    def test_push_jobs_load_the_saved_image(self):
        p, calls = self.run_step("Load the fixed image", "fixed.tar.gz")
        self.assertEqual((p.returncode, calls), (0, ["docker load"]), p.stderr)

    def test_downloads_may_fail_and_images_are_kept_a_week(self):
        gate = self.GATE.read_text()
        self.assertEqual(gate.count("continue-on-error: true"), 3)
        self.assertEqual(gate.count("retention-days: 7"), 2)
        self.assertNotRegex(gate, r"retention-days: 3\n")


if __name__ == "__main__":
    unittest.main(verbosity=1)
