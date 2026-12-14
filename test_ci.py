"""Offline tests for Dockerfile detection (ci_detect.py) and `ci-init`: python test_ci.py"""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import ci_detect
import redredoak


def repo(files):
    t = tempfile.TemporaryDirectory()
    root = Path(t.name)
    for f in files:
        (root / f).parent.mkdir(parents=True, exist_ok=True)
        (root / f).write_text("FROM alpine:3.20\n")
    return t, root


class Detect(unittest.TestCase):
    def test_finds_real_dockerfiles_and_skips_the_rest(self):
        t, root = repo(["Dockerfile", "services/api/Dockerfile", "web/Dockerfile.prod",
                        "worker.Dockerfile", "Containerfile", "Dockerfile.md",
                        "examples/demo/Dockerfile", "tests/fixtures/Dockerfile",
                        "node_modules/pkg/Dockerfile", "docs/Dockerfile.txt"])
        with t:
            found = ci_detect.find(root, ci_detect._list(ci_detect.DEFAULT_EXCLUDE))
        # root-level files first, then deeper ones, each group sorted
        self.assertEqual(found, ["Containerfile", "Dockerfile", "worker.Dockerfile",
                                 "web/Dockerfile.prod", "services/api/Dockerfile"])

    def test_slugs(self):
        self.assertEqual(ci_detect.slug("Dockerfile"), "app")
        self.assertEqual(ci_detect.slug("services/api/Dockerfile"), "services-api")
        self.assertEqual(ci_detect.slug("web/Dockerfile.prod"), "web-prod")
        self.assertEqual(ci_detect.slug("Worker.Dockerfile"), "worker")

    def test_plan_single_and_many(self):
        one = ci_detect.plan(["Dockerfile"], "", "abc", "me/My-App", "prod", ["prod"])
        self.assertEqual(one, [{"dockerfile": "Dockerfile", "context": ".", "image": "my-app:abc",
                                "suffix": "", "allow_push": False}])  # no registry: never push
        many = ci_detect.plan(["Dockerfile", "api/Dockerfile"], "reg/p/app", "abc", "me/x", "prod", ["prod"])
        self.assertEqual([m["image"] for m in many], ["reg/p/app:abc", "reg/p/app-api:abc"])
        self.assertEqual([m["suffix"] for m in many], ["", "-api"])
        self.assertTrue(all(m["allow_push"] for m in many))
        dev = ci_detect.plan(["Dockerfile"], "reg/p/app", "abc", "me/x", "develop", ["prod"])
        self.assertFalse(dev[0]["allow_push"])

    def run_main(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = ci_detect.main(list(args))
        return rc, dict(line.split("=", 1) for line in out.getvalue().splitlines())

    def test_no_dockerfile_skips_cleanly(self):
        t, root = repo(["README.md"])
        with t:
            rc, o = self.run_main("--root", str(root))
        self.assertEqual(rc, 0)
        self.assertEqual(o["count"], "0")
        self.assertEqual(json.loads(o["images"]), [{"dockerfile": ""}])  # never an empty matrix
        self.assertIn("nothing to scan", o["summary"])

    def test_named_dockerfiles(self):
        t, root = repo(["build/app.Dockerfile"])
        with t:
            rc, o = self.run_main("--root", str(root), "--dockerfiles", "build/app.Dockerfile")
            self.assertEqual(json.loads(o["images"])[0]["context"], "build")
            rc2, _ = self.run_main("--root", str(root), "--dockerfiles", "missing/Dockerfile")
        self.assertEqual(rc, 0)
        self.assertEqual(rc2, 2)


class CiInit(unittest.TestCase):
    def run_init(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = redredoak.main(["--no-banner", "ci-init", *args])
        return rc, out.getvalue()

    def test_writes_caller_and_refuses_overwrite(self):
        t, root = repo(["Dockerfile"])
        with t:
            rc, out = self.run_init(str(root))
            wf = (root / ".github/workflows/redredoak.yml").read_text()
            rc2, _ = self.run_init(str(root))
            rc3, _ = self.run_init(str(root), "--force", "--branches", "main", "--ref", "v1.2.0",
                                   "--dockerfiles", "Dockerfile")
            wf3 = (root / ".github/workflows/redredoak.yml").read_text()
        self.assertEqual(rc, 0)
        self.assertIn("uses: kingQueue/Red-Red-Oak/.github/workflows/redredoak.yml@v1", wf)
        self.assertIn("branches: [develop, main, prod]", wf)
        self.assertIn("group: redredoak-${{ github.ref }}", wf)
        self.assertIn("id-token: write", wf)
        self.assertNotIn("with:", wf)
        self.assertIn("Dockerfile  ->", out)
        self.assertEqual(rc2, 2)  # exists, no --force
        self.assertEqual(rc3, 0)
        self.assertIn("redredoak.yml@v1.2.0", wf3)
        self.assertIn("redredoak_ref: v1.2.0", wf3)
        self.assertIn("dockerfiles: Dockerfile", wf3)
        self.assertIn("branches: [main]", wf3)

    def test_repo_without_dockerfile(self):
        t, root = repo([])
        with t:
            rc, out = self.run_init(str(root))
        self.assertEqual(rc, 0)
        self.assertIn("skip cleanly", out)


class ModelEval(unittest.TestCase):
    def test_cases_are_complete(self):
        import eval_gemini
        cases = eval_gemini.load_cases(None)
        self.assertEqual(set(cases), {"version-caps", "eol-buster", "api-break"})
        for name, case in cases.items():
            d = eval_gemini.CASES_DIR / name
            self.assertTrue((d / "Dockerfile").is_file(), name)
            self.assertTrue(case["why"])
        self.assertTrue(cases["api-break"]["config"]["fix_allow_code"])
        with self.assertRaises(SystemExit):
            eval_gemini.load_cases(["nope"])

    def test_live_run_without_key_skips_or_fails(self):
        import eval_gemini
        from unittest import mock
        with mock.patch.dict("os.environ", {}, clear=True), mock.patch("builtins.print"):
            self.assertEqual(eval_gemini.main(["--provider", "gemini"]), 0)
            self.assertEqual(eval_gemini.main(["--provider", "gemini", "--require-key"]), 2)


class MarketplaceMetadata(unittest.TestCase):
    """GitHub Marketplace rejects an action.yml whose description is 125 characters or more."""

    def test_action_description_fits_the_marketplace(self):
        import re
        text = (Path(__file__).parent / "action.yml").read_text(encoding="utf-8")
        m = re.search(r'^description:\s*"([^"\n]+)"\s*$', text, re.M)
        self.assertIsNotNone(m, "keep the description on one double-quoted line")
        self.assertLess(len(m.group(1)), 125)
        self.assertRegex(text, r"(?m)^branding:\n  icon: \S+\n  color: \S+")


if __name__ == "__main__":
    unittest.main(verbosity=1)
