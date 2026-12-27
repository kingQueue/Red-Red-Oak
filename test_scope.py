"""Offline tests for the only-changed option (scan_scope.py, aiaudit --only-changed): python test_scope.py"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import urllib.error
from pathlib import Path

import aiaudit
import scan_scope

HERE = Path(__file__).resolve().parent
WORKFLOW = ".github/workflows/oak.yml"
BAD = "import os, subprocess\n\n\ndef go(name):\n    subprocess.run('ls ' + name, shell=True)\n"


def git(root, *args):
    r = subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
                            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"})
    return r.stdout.strip()


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class Repo(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        git(self.root, "init", "-q")
        self.base = self.commit({"Dockerfile": "FROM alpine:3.20\n", "app.py": "x = 1\n", "old.py": BAD,
                                 "requirements.txt": "requests==2.32.0\nflaskk==1.0\n", WORKFLOW: "name: oak\n"})

    def commit(self, files, delete=()):
        for rel, text in files.items():
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.root / rel).write_text(text, encoding="utf-8")
        for rel in delete:
            (self.root / rel).unlink()
        git(self.root, "add", "-A")
        git(self.root, "commit", "-qm", "c")
        return git(self.root, "rev-parse", "HEAD")


class Scope(Repo):
    def scope(self, runs=None, **env):
        full = {"ONLY_CHANGED": "true", "MODE": "scan", "GITHUB_EVENT_NAME": "push", "GITHUB_REF_NAME": "main",
                "GITHUB_REF_TYPE": "branch", "GITHUB_WORKFLOW_REF": f"o/r/{WORKFLOW}@refs/heads/main",
                "GITHUB_REPOSITORY": "o/r", "GITHUB_TOKEN": "t", "DOCKERFILE": "Dockerfile", **env}
        self.asked = []

        def fake(env, branch):
            self.asked.append(branch)
            if isinstance(runs, Exception):
                raise runs
            return [{"head_sha": self.base, "event": "push", "conclusion": "success"}] if runs is None else runs

        here = os.getcwd()
        os.chdir(self.root)
        try:
            return scan_scope.scope(full, fake)
        finally:
            os.chdir(here)

    def assertFull(self, r, why):
        self.assertEqual((r["base"], r["container"]), ("", "true"), r)
        self.assertIn(why, r["reason"])

    def test_code_change_skips_the_image(self):
        self.commit({"app.py": "x = 2\n"})
        r = self.scope()
        self.assertEqual((r["base"], r["container"]), (self.base, "false"))
        self.assertEqual(self.asked, ["main"])

    def test_package_changes_scan_the_image(self):
        for rel in ("Dockerfile", "requirements.txt", "api/requirements-prod.txt", "web/package-lock.json",
                    "uv.lock", "go.mod", ".dockerignore", "install.sh", "libs/tool.whl", "vendor/x.py"):
            with self.subTest(rel=rel):
                before = self.base
                self.commit({rel: f"# {rel}\n"})
                self.assertEqual(self.scope()["container"], "true")
                self.base = git(self.root, "rev-parse", "HEAD")
                self.assertNotEqual(before, self.base)

    def test_a_removed_or_renamed_package_file_counts(self):
        self.commit({"other.txt": "requests==2.32.0\nflaskk==1.0\n"}, delete=["requirements.txt"])
        self.assertEqual(self.scope()["container"], "true")

    def test_custom_dockerfile_and_outside_image(self):
        self.commit({"build/image.txt": "FROM alpine\n"})
        self.assertEqual(self.scope()["container"], "false")
        self.assertEqual(self.scope(DOCKERFILE="./build/image.txt")["container"], "true")
        self.assertEqual(self.scope(IMAGE_INPUT="app:1")["container"], "true")

    def test_changes_from_a_failed_run_stay_in_scope(self):
        # requirements.txt changed in a run that failed; the next push only touches code. The last
        # PASSING commit is still the first one, so the image is scanned.
        self.commit({"requirements.txt": "requests==2.0.0\n"})
        self.commit({"app.py": "x = 3\n"})
        self.assertEqual(self.scope()["container"], "true")

    def test_runs_that_did_not_pass_or_came_from_a_pull_request_are_never_the_base(self):
        self.commit({"app.py": "x = 2\n"})
        for run in ({"event": "pull_request", "conclusion": "success"}, {"event": "push", "conclusion": "failure"}):
            with self.subTest(run=run):
                self.assertFull(self.scope([{"head_sha": self.base, **run}]), "no passing run")

    def test_pull_request_uses_its_base_branch(self):
        self.commit({"app.py": "x = 2\n"})
        r = self.scope(GITHUB_EVENT_NAME="pull_request", GITHUB_BASE_REF="release", GITHUB_REF_NAME="5/merge")
        self.assertEqual((self.asked, r["container"]), (["release"], "false"))

    def test_full_scans(self):
        self.commit({"app.py": "x = 2\n"})
        self.assertFull(self.scope(ONLY_CHANGED="false"), "off")
        self.assertFull(self.scope(MODE="fix"), "fix mode")
        self.assertFull(self.scope(GITHUB_EVENT_NAME="workflow_dispatch"), "workflow_dispatch")
        self.assertFull(self.scope(GITHUB_EVENT_NAME="schedule"), "schedule")
        self.assertFull(self.scope(GITHUB_REF_TYPE="tag"), "push")
        self.assertFull(self.scope([]), "no passing run on main")
        self.assertFull(self.scope(urllib.error.URLError("x")), "actions: read")
        self.assertFull(self.scope(KeyError("GITHUB_TOKEN")), "actions: read")
        gone = [{"head_sha": "a" * 40, "event": "push", "conclusion": "success"}]
        self.assertFull(self.scope(gone), "could not compare")
        self.assertFull(self.scope([{**gone[0], "head_sha": "--output=x"}]), "no usable commit")

    def test_policy_or_workflow_change_scans_everything(self):
        for rel in (WORKFLOW, ".redredoak.json", ".redredoak-ai.json", ".trivyignore", "sec/policy.json"):
            with self.subTest(rel=rel):
                self.commit({rel: "{}\n"})
                self.assertFull(self.scope(CONFIG="sec/policy.json"), "changed")
                self.base = git(self.root, "rev-parse", "HEAD")


class OnlyChangedAudit(Repo):
    def audit(self, only=True, ref=None, **cfg):
        m = json.loads(json.dumps(aiaudit.DEFAULTS))
        m.update({"osv": False, "mcp": False, **cfg})
        return aiaudit.audit(self.root, m, ref or self.base, only_changed=only)

    def where(self, r):
        return {(f["file"], f["rule"]) for f in r["findings"]}

    def test_only_changed_files_are_reported(self):
        self.commit({"new.py": BAD})
        everything, r = self.audit(only=False), self.audit()
        self.assertTrue({"old.py", "new.py"} <= {f["file"] for f in everything["findings"]})
        self.assertEqual({f["file"] for f in r["findings"]}, {"new.py"})
        old_code = [f for f in everything["findings"] if f["file"] == "old.py"]
        self.assertEqual(r["out_of_scope"], len(old_code))
        self.assertIn("left out", aiaudit.to_markdown(r))
        accepted = self.audit(ignore=[{"path": "old.py", "reason": "accepted"}])
        self.assertEqual(accepted["out_of_scope"], 0)  # accepted findings are not counted as left out
        self.assertGreater(r["blocking"], 0)

    def test_an_edited_file_is_reported_in_full(self):
        self.commit({"old.py": BAD + "\nY = 1\n"})
        self.assertIn("old.py", {f["file"] for f in self.audit()["findings"]})

    def test_non_ascii_file_names_are_not_missed(self):
        self.commit({"caf\u00e9.py": BAD})
        self.assertIn("caf\u00e9.py", {f["file"] for f in self.audit()["findings"]})

    def test_only_new_or_updated_dependencies_are_checked(self):
        self.commit({"app.py": "x = 2\n"})
        self.assertEqual(self.audit()["supply_chain"]["packages"], 0)
        self.commit({"requirements.txt": "requests==2.32.0\nflaskk==1.0\nnumpyy==1.0\n"})
        r = self.audit()
        self.assertEqual(r["supply_chain"]["packages"], 1)
        self.assertEqual([f["package"]["name"] for f in r["findings"]], ["numpyy"])
        self.commit({"requirements.txt": "requests==2.32.0\nflaskk==1.1\n"})
        self.assertEqual([f["package"]["name"] for f in self.audit()["findings"]], ["flaskk"])
        self.commit({"requirements-dev.txt": "djangoo==1.0\n"})  # a new manifest: all of it is new
        self.assertIn("djangoo", [f["package"]["name"] for f in self.audit()["findings"]])

    def test_files_that_affect_others_report_everything(self):
        for rel in ("urls.py", ".redredoak-ai.json"):
            with self.subTest(rel=rel):
                self.commit({rel: "{}\n"})
                r = self.audit()
                self.assertIn("old.py", {f["file"] for f in r["findings"]})
                self.assertIn("all code is reported", r["only_changed"])
                self.base = git(self.root, "rev-parse", "HEAD")

    def test_needs_a_commit_to_compare_with(self):
        with self.assertRaises(aiaudit.AuditError):
            aiaudit.audit(self.root, None, None, only_changed=True)
        with self.assertRaises(aiaudit.AuditError):
            self.audit(ref="no-such-ref")

    def test_the_action_step(self):
        self.commit({"app.py": "x = 2\n"})
        script = str(HERE / "ai_audit_step.sh")
        for base, status in (("", "blocked"), (self.base, "pass")):
            with self.subTest(base=base), tempfile.TemporaryDirectory() as t:
                out = Path(t) / "out"
                out.touch()
                env = {**os.environ, "GITHUB_OUTPUT": str(out), "REPORTS": str(Path(t) / "rep"), "OSV": "false",
                       "SUMMARY": "false", "MCP": "false", "AUDIT_PATH": str(self.root), "SCOPE_BASE": base,
                       "CHANGED_FROM": "none", "CONTAINER_STATUS": "skipped"}
                env.pop("GITHUB_EVENT_PATH", None)
                p = subprocess.run(["bash", script], capture_output=True, text=True, env=env, timeout=120)
                self.assertIn(f"status={status}\n", out.read_text(), p.stdout + p.stderr)


class ActionYaml(unittest.TestCase):
    def test_the_action_skips_only_on_an_explicit_false(self):
        text = (HERE / "action.yml").read_text(encoding="utf-8")
        for needle in ("  only-changed:", "scan_scope.py", "SCOPE_BASE: ${{ steps.scope.outputs.base }}",
                       "steps.scope.outputs.container != 'false'", 'if [ "$SCAN" = false ]; then',
                       'echo "status=skipped"'):
            self.assertIn(needle, text)


if __name__ == "__main__":
    unittest.main(verbosity=1)
