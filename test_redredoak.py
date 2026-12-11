"""Offline tests: python test_redredoak.py  (no Docker or Trivy needed)."""
import datetime as dt
import io
import json
import unittest
from unittest import mock

import claude_hook
import redredoak

SAMPLE = {
    "Results": [
        {"Target": "app (debian 12.5)", "Class": "os-pkgs", "Type": "debian",
         "Vulnerabilities": [
             {"VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "3.0.11",
              "FixedVersion": "3.0.13", "Severity": "CRITICAL",
              "CVSS": {"nvd": {"V3Score": 9.8}, "redhat": {"V3Score": 7.5}}},
             {"VulnerabilityID": "CVE-2024-0002", "PkgName": "zlib", "InstalledVersion": "1.2.13",
              "Severity": "HIGH", "CVSS": {"ghsa": {"V3Score": 7.1}}},
             {"VulnerabilityID": "CVE-2024-0003", "PkgName": "bash", "InstalledVersion": "5.2",
              "FixedVersion": "5.2.1", "Severity": "LOW"},
             {"VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "3.0.11",
              "FixedVersion": "3.0.13", "Severity": "CRITICAL"},  # duplicate
         ]},
        {"Target": "app/requirements.txt", "Class": "lang-pkgs", "Type": "pip",
         "Vulnerabilities": [
             {"VulnerabilityID": "GHSA-xxxx", "PkgName": "requests", "InstalledVersion": "2.25.0",
              "FixedVersion": "2.31.0", "Severity": "HIGH"}]},
        {"Target": "app/node_modules", "Class": "lang-pkgs", "Type": "node-pkg"},
    ]
}


class Normalize(unittest.TestCase):
    def test_flatten_dedupe_sort(self):
        f = redredoak.normalize(SAMPLE)
        self.assertEqual(len(f), 4)
        self.assertEqual(f[0]["id"], "CVE-2024-0001")
        self.assertEqual(f[0]["cvss"], 9.8)  # NVD preferred
        self.assertEqual(f[0]["pkg_class"], "os")
        req = next(x for x in f if x["package"] == "requests")
        self.assertEqual(req["pkg_class"], "language")
        self.assertEqual(req["pkg_type"], "pip")

    def test_counts(self):
        c = redredoak.counts(redredoak.normalize(SAMPLE))
        self.assertEqual(c["CRITICAL"], {"total": 1, "fixable": 1})
        self.assertEqual(c["HIGH"], {"total": 2, "fixable": 1})


class OsInfo(unittest.TestCase):
    def test_eol(self):
        r = {"Metadata": {"OS": {"Family": "alpine", "Name": "3.14.10", "EOSL": True}}}
        self.assertEqual(redredoak.os_info(r), {"family": "alpine", "version": "3.14.10", "eol": True})
        self.assertFalse(redredoak.os_info({})["eol"])


class Policy(unittest.TestCase):
    def setUp(self):
        self.f = redredoak.normalize(SAMPLE)
        self.cfg = dict(redredoak.DEFAULTS)

    def ids(self, rows):
        return sorted(r["id"] for r in rows)

    def test_default_blocks_fixable_high_and_up(self):
        b, _ = redredoak.apply_policy(self.f, self.cfg, "img:1")
        self.assertEqual(self.ids(b), ["CVE-2024-0001", "GHSA-xxxx"])

    def test_all_severities_includes_unfixed(self):
        self.cfg["fixable_only"] = False
        b, _ = redredoak.apply_policy(self.f, self.cfg, "img:1")
        self.assertIn("CVE-2024-0002", self.ids(b))

    def test_critical_only(self):
        self.cfg["fail_on"] = "CRITICAL"
        b, _ = redredoak.apply_policy(self.f, self.cfg, "img:1")
        self.assertEqual(self.ids(b), ["CVE-2024-0001"])

    def test_ignore_list_and_expiry(self):
        today = dt.date(2026, 12, 11)
        self.cfg["ignore"] = [
            {"id": "GHSA-xxxx", "reason": "not reachable", "expires": "2027-01-31"},
            {"id": "CVE-2024-0001", "reason": "old", "expires": "2026-01-01"},  # expired
        ]
        b, ig = redredoak.apply_policy(self.f, self.cfg, "img:1", today)
        self.assertEqual(self.ids(b), ["CVE-2024-0001"])
        self.assertEqual(self.ids(ig), ["GHSA-xxxx"])

    def test_ignore_scoped_to_image(self):
        self.cfg["ignore"] = [{"id": "GHSA-xxxx", "image": "other/*"}]
        b, _ = redredoak.apply_policy(self.f, self.cfg, "mine/app:1")
        self.assertIn("GHSA-xxxx", self.ids(b))


class FindPushes(unittest.TestCase):
    def check(self, cmd, pushes, problems=()):
        p, pr = claude_hook.find_pushes(cmd)
        self.assertEqual(p, pushes, cmd)
        self.assertEqual(sorted(set(pr)), sorted(problems), cmd)

    def test_cases(self):
        reg = "us-docker.pkg.dev/proj/repo/app:1.2"
        self.check(f"docker push {reg}", [(reg, False)])
        self.check(f"docker image push {reg}", [(reg, False)])
        self.check(f"docker push -a {reg}", [(reg, True)])
        self.check(f"docker push --platform linux/amd64 {reg}", [(reg, False)])
        self.check(f"docker --context prod push {reg}", [(reg, False)])
        self.check(f"docker build -t {reg} . && docker push {reg} 2>&1 | tail", [(reg, False)])
        self.check(f"cd x; docker tag a {reg}\ndocker push {reg}", [(reg, False)])
        self.check(f'& "C:\\Program Files\\Docker\\docker.exe" push {reg}', [(reg, False)])
        self.check(f"docker buildx build --push -t {reg} .", [], ["build-push"])
        self.check(f"docker buildx build --output type=registry -t {reg} .", [], ["build-push"])
        self.check("docker compose push", [], ["compose"])
        self.check("docker-compose push web", [], ["compose"])
        self.check(f"docker build -t {reg} .", [])
        self.check("git push origin main", [])
        self.check("echo 'docker push x'", [])
        self.check("docker pull nginx", [])


class Hook(unittest.TestCase):
    def run_hook(self, cmd):
        out = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(json.dumps({"tool_input": {"command": cmd}}))), \
             mock.patch("sys.stdout", out):
            claude_hook.main()
        return json.loads(out.getvalue()) if out.getvalue().strip() else None

    def test_non_push_is_silent(self):
        self.assertIsNone(self.run_hook("ls -la"))

    def test_blocked(self):
        res = {"passed": False, "blocking": [{"id": "CVE-1"}]}
        with mock.patch.object(redredoak, "scan", return_value=res), \
             mock.patch.object(redredoak, "format_result", return_value="details"):
            out = self.run_hook("docker push x/y:1")
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("details", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_scan_error_fails_closed(self):
        with mock.patch.object(redredoak, "scan", side_effect=redredoak.ScanError("docker down")):
            out = self.run_hook("docker push x/y:1")
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_chained_build_push_hint(self):
        err = redredoak.ScanError("image 'x/y:1' is not in the local Docker engine")
        with mock.patch.object(redredoak, "scan", side_effect=err):
            out = self.run_hook("docker build -t x/y:1 . && docker push x/y:1")
        reason = out["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("separate command", reason)

    def test_crash_fails_closed(self):
        with mock.patch.object(redredoak, "scan", side_effect=RuntimeError("boom")):
            out = self.run_hook("docker push x/y:1")
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_pass(self):
        res = {"passed": True}
        with mock.patch.object(redredoak, "scan", return_value=res), \
             mock.patch.object(redredoak, "format_result", return_value="ok"):
            out = self.run_hook("docker push x/y:1")
        self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
        self.assertIn("passed", out["systemMessage"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
