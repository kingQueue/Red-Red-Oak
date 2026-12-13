"""Offline tests for the rule-based fixes (autopatch.py): python test_autopatch.py"""
import json
import unittest
from pathlib import Path
import tempfile

import autopatch
import rootcause


def C(pkg, installed, fix_to, kind, cls="language", typ="python-pkg", declared=None, origin=None):
    return {"package": pkg, "installed": installed, "fix_to": fix_to, "kind": kind, "class": cls,
            "type": typ, "declared": declared or [], "layer": {"origin": origin} if origin else None}


DOCKERFILE = """FROM python:3.11.4-slim-bookworm
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir \\
    -r requirements.txt
COPY app.py .
CMD ["python", "app.py"]
"""
REQS = "requests==2.25.0\nurllib3==1.26.5\njinja2==2.11.2  # templates\nmarkupsafe==2.0.1\n"


def stages(text):
    with tempfile.TemporaryDirectory() as t:
        p = Path(t) / "Dockerfile"
        p.write_text(text)
        return rootcause.parse_dockerfile(p)


class Requirements(unittest.TestCase):
    def test_bump_styles(self):
        b = autopatch.bump_requirement
        self.assertEqual(b("requests==2.25.0", "requests", "2.32.4"), "requests==2.32.4")
        self.assertEqual(b("Jinja2>=2.11  # t", "jinja2", "3.1.6"), "Jinja2>=3.1.6  # t")
        self.assertEqual(b("urllib3~=1.26", "urllib3", "1.26.19"), "urllib3>=1.26.19")
        self.assertEqual(b("idna", "idna", "3.7"), "idna>=3.7")
        self.assertEqual(b("pkg[extra]==1.0 ; python_version>'3'", "pkg", "1.1"),
                         "pkg[extra]==1.1 ; python_version>'3'")
        self.assertEqual(b("my_pkg==1.0", "my-pkg", "1.2"), "my_pkg==1.2")

    def test_leaves_what_it_cannot_judge(self):
        b = autopatch.bump_requirement
        self.assertIsNone(b("requests>=2,<3", "requests", "2.32.4"))     # range
        self.assertIsNone(b("requests<2.30", "requests", "2.32.4"))      # cap
        self.assertIsNone(b("requests==2.33.0", "requests", "2.32.4"))   # already newer
        self.assertIsNone(b("requests @ https://x/y.whl", "requests", "2.32.4"))
        self.assertIsNone(b("requests-toolbelt==1.0", "requests", "2.32.4"))  # other package

    def test_package_json(self):
        text = json.dumps({"name": "a", "dependencies": {"lodash": "^4.17.15", "x": "1.0.0"},
                           "devDependencies": {"jest": "~29.0.0"}}, indent=2) + "\n"
        new, ok = autopatch.bump_package_json(text, "lodash", "4.17.21")
        self.assertTrue(ok)
        self.assertEqual(json.loads(new)["dependencies"]["lodash"], "^4.17.21")
        self.assertEqual(json.loads(new)["dependencies"]["x"], "1.0.0")
        new, ok = autopatch.bump_package_json(text, "jest", "29.7.0")
        self.assertEqual(json.loads(new)["devDependencies"]["jest"], "~29.7.0")
        self.assertFalse(autopatch.bump_package_json(text, "nope", "1.0")[1])


class Dockerfile(unittest.TestCase):
    def test_float_tag(self):
        f = autopatch.float_tag
        self.assertEqual(f("python:3.11.4-slim-bookworm"), "python:3.11-slim-bookworm")
        self.assertEqual(f("node:20.11.1"), "node:20.11")
        self.assertEqual(f("gcr.io/x/img:1.2.3-alpine"), "gcr.io/x/img:1.2-alpine")
        self.assertIsNone(f("python:3.11-slim"))
        self.assertIsNone(f("debian:12"))
        self.assertIsNone(f("python@sha256:abc"))
        self.assertIsNone(f("localhost:5000/img"))

    def demo_plan(self, remove_pip=True):
        causes = [
            C("openssl", "3.0.9", "3.0.15", "base-os", "os", "debian", origin="base"),
            C("requests", "2.25.0", "2.32.4", "direct", declared=[("requirements.txt", 1, "requests==2.25.0")]),
            C("urllib3", "1.26.5", "1.26.19", "direct", declared=[("requirements.txt", 2, "urllib3==1.26.5")]),
            C("jinja2", "2.11.2", "3.1.6", "direct", declared=[("requirements.txt", 3, "jinja2==2.11.2")]),
            C("setuptools", "65.5.1", "78.1.1", "base-lang", origin="base"),
            C("wheel", "0.40.0", "0.46.2", "base-lang", origin="base"),
            C("idna", "3.4", "3.7", "transitive"),
            C("urllib3", "1.26.18", "2.5.0", "pip-vendored"),
        ]
        analysis = {"os": {"family": "debian"}, "causes": causes}
        files = {"Dockerfile": DOCKERFILE, "requirements.txt": REQS}
        return autopatch.plan(analysis, files, "Dockerfile", remove_pip, stages(DOCKERFILE))

    def test_demo_image(self):
        changed, notes, left = self.demo_plan()
        df, req = changed["Dockerfile"], changed["requirements.txt"]
        self.assertEqual(df.splitlines()[:3], [
            "FROM python:3.11-slim-bookworm",
            "RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*",
            'RUN pip install --no-cache-dir --upgrade "setuptools>=78.1.1" "wheel>=0.46.2"'])
        lines = df.splitlines()
        # after the whole multi-line pip install, before COPY app.py
        i = lines.index("RUN python -m pip uninstall -y pip")
        self.assertEqual(lines[i - 1].strip(), "-r requirements.txt")
        self.assertEqual(lines[i + 1], "COPY app.py .")
        self.assertIn('CMD ["python", "app.py"]', df)
        self.assertEqual(req.splitlines()[:4], ["requests==2.32.4", "urllib3==1.26.19",
                                                "jinja2==3.1.6  # templates", "markupsafe==2.0.1"])
        self.assertIn("idna>=3.7", req)
        self.assertTrue(any("base image" in n for n in notes))
        self.assertEqual(left, [])

    def test_unquoted_specifiers_never_written(self):
        changed, _, _ = self.demo_plan()
        for line in changed["Dockerfile"].splitlines():
            if line.startswith("RUN pip install"):
                self.assertNotRegex(line, r'\s[a-z]+>=')  # every >= sits inside quotes

    def test_setuptools_vendored_upgrades_setuptools_not_the_package(self):
        analysis = {"os": {"family": "debian"}, "causes": [
            C("jaraco.context", "5.3.0", "6.1.0", "setuptools-vendored", origin="base"),
            C("wheel", "0.45.1", "0.46.2", "setuptools-vendored", origin="base")]}
        files = {"Dockerfile": "FROM python:3.11-slim-bookworm\nRUN pip install -r r.txt\n"}
        changed, notes, _ = autopatch.plan(analysis, files, "Dockerfile", True, stages(files["Dockerfile"]))
        df = changed["Dockerfile"]
        self.assertIn('RUN pip install --no-cache-dir --upgrade "setuptools"', df)
        self.assertNotIn("wheel>=", df)  # the top-level wheel is not the vulnerable copy
        self.assertNotIn("jaraco", df)
        self.assertTrue(any("re-vendors fixed jaraco.context, wheel" in n for n in notes))
        # with a real setuptools floor too, the floor wins
        analysis["causes"].append(C("setuptools", "79.0.1", "83.0.0", "base-lang", origin="base"))
        changed, _, _ = autopatch.plan(analysis, files, "Dockerfile", True, stages(files["Dockerfile"]))
        self.assertIn('"setuptools>=83.0.0"', changed["Dockerfile"])

    def test_pip_kept_when_policy_says_so(self):
        changed, _, _ = self.demo_plan(remove_pip=False)
        self.assertNotIn("pip uninstall", changed["Dockerfile"])

    def test_idempotent(self):
        changed, _, _ = self.demo_plan()
        files = dict(changed)
        analysis = {"os": {"family": "debian"}, "causes": [
            C("openssl", "3.0.9", "3.0.15", "base-os", "os", "debian", origin="base"),
            C("urllib3", "1.26.18", "2.5.0", "pip-vendored")]}
        again, notes, _ = autopatch.plan(analysis, files, "Dockerfile", True, stages(files["Dockerfile"]))
        self.assertEqual(again, {})  # upgrade step and pip uninstall already there
        self.assertEqual(notes, [])

    def test_multistage_patches_final_stage_and_real_base(self):
        text = ("FROM golang:1.22.1 AS build\nRUN go build -o /app\n"
                "FROM debian:12.4-slim AS base\nRUN true\n"
                "FROM base\nCOPY --from=build /app /app\nCMD [\"/app\"]\n")
        causes = [C("libc6", "2.36-9", "2.36-9+deb12u4", "base-os", "os", "debian", origin="base")]
        changed, _, _ = autopatch.plan({"os": {"family": "debian"}, "causes": causes},
                                       {"Dockerfile": text}, "Dockerfile", True, stages(text))
        lines = changed["Dockerfile"].splitlines()
        self.assertEqual(lines[0], "FROM golang:1.22.1 AS build")  # build stage untouched
        self.assertEqual(lines[2], "FROM debian:12.4-slim AS base")  # not x.y.z: left alone
        self.assertEqual(lines[4], "FROM base")
        self.assertTrue(lines[5].startswith("RUN apt-get update && apt-get upgrade"))

    def test_eol_and_unknown_left_for_the_model(self):
        causes = [C("openssl", "1.1.1", "", "base-os", "os", "debian", origin="base"),
                  C("lodash", "4.17.15", "4.17.21", "transitive", typ="node-pkg")]
        changed, notes, left = autopatch.plan({"os": {"family": "debian"}, "eol": True, "causes": causes},
                                              {"Dockerfile": "FROM debian:9\n"}, "Dockerfile",
                                              True, stages("FROM debian:9\n"))
        self.assertEqual(changed, {})
        self.assertTrue(any("end of life" in x for x in left))
        self.assertTrue(any("lodash" in x for x in left))
        self.assertTrue(any("no fixed version" in x for x in left))


class QuoteSpecs(unittest.TestCase):
    def test_gemini_line_from_the_eval(self):
        text = ("RUN pip install --no-cache-dir --upgrade pip>=26.2.0 setuptools>=83.0.0 "
                "wheel>=0.46.2 'jaraco.context>=6.1.0'\n")
        out, fixed = autopatch.quote_pip_specs(text)
        self.assertEqual(out, "RUN pip install --no-cache-dir --upgrade 'pip>=26.2.0' "
                              "'setuptools>=83.0.0' 'wheel>=0.46.2' 'jaraco.context>=6.1.0'\n")
        self.assertEqual(fixed, ["pip>=26.2.0", "setuptools>=83.0.0", "wheel>=0.46.2"])

    def test_continuations_ranges_extras(self):
        text = ("RUN apt-get update && \\\n    pip install \\\n      urllib3>=2.8.0 \\\n"
                "      'requests<3' d>=1,<2 e[x]>=1.0 && \\\n    ls > files.txt\n")
        out, fixed = autopatch.quote_pip_specs(text)
        self.assertEqual(fixed, ["urllib3>=2.8.0", "d>=1,<2", "e[x]>=1.0"])
        self.assertIn("ls > files.txt", out)

    def test_redirects_and_other_commands_untouched(self):
        for text in ("RUN python -m pip install 'a>=1' 2>&1 >/dev/null\n",
                     "RUN echo x>1.0\nRUN pip install ok==1 -r requirements.txt\n",
                     'RUN pip install "a>=1" && echo done>out.txt\n',
                     "COPY a>=1 /x\n"):
            out, fixed = autopatch.quote_pip_specs(text)
            self.assertEqual((out, fixed), (text, []), text)


class Conflicts(unittest.TestCase):
    LOG = """#10 1.943 ERROR: Cannot install -r requirements.txt (line 1) and urllib3==2.8.0 because these package versions have conflicting dependencies.
1.943 The conflict is caused by:
1.943     The user requested urllib3==2.8.0
1.943     requests 2.25.0 depends on urllib3<1.27 and >=1.21.1
1.944 ERROR: ResolutionImpossible: for help visit https://pip.pypa.io/...
"""

    def test_loosens_only_the_blocking_pin(self):
        files = {"requirements.txt": "requests==2.25.0\nurllib3==2.8.0\njinja2==2.11.2\n",
                 "Dockerfile": "FROM python:3.11\n"}
        changed, notes = autopatch.loosen_conflicts(self.LOG, files)
        self.assertEqual(changed, {"requirements.txt": "requests>=2.25.0\nurllib3==2.8.0\njinja2==2.11.2\n"})
        self.assertIn("requests==2.25.0 -> requests>=2.25.0", notes[0])

    def test_other_build_errors_are_left_alone(self):
        files = {"requirements.txt": "requests==2.25.0\n"}
        self.assertEqual(autopatch.loosen_conflicts("E: Unable to locate package foo", files), ({}, []))
        # already loosened: nothing more to do, so the caller stops retrying
        self.assertEqual(autopatch.loosen_conflicts(self.LOG, {"requirements.txt": "requests>=2.25.0\n"}),
                         ({}, []))


if __name__ == "__main__":
    unittest.main(verbosity=1)
