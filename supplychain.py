"""Supply-chain check for `ai-audit`: known malicious or compromised packages, and typosquats.

Reads dependency manifests and lockfiles (requirements*.txt, pyproject.toml, Pipfile.lock,
poetry.lock, uv.lock, package.json, package-lock.json / npm-shrinkwrap.json, yarn.lock), then:

  SC001  a dependency matches a known malicious or hijacked release. Two sources:
         * OSV.dev (api.osv.dev), whose MAL-* advisories carry the OpenSSF Malicious Packages
           data; used when the network allows (always on GitHub's runners), skipped offline.
         * KNOWN below: a short, bundled list of well-known incidents, so the check also works
           offline and can say which version is safe and what to use instead.
  SC002  a dependency name is one typo (or a look-alike letter) away from a popular package.

Every finding carries a remedy (the safe version) and, where one exists, alternative libraries.
Standard library only.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"

# Bundled incidents. versions "*" = every release is malicious (typosquats, takeovers).
KNOWN: list[dict] = [
    # ---------------- npm
    {"eco": "npm", "name": "event-stream", "versions": ["3.3.6"], "when": "2018-11",
     "what": "pulled in flatmap-stream, a backdoor that stole cryptocurrency wallets",
     "safe": "3.3.5, or drop it (unmaintained)", "alternatives": ["Node.js built-in stream APIs", "through2"]},
    {"eco": "npm", "name": "flatmap-stream", "versions": "*", "when": "2018-11",
     "what": "backdoor that stole cryptocurrency wallets (the event-stream incident)",
     "safe": "remove it", "alternatives": ["Node.js built-in stream APIs"]},
    {"eco": "npm", "name": "ua-parser-js", "versions": ["0.7.29", "0.8.0", "1.0.0"], "when": "2021-10",
     "what": "hijacked releases installed a cryptominer and a password stealer",
     "safe": "0.7.30, 0.8.1, 1.0.1 or later", "alternatives": ["bowser"]},
    {"eco": "npm", "name": "coa", "versions": ["2.0.3", "2.0.4", "2.1.1", "2.1.3", "3.0.1", "3.1.3"],
     "when": "2021-11", "what": "hijacked releases ran a password-stealing payload",
     "safe": "2.0.2", "alternatives": ["commander", "yargs"]},
    {"eco": "npm", "name": "rc", "versions": ["1.2.9", "1.3.9", "2.3.9"], "when": "2021-11",
     "what": "hijacked releases ran a password-stealing payload",
     "safe": "1.2.8", "alternatives": ["cosmiconfig", "lilconfig"]},
    {"eco": "npm", "name": "node-ipc", "versions": ["10.1.1", "10.1.2", "10.1.3"], "when": "2022-03",
     "what": "protestware that overwrote files on machines with Russian or Belarusian IP addresses",
     "safe": "9.2.1 (later releases also pull in peacenotwar)", "alternatives": []},
    {"eco": "npm", "name": "peacenotwar", "versions": "*", "when": "2022-03",
     "what": "protestware dependency added to node-ipc", "safe": "remove it", "alternatives": []},
    {"eco": "npm", "name": "colors", "versions": ["1.4.1", "1.4.2", "1.4.44-liberty-2"], "when": "2022-01",
     "what": "sabotaged by its maintainer: an infinite loop that prints garbage text",
     "safe": "1.4.0", "alternatives": ["picocolors", "kleur", "chalk"]},
    {"eco": "npm", "name": "faker", "versions": ["6.6.6"], "when": "2022-01",
     "what": "sabotaged by its maintainer (the library was wiped)",
     "safe": "5.5.3", "alternatives": ["@faker-js/faker"]},
    *[{"eco": "npm", "name": n, "versions": [v], "when": "2025-09",
       "what": "maintainer account phished; the release injected a browser crypto-wallet drainer",
       "safe": "any other release (the bad one was pulled from npm)",
       "alternatives": alt}
      for n, v, alt in [("chalk", "5.6.1", ["picocolors"]), ("debug", "4.4.2", []),
                        ("ansi-styles", "6.2.2", []), ("strip-ansi", "7.1.1", []),
                        ("ansi-regex", "6.2.1", []), ("supports-color", "10.2.1", []),
                        ("wrap-ansi", "9.0.1", []), ("color-convert", "3.1.1", []),
                        ("color-name", "2.0.1", [])]],
    {"eco": "npm", "name": "nx", "versions": ["20.9.0", "20.10.0", "20.11.0", "20.12.0",
                                               "21.5.0", "21.6.0", "21.7.0", "21.8.0"],
     "when": "2025-08", "what": "'s1ngularity': a post-install script stole tokens, SSH keys and "
     "wallets, using local AI CLIs to search the disk", "safe": "a release published after the "
     "incident, then rotate GitHub/npm tokens", "alternatives": []},
    {"eco": "npm", "name": "@ctrl/tinycolor", "versions": ["4.1.1", "4.1.2"], "when": "2025-09",
     "what": "'Shai-Hulud' self-spreading worm: stole npm, GitHub and cloud tokens and republished "
     "the victims' packages", "safe": "4.1.0 or 4.2.0+, then rotate tokens",
     "alternatives": ["tinycolor2"]},
    {"eco": "npm", "name": "eslint-config-prettier", "versions": ["8.10.1", "9.1.1", "10.1.6", "10.1.7"],
     "when": "2025-07", "what": "maintainer token phished; the releases dropped a Windows malware loader",
     "safe": "10.1.8 or later", "alternatives": []},
    {"eco": "npm", "name": "crossenv", "versions": "*", "when": "2017-08",
     "what": "typosquat of cross-env that stole environment variables", "safe": "remove it",
     "alternatives": ["cross-env"]},
    # ---------------- PyPI
    {"eco": "PyPI", "name": "ctx", "versions": "*", "when": "2022-05",
     "what": "hijacked package that sent environment variables (cloud keys) to an attacker",
     "safe": "remove it", "alternatives": ["python-box", "addict"]},
    {"eco": "PyPI", "name": "torchtriton", "versions": "*", "when": "2022-12",
     "what": "dependency-confusion package hit by PyTorch nightly installs; exfiltrated system "
     "data and SSH keys", "safe": "remove it", "alternatives": ["pytorch-triton (from the PyTorch index)", "triton"]},
    {"eco": "PyPI", "name": "ultralytics", "versions": ["8.3.41", "8.3.42", "8.3.45", "8.3.46"],
     "when": "2024-12", "what": "compromised releases shipped an XMRig cryptominer",
     "safe": "8.3.47 or later", "alternatives": []},
    {"eco": "PyPI", "name": "num2words", "versions": ["0.5.15"], "when": "2025-07",
     "what": "maintainer account phished; the release carried the Scavenger malware",
     "safe": "0.5.14 or 0.5.16+", "alternatives": []},
    {"eco": "PyPI", "name": "jeilyfish", "versions": "*", "when": "2019-12",
     "what": "typosquat of jellyfish (capital I for l) that stole SSH and GPG keys",
     "safe": "remove it", "alternatives": ["jellyfish"]},
    {"eco": "PyPI", "name": "python3-dateutil", "versions": "*", "when": "2019-12",
     "what": "typosquat of python-dateutil that pulled in the jeIlyfish key stealer",
     "safe": "remove it", "alternatives": ["python-dateutil"]},
    {"eco": "PyPI", "name": "colourama", "versions": "*", "when": "2018-10",
     "what": "typosquat of colorama that hijacked the clipboard to steal cryptocurrency",
     "safe": "remove it", "alternatives": ["colorama"]},
]

POPULAR = {
    "PyPI": {"requests", "urllib3", "numpy", "pandas", "scipy", "django", "flask", "fastapi",
             "pydantic", "boto3", "botocore", "colorama", "python-dateutil", "setuptools", "jellyfish",
             "beautifulsoup4", "cryptography", "pyyaml", "openai", "anthropic", "langchain",
             "transformers", "torch", "tensorflow", "matplotlib", "pillow", "sqlalchemy", "httpx",
             "aiohttp", "jinja2", "click", "pytest", "selenium", "scikit-learn", "tqdm", "uvicorn",
             "gunicorn", "celery", "redis", "psycopg2", "pymongo", "paramiko", "docker", "kubernetes",
             "google-generativeai", "google-genai", "litellm", "tiktoken", "ultralytics",
             "opencv-python", "python-dotenv", "werkzeug", "certifi", "idna", "charset-normalizer"},
    "npm": {"lodash", "express", "react", "react-dom", "axios", "chalk", "debug", "commander",
            "moment", "request", "colors", "dotenv", "openai", "@anthropic-ai/sdk", "typescript",
            "webpack", "next", "jquery", "underscore", "async", "yargs", "minimist", "cross-env",
            "eslint", "prettier", "jest", "mocha", "body-parser", "mongoose", "socket.io", "electron",
            "node-fetch", "dayjs", "langchain", "vite", "@google/genai", "nodemon", "bcrypt"},
}
# real packages that sit one edit away from a popular one
LEGIT_NEIGHBORS = {"preact", "color", "colour", "jinja", "pyaml", "boto", "openapi", "torchx",
                   "panda", "nexe", "redux", "click7", "requests2", "expresso", "flask2", "mocha2",
                   "dotenvx", "axio", "debugs", "jsx", "nuxt"}


def norm(name: str, eco: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower()) if eco == "PyPI" else name.strip().lower()


# --------------------------------------------------------------------------- versions

def vtuple(v: str) -> tuple:
    parts = re.findall(r"\d+", v.split("+")[0].split("-")[0])
    return tuple(int(p) for p in parts[:4]) or (0,)


def _cmp(a: str, b: str) -> int:
    ta, tb = vtuple(a), vtuple(b)
    n = max(len(ta), len(tb))
    ta, tb = ta + (0,) * (n - len(ta)), tb + (0,) * (n - len(tb))
    return (ta > tb) - (ta < tb)


def satisfies(version: str, spec: str, eco: str) -> bool:
    """Does `version` fall in the range `spec`? npm (^ ~ x * >= <, ||) and PEP 440 (== ~= != >= <)."""
    spec = (spec or "").strip()
    if not spec or spec in ("*", "latest", "x"):
        return True
    if eco == "npm":
        return any(_npm_one(version, alt.strip()) for alt in spec.split("||"))
    return all(_pep_one(version, c.strip()) for c in spec.split(",") if c.strip())


def _npm_one(v: str, rng: str) -> bool:
    if not rng or rng in ("*", "x", "latest"):
        return True
    if " - " in rng:
        lo, hi = rng.split(" - ", 1)
        return _cmp(v, lo) >= 0 and _cmp(v, hi) <= 0
    return all(_npm_cmp(v, c) for c in rng.split())


def _npm_cmp(v: str, c: str) -> bool:
    m = re.match(r"^(\^|~|>=|<=|>|<|=)?v?([\dxX*]+(\.[\dxX*]+)*(-[\w.]+)?)$", c)
    if not m:
        return True  # tags, URLs, git: unknown, assume it may match
    op, ver = m.group(1) or "", m.group(2)
    nums = [p for p in ver.split("-")[0].split(".")]
    if any(p in ("x", "X", "*") for p in nums):
        fixed = [p for p in nums if p not in ("x", "X", "*")]
        return list(vtuple(v)[:len(fixed)]) == [int(p) for p in fixed]
    if op == "^":
        t = vtuple(ver) + (0, 0, 0)
        lead = next((i for i, x in enumerate(t[:3]) if x), 2)
        upper = list(t[:3])
        upper[lead] += 1
        upper[lead + 1:] = [0] * (2 - lead)
        return _cmp(v, ver) >= 0 and _cmp(v, ".".join(map(str, upper))) < 0
    if op == "~":
        t = vtuple(ver) + (0, 0)
        upper = f"{t[0]}.{t[1] + 1}.0" if len(nums) > 1 else f"{t[0] + 1}.0.0"
        return _cmp(v, ver) >= 0 and _cmp(v, upper) < 0
    r = _cmp(v, ver)
    return {"": r == 0, "=": r == 0, ">=": r >= 0, "<=": r <= 0, ">": r > 0, "<": r < 0}[op]


def _pep_one(v: str, c: str) -> bool:
    m = re.match(r"^(===|==|~=|!=|>=|<=|>|<)\s*([\w.*+!-]+)$", c)
    if not m:
        return True
    op, ver = m.groups()
    if ver.endswith(".*"):
        base = vtuple(ver[:-2])
        hit = vtuple(v)[:len(base)] == base
        return hit if op == "==" else not hit if op == "!=" else True
    r = _cmp(v, ver)
    if op == "~=":
        t = vtuple(ver)
        upper = ".".join(map(str, t[:-2] + (t[-2] + 1,))) if len(t) > 1 else str(t[0] + 1)
        return r >= 0 and _cmp(v, upper) < 0
    return {"==": r == 0, "===": r == 0, "!=": r != 0, ">=": r >= 0, "<=": r <= 0,
            ">": r > 0, "<": r < 0}[op]


# --------------------------------------------------------------------------- parsing

def _dep(eco, name, version, spec, file, line):
    return {"eco": eco, "name": name.strip(), "key": norm(name, eco), "version": version,
            "spec": spec, "file": file, "line": line}


def _line_of(text: str, needle: str) -> int:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def parse_requirements(text, rel):
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split(" #")[0].split(";")[0].strip()
        if not line or line.startswith(("#", "-", "git+", "http:", "https:", "file:", ".")):
            continue
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$", line)
        if not m:
            continue
        name, spec = m.group(1), m.group(3).strip()
        exact = re.fullmatch(r"===?\s*([\w.!+-]+)", spec)
        out.append(_dep("PyPI", name, exact.group(1) if exact else None, spec, rel, i))
    return out


def _toml(text):
    try:
        import tomllib
    except ImportError:  # Python < 3.11
        return None
    try:
        return tomllib.loads(text)
    except Exception:
        return None


def parse_pyproject(text, rel):
    data = _toml(text) or {}
    out = []
    specs = list(data.get("project", {}).get("dependencies", []))
    for group in data.get("project", {}).get("optional-dependencies", {}).values():
        specs += group
    for s in specs:
        out += [dict(d, line=_line_of(text, d["name"])) for d in parse_requirements(s, rel)]
    for name, val in (data.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}).items():
        if name.lower() == "python":
            continue
        spec = val if isinstance(val, str) else (val.get("version", "") if isinstance(val, dict) else "")
        exact = re.fullmatch(r"=?=?\s*(\d[\w.]*)", spec or "")
        out.append(_dep("PyPI", name, exact.group(1) if exact else None, spec, rel, _line_of(text, name)))
    return out


def parse_toml_lock(text, rel):
    data = _toml(text) or {}
    return [_dep("PyPI", p["name"], str(p.get("version", "")) or None, "", rel, _line_of(text, f'"{p["name"]}"'))
            for p in data.get("package", []) if isinstance(p, dict) and p.get("name")]


def parse_pipfile_lock(text, rel):
    data = json.loads(text)
    out = []
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            v = str(info.get("version", "")).lstrip("=") or None
            out.append(_dep("PyPI", name, v, "", rel, _line_of(text, f'"{name}"')))
    return out


def parse_package_json(text, rel):
    data = json.loads(text)
    out = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            spec = str(spec)
            exact = re.fullmatch(r"=?v?(\d+\.\d+\.\d+(-[\w.]+)?)", spec.strip())
            out.append(_dep("npm", name, exact.group(1) if exact else None, spec, rel,
                            _line_of(text, f'"{name}"')))
    return out


def parse_package_lock(text, rel):
    data = json.loads(text)
    out = []
    for path, info in (data.get("packages") or {}).items():
        if not path or "node_modules/" not in path or not isinstance(info, dict):
            continue
        name = info.get("name") or path.rsplit("node_modules/", 1)[1]
        if info.get("version"):
            out.append(_dep("npm", name, info["version"], "", rel, _line_of(text, f'"{path}"')))

    def walk(deps):
        for name, info in (deps or {}).items():
            if isinstance(info, dict) and info.get("version"):
                out.append(_dep("npm", name, info["version"], "", rel, _line_of(text, f'"{name}"')))
                walk(info.get("dependencies"))
    if not data.get("packages"):
        walk(data.get("dependencies"))
    return out


def parse_yarn_lock(text, rel):
    out = []
    for m in re.finditer(r'^"?((?:@[^@/\s"]+/)?[^@\s",]+)@[^\n]*:\n(?:[ \t]+[^\n]*\n)*?[ \t]+version:? "?([^"\s]+)"?',
                         text, re.M):
        out.append(_dep("npm", m.group(1), m.group(2), "", rel, text.count("\n", 0, m.start()) + 1))
    return out


PARSERS = [
    (re.compile(r"(^|/)requirements[^/]*\.(txt|in)$|(^|/)requirements/[^/]+\.(txt|in)$"), parse_requirements, False),
    (re.compile(r"(^|/)pyproject\.toml$"), parse_pyproject, False),
    (re.compile(r"(^|/)(poetry|uv)\.lock$"), parse_toml_lock, True),
    (re.compile(r"(^|/)Pipfile\.lock$"), parse_pipfile_lock, True),
    (re.compile(r"(^|/)package\.json$"), parse_package_json, False),
    (re.compile(r"(^|/)(package-lock|npm-shrinkwrap)\.json$"), parse_package_lock, True),
    (re.compile(r"(^|/)yarn\.lock$"), parse_yarn_lock, True),
]
SKIP = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", ".tox",
        "site-packages", ".redredoak-backup", "reports"}


def collect(root: Path, excluded=lambda rel: False) -> tuple[list[dict], list[str]]:
    deps, sources = [], []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP and not d.startswith("."))
        for f in sorted(filenames):
            rel = (Path(dirpath) / f).relative_to(root).as_posix()
            if excluded(rel):
                continue
            for rx, parser, is_lock in PARSERS:
                if rx.search(rel):
                    try:
                        text = (Path(dirpath) / f).read_text(encoding="utf-8", errors="replace")
                        found = parser(text, rel)
                    except (OSError, ValueError, KeyError, TypeError, AttributeError):
                        continue
                    for d in found:
                        d["lock"] = is_lock
                    deps += found
                    sources.append(rel)
                    break
    # an unpinned manifest entry is covered when a lockfile in the same folder pins that package
    locked = {(str(Path(d["file"]).parent), d["eco"], d["key"]) for d in deps if d["lock"] and d["version"]}
    deps = [d for d in deps if d["version"] or (str(Path(d["file"]).parent), d["eco"], d["key"]) not in locked]
    return deps, sources


def only_new(deps: list[dict], changed: set[str], base_text) -> list[dict]:
    """The dependencies that were added, or whose version changed, in the changed files.
    `base_text(rel)` gives a file's earlier text, or None when it did not exist."""
    before: dict[str, set] = {}
    for rel in {d["file"] for d in deps} & changed:
        parser = next(p for rx, p, _ in PARSERS if rx.search(rel))
        try:
            old = parser(base_text(rel) or "", rel)
        except (ValueError, KeyError, TypeError, AttributeError):
            old = []  # unreadable before: treat everything in it as new
        before[rel] = {(d["eco"], d["key"], d["version"], d["spec"]) for d in old}
    return [d for d in deps if d["file"] in before
            and (d["eco"], d["key"], d["version"], d["spec"]) not in before[d["file"]]]


# --------------------------------------------------------------------------- OSV

def _post(url, body, timeout=20):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "redredoak-ai-audit"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def _get(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "redredoak-ai-audit"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def osv_lookup(queries: list[dict]) -> list[list[dict]]:
    """For each {"eco","name","version"} the MAL-* advisories that OSV lists (id, summary).
    Raises OSError when OSV cannot be reached."""
    results: list[list[dict]] = []
    for i in range(0, len(queries), 500):
        chunk = queries[i:i + 500]
        body = {"queries": [{"package": {"name": q["name"], "ecosystem": q["eco"]},
                             **({"version": q["version"]} if q.get("version") else {})} for q in chunk]}
        try:
            data = _post(OSV_BATCH, body)
        except (urllib.error.URLError, TimeoutError, ValueError) as e:
            raise OSError(str(e)) from e
        for res in data.get("results", []):
            results.append([v for v in res.get("vulns", []) if str(v.get("id", "")).startswith("MAL-")])
    details: dict[str, dict] = {}
    for vid in sorted({v["id"] for r in results for v in r})[:100]:
        try:
            details[vid] = _get(OSV_VULN + vid)
        except (urllib.error.URLError, TimeoutError, ValueError):
            details[vid] = {"id": vid}
    return [[{"id": v["id"], "summary": details.get(v["id"], {}).get("summary") or
              details.get(v["id"], {}).get("details", "")[:200] or "malicious package (OpenSSF)"}
             for v in r] for r in results]


# --------------------------------------------------------------------------- typosquats

def distance(a: str, b: str) -> int:
    """Optimal string alignment distance (Levenshtein plus adjacent swaps)."""
    if abs(len(a) - len(b)) > 2:
        return 3
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def _skeleton(s: str) -> str:
    return s.replace("rn", "m").replace("0", "o").replace("1", "l").replace("i", "l").replace("_", "-")


def typosquat_of(dep: dict) -> str | None:
    key, eco = dep["key"], dep["eco"]
    pop = POPULAR.get(eco, set())
    if key in pop or key in LEGIT_NEIGHBORS or len(key) < 5:
        return None
    raw = dep["name"]
    for p in sorted(pop):
        if len(p) < 5:
            continue
        if distance(key, p) == 1 or (_skeleton(key) == _skeleton(p) and key != p) or \
                (raw != raw.lower() and raw.lower().replace("i", "l") == p):
            return p
    return None


# --------------------------------------------------------------------------- the check

def check(root: Path, auditor, use_osv: bool = True, lookup=None) -> dict:
    deps, sources = collect(root, getattr(auditor, "excluded", lambda rel: False))
    changed = getattr(auditor, "scope", None)
    if changed is not None:
        deps = only_new(deps, changed, auditor.base_text)
    known = {(k["eco"], norm(k["name"], k["eco"])): k for k in KNOWN}
    hits: dict[tuple, dict] = {}

    def report(d, sev, message, remedy, alternatives, source):
        key = (d["file"], d["line"], d["key"])
        if key in hits and hits[key]["rank"] >= SEV_RANK[sev]:
            hits[key]["sources"].add(source)
            return
        hits[key] = {"dep": d, "severity": sev, "message": message, "remedy": remedy,
                     "alternatives": alternatives, "rank": SEV_RANK[sev], "sources": {source}}

    for d in deps:
        k = known.get((d["eco"], d["key"]))
        if not k:
            continue
        where = f"{d['name']}{'@' + d['version'] if d['version'] else ' ' + (d['spec'] or '(any version)')}"
        if k["versions"] == "*":
            report(d, "CRITICAL", f"{where}: every release is malicious ({k['when']}): {k['what']}",
                   k["safe"], k["alternatives"], "bundled")
        elif d["version"]:
            if d["version"] in k["versions"]:
                report(d, "CRITICAL", f"{where} is a compromised release ({k['when']}): {k['what']}",
                       f"pin {k['safe']}", k["alternatives"], "bundled")
        else:
            bad = [v for v in k["versions"] if satisfies(v, d["spec"], d["eco"])]
            if bad:
                report(d, "MEDIUM", f"{where} allows compromised release(s) {', '.join(bad)} "
                       f"({k['when']}: {k['what']}) and no lockfile pins it",
                       f"pin {k['safe']} or commit a lockfile", k["alternatives"], "bundled")

    osv_state = "off"
    if use_osv and deps:
        uniq = {}
        for d in deps:
            uniq.setdefault((d["eco"], d["key"], d["version"]), d)
        queries = [{"eco": e, "name": d["name"], "version": v} for (e, _, v), d in uniq.items()]
        try:
            res = (lookup or osv_lookup)(queries)
            osv_state = "ok"
            by_pkg = {}
            for q, mal in zip(queries, res):
                if mal:
                    by_pkg[(q["eco"], norm(q["name"], q["eco"]), q["version"])] = mal
            for d in deps:
                mal = by_pkg.get((d["eco"], d["key"], d["version"]))
                if not mal:
                    continue
                k = known.get((d["eco"], d["key"]))
                ids = ", ".join(m["id"] for m in mal[:3])
                summary = mal[0]["summary"]
                where = f"{d['name']}{'@' + d['version'] if d['version'] else ''}"
                sev = "CRITICAL" if d["version"] else "HIGH"
                remedy = (f"pin {k['safe']}" if k else "remove it, or pin a release OSV does not list") + \
                    f" (OSV {ids})"
                report(d, sev, f"{where} is listed as malicious by OSV ({ids}): {summary}",
                       remedy, k["alternatives"] if k else [], "osv")
        except OSError as e:
            osv_state = "unreachable"
            auditor.notes.append(f"OSV lookup skipped ({str(e)[:80]}); bundled incident list only")

    for d in deps:
        if (d["file"], d["line"], d["key"]) in hits:
            continue
        real = typosquat_of(d)
        if real:
            report(d, "MEDIUM", f"`{d['name']}` is one character away from the popular package `{real}`; "
                   "typosquats use names like this", f"if you meant `{real}`, install that instead",
                   [real], "typosquat")

    for d in deps:  # WEB017: nothing pins it (a lockfile in the same folder would have removed it)
        if d["lock"] or d["version"] or (d["file"], d["line"], d["key"]) in hits:
            continue
        spec = (d["spec"] or "").strip()
        if d["eco"] == "npm" and spec in ("", "*", "latest", "x", "next"):
            auditor.add("WEB017", d["file"], d["line"], f"`{d['name']}` accepts any version ({spec or 'empty'}) "
                        "and no lockfile pins it", "MEDIUM")
        elif d["eco"] == "PyPI" and not spec:
            auditor.add("WEB017", d["file"], d["line"], f"`{d['name']}` has no version pin and no lockfile",
                        "LOW")

    for h in hits.values():
        d = h["dep"]
        rule = "SC002" if h["sources"] == {"typosquat"} else "SC001"
        auditor.add(rule, d["file"], d["line"], h["message"], h["severity"])
        f = auditor.findings[-1]
        f["remedy"] = h["remedy"]
        f["alternatives"] = h["alternatives"]
        f["package"] = {"ecosystem": d["eco"], "name": d["name"], "version": d["version"], "spec": d["spec"]}
        f["sources"] = sorted(h["sources"])
    return {"packages": len({(d["eco"], d["key"], d["version"]) for d in deps}), "sources": sources,
            "osv": osv_state, "known_incidents": len(KNOWN)}


SEV_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
