"""Tests for dependency repairs: when the model changes library versions, it also writes unit and
functional tests for the code that calls those libraries, and the repair counts only when the
tests pass, first on the original image, then on the repaired one, before the rescan.

    changed_libraries(before, after)   which libraries a repair moved, from the manifests
    call_sites(context, libs)          where the repository's code uses them
    generate(model, ...)               ask the model for tests; keep them only if they pass on the
                                       ORIGINAL image (they must describe today's behaviour)
    run_tests(image, context, cfg)     run the generated tests (+ fix_test_cmd) inside an image,
                                       with no network
    python redredoak.py verify-fix IMAGE --context DIR
                                       rerun the tests on the fixed image, then rescan it: what CI
                                       runs before it pushes the fix branch

Generated tests live in <context>/tests/redredoak/ (fix_tests_dir): Python tests use only unittest
and unittest.mock, JavaScript tests only node:test and node:assert, so the image needs nothing new.
They are part of the fix, so they ship in the fix branch / pull request.
"""
from __future__ import annotations

import ast
import json
import re
from pathlib import Path

import redredoak
import supplychain
from redredoak import ScanError

TESTS_DIR = "tests/redredoak"
MOUNT = "/redredoak-tests"
MAX_SITES = 60
MAX_SOURCE_BYTES = 30_000

# distribution name -> import name, where they differ
IMPORT_NAMES = {
    "pyyaml": ["yaml"], "beautifulsoup4": ["bs4"], "pillow": ["PIL"], "python-dateutil": ["dateutil"],
    "scikit-learn": ["sklearn"], "opencv-python": ["cv2"], "opencv-python-headless": ["cv2"],
    "pyjwt": ["jwt"], "psycopg2-binary": ["psycopg2"], "psycopg-binary": ["psycopg"],
    "python-dotenv": ["dotenv"], "protobuf": ["google.protobuf"], "pycryptodome": ["Crypto"],
    "pycryptodomex": ["Cryptodome"], "attrs": ["attr", "attrs"], "msgpack-python": ["msgpack"],
    "python-multipart": ["multipart"], "google-cloud-storage": ["google.cloud.storage"],
    "googleapis-common-protos": ["google.api"], "pymysql": ["pymysql"], "mysqlclient": ["MySQLdb"],
    "markupsafe": ["markupsafe"], "werkzeug": ["werkzeug"], "jinja2": ["jinja2"], "typing-extensions": ["typing_extensions"],
    "importlib-metadata": ["importlib_metadata"], "charset-normalizer": ["charset_normalizer"],
    "google-generativeai": ["google.generativeai"], "google-genai": ["google.genai"],
    "pydantic-settings": ["pydantic_settings"], "python-jose": ["jose"], "ruamel.yaml": ["ruamel.yaml"],
}

TEST_SYSTEM_PROMPT = """You write regression tests for a dependency upgrade. A security repair moved the
listed libraries to new versions. Write tests that pin down how THIS repository's code behaves where it
calls those libraries, so the upgrade can be checked for breakage.

Write two kinds of test, both required:
- "unit": call the repository's functions that use the library directly, one test or more per call site
  listed, with small inputs and exact assertions on the results.
- "functional": exercise the code path end to end through the application's entry point (a web
  framework's test client, the CLI's main(), a handler, a job function), still in-process.

Hard rules:
- Python: only the standard library's unittest and unittest.mock (no pytest, no extra packages). Files
  named test_*.py. Import the application exactly as the code does (the tests run with the application's
  working directory as the current directory and on sys.path).
- JavaScript: only node:test and node:assert. Files named *.test.mjs. Import application modules with
  `await import(path.join(process.cwd(), "<file>"))`.
- No network, no real external services, no secrets: replace HTTP calls, databases, clouds and model APIs
  with unittest.mock / stubs. Do use the real upgraded library wherever it runs locally (parsing,
  serialization, templating, validation, routing): that is what is being tested.
- Tests must pass on the CURRENT (pre-upgrade) code and library versions: describe today's behaviour,
  do not test for the new behaviour of the library.
- Deterministic: no sleeps, no time or randomness dependence, no writes outside a tempfile directory.
- Only create files under the tests directory you are given. Return COMPLETE file contents.

Reply with JSON only: {"analysis": "<what the tests cover, short>",
 "files": [{"path": "<tests dir>/<file>", "kind": "unit" | "functional", "content": "<full file>"}]}"""

TEST_SCHEMA = {
    "type": "object",
    "properties": {
        "analysis": {"type": "string"},
        "files": {"type": "array", "items": {
            "type": "object",
            "properties": {"path": {"type": "string"}, "kind": {"type": "string", "enum": ["unit", "functional"]},
                           "content": {"type": "string"}},
            "required": ["path", "kind", "content"]}},
    },
    "required": ["analysis", "files"],
}


# --------------------------------------------------------------------------- what changed, and where it is used

def _versions(rel: str, text: str) -> dict[tuple[str, str], dict]:
    for rx, parser, _ in supplychain.PARSERS:
        if rx.search(rel):
            try:
                deps = parser(text, rel)
            except (ValueError, KeyError, TypeError, AttributeError):
                return {}
            return {(d["eco"], d["key"]): {"name": d["name"], "version": d["version"] or d["spec"] or ""}
                    for d in deps}
    return {}


def changed_libraries(before: dict[str, str], after: dict[str, str]) -> list[dict]:
    """Libraries whose pinned version or range differs between two snapshots of the manifests."""
    out = []
    for rel in sorted(set(before) | set(after)):
        old, new = _versions(rel, before.get(rel, "")), _versions(rel, after.get(rel, ""))
        for key in sorted(set(old) | set(new)):
            o, n = old.get(key, {}).get("version"), new.get(key, {}).get("version")
            if o != n:
                out.append({"ecosystem": key[0], "name": (new.get(key) or old.get(key))["name"],
                            "old": o or "(absent)", "new": n or "(removed)", "manifest": rel})
    return out


def import_names(lib: dict) -> list[str]:
    if lib["ecosystem"] == "npm":
        return [lib["name"]]
    key = re.sub(r"[-_.]+", "-", lib["name"].lower())
    return IMPORT_NAMES.get(key) or [re.sub(r"[-.]", "_", lib["name"]).lower(), lib["name"]]


def call_sites(context: Path, libs: list[dict], files: list[Path] | None = None) -> list[dict]:
    """[{library, file, line, code}] for every import of a changed library and every use of it."""
    import fixer
    files = files if files is not None else fixer.find_sources(context)
    sites = []
    for lib in libs:
        names = import_names(lib)
        for p in files:
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = p.relative_to(context).as_posix()
            if rel.startswith(TESTS_DIR):
                continue
            aliases = set()
            for i, line in enumerate(text.splitlines(), 1):
                hit = False
                if p.suffix == ".py":
                    for mod in names:
                        m = re.match(rf"\s*(?:import\s+{re.escape(mod)}(?:\.\w+)*(?:\s+as\s+(\w+))?|"
                                     rf"from\s+{re.escape(mod)}(?:\.[\w.]+)?\s+import\s+(.+))", line)
                        if m:
                            hit = True
                            aliases.add(m.group(1) or mod.split(".")[0])
                            if m.group(2):
                                aliases |= {a.strip().split(" as ")[-1].strip("() ") for a in m.group(2).split(",")}
                else:
                    for mod in names:
                        m = re.search(rf"""(?:require\(\s*['"]{re.escape(mod)}(?:/[^'"]*)?['"]\s*\)|"""
                                      rf"""from\s+['"]{re.escape(mod)}(?:/[^'"]*)?['"])""", line)
                        if m:
                            hit = True
                            b = re.search(r"(?:const|let|var|import)\s+\{?\s*([\w$, ]+?)\s*\}?\s*(?:=|from)", line)
                            if b:
                                aliases |= {a.strip().split(" as ")[-1] for a in b.group(1).split(",") if a.strip()}
                if not hit and aliases and re.search(r"(?<![\w.])(" + "|".join(map(re.escape, sorted(aliases)))
                                                     + r")\s*[.(]", line):
                    hit = not line.strip().startswith(("#", "//"))
                if hit:
                    sites.append({"library": lib["name"], "file": rel, "line": i, "code": line.strip()[:200]})
    return sites[:MAX_SITES]


def languages(sites: list[dict]) -> set[str]:
    return {"node" if s["file"].endswith((".js", ".mjs", ".cjs", ".ts")) else "python" for s in sites}


# --------------------------------------------------------------------------- the test-writing prompt

def build_prompt(libs: list[dict], sites: list[dict], context: Path, tests_dir: str, feedback: str = "") -> str:
    parts = ["Libraries the repair changed:"]
    parts += [f"- {l['name']} ({l['ecosystem']}): {l['old']} -> {l['new']}  [{l['manifest']}]" for l in libs]
    parts += ["", f"Call sites in the repository ({len(sites)}):"]
    parts += [f"- {s['file']}:{s['line']}  [{s['library']}]  {s['code']}" for s in sites]
    parts += ["", f"Tests directory: {tests_dir}/  (create files only there)",
              f"Languages: {', '.join(sorted(languages(sites)))}"]
    used = 0
    for rel in sorted({s["file"] for s in sites}):
        text = (context / rel).read_text(encoding="utf-8", errors="replace")
        if used + len(text) > MAX_SOURCE_BYTES:
            parts += ["", f"=== FILE: {rel} (omitted: too large; see the call sites above) ==="]
            continue
        used += len(text)
        parts += ["", f"=== FILE: {rel} ===", text]
    existing = sorted(p for p in (context / "tests").rglob("test_*.py") if TESTS_DIR not in p.as_posix())[:2] \
        if (context / "tests").is_dir() else []
    for p in existing:
        parts += ["", f"=== EXISTING TEST (style reference): {p.relative_to(context).as_posix()} ===",
                  p.read_text(encoding="utf-8", errors="replace")[:4000]]
    if feedback:
        parts += ["", "Feedback on your previous tests:", feedback]
    return "\n".join(parts)


def validate(proposal: dict, tests_dir: str, sites: list[dict], libs: list[dict]) -> list[dict]:
    """The proposed test files, checked: inside the tests dir, right framework, parseable, both kinds."""
    files = []
    targets = {Path(s["file"]).stem for s in sites} | {n.split(".")[0] for l in libs for n in import_names(l)}
    for f in proposal.get("files") or []:
        path, kind, content = str(f.get("path", "")), str(f.get("kind", "")), str(f.get("content", ""))
        norm = Path(path).as_posix().lstrip("./")
        if ".." in Path(norm).parts or not norm.startswith(tests_dir.rstrip("/") + "/"):
            raise ScanError(f"test file outside {tests_dir}/: {path!r}")
        name = Path(norm).name
        if kind not in ("unit", "functional"):
            raise ScanError(f"{path}: kind must be unit or functional, got {kind!r}")
        if name.endswith(".py"):
            if not name.startswith("test_"):
                raise ScanError(f"{path}: Python test files must be named test_*.py")
            try:
                tree = ast.parse(content)
            except SyntaxError as e:
                raise ScanError(f"{path}: not valid Python ({e.msg}, line {e.lineno})") from e
            mods = {(n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} | \
                {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
            if "pytest" in mods:
                raise ScanError(f"{path}: use unittest, not pytest (the image may not have pytest)")
            if "unittest" not in mods:
                raise ScanError(f"{path}: must use unittest")
            if not any(isinstance(n, ast.FunctionDef) and n.name.startswith("test") for n in ast.walk(tree)):
                raise ScanError(f"{path}: has no test methods")
            if not (mods & targets) and not any(t in content for t in targets):
                raise ScanError(f"{path}: does not touch any changed library or call-site module")
        elif name.endswith(".test.mjs"):
            if "node:test" not in content:
                raise ScanError(f"{path}: JavaScript tests must use node:test")
        else:
            raise ScanError(f"{path}: name tests test_*.py or *.test.mjs")
        files.append({"path": norm, "kind": kind, "content": content if content.endswith("\n") else content + "\n"})
    kinds = {f["kind"] for f in files}
    if not {"unit", "functional"} <= kinds:
        raise ScanError(f"need both unit and functional tests, got {sorted(kinds) or 'none'}")
    return files


# --------------------------------------------------------------------------- running tests in an image

def _summary(output: str) -> dict:
    ran = sum(int(x) for x in re.findall(r"^Ran (\d+) tests?", output, re.M))
    py_failed = sum(int(a or 0) + int(b or 0) for a, b in
                    re.findall(r"^FAILED \((?:failures=(\d+))?(?:, )?(?:errors=(\d+))?", output, re.M))
    node_pass = sum(int(x) for x in re.findall(r"^# pass (\d+)", output, re.M))
    node_fail = sum(int(x) for x in re.findall(r"^# fail (\d+)", output, re.M))
    return {"ran": ran + node_pass + node_fail, "failed": py_failed + node_fail}


def run_tests(image: str, context: Path, cfg: dict, tests_dir: str | None = None,
              only_generated: bool = False) -> dict:
    """Run the generated tests and fix_test_cmd inside `image` (no network). {ok, ran, failed, output, runs}"""
    tests_dir = tests_dir or cfg.get("fix_tests_dir") or TESTS_DIR
    host = (context / tests_dir).resolve()
    runs, outputs, ok = [], [], True
    timeout = int(cfg.get("fix_test_timeout_sec", 600))
    if host.is_dir() and any(host.rglob("test_*.py")):
        runs.append(("generated Python tests",
                     ["docker", "run", "--rm", "--network", "none", "-v", f"{host}:{MOUNT}:ro", "--entrypoint", "sh",
                      image, "-c", f"python -B -m unittest discover -s {MOUNT} -t {MOUNT} -p 'test_*.py' -v"]))
    if host.is_dir() and any(host.rglob("*.test.mjs")):
        runs.append(("generated JavaScript tests",
                     ["docker", "run", "--rm", "--network", "none", "-v", f"{host}:{MOUNT}:ro", "--entrypoint", "sh",
                      image, "-c", f"node --test {MOUNT}/"]))
    if cfg.get("fix_test_cmd") and not only_generated:
        runs.append(("fix_test_cmd", ["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh",
                                      image, "-c", str(cfg["fix_test_cmd"])]))
    total = {"ran": 0, "failed": 0}
    for label, cmd in runs:
        r = redredoak._run(cmd, timeout, label)
        out = (r.stdout or "") + (r.stderr or "")
        s = _summary(out)
        total["ran"] += s["ran"]
        total["failed"] += s["failed"]
        passed = r.returncode == 0
        ok = ok and passed
        outputs.append(f"--- {label}: {'passed' if passed else f'FAILED (exit {r.returncode})'} ---\n{out[-3000:]}")
    return {"ok": ok, "ran": total["ran"], "failed": total["failed"], "runs": [l for l, _ in runs],
            "output": "\n".join(outputs)[-6000:], "empty": not runs}


# --------------------------------------------------------------------------- generate, and prove on the original

def generated_files(context: Path, tests_dir: str) -> list[str]:
    d = context / tests_dir
    if not d.is_dir():
        return []
    return sorted(p.relative_to(context).as_posix() for p in d.rglob("*")
                  if p.is_file() and "__pycache__" not in p.parts and p.suffix in (".py", ".mjs", ".js", ".json"))


def generate(model, original_image: str, context: Path, libs: list[dict], sites: list[dict], cfg: dict,
             log=print, tries: int | None = None) -> dict:
    """Ask the model for tests until a set passes on the ORIGINAL image. Returns the test state."""
    tests_dir = cfg.get("fix_tests_dir") or TESTS_DIR
    tries = tries or int(cfg.get("fix_test_attempts", 3))
    state = {"status": "failed", "libraries": libs, "call_sites": len(sites), "files": [], "kinds": {},
             "attempts": 0, "baseline": None, "candidate": None, "tests_dir": tests_dir}
    before = set(generated_files(context, tests_dir))
    feedback, written = "", []
    for n in range(1, tries + 1):
        state["attempts"] = n
        log(f"      writing tests for the changed libraries (attempt {n}/{tries}): "
            f"{len(sites)} call site(s) in {len({s['file'] for s in sites})} file(s)")
        try:
            proposal = model.ask(TEST_SYSTEM_PROMPT, build_prompt(libs, sites, context, tests_dir, feedback), TEST_SCHEMA)
            files = validate(proposal, tests_dir, sites, libs)
        except (ScanError, json.JSONDecodeError) as e:
            feedback = f"Your tests could not be used: {e}"
            log(f"      tests rejected: {e}")
            continue
        for rel in written:
            (context / rel).unlink(missing_ok=True)
        written = []
        for f in files:
            p = context / f["path"]
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f["content"], encoding="utf-8", newline="\n")
            written.append(f["path"])
        log("      running the new tests on the ORIGINAL image (they must describe today's behaviour)")
        res = run_tests(original_image, context, cfg, tests_dir, only_generated=True)
        if res["ok"] and res["ran"] > 0:
            state.update(status="ready", files=written, baseline=res,
                         kinds={f["path"]: f["kind"] for f in files}, analysis=proposal.get("analysis", ""))
            log(f"      {res['ran']} test(s) pass on the original image: "
                f"{sum(1 for f in files if f['kind'] == 'unit')} unit file(s), "
                f"{sum(1 for f in files if f['kind'] == 'functional')} functional file(s)")
            return state
        feedback = ("These tests FAIL on the original image, before any upgrade, so they do not describe the "
                    "current behaviour. Fix the tests (not the application). Output:\n" + res["output"][-3000:])
        log(f"      the new tests fail on the original image ({res['failed']} failing, {res['ran']} run); retrying")
    for rel in written:
        if rel not in before:
            (context / rel).unlink(missing_ok=True)
    log("      could not get tests that pass on the original image")
    return state


# --------------------------------------------------------------------------- verify-fix (CI, after the repair)

def cmd_verify_fix(a, cfg) -> int:
    """Rerun the tests on the fixed image, then rescan it. Exit 0 only when both pass."""
    context = Path(a.context).resolve()
    if getattr(a, "test_cmd", None):
        cfg["fix_test_cmd"] = a.test_cmd
    print(f"[1/2] rerunning the tests on {a.image} (no network)")
    res = run_tests(a.image, context, cfg)
    if res["empty"]:
        print("      no tests to run: no generated tests in "
              f"{cfg.get('fix_tests_dir') or TESTS_DIR}/ and no fix_test_cmd")
    else:
        print(res["output"])
        print(f"      {'PASSED' if res['ok'] else 'FAILED'}: {res['ran']} test(s), {res['failed']} failing "
              f"({', '.join(res['runs'])})")
        if not res["ok"]:
            print("[FAILED] the tests fail on the fixed image: the dependency fix is not done; no rescan")
            return 1
    print(f"[2/2] rescanning {a.image} to confirm (Trivy; no AI)")
    try:
        s = redredoak.scan(a.image, cfg, use_cache=False, sbom=False)
    except ScanError as e:
        print(f"[ERROR] {e}")
        return 2
    if s["passed"]:
        ran = "" if res["empty"] else f" ({res['ran']} test(s))"
        print(f"[VERIFIED] tests pass{ran} and the rescan passes the policy")
        return 0
    print(f"[BLOCKED] tests pass, but the rescan still finds {len(s['blocking'])} blocking finding(s)")
    return 1


def add_parser(sub) -> None:
    v = sub.add_parser("verify-fix", help="rerun the generated tests (and fix_test_cmd) on a fixed image, then "
                       "rescan it; exit 0 only if both pass")
    v.add_argument("image")
    v.add_argument("--context", default=".", help="build context holding tests/redredoak/ (default: here)")
    v.add_argument("--test-cmd", help="also run this command inside the image (default: fix_test_cmd)")
    v.set_defaults(fn=cmd_verify_fix)

