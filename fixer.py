"""Auto-repair for redredoak: a model (local Ollama by default, or a cloud API) proposes
Dockerfile / manifest edits,
the image is rebuilt and rescanned, and the fix is kept only when the rescan proves the
blocking vulnerabilities are gone.

Before any model is involved, the image is scanned (Trivy, deterministic) and a root-cause
report is printed and saved (rootcause.py, deterministic). Next, rule-based fixes worked out
from that report (autopatch.py, no AI) are applied and verified the same way as below; when
they clear everything no model is contacted. Then, for what is left, the loop (up to
fix_max_attempts):
  1. give the model the Dockerfile, the dependency manifests in the build context, the
     image's OS and layer history, and the blocking findings grouped by package
  2. apply its edits (only to those files, only inside the build context)
  3. docker build --pull to a candidate tag
  4. when the edit changed library versions: the model also writes unit and functional tests for
     the code that calls those libraries (fixtests.py); they must pass on the ORIGINAL image first,
     then on the candidate (with fix_test_cmd, if set). Failing tests revert the edit
  5. rescan the candidate (only after the tests pass); compare against the original findings
  6. pass -> retag the candidate as the original image and stop;
     progress -> keep the edits and loop with what's left;
     build error / no progress -> undo this attempt and loop with the error as feedback
Originals are backed up to <context>/.redredoak-backup/<timestamp>/ before anything changes.
"""
from __future__ import annotations

import datetime as dt
import difflib
import json
import re
import shutil
from pathlib import Path

import autopatch
import fixtests
import llm
import rootcause
import redredoak
from redredoak import RANK, ScanError

MANIFEST_NAMES = {
    "requirements.txt", "requirements-prod.txt", "requirements.in", "constraints.txt",
    "pyproject.toml", "Pipfile", "setup.cfg",
    "package.json", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts",
    "Gemfile", "Cargo.toml", "composer.json", "Directory.Packages.props",
}
MANIFEST_GLOBS = ("requirements*.txt", "*.csproj")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".redredoak-backup",
             "dist", "build", "target", "vendor"}
SOURCE_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".ts", ".go", ".rb", ".php", ".java", ".cs",
                   ".rs", ".kt", ".sh"}
MAX_SOURCE_FILES = 30
MAX_FILE_BYTES = 40_000
MAX_GROUPS = 80

SYSTEM_PROMPT = """You are a container security engineer. You repair vulnerable Docker images by
editing the Dockerfile and dependency manifests so a vulnerability scanner (Trivy) no longer
reports the listed findings. The image is rebuilt with `docker build --pull` and rescanned after
your edit, so every change must build and must actually remove the vulnerable versions.

Strategy, in order of preference:
1. OS packages (deb/apk/rpm): move the base image to the newest patch tag of the SAME distro
   release and SAME language runtime major.minor (e.g. python:3.11.4-slim-bookworm ->
   python:3.11-slim-bookworm). Also add an upgrade step right after FROM in the final stage:
   Debian/Ubuntu: `RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*`
   Alpine: `RUN apk upgrade --no-cache`   RHEL/UBI: `RUN dnf -y upgrade && dnf clean all`
   If the scanner says the OS is END OF LIFE, move to the next supported release of that distro.
2. Packages that are only build/dev headers (linux-libc-dev, *-dev) in a runtime image: remove
   them (apt-get purge -y --auto-remove) if nothing in the Dockerfile needs them at runtime.
3. Language packages: raise the pinned version in the manifest to at least the "fixed in"
   version (pick the lowest listed fixed version that is >= installed, same major if possible).
   If the vulnerable package is transitive, add an explicit pin/constraint for it.
   Pins must stay mutually compatible: when you raise one package, also raise every pinned
   package that constrains it (e.g. urllib3>=2 needs requests>=2.30; a newer Werkzeug needs a
   matching Flask). pip refuses conflicting pins and the build fails.
   Keep the file's pinning style: an exact pin (==) stays an exact pin, at the new version.
   Tools shipped by the base image (pip, setuptools, wheel, npm): upgrade them in a RUN step,
   e.g. `RUN pip install --no-cache-dir --upgrade pip setuptools wheel`.
   Findings under setuptools/_vendor/ are setuptools' own bundled copies: upgrade setuptools to
   its newest release (no version cap); upgrading the package by name does not touch them.
   In shell commands always quote version specifiers: pip install 'pkg>=1.2' (unquoted, the
   shell reads `>` as a redirect and the version floor is lost).
4. Multi-stage builds: only the final stage ships; fix that stage (and its base).

Rules:
- Keep the application's behaviour: do not change CMD, ENTRYPOINT, EXPOSE, USER, WORKDIR,
  COPY sources or app code unless a fix requires it. When application source files are given,
  you may edit them only to adapt the code to an API that changed in the patched dependency
  version (e.g. an import that moved); keep the change minimal and behaviour-preserving.
- Never use `:latest`. Never invent image tags that are unlikely to exist.
- Only edit files you were given. Return the COMPLETE new content of every file you change.
- If a previous attempt failed, read the feedback and do something different.

Reply with JSON only: {"analysis": "<what you changed and why, short>",
 "files": [{"path": "<path exactly as given>", "content": "<full new file content>"}]}"""

RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "analysis": {"type": "string"},
        "files": {"type": "array", "items": {
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"]}},
    },
    "required": ["analysis", "files"],
}


# --------------------------------------------------------------------------- model

def pick_model(cfg: dict):
    """The repair model client: local Ollama, an OpenAI-compatible API or Anthropic (llm.py)."""
    return llm.from_config(cfg)


def ask_model(cfg: dict, model, prompt: str) -> dict:
    return model.ask(SYSTEM_PROMPT, prompt, RESPONSE_SCHEMA)


# --------------------------------------------------------------------------- context

def find_manifests(context: Path) -> list[Path]:
    out: list[Path] = []
    for p in sorted(context.rglob("*")):
        rel = p.relative_to(context)
        if len(rel.parts) > 3 or any(part in SKIP_DIRS for part in rel.parts):
            continue
        if p.is_file() and (p.name in MANIFEST_NAMES
                            or any(p.match(g) for g in MANIFEST_GLOBS)):
            if p.stat().st_size <= MAX_FILE_BYTES:
                out.append(p)
    return out


def find_sources(context: Path) -> list[Path]:
    """Application source files the model may edit with fix_allow_code (small, shallow ones)."""
    out: list[Path] = []
    for p in sorted(context.rglob("*")):
        rel = p.relative_to(context)
        if len(rel.parts) > 3 or any(part in SKIP_DIRS or part.startswith(".") for part in rel.parts):
            continue
        if p.is_file() and p.suffix.lower() in SOURCE_SUFFIXES and p.stat().st_size <= MAX_FILE_BYTES:
            out.append(p)
            if len(out) >= MAX_SOURCE_FILES:
                break
    return out


PIP_VENDOR_PROBE = r"""
import json, os, re, pip
d = os.path.join(os.path.dirname(pip.__file__), "_vendor")
out = {}
try:
    for c in json.load(open(os.path.join(d, "bom.cdx.json"))).get("components", []):
        out[c.get("name", "").lower()] = c.get("version", "")
except Exception:
    pass
try:
    for line in open(os.path.join(d, "vendor.txt")):
        m = re.match(r"\s*([A-Za-z0-9_.-]+)==([^\s;#]+)", line)
        if m:
            out.setdefault(m.group(1).lower(), m.group(2))
except Exception:
    pass
print(json.dumps(out))
"""


def pip_vendored(image: str) -> dict[str, str]:
    """{package: version} that pip vendors inside the image (empty if no pip/python)."""
    try:
        r = redredoak._run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "python",
                           image, "-c", PIP_VENDOR_PROBE], 120, "pip vendor probe")
        return json.loads(r.stdout.strip().splitlines()[-1]) if r.returncode == 0 else {}
    except (ScanError, json.JSONDecodeError, IndexError):
        return {}


def is_pip_bundled(f: dict, vendored: dict[str, str]) -> bool:
    return (f["pkg_class"] == "language" and f["pkg_type"] == "python-pkg"
            and not f.get("path") and vendored.get(f["package"].lower()) == f["installed"])


def _max_fixed(fixed: str) -> str:
    return fixed.split(",")[-1].strip() if fixed else ""


def group_findings(findings: list[dict], vendored: dict[str, str] | None = None) -> list[dict]:
    groups: dict[tuple, dict] = {}
    for f in findings:
        bundled = is_pip_bundled(f, vendored or {})
        key = (f["package"], f["installed"], f["pkg_class"], f["pkg_type"], f.get("path", ""))
        g = groups.setdefault(key, {
            "package": f["package"], "installed": f["installed"], "class": f["pkg_class"],
            "type": f["pkg_type"], "where": f.get("path") or f.get("target", ""),
            "severity": f["severity"], "cvss": f["cvss"], "fixed_in": set(), "ids": [],
            "count": 0, "pip_bundled": bundled})
        if bundled:
            g["where"] = "BUNDLED INSIDE pip (pip/_vendor), not an app dependency"
        g["count"] += 1
        if RANK[f["severity"]] > RANK[g["severity"]]:
            g["severity"] = f["severity"]
        if (f["cvss"] or 0) > (g["cvss"] or 0):
            g["cvss"] = f["cvss"]
        if f["fixed"]:
            g["fixed_in"].add(_max_fixed(f["fixed"]))
        g["ids"].append(f["id"])
    rows = sorted(groups.values(), key=lambda g: (-RANK[g["severity"]], -g["count"], g["package"]))
    for g in rows:
        g["fixed_in"] = sorted(g["fixed_in"])[-3:]
        g["ids"] = g["ids"][:5]
    return rows


def format_groups(groups: list[dict]) -> str:
    lines = ["severity | package | installed | fixed in | type | where | #CVEs | examples"]
    for g in groups[:MAX_GROUPS]:
        lines.append(f"{g['severity']} | {g['package']} | {g['installed']} | "
                     f"{', '.join(g['fixed_in']) or '-'} | {g['class']}/{g['type']} | "
                     f"{g['where'] or '-'} | {g['count']} | {', '.join(g['ids'])}")
    if len(groups) > MAX_GROUPS:
        lines.append(f"... {len(groups) - MAX_GROUPS} more package groups omitted")
    return "\n".join(lines)


def image_history(image: str) -> str:
    r = redredoak._run(["docker", "history", "--no-trunc", "--format", "{{.CreatedBy}}", image],
                      60, "docker history")
    steps = [re.sub(r"\s+", " ", s)[:300] for s in r.stdout.splitlines() if s.strip()]
    return "\n".join(reversed(steps[:40]))


def build_prompt(image: str, osi: dict, files: dict[str, str], groups: list[dict],
                 history: str, feedback: str, remove_pip: bool = True, root_cause: str = "") -> str:
    parts = [f"Image: {image}",
             f"OS: {osi.get('family', '?')} {osi.get('version', '?')}"
             + ("  ** END OF LIFE: no security updates, move to a supported release **"
                if osi.get("eol") else "")]
    if groups:
        parts += ["", "Blocking findings, grouped by package (fix ALL of these):", format_groups(groups)]
    if root_cause:
        parts += ["", "Root-cause analysis (deterministic, from the scanner and image history):",
                  root_cause]
    if any(g.get("pip_bundled") for g in groups):
        parts += ["", "Findings marked BUNDLED INSIDE pip are pip's own vendored code. Upgrading "
                  "setuptools or pip does not remove them."]
        if remove_pip:
            parts.append("Policy: the application does not need pip at runtime. In the FINAL stage, "
                         "after every pip install step, add `RUN python -m pip uninstall -y pip` "
                         "(keep it the last pip-related step; it removes pip and its vendored code).")
        else:
            parts.append("Policy: pip stays in the image. Do not try to fix these; they need an "
                         "ignore-list entry from the user.")
    parts += ["", "Image layer history (oldest first, includes the base image's layers):", history]
    for path, content in files.items():
        parts += ["", f"=== FILE: {path} ===", content]
    if feedback:
        parts += ["", "Feedback from the previous attempt:", feedback]
    return "\n".join(parts)


# --------------------------------------------------------------------------- apply / build

def apply_edits(proposal: dict, allowed: dict[str, Path], notes: list[str] | None = None) -> list[str]:
    """Write the model's files. Dockerfiles get unquoted pip specifiers quoted first
    (`pip install x>=1` makes the shell redirect to a file named `=1`)."""
    changed = []
    for f in proposal.get("files") or []:
        path, content = f.get("path", ""), f.get("content", "")
        target = allowed.get(path)
        if target is None:
            raise ScanError(f"model tried to edit a file it wasn't given: {path!r}")
        if not content.strip():
            raise ScanError(f"model returned empty content for {path}")
        if target.name.lower().startswith("dockerfile") or path == "Dockerfile":
            if not re.search(r"(?im)^\s*FROM\s+\S+", content):
                raise ScanError(f"model's {path} has no FROM line")
            content, quoted = autopatch.quote_pip_specs(content)
            if quoted and notes is not None:
                notes.append(f"quoted pip specifier(s) in {path} so the shell doesn't read `>` as "
                             "a redirect: " + ", ".join(quoted))
        if not content.endswith("\n"):
            content += "\n"
        if target.read_text(encoding="utf-8") != content:
            target.write_text(content, encoding="utf-8", newline="\n")
            changed.append(path)
    return changed


def smoke(image: str, cfg: dict) -> tuple[bool, str]:
    """Does the image still run? With fix_smoke_cmd: that command must exit 0 inside the image.
    Otherwise the image's own CMD must still be running (or have exited 0) after
    fix_smoke_seconds. No network, so nothing leaves the machine."""
    cmd = cfg.get("fix_smoke_cmd") or ""
    if cmd:
        r = redredoak._run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh",
                           image, "-c", cmd], 300, "smoke command")
        return r.returncode == 0, (r.stdout + r.stderr)[-1500:]
    r = redredoak._run(["docker", "run", "-d", "--network", "none", image], 60, "smoke run")
    if r.returncode != 0:
        return False, r.stderr[-1500:]
    cid = r.stdout.strip()
    try:
        import time
        time.sleep(float(cfg.get("fix_smoke_seconds", 8)))
        st = redredoak._run(["docker", "inspect", "-f", "{{.State.Running}} {{.State.ExitCode}}", cid],
                           30, "smoke inspect").stdout.split()
        logs = redredoak._run(["docker", "logs", "--tail", "40", cid], 30, "smoke logs")
        out = (logs.stdout + logs.stderr)[-1500:]
        ok = bool(st) and (st[0] == "true" or (len(st) > 1 and st[1] == "0"))
        return ok, out
    finally:
        redredoak._run(["docker", "rm", "-f", cid], 60, "smoke cleanup")


def docker_build(dockerfile: Path, context: Path, tag: str, timeout: int) -> tuple[bool, str]:
    r = redredoak._run(["docker", "build", "--pull", "-f", str(dockerfile), "-t", tag, str(context)],
                      timeout, "docker build")
    log = (r.stdout + "\n" + r.stderr).strip()
    return r.returncode == 0, log[-3000:]


def _keys(findings: list[dict]) -> set[tuple[str, str]]:
    return {(f["id"], f["package"]) for f in findings}


def diff_text(backup: Path, allowed: dict[str, Path]) -> str:
    out = []
    for rel, p in allowed.items():
        old = (backup / rel).read_text(encoding="utf-8").splitlines(keepends=True)
        new = p.read_text(encoding="utf-8").splitlines(keepends=True)
        out += difflib.unified_diff(old, new, f"a/{rel}", f"b/{rel}")
    return "".join(out)


# --------------------------------------------------------------------------- main loop

def repair(image: str, dockerfile: Path, context: Path, cfg: dict, *, max_attempts: int | None = None,
           retag: bool = True, log=print, stage=None) -> dict:
    stage = stage or (lambda *a, **k: None)
    dockerfile, context = dockerfile.resolve(), context.resolve()
    if not dockerfile.is_file():
        raise ScanError(f"Dockerfile not found: {dockerfile}")
    max_attempts = max_attempts or int(cfg.get("fix_max_attempts", 3))

    stage("scan", image)
    log(f"[1/5] scanning {image} (Trivy vulnerability databases; no AI)")
    base = redredoak.scan(image, cfg, use_cache=False, sbom=False)
    if base["passed"]:
        log("Nothing to fix: the image already passes the policy.")
        return {"status": "nothing_to_fix", "image": image, "remaining": [],
                "nonblocking": base.get("total", 0), "scan_report": base.get("report", "")}
    original_blocking = base["blocking"]
    orig_keys = _keys(original_blocking)
    log(f"      {len(original_blocking)} blocking finding(s)"
        + (", OS is end-of-life" if base.get("eol_block") else ""))

    stage("report")
    log("[2/5] root-cause analysis (deterministic; no AI)")
    vendored = pip_vendored(image)
    analysis = rootcause.analyze(base, cfg, dockerfile, context, vendored)
    report_text = rootcause.format_report(analysis, details=int(cfg.get("fix_report_details", 10)))
    rc_path = rootcause.save(analysis, cfg, report_text)
    log(report_text)
    log(f"      root-cause report saved: {rc_path}")
    if cfg.get("_report_only"):
        return {"status": "report_only", "image": image, "rootcause_report": str(rc_path),
                "remaining": _remaining(original_blocking), "causes": _causes(analysis),
                "nonblocking": base.get("total", len(original_blocking)) - len(original_blocking),
                "scan_report": base.get("report", "")}

    stage("model")
    log("[3/5] preparing the repair: runtime check and backups")
    gate = bool(cfg.get("fix_smoke", True))
    smoke_note = ""
    if gate:
        baseline_ok, baseline_out = smoke(image, cfg)
        if not baseline_ok:
            gate = False
            smoke_note = ("the original image fails the runtime check too, so it could not "
                          "judge the repair: " + baseline_out[-400:])
            log("      WARNING: " + smoke_note)
        else:
            log("      runtime check: the original image runs; every candidate must too")

    allowed: dict[str, Path] = {}
    code = find_sources(context) if cfg.get("fix_allow_code") else []
    for p in [dockerfile, *find_manifests(context), *code]:
        try:
            rel = p.relative_to(context).as_posix()
        except ValueError:
            rel = p.name  # Dockerfile outside the context dir
        allowed.setdefault(rel, p)
    dockerfile_rel = next(rel for rel, p in allowed.items() if p == dockerfile)
    original_files = {rel: p.read_text(encoding="utf-8") for rel, p in allowed.items()}
    tests_dir = cfg.get("fix_tests_dir") or fixtests.TESTS_DIR
    tests_before = set(fixtests.generated_files(context, tests_dir))
    tests_state: dict | None = None
    if code:
        log(f"      application code edits allowed (--allow-code-edits): {len(code)} source file(s)")

    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = context / ".redredoak-backup" / stamp
    for rel, p in allowed.items():
        (backup / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, backup / rel)
    log(f"      originals backed up to {backup}")

    remove_pip = bool(cfg.get("fix_remove_pip_at_runtime", True))
    candidate = f"redredoak-fix/{redredoak._slug(image).lower()}:candidate"
    build_timeout = int(cfg.get("fix_build_timeout_sec", 1800))
    current_blocking, current_eol, osi = original_blocking, base.get("eol_block"), base.get("os") or {}
    feedback, attempts, best, idle = "", [], None, 0

    def restore(snapshot):
        for rel, text in snapshot.items():
            allowed[rel].write_text(text, encoding="utf-8", newline="\n")

    def verify(rec, step):
        """Build, runtime-check and rescan the current files. Fills rec; returns
        (outcome, tail, scan data): outcome is build / smoke (failed) or scanned."""
        step("build")
        ok, build_log = docker_build(dockerfile, context, candidate, build_timeout)
        if not ok:
            rec.update({"error": "build failed", "build_log_tail": build_log[-1500:]})
            return "build", build_log, None
        if gate:
            step("smoke")
            ok, smoke_out = smoke(candidate, cfg)
            if not ok:
                rec.update({"error": "runtime check failed", "smoke_log_tail": smoke_out})
                return "smoke", smoke_out, None
        if fixtests.generated_files(context, tests_dir) or cfg.get("fix_test_cmd"):
            step("tests")
            log("      running the tests on the candidate, before the rescan")
            tr = fixtests.run_tests(candidate, context, cfg, tests_dir)
            rec["tests"] = {k: tr[k] for k in ("ok", "ran", "failed", "runs")}
            if not tr["ok"]:
                rec.update({"error": "tests failed", "test_log_tail": tr["output"][-2000:]})
                log(f"      tests FAIL on the candidate ({tr['failed']} failing of {tr['ran']})")
                return "tests", tr["output"], None
            log(f"      tests pass on the candidate: {tr['ran']} test(s) ({', '.join(tr['runs'])})")
        step("rescan")
        log("      rescanning the candidate (Trivy; no AI)")
        res = redredoak.scan(candidate, cfg, use_cache=False, sbom=False)
        # judge the candidate as the original image (ignore-list globs, etc.)
        data = json.loads(Path(res["report"]).read_text(encoding="utf-8"))
        new_findings = data["findings"]
        new_blocking, _ = redredoak.apply_policy(new_findings, cfg, image)
        new_eol = bool((data.get("os") or {}).get("eol")) and cfg.get("block_eol_os", True)
        new_keys, new_block_keys = _keys(new_findings), _keys(new_blocking)
        fixed = orig_keys - new_keys
        rec.update({"fixed": len(fixed), "still_present": len(orig_keys & new_block_keys),
                    "introduced": len(new_block_keys - orig_keys), "blocking": len(new_blocking),
                    "eol": new_eol, "report": res["report"],
                    "nonblocking": len(new_findings) - len(new_blocking),
                    "_blocking": new_blocking, "_os": data.get("os") or {}})
        log(f"      verified: {len(fixed)}/{len(orig_keys)} original findings gone, "
            f"{rec['still_present']} still blocking, {rec['introduced']} newly introduced, "
            f"{len(new_blocking)} blocking in total" + (", OS still end-of-life" if new_eol else ""))
        return "scanned", "", data

    # ---- rule-based pass: the root-cause report turned into edits, no AI
    rules = {"enabled": bool(cfg.get("fix_rules", True)), "notes": [], "left": [], "result": "off"}
    if rules["enabled"]:
        stage("rules")
        log("[4/5] rule-based fixes (from the root-cause report; no AI)")
        snapshot = {rel: p.read_text(encoding="utf-8") for rel, p in allowed.items()}
        changed, notes, left = autopatch.plan(analysis, snapshot, dockerfile_rel, remove_pip,
                                              rootcause.parse_dockerfile(dockerfile))
        rules.update(notes=notes, left=left)
        for nt in notes:
            log(f"      rule: {nt}")
        for lt in left[:8]:
            log(f"      left for the model: {lt}")
        if not changed:
            rules["result"] = "nothing to change"
            log("      no rule applies")
        else:
            for rel, text in changed.items():
                allowed[rel].write_text(text, encoding="utf-8", newline="\n")
            rec = {"attempt": 0, "by": "rules", "analysis": "; ".join(notes), "changed": sorted(changed)}
            log(f"      building candidate {candidate} (changed: {', '.join(sorted(changed))})")
            for _ in range(3):  # a pip conflict gets the blocking pin loosened, then a rebuild
                outcome, tail, data = verify(rec, lambda st: stage("rules", detail=progress_label(st)))
                if outcome != "build":
                    break
                current = {rel: p.read_text(encoding="utf-8") for rel, p in allowed.items()}
                more, more_notes = autopatch.loosen_conflicts(tail, current)
                if not more:
                    break
                for rel, text in more.items():
                    allowed[rel].write_text(text, encoding="utf-8", newline="\n")
                for nt in more_notes:
                    log(f"      rule: {nt}")
                notes += more_notes
                rules["notes"] = notes
                rec.update({"analysis": "; ".join(notes),
                            "changed": sorted(set(rec["changed"]) | set(more))})
                rec.pop("error", None)
                rec.pop("build_log_tail", None)
                log("      pip dependency conflict: loosened the blocking pin; rebuilding")
            if outcome != "scanned":
                restore(snapshot)
                rules["result"] = f"reverted: {rec['error']}"
                log(f"      {rec['error']}; rule-based edit reverted")
                feedback = (f"A rule-based edit was tried first and reverted because {rec['error']} "
                            f"({'; '.join(notes)}). Output tail:\n" + tail[-1500:])
            elif not rec["_blocking"] and not rec["eol"]:
                best, rules["result"] = rec, "fixed everything"
            elif rec["blocking"] < len(current_blocking) or (current_eol and not rec["eol"]):
                best, rules["result"] = rec, "partial: kept"
                current_blocking, current_eol, osi = rec["_blocking"], rec["eol"], rec["_os"] or osi
                vendored = pip_vendored(candidate)
                feedback = ("Rule-based edits were already applied, built and verified; they are kept "
                            f"in the files below ({'; '.join(notes)}). These findings remain. Fix them:")
            else:
                restore(snapshot)
                rules["result"] = "reverted: no improvement"
                log("      the rule-based edit did not reduce the blocking findings; reverted")
            attempts.append(rec)

    done = bool(best) and best["blocking"] == 0 and not best["eol"]
    model = None
    if done:
        log("      fixed by the rules alone: no model was contacted")
        max_attempts = 0
    elif cfg.get("_rules_only"):
        log("      rules only (--rules-only): no model is contacted")
        max_attempts = 0
    else:
        model = pick_model(cfg)
        log(f"      repair model: {model.describe() if hasattr(model, 'describe') else model}")
        if getattr(model, "cloud", False):
            log("      note: the Dockerfile, dependency manifests and findings are sent to this provider")
    history = image_history(image) if max_attempts else ""
    root_cause = rootcause.prompt_summary(analysis)

    for n in range(1, max_attempts + 1):
        stage("repair", attempt=n, of=max_attempts, step="ask")
        log(f"[5/5] attempt {n}/{max_attempts}: asking the model "
            f"({len(current_blocking)} blocking finding(s) left)")
        snapshot = {rel: p.read_text(encoding="utf-8") for rel, p in allowed.items()}
        files = {rel: snapshot[rel] for rel in allowed}
        prompt = build_prompt(image, {**osi, "eol": current_eol}, files,
                              group_findings(current_blocking, vendored), history, feedback,
                              remove_pip, root_cause if n == 1 or not best else "")
        rec = {"attempt": n, "by": "model"}
        try:
            proposal = ask_model(cfg, model, prompt)
            rec["analysis"] = proposal.get("analysis", "")
            fixups: list[str] = []
            changed = apply_edits(proposal, allowed, fixups)
            for fx in fixups:
                log(f"      fixed up: {fx}")
            if fixups:
                rec["fixups"] = fixups
        except (ScanError, json.JSONDecodeError) as e:
            rec["error"] = str(e)
            attempts.append(rec)
            feedback = f"Your reply could not be applied: {e}"
            log(f"      rejected: {e}")
            continue
        rec["changed"] = changed
        if changed:
            idle = 0
        log(f"      model: {rec['analysis'][:300]}")
        libs = fixtests.changed_libraries(original_files, {r: p.read_text(encoding="utf-8")
                                                           for r, p in allowed.items()})
        rec["libraries"] = [f"{l['name']} {l['old']} -> {l['new']}" for l in libs]
        covered = set((tests_state or {}).get("covered", []))
        if libs and cfg.get("fix_generate_tests", True) and not {l["name"] for l in libs} <= covered:
            sites = fixtests.call_sites(context, libs)
            if sites:
                stage("repair", attempt=n, of=max_attempts, step="tests")
                tests_state = fixtests.generate(model, image, context, libs, sites, cfg, log)
            else:
                log("      the repository's code does not call the changed libraries directly; "
                    "no tests to write (fix_test_cmd still runs, if set)")
                tests_state = {"status": "no call sites", "libraries": libs, "call_sites": 0, "files": []}
            tests_state["covered"] = sorted({l["name"] for l in libs})
        rec["needs_tests"] = bool(libs) and bool(cfg.get("fix_generate_tests", True)) and \
            (tests_state or {}).get("status") != "no call sites"
        if not changed:
            attempts.append({**rec, "error": "no changes"})
            idle += 1
            if idle >= 2:
                log("      the model proposed no changes twice in a row; stopping")
                break
            feedback = "You returned no changes. The findings above are still present; change something."
            continue

        log(f"      building candidate {candidate} (changed: {', '.join(changed)})")
        outcome, tail, data = verify(rec, lambda st: stage("repair", attempt=n, of=max_attempts, step=st))
        attempts.append(rec)
        if outcome == "build":
            restore(snapshot)
            feedback = ("Your edit was reverted because `docker build` failed. Build output tail:\n"
                        + tail[-2000:])
            log("      build failed; edit reverted")
            continue
        if outcome == "tests":
            restore(snapshot)
            feedback = ("Your edit was reverted: the image built and runs, but tests of the code that calls "
                        "the upgraded libraries now fail. These tests pass on the original image, so the "
                        "upgrade changed behaviour the application relies on. Pick versions that stay "
                        "compatible" + (", or adapt the application code to the new API" if code else "")
                        + ". Test output:\n" + tail[-2500:])
            log("      tests failed on the candidate; edit reverted")
            continue
        if outcome == "smoke":
            restore(snapshot)
            feedback = ("Your edit was reverted: the image built, but the application no longer "
                        "starts. Keep dependency versions compatible with each other and with "
                        "the app's code"
                        + (" (or adapt the application code to the new API)" if code else "")
                        + ". Container output:\n" + tail)
            log("      runtime check failed; edit reverted")
            continue

        new_blocking, new_eol = rec["_blocking"], rec["eol"]
        if not new_blocking and not new_eol:
            best = rec
            break
        progress = len(new_blocking) < len(current_blocking) or (current_eol and not new_eol)
        if progress:
            best = rec
            current_blocking, current_eol, osi = new_blocking, new_eol, rec["_os"] or osi
            vendored = pip_vendored(candidate)  # the next prompt describes the candidate
            feedback = ("Your previous edit built and helped; it is kept. These findings remain. "
                        "Fix them too:")
        else:
            restore(snapshot)
            feedback = ("Your edit built but did not reduce the blocking findings, so it was "
                        "reverted. Try a different approach (e.g. a newer base tag, an explicit "
                        "upgrade step, or removing unneeded packages).")

    stage("finish")
    success = bool(best) and best["blocking"] == 0 and not best["eol"]
    untested = success and bool(best.get("needs_tests")) and (tests_state or {}).get("status") != "ready"
    if untested:
        log("      the findings are gone, but no passing tests cover the changed libraries: "
            "not counted as fixed")
        success = False
    remaining = [] if success else (current_blocking if best else original_blocking)
    if not best:  # nothing kept: take back the tests this run wrote, too
        for rel in set(fixtests.generated_files(context, tests_dir)) - tests_before:
            (context / rel).unlink(missing_ok=True)
    if success and retag:
        redredoak._run(["docker", "tag", candidate, image], 60, "docker tag")
        log(f"Retagged the verified candidate as {image}.")
    diff = diff_text(backup, allowed)
    for rel in sorted(set(fixtests.generated_files(context, tests_dir)) - tests_before):
        new = (context / rel).read_text(encoding="utf-8").splitlines(keepends=True)
        diff += "".join(difflib.unified_diff([], new, "/dev/null", f"b/{rel}"))
    tests_summary = None
    if tests_state:
        tests_summary = {k: v for k, v in tests_state.items() if k not in ("baseline", "candidate")}
        tests_summary["baseline"] = {k: tests_state["baseline"][k] for k in ("ok", "ran", "failed")} \
            if tests_state.get("baseline") else None
        tests_summary["candidate"] = (best or {}).get("tests")
    elif best and best.get("tests"):
        tests_summary = {"status": "existing tests only", "candidate": best["tests"]}
    summary = {
        "status": "fixed" if success else ("untested" if untested else "partial" if best else "failed"),
        "tests": tests_summary,
        "image": image, "model": str(model) if model else "none (rule-based fixes only)",
        "backup": str(backup), "rules": rules,
        "rootcause_report": str(rc_path),
        "original_blocking": len(orig_keys), "diff": diff,
        "attempts": [{k: v for k, v in r.items() if not k.startswith("_")} for r in attempts],
        "runtime_check": "on" if gate else ("off: " + smoke_note if smoke_note else "off"),
        "remaining": _remaining(remaining), "causes": _causes(analysis),
        "nonblocking": best["nonblocking"] if best else base.get("total", len(original_blocking)) - len(original_blocking),
        "scan_report": best["report"] if best else base.get("report", ""),
    }
    rdir = redredoak.reports_dir(cfg) / redredoak._slug(image)
    rdir.mkdir(parents=True, exist_ok=True)
    rpath = rdir / f"fix-{stamp}.json"
    rpath.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    summary["fix_report"] = str(rpath)
    return summary


def progress_label(step: str) -> str:
    return {"build": "building the candidate", "smoke": "runtime check",
            "rescan": "rescanning the candidate"}.get(step, step)


def _remaining(findings: list[dict]) -> list[dict]:
    return [{k: f.get(k) for k in rootcause.REMAINING_FIELDS} for f in findings]


def _causes(analysis: dict) -> list[dict]:
    return [{k: c.get(k) for k in ("package", "installed", "cause", "action", "fix_to")}
            for c in analysis.get("causes") or []]


def remaining_text(s: dict) -> str:
    return rootcause.format_remaining(s["image"], s.get("remaining") or [], s.get("causes"),
                                      s.get("nonblocking"), s.get("scan_report", ""))


def fix_options(a, cfg) -> tuple[Path, Path]:
    """Apply the fix/run flags to cfg; return (dockerfile, context)."""
    dockerfile = Path(a.dockerfile)
    context = Path(a.context) if a.context else dockerfile.resolve().parent
    redredoak.apply_model_args(a, cfg)
    if a.report_only:
        cfg["_report_only"] = True
    if a.details is not None:
        cfg["fix_report_details"] = a.details
    if a.smoke_cmd:
        cfg["fix_smoke_cmd"] = a.smoke_cmd
    if a.no_smoke:
        cfg["fix_smoke"] = False
    if getattr(a, "test_cmd", None):
        cfg["fix_test_cmd"] = a.test_cmd
    if getattr(a, "no_generated_tests", False):
        cfg["fix_generate_tests"] = False
    if getattr(a, "no_rules", False):
        cfg["fix_rules"] = False
    if getattr(a, "allow_code_edits", False):
        cfg["fix_allow_code"] = True
    if getattr(a, "rules_only", False):
        cfg["_rules_only"] = True
        cfg["fix_rules"] = True
    return dockerfile, context


def print_summary(s: dict, out=print) -> int:
    """Print a repair() summary; return the exit code."""
    if s["status"] in ("nothing_to_fix", "report_only"):
        out()
        out(remaining_text(s))
        return 0 if s["status"] == "nothing_to_fix" else 1
    out()
    out({"fixed": "[FIXED] all blocking findings verified gone",
         "partial": "[PARTIAL] some findings fixed; the image still fails the policy",
        "untested": "[UNTESTED] the findings are gone, but no passing tests cover the code that calls the "
                    "changed libraries, so the dependency fix is not counted as done",
         "failed": "[FAILED] no attempt improved the image; files restored"}[s["status"]])
    r = s.get("rules") or {}
    if r.get("enabled"):
        out(f"Rule-based fixes (no AI): {r.get('result')}"
            + ("" if s.get("model", "").startswith("none") else f"; then model {s['model']}"))
    if s.get("runtime_check", "on") != "on":
        out(f"Runtime check {s['runtime_check'][:300]}")
    t = s.get("tests")
    if t:
        libs = ", ".join(f"{l['name']} {l['old']} -> {l['new']}" for l in t.get("libraries", [])[:8])
        cand = t.get("candidate") or {}
        base = t.get("baseline") or {}
        out(f"Tests for the changed libraries: {t['status']}" + (f" ({libs})" if libs else ""))
        if t.get("files"):
            kinds = t.get("kinds", {})
            out("  written: " + ", ".join(f"{f} [{kinds.get(f, '?')}]" for f in t["files"]))
        if base:
            out(f"  original image: {base.get('ran', 0)} test(s) pass")
        if cand:
            out(f"  repaired image: {cand.get('ran', 0)} test(s), {cand.get('failed', 0)} failing"
                f" ({', '.join(cand.get('runs', []))}) -> {'PASS' if cand.get('ok') else 'FAIL'}")
    if s["diff"]:
        out("\nChanges kept (review before committing):\n" + s["diff"])
    out(f"backup: {s['backup']}\nfix report: {s['fix_report']}\n")
    out(remaining_text(s))  # last, so it is what stays on screen
    return 0 if s["status"] == "fixed" else 1


def cmd_fix(a, cfg) -> int:
    dockerfile, context = fix_options(a, cfg)
    s = repair(a.image, dockerfile, context, cfg, max_attempts=a.attempts, retag=not a.no_retag)
    return print_summary(s)
