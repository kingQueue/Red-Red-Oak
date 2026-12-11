"""Auto-repair for vulnscan: a local Ollama model proposes Dockerfile / manifest edits,
the image is rebuilt and rescanned, and the fix is kept only when the rescan proves the
blocking vulnerabilities are gone.

Loop (up to fix_max_attempts):
  1. give the model the Dockerfile, the dependency manifests in the build context, the
     image's OS and layer history, and the blocking findings grouped by package
  2. apply its edits (only to those files, only inside the build context)
  3. docker build --pull to a candidate tag
  4. rescan the candidate; compare against the original findings
  5. pass -> retag the candidate as the original image and stop;
     progress -> keep the edits and loop with what's left;
     build error / no progress -> undo this attempt and loop with the error as feedback
Originals are backed up to <context>/.vulnscan-backup/<timestamp>/ before anything changes.
"""
from __future__ import annotations

import datetime as dt
import difflib
import json
import re
import shutil
import urllib.error
import urllib.request
from pathlib import Path

import vulnscan
from vulnscan import RANK, ScanError

MANIFEST_NAMES = {
    "requirements.txt", "requirements-prod.txt", "requirements.in", "constraints.txt",
    "pyproject.toml", "Pipfile", "setup.cfg",
    "package.json", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts",
    "Gemfile", "Cargo.toml", "composer.json", "Directory.Packages.props",
}
MANIFEST_GLOBS = ("requirements*.txt", "*.csproj")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".vulnscan-backup",
             "dist", "build", "target", "vendor"}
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
5. A finding with type python-pkg, target "Python" and no path may come from an SBOM shipped
   inside a tool (pip vendors setuptools/pkg_resources and lists it in
   pip/_vendor/bom.cdx.json). Upgrading setuptools does not change it. Say so in the analysis
   and return no files for it rather than repeating an edit that cannot help.
   Tools shipped by the base image (pip, setuptools, wheel, npm): upgrade them in a RUN step,
   e.g. `RUN pip install --no-cache-dir --upgrade pip setuptools wheel`.
4. Multi-stage builds: only the final stage ships; fix that stage (and its base).

Rules:
- Keep the application's behaviour: do not change CMD, ENTRYPOINT, EXPOSE, USER, WORKDIR,
  COPY sources or app code unless a fix requires it.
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


# --------------------------------------------------------------------------- ollama

def _ollama(cfg: dict, path: str, body: dict | None = None, timeout: int = 30) -> dict:
    url = cfg.get("ollama_url", "http://127.0.0.1:11434").rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.URLError as e:
        raise ScanError(f"Ollama is not reachable at {url} ({e}). Start Ollama and retry.") from e


def pick_model(cfg: dict) -> str:
    installed = {m["name"] for m in _ollama(cfg, "/api/tags").get("models", [])}
    prefs = cfg.get("fix_models") or []
    for m in prefs:
        if m in installed or f"{m}:latest" in installed:
            return m
    raise ScanError(f"none of fix_models {prefs} is pulled in Ollama "
                    f"(installed: {sorted(installed)}). Run: ollama pull {prefs[0] if prefs else 'qwen3-coder:30b'}")


def ask_model(cfg: dict, model: str, prompt: str) -> dict:
    body = {
        "model": model,
        "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                     {"role": "user", "content": prompt}],
        "format": RESPONSE_SCHEMA,
        "stream": False,
        "think": False,
        "keep_alive": "30m",
        "options": {"temperature": 0.1, "num_ctx": int(cfg.get("fix_num_ctx", 32768))},
    }
    r = _ollama(cfg, "/api/chat", body, timeout=int(cfg.get("fix_model_timeout_sec", 900)))
    text = (r.get("message") or {}).get("content", "")
    text = re.sub(r"(?s)^.*?</think>", "", text).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        m = re.search(r"(?s)\{.*\}", text)
        if m:
            return json.loads(m.group(0))
        raise ScanError(f"model returned non-JSON: {text[:300]!r}")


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


def _max_fixed(fixed: str) -> str:
    return fixed.split(",")[-1].strip() if fixed else ""


def group_findings(findings: list[dict]) -> list[dict]:
    groups: dict[tuple, dict] = {}
    for f in findings:
        key = (f["package"], f["installed"], f["pkg_class"], f["pkg_type"], f.get("path", ""))
        g = groups.setdefault(key, {
            "package": f["package"], "installed": f["installed"], "class": f["pkg_class"],
            "type": f["pkg_type"], "where": f.get("path") or f.get("target", ""),
            "severity": f["severity"], "cvss": f["cvss"], "fixed_in": set(), "ids": [],
            "count": 0})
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
    r = vulnscan._run(["docker", "history", "--no-trunc", "--format", "{{.CreatedBy}}", image],
                      60, "docker history")
    steps = [re.sub(r"\s+", " ", s)[:300] for s in r.stdout.splitlines() if s.strip()]
    return "\n".join(reversed(steps[:40]))


def build_prompt(image: str, osi: dict, files: dict[str, str], groups: list[dict],
                 history: str, feedback: str) -> str:
    parts = [f"Image: {image}",
             f"OS: {osi.get('family', '?')} {osi.get('version', '?')}"
             + ("  ** END OF LIFE: no security updates, move to a supported release **"
                if osi.get("eol") else "")]
    if groups:
        parts += ["", "Blocking findings, grouped by package (fix ALL of these):", format_groups(groups)]
    parts += ["", "Image layer history (oldest first, includes the base image's layers):", history]
    for path, content in files.items():
        parts += ["", f"=== FILE: {path} ===", content]
    if feedback:
        parts += ["", "Feedback from the previous attempt:", feedback]
    return "\n".join(parts)


# --------------------------------------------------------------------------- apply / build

def apply_edits(proposal: dict, allowed: dict[str, Path]) -> list[str]:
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
        if not content.endswith("\n"):
            content += "\n"
        if target.read_text(encoding="utf-8") != content:
            target.write_text(content, encoding="utf-8", newline="\n")
            changed.append(path)
    return changed


def docker_build(dockerfile: Path, context: Path, tag: str, timeout: int) -> tuple[bool, str]:
    r = vulnscan._run(["docker", "build", "--pull", "-f", str(dockerfile), "-t", tag, str(context)],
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
           retag: bool = True, log=print) -> dict:
    dockerfile, context = dockerfile.resolve(), context.resolve()
    if not dockerfile.is_file():
        raise ScanError(f"Dockerfile not found: {dockerfile}")
    max_attempts = max_attempts or int(cfg.get("fix_max_attempts", 3))

    log(f"[1/4] scanning {image}")
    base = vulnscan.scan(image, cfg, use_cache=False, sbom=False)
    if base["passed"]:
        log("Nothing to fix: the image already passes the policy.")
        return {"status": "nothing_to_fix", "image": image}
    original_blocking = base["blocking"]
    orig_keys = _keys(original_blocking)
    log(f"      {len(original_blocking)} blocking finding(s)"
        + (", OS is end-of-life" if base.get("eol_block") else ""))

    model = pick_model(cfg)
    log(f"[2/4] repair model: {model}")

    allowed: dict[str, Path] = {}
    for p in [dockerfile, *find_manifests(context)]:
        try:
            rel = p.relative_to(context).as_posix()
        except ValueError:
            rel = p.name  # Dockerfile outside the context dir
        allowed.setdefault(rel, p)

    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = context / ".vulnscan-backup" / stamp
    for rel, p in allowed.items():
        (backup / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, backup / rel)
    log(f"      originals backed up to {backup}")

    history = image_history(image)
    candidate = f"vulnscan-fix/{vulnscan._slug(image).lower()}:candidate"
    build_timeout = int(cfg.get("fix_build_timeout_sec", 1800))
    current_blocking, current_eol, osi = original_blocking, base.get("eol_block"), base.get("os") or {}
    feedback, attempts, best, idle = "", [], None, 0

    for n in range(1, max_attempts + 1):
        log(f"[3/4] attempt {n}/{max_attempts}: asking the model "
            f"({len(current_blocking)} blocking finding(s) left)")
        snapshot = {rel: p.read_text(encoding="utf-8") for rel, p in allowed.items()}
        files = {rel: snapshot[rel] for rel in allowed}
        prompt = build_prompt(image, {**osi, "eol": current_eol}, files,
                              group_findings(current_blocking), history, feedback)
        rec = {"attempt": n}
        try:
            proposal = ask_model(cfg, model, prompt)
            rec["analysis"] = proposal.get("analysis", "")
            changed = apply_edits(proposal, allowed)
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
        if not changed:
            attempts.append({**rec, "error": "no changes"})
            idle += 1
            if idle >= 2:
                log("      the model proposed no changes twice in a row; stopping")
                break
            feedback = "You returned no changes. The findings above are still present; change something."
            continue

        log(f"      building candidate {candidate} (changed: {', '.join(changed)})")
        ok, build_log = docker_build(dockerfile, context, candidate, build_timeout)
        if not ok:
            for rel, text in snapshot.items():
                allowed[rel].write_text(text, encoding="utf-8", newline="\n")
            rec["error"] = "build failed"
            rec["build_log_tail"] = build_log[-1500:]
            attempts.append(rec)
            feedback = ("Your edit was reverted because `docker build` failed. Build output tail:\n"
                        + build_log[-2000:])
            log("      build failed; edit reverted")
            continue

        log("[4/4] rescanning the candidate")
        res = vulnscan.scan(candidate, cfg, use_cache=False, sbom=False)
        # judge the candidate as the original image (ignore-list globs, etc.)
        data = json.loads(Path(res["report"]).read_text(encoding="utf-8"))
        new_findings = data["findings"]
        new_blocking, _ = vulnscan.apply_policy(new_findings, cfg, image)
        new_eol = bool((data.get("os") or {}).get("eol")) and cfg.get("block_eol_os", True)
        new_keys, new_block_keys = _keys(new_findings), _keys(new_blocking)
        fixed = orig_keys - new_keys
        rec.update({"fixed": len(fixed), "still_present": len(orig_keys & new_block_keys),
                    "introduced": len(new_block_keys - orig_keys), "blocking": len(new_blocking),
                    "eol": new_eol, "report": res["report"]})
        attempts.append(rec)
        log(f"      verified: {len(fixed)}/{len(orig_keys)} original findings gone, "
            f"{rec['still_present']} still blocking, {rec['introduced']} newly introduced, "
            f"{len(new_blocking)} blocking in total" + (", OS still end-of-life" if new_eol else ""))

        if not new_blocking and not new_eol:
            best = rec
            break
        progress = len(new_blocking) < len(current_blocking) or (current_eol and not new_eol)
        if progress:
            best = rec
            current_blocking, current_eol, osi = new_blocking, new_eol, data.get("os") or osi
            feedback = ("Your previous edit built and helped; it is kept. These findings remain. "
                        "Fix them too:")
        else:
            for rel, text in snapshot.items():
                allowed[rel].write_text(text, encoding="utf-8", newline="\n")
            feedback = ("Your edit built but did not reduce the blocking findings, so it was "
                        "reverted. Try a different approach (e.g. a newer base tag, an explicit "
                        "upgrade step, or removing unneeded packages).")

    success = bool(best) and best["blocking"] == 0 and not best["eol"]
    remaining = [] if success else (current_blocking if best else original_blocking)
    if success and retag:
        vulnscan._run(["docker", "tag", candidate, image], 60, "docker tag")
        log(f"Retagged the verified candidate as {image}.")
    diff = diff_text(backup, allowed)
    summary = {
        "status": "fixed" if success else ("partial" if best else "failed"),
        "image": image, "model": model, "backup": str(backup),
        "original_blocking": len(orig_keys), "attempts": attempts, "diff": diff,
        "remaining": [{k: f[k] for k in ("id", "severity", "package", "installed", "fixed",
                                         "target", "path")} for f in remaining],
    }
    rdir = vulnscan.reports_dir(cfg) / vulnscan._slug(image)
    rdir.mkdir(parents=True, exist_ok=True)
    rpath = rdir / f"fix-{stamp}.json"
    rpath.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    summary["fix_report"] = str(rpath)
    return summary


def cmd_fix(a, cfg) -> int:
    dockerfile = Path(a.dockerfile)
    context = Path(a.context) if a.context else dockerfile.resolve().parent
    if a.model:
        cfg["fix_models"] = [a.model]
    s = repair(a.image, dockerfile, context, cfg, max_attempts=a.attempts, retag=not a.no_retag)
    if s["status"] == "nothing_to_fix":
        return 0
    print()
    print({"fixed": "[FIXED] all blocking findings verified gone",
           "partial": "[PARTIAL] some findings fixed; the image still fails the policy",
           "failed": "[FAILED] no attempt improved the image; files restored"}[s["status"]])
    if s.get("remaining"):
        print(f"\nStill blocking ({len(s['remaining'])}) -- fix by hand, rerun `fix`, or add a "
              "reasoned, expiring entry to the ignore list:")
        print(vulnscan.format_findings([{**f, "cvss": None} for f in s["remaining"]]))
    if s["diff"]:
        print("\nChanges kept (review before committing):\n" + s["diff"])
    print(f"backup: {s['backup']}\nfix report: {s['fix_report']}")
    return 0 if s["status"] == "fixed" else 1
