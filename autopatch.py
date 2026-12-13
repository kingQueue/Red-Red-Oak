"""Rule-based repair, no AI: turn the root-cause report into edits to the Dockerfile and manifests.

The root-cause step (rootcause.py) already knows, for every vulnerable package, where it came
from and the lowest version that fixes it. Most repairs are then mechanical:

  * a pinned dependency (requirements*.txt, package.json): raise the pin to that version
  * a transitive Python package: add a `pkg>=version` floor to the requirements file
  * OS packages: add the distro's upgrade step right after FROM in the final stage
  * an exact base tag (python:3.11.4-slim): float it to the newest patch of the same
    major.minor (python:3.11-slim), which `docker build --pull` then fetches
  * Python tools shipped by the base image (setuptools, wheel, pip): upgrade them in a RUN step
  * copies vendored inside pip: uninstall pip after the last `pip install` (policy
    fix_remove_pip_at_runtime)
  * copies vendored inside setuptools (setuptools/_vendor): upgrade setuptools to its newest
    release, which re-vendors fixed copies

`plan()` is a pure function: it returns the new file contents and a note per change. The caller
(fixer.repair) builds, runs and rescans the result exactly like a model's proposal, and reverts it
if anything fails. What the rules can't handle (an end-of-life OS, version ranges, other
ecosystems, conflicts) is left to the model, or to you.
"""
from __future__ import annotations

import json
import re

import rootcause

PIP_FILE = re.compile(r"(^|/)(requirements[^/]*\.(txt|in)|constraints[^/]*\.txt)$", re.I)
UPGRADE_MARKERS = ("apt-get upgrade", "apt upgrade", "apk upgrade", "dnf -y upgrade",
                   "dnf upgrade", "yum -y update", "yum update", "microdnf upgrade")
EXACT_TAG = re.compile(r"^(?P<mm>\d+\.\d+)\.\d+(?P<rest>(-[A-Za-z0-9._-]+)?)$")
PY_BASE_TOOLS = {"pip", "setuptools", "wheel"}


def _vgt(a: str, b: str) -> bool:
    return rootcause._vkey(a) > rootcause._vkey(b)


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# --------------------------------------------------------------------------- manifests

_REQ_LINE = re.compile(
    r"^(?P<lead>\s*)(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[^\]]*\])?"
    r"(?P<sp>\s*)(?P<spec>(?:===|==|>=|~=|<=|!=|<|>)\s*[^\s;#,]+(?:\s*,\s*(?:===|==|>=|~=|<=|!=|<|>)\s*[^\s;#,]+)*)?"
    r"(?P<tail>.*)$")


def bump_requirement(line: str, pkg: str, fix_to: str) -> str | None:
    """New text for one requirements line, or None when it can't be bumped safely."""
    m = _REQ_LINE.match(line)
    if not m or _norm(m.group("name")) != _norm(pkg):
        return None
    tail = m.group("tail")
    if tail.strip() and not tail.lstrip().startswith((";", "#")):
        return None  # URL, --hash, or something else we don't understand
    spec = (m.group("spec") or "").replace(" ", "")
    head = m.group("lead") + m.group("name") + (m.group("extras") or "")
    if not spec:
        new = f">={fix_to}"
    elif "," in spec:
        return None  # ranges like >=1,<2: a human or the model decides
    else:
        op, ver = re.match(r"(===|==|>=|~=|<=|!=|<|>)(.*)", spec).groups()
        if op in ("==", "==="):
            if not _vgt(fix_to, ver):
                return None
            new = f"=={fix_to}"
        elif op == ">=":
            if not _vgt(fix_to, ver):
                return None
            new = f">={fix_to}"
        elif op == "~=":
            new = f">={fix_to}"
        else:
            return None  # <, <=, != caps: raising them is a judgment call
    out = head + new + tail
    return out if out != line else None


_NPM_LINE = re.compile(r'^(?P<pre>\s*"(?P<name>[^"]+)"\s*:\s*")(?P<range>[\^~]?)(?P<ver>\d[^"]*)(?P<post>".*)$')


def bump_package_json(text: str, pkg: str, fix_to: str) -> tuple[str, bool]:
    """Raise "pkg": "^1.2.3" style entries inside dependency blocks; keep ^/~ and formatting."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return text, False
    blocks = ("dependencies", "devDependencies", "optionalDependencies")
    if not any(pkg in (data.get(b) or {}) for b in blocks):
        return text, False
    lines, changed, depth_block = text.splitlines(keepends=True), False, None
    for i, line in enumerate(lines):
        s = line.strip()
        for b in blocks:
            if s.startswith(f'"{b}"'):
                depth_block = b
        if depth_block and s.startswith("}"):
            depth_block = None
            continue
        if not depth_block:
            continue
        m = _NPM_LINE.match(line.rstrip("\r\n"))
        if m and m.group("name") == pkg and re.fullmatch(r"[\d.]+", m.group("ver")) \
                and _vgt(fix_to, m.group("ver")):
            eol = line[len(line.rstrip("\r\n")):]
            lines[i] = f"{m.group('pre')}{m.group('range')}{fix_to}{m.group('post')}{eol}"
            changed = True
    new = "".join(lines)
    if changed:
        json.loads(new)  # never hand back broken JSON
    return new, changed


# --------------------------------------------------------------------------- Dockerfile

def _end_line(lines: list[str], start: int) -> int:
    """0-based index of the last physical line of the instruction starting at `start`."""
    i = start
    while i < len(lines) - 1 and lines[i].rstrip().endswith("\\"):
        i += 1
    return i


def float_tag(image: str) -> str | None:
    """python:3.11.4-slim-bookworm -> python:3.11-slim-bookworm; None if not an exact x.y.z tag."""
    if "@" in image or ":" not in image.rsplit("/", 1)[-1]:
        return None
    repo, tag = image.rsplit(":", 1)
    m = EXACT_TAG.match(tag)
    return f"{repo}:{m.group('mm')}{m.group('rest')}" if m else None


def _final_chain(stages: list[dict]) -> list[dict]:
    """The final stage, then the stages it is built FROM, down to the one with a real base."""
    chain, aliases = [stages[-1]], {s["alias"].lower(): s for s in stages if s["alias"]}
    while chain[-1]["from"].lower() in aliases and len(chain) < 10:
        chain.append(aliases[chain[-1]["from"].lower()])
    return chain


# an unquoted requirement with < or > in a shell command: the shell reads the `>` as a
# redirect, drops the version floor and writes a junk file (e.g. `=26.2.0`) into the image
_SPEC = re.compile(r"""(?<![\S'"])([A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9_,.-]+\])?"""
                   r"""(?:\s*(?:[<>]=?|[=!~]=)\s*\d[A-Za-z0-9.*+!-]*)*\s*[<>]=?\s*\d[A-Za-z0-9.*+!-]*"""
                   r"""(?:,(?:[<>]=?|[=!~]=)\d[A-Za-z0-9.*+!-]*)*)(?![\S'"])""")
_PIP_CMD = re.compile(r"\bpip3?\s+install\b|\bpython3?(?:\.\d+)?\s+-m\s+pip\s+install\b", re.I)


def quote_pip_specs(text: str) -> tuple[str, list[str]]:
    """Single-quote unquoted `pkg>=1.2` style requirements in the pip install commands of RUN
    steps (continuation lines included). Returns (new text, the specifiers that were quoted)."""
    lines = text.splitlines(keepends=True)
    fixed: list[str] = []
    in_run = in_pip = False

    def quote(mm):
        fixed.append(mm.group(1))
        return f"'{mm.group(1)}'"

    for i, line in enumerate(lines):
        body = line.rstrip("\r\n")
        if not in_run:
            in_run = bool(re.match(r"\s*RUN\b", body, re.I))
            in_pip = False
        if in_run:
            pos, out = 0, []
            # split the line into shell commands at && || ; | and treat each on its own
            for part in re.split(r"(&&|\|\||;|\|)", body):
                if part in ("&&", "||", ";", "|"):
                    in_pip = False
                    out.append(part)
                    continue
                m = _PIP_CMD.search(part)
                if m:
                    in_pip = True
                    part = part[:m.end()] + _SPEC.sub(quote, part[m.end():])
                elif in_pip:
                    part = _SPEC.sub(quote, part)
                out.append(part)
            body = "".join(out)
            lines[i] = body + line[len(line.rstrip("\r\n")):]
            if not body.rstrip().endswith("\\"):
                in_run = in_pip = False
    return "".join(lines), fixed


def patch_dockerfile(text: str, causes: list[dict], family: str, remove_pip: bool,
                     stages: list[dict]) -> tuple[str, list[str]]:
    if not stages:
        return text, []
    lines = text.splitlines()
    notes: list[str] = []
    chain = _final_chain(stages)
    final, root = chain[0], chain[-1]
    final_from = final["from_line"] - 1
    if lines[final_from].rstrip().endswith("\\"):
        return text, []  # FROM split over lines: leave it alone
    low = text.lower()
    inserts_after_from: list[str] = []

    has_os = any(c["class"] == "os" and c["fix_to"] for c in causes)
    base_side = any(c["fix_to"] and ((c["layer"] or {}).get("origin") == "base"
                                     or c["kind"] in ("base-os", "base-lang"))
                    for c in causes)

    # 1. exact base tag -> newest patch of the same major.minor
    if (has_os or base_side) and root["from"]:
        newer = float_tag(root["from"])
        idx = root["from_line"] - 1
        if newer and root["from"] in lines[idx] and not lines[idx].rstrip().endswith("\\"):
            lines[idx] = lines[idx].replace(root["from"], newer, 1)
            notes.append(f"base image {root['from']} -> {newer} (newest patch of the same release)")

    # 2. OS packages: distro upgrade right after FROM in the final stage
    up = rootcause.PKG_MANAGER.get(family)
    if has_os and up and not any(mk in low for mk in UPGRADE_MARKERS):
        inserts_after_from.append(f"RUN {up}")
        n = len([c for c in causes if c["class"] == "os" and c["fix_to"]])
        notes.append(f"added `RUN {up}` after FROM ({n} OS package(s) with a fix)")

    # 3. Python tools shipped by the base image
    pip_vendored = any(c["kind"] == "pip-vendored" for c in causes)
    uninstall_pip = remove_pip and (pip_vendored or any(
        c["kind"] == "base-lang" and c["package"].lower() == "pip" and c["fix_to"] for c in causes))
    tools = {}
    for c in causes:
        name = c["package"].lower()
        if c["kind"] == "base-lang" and c["type"] == "python-pkg" and c["fix_to"] \
                and name in PY_BASE_TOOLS and not (uninstall_pip and name == "pip"):
            if name not in tools or _vgt(c["fix_to"], tools[name]):
                tools[name] = c["fix_to"]
    st_vendored = sorted({c["package"] for c in causes if c["kind"] == "setuptools-vendored"})
    if st_vendored:
        tools.setdefault("setuptools", "")  # newest release: it re-vendors fixed copies
    if tools:
        reqs = " ".join(f'"{n}>={v}"' if v else f'"{n}"' for n, v in sorted(tools.items()))
        inserts_after_from.append(f"RUN pip install --no-cache-dir --upgrade {reqs}")
        notes.append("upgraded base-image Python tools: " + ", ".join(
            f"{n}>={v}" if v else f"{n} (newest)" for n, v in sorted(tools.items()))
            + (f" (setuptools re-vendors fixed {', '.join(st_vendored)})" if st_vendored else ""))

    # 4. pip's vendored copies: uninstall pip after the last pip install of the final stage
    uninstall_at = None
    if uninstall_pip and "pip uninstall -y pip" not in low:
        last = None
        for ln, instr in final["instructions"]:
            if re.match(r"(?i)RUN\b", instr) and re.search(r"\bpip3?\s+install\b|-m\s+pip\s+install\b", instr):
                last = ln - 1
        uninstall_at = _end_line(lines, last) if last is not None else None
        notes.append("added `RUN python -m pip uninstall -y pip` after the last pip install "
                     "(removes pip's vendored copies; the app doesn't need pip at runtime)")

    # apply the inserts, bottom first so line numbers stay valid
    if uninstall_at is not None:
        lines.insert(uninstall_at + 1, "RUN python -m pip uninstall -y pip")
    elif uninstall_pip and "pip uninstall -y pip" not in low:
        inserts_after_from.append("RUN python -m pip uninstall -y pip")
    for k, extra in enumerate(inserts_after_from):
        lines.insert(final_from + 1 + k, extra)
    new = "\n".join(lines) + "\n"
    return (new, notes) if new != (text if text.endswith("\n") else text + "\n") else (text, [])


# --------------------------------------------------------------------------- build conflicts

_PIP_CONFLICT = re.compile(r"(?m)\b([A-Za-z0-9][A-Za-z0-9._-]*) (\d[^\s]*) depends on ([A-Za-z0-9][A-Za-z0-9._-]*)")


def loosen_conflicts(build_log: str, files: dict[str, str]) -> tuple[dict[str, str], list[str]]:
    """pip refused the new pins because another exact pin needs an older version of a package
    (`requests 2.25.0 depends on urllib3<1.27`). Turn that blocking pin `requests==2.25.0` into
    `requests>=2.25.0` so pip can choose a newer release that accepts the upgrade.
    Returns (changed files, notes); empty when the log has no such conflict."""
    if "ResolutionImpossible" not in build_log and "conflicting dependencies" not in build_log:
        return {}, []
    blockers = {(_norm(m.group(1)), m.group(2)) for m in _PIP_CONFLICT.finditer(build_log)
                if _norm(m.group(1)) != "the-user"}
    changed, notes = {}, []
    for rel, text in files.items():
        if not PIP_FILE.search(rel):
            continue
        lines, hit = text.splitlines(keepends=True), False
        for i, line in enumerate(lines):
            body, eol = line.rstrip("\r\n"), line[len(line.rstrip("\r\n")):]
            m = _REQ_LINE.match(body)
            if not m or (m.group("spec") or "").replace(" ", "")[:2] != "==":
                continue
            ver = (m.group("spec") or "").replace(" ", "").lstrip("=")
            if (_norm(m.group("name")), ver) in blockers:
                lines[i] = (m.group("lead") + m.group("name") + (m.group("extras") or "")
                            + f">={ver}" + m.group("tail") + eol)
                notes.append(f"{m.group('name')}=={ver} -> {m.group('name')}>={ver} in {rel} "
                             "(its pin blocked the upgrade; pip picks a compatible newer release)")
                hit = True
        if hit:
            changed[rel] = "".join(lines)
    return changed, notes


# --------------------------------------------------------------------------- plan

def plan(analysis: dict, files: dict[str, str], dockerfile_rel: str, remove_pip: bool = True,
         stages: list[dict] | None = None) -> tuple[dict[str, str], list[str], list[str]]:
    """(changed files {rel: new content}, notes on what changed, what was left for someone else)."""
    causes = analysis.get("causes") or []
    family = ((analysis.get("os") or {}).get("family") or "").lower()
    new = dict(files)
    notes: list[str] = []
    left: list[str] = []

    if analysis.get("eol"):
        left.append("the OS is end of life: moving to a supported release needs a human or the model")

    # direct dependencies
    for c in causes:
        if c["kind"] != "direct" or not c["fix_to"]:
            continue
        done = False
        for rel, _ln, _txt in c.get("declared") or []:
            if rel not in new:
                continue
            if PIP_FILE.search(rel):
                lines = new[rel].splitlines(keepends=True)
                for i, line in enumerate(lines):
                    body, eol = line.rstrip("\r\n"), line[len(line.rstrip("\r\n")):]
                    b = bump_requirement(body, c["package"], c["fix_to"])
                    if b is not None:
                        lines[i] = b + eol
                        done = True
                new[rel] = "".join(lines)
            elif rel.endswith("package.json"):
                new[rel], ok = bump_package_json(new[rel], c["package"], c["fix_to"])
                done = done or ok
        if done:
            notes.append(f"{c['package']} {c['installed']} -> {c['fix_to']} "
                         f"({', '.join(sorted({r for r, _, _ in c['declared']}))})")
        else:
            left.append(f"{c['package']}: declared as "
                        f"{'; '.join(t for _, _, t in (c.get('declared') or [])[:2])} (not a pin the rules can raise)")

    # transitive Python packages: add a floor to the first requirements file
    req_files = [r for r in new if PIP_FILE.search(r)]
    floors = {}
    for c in causes:
        if c["kind"] == "transitive" and c["fix_to"]:
            if c["type"] == "python-pkg" and req_files:
                if _norm(c["package"]) not in floors or _vgt(c["fix_to"], floors[_norm(c["package"])][1]):
                    floors[_norm(c["package"])] = (c["package"], c["fix_to"])
            else:
                left.append(f"{c['package']} (transitive {c['type']}): upgrade the package that pulls it in")
    if floors:
        rel = req_files[0]
        text = new[rel] if new[rel].endswith("\n") or not new[rel] else new[rel] + "\n"
        text += "# added by redredoak: security floors for transitive dependencies\n"
        text += "".join(f"{p}>={v}\n" for p, v in sorted(floors.values()))
        new[rel] = text
        notes.append(f"{rel}: added floors " + ", ".join(f"{p}>={v}" for p, v in sorted(floors.values())))

    if dockerfile_rel in new:
        new[dockerfile_rel], df_notes = patch_dockerfile(new[dockerfile_rel], causes, family,
                                                         remove_pip, stages or [])
        notes += df_notes

    for c in causes:
        if c["kind"] == "base-lang" and c["fix_to"] and c["type"] != "python-pkg":
            left.append(f"{c['package']} ({c['type']}) shipped by the base image")
        if not c["fix_to"]:
            left.append(f"{c['package']} {c['installed']}: no fixed version published")

    changed = {rel: text for rel, text in new.items() if text != files.get(rel)}
    return changed, notes, list(dict.fromkeys(left))
