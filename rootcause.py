"""Root-cause report for scan results, in the spirit of GCP Artifact Analysis.

Deterministic: everything here comes from the Trivy report (vulnerability databases), the
image's own build history and your Dockerfile / manifests. No model is involved.

For every blocking finding it answers:
  * which layer introduced the vulnerable package, and whether that layer comes from the
    base image or from a step in your Dockerfile (with the Dockerfile line)
  * where the package is declared (requirements.txt line, package.json, ...) or whether it is
    transitive, shipped by the base image, or vendored inside pip
  * the lowest version that fixes every CVE on that package, and the concrete action to take
  * GCP-style detail per CVE: CVSS score and vector (attack vector, complexity, ...), CWE,
    published date, data source, description and link
"""
from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path

import redredoak
from redredoak import RANK

CVSS_METRICS = {
    "AV": ("attack vector", {"N": "network", "A": "adjacent", "L": "local", "P": "physical"}),
    "AC": ("complexity", {"L": "low", "H": "high"}),
    "PR": ("privileges", {"N": "none", "L": "low", "H": "high"}),
    "UI": ("user interaction", {"N": "none", "R": "required", "P": "passive", "A": "active"}),
}
IMPACT = {"N": "none", "L": "low", "H": "high"}
PKG_MANAGER = {
    "debian": "apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*",
    "ubuntu": "apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*",
    "alpine": "apk upgrade --no-cache",
    "redhat": "dnf -y upgrade && dnf clean all", "rocky": "dnf -y upgrade && dnf clean all",
    "alma": "dnf -y upgrade && dnf clean all", "centos": "yum -y update && yum clean all",
    "amazon": "dnf -y upgrade && dnf clean all", "oracle": "dnf -y upgrade && dnf clean all",
}
MAX_CAUSES = 40


# --------------------------------------------------------------------------- helpers

def explain_vector(vec: str) -> str:
    """'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' -> 'attack vector network, ...'."""
    parts = dict(p.split(":", 1) for p in vec.split("/") if ":" in p and not p.startswith("CVSS"))
    out = [f"{label} {names.get(parts[k], parts[k])}"
           for k, (label, names) in CVSS_METRICS.items() if k in parts]
    imp = [(n, parts.get(k) or parts.get("V" + k)) for n, k in (("C", "C"), ("I", "I"), ("A", "A"))]
    if any(v for _, v in imp):
        out.append("impact " + " ".join(f"{n}:{IMPACT.get(v, v or '?')}" for n, v in imp))
    return ", ".join(out)


def _vkey(v: str) -> list:
    """Natural sort key for version strings (good enough to pick the highest fixed version)."""
    v = re.sub(r"^\d+:", "", v.strip())  # deb epoch
    return [(0, int(t)) if t.isdigit() else (1, t) for t in re.findall(r"\d+|[A-Za-z]+", v)]


def needed_fix(installed: str, fixed_strings: list[str]) -> str:
    """Lowest version that fixes every CVE: per CVE pick the fixed version on the installed
    major line (else the lowest one offered), then take the highest of those."""
    picks = []
    major = (_vkey(installed) or [(0, -1)])[0]
    for fs in fixed_strings:
        cands = [c.strip() for c in fs.split(",") if c.strip()]
        if not cands:
            continue
        same = [c for c in cands if (_vkey(c) or [None])[0] == major
                and _vkey(c) > _vkey(installed)]
        picks.append(min(same or cands, key=_vkey))
    return max(picks, key=_vkey) if picks else ""


def _norm_step(text: str) -> str:
    t = re.sub(r"\s+#\s*buildkit\s*$", "", text.strip())
    t = re.sub(r"^/bin/sh -c (#\(nop\)\s*)?", "", t)
    t = re.sub(r"^(RUN|CMD|ENTRYPOINT) /bin/sh -c ", r"\1 ", t)
    t = re.sub(r"^(RUN|CMD|ENTRYPOINT) \|\d+ \S+=\S+ ", r"\1 ", t)  # buildkit ARG prefix
    return re.sub(r"\s+", " ", t).strip().lower()


def parse_dockerfile(path: Path) -> list[dict]:
    """Stages with their FROM image and instructions [(line_no, text)]."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    args, stages, buf, start = {}, [], "", 0
    for i, raw in enumerate(lines, 1):
        s = raw.strip()
        if not buf and (not s or s.startswith("#")):
            continue
        if not buf:
            start = i
        if s.endswith("\\"):
            buf += s[:-1].strip() + " "
            continue
        instr, buf = (buf + s).strip(), ""
        word = instr.split(None, 1)[0].upper()
        if word == "ARG" and not stages:
            m = re.match(r"(?i)ARG\s+(\w+)(?:=(\S*))?", instr)
            if m:
                args[m.group(1)] = (m.group(2) or "").strip("\"'")
        if word == "FROM":
            m = re.match(r"(?i)FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", instr)
            img = re.sub(r"\$\{?(\w+)\}?", lambda x: args.get(x.group(1), x.group(0)),
                         m.group(1)) if m else ""
            stages.append({"from": img, "alias": (m.group(2) or "") if m else "",
                           "from_line": i, "instructions": []})
        elif stages:
            stages[-1]["instructions"].append((start, instr))
    return stages


def _final_base(stages: list[dict]) -> tuple[str, list[tuple[int, str]]]:
    """Base image of the final stage (following FROM <earlier stage>) and its instructions."""
    if not stages:
        return "", []
    st = stages[-1]
    instrs = list(st["instructions"])
    seen = 0
    aliases = {s["alias"].lower(): s for s in stages if s["alias"]}
    base = st["from"]
    while base.lower() in aliases and seen < 10:
        parent = aliases[base.lower()]
        instrs = parent["instructions"] + instrs
        base, seen = parent["from"], seen + 1
    return base, instrs


def base_boundary(history: list[dict], base_ref: str) -> tuple[int, str]:
    """How many of the image's layers come from the base image, and how that was decided."""
    layers = [h for h in history if h["diff_id"]]
    if not layers:
        return 0, "unknown"
    if base_ref and base_ref.lower() != "scratch":
        r = redredoak._run(["docker", "image", "inspect", "-f", "{{json .RootFS.Layers}}", base_ref],
                          60, "docker image inspect")
        if r.returncode == 0:
            try:
                base_ids = json.loads(r.stdout) or []
            except json.JSONDecodeError:
                base_ids = []
            n = 0
            for a, b in zip(base_ids, (h["diff_id"] for h in layers)):
                if a != b:
                    break
                n += 1
            if n:
                return n, f"matched {base_ref} layer by layer"
    elif base_ref.lower() == "scratch":
        return 0, "FROM scratch"
    # heuristic: base images end with CMD/ENTRYPOINT; the last such step that still has
    # layers after it marks the end of the base image
    n_before, boundary = 0, None
    for h in history:
        if h["diff_id"]:
            n_before += 1
        elif re.search(r"\b(CMD|ENTRYPOINT)\b", h["created_by"]):
            if n_before < len(layers):
                boundary = n_before
    if boundary is not None:
        return boundary, "estimated from the image history (last CMD of the base image)"
    return 0, "unknown"


def _decl_regex(pkg: str) -> re.Pattern:
    parts = [re.escape(p) for p in re.split(r"[-_.]+", pkg) if p]
    return re.compile(r"(?<![\w.-])" + r"[-_.]".join(parts) + r"(?![\w-])", re.I)


def find_declarations(pkg: str, manifests: dict[str, str]) -> list[tuple[str, int, str]]:
    rx, hits = _decl_regex(pkg), []
    for rel, text in manifests.items():
        for i, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if s and not s.startswith(("#", "//")) and rx.search(s):
                hits.append((rel, i, s[:120]))
    return hits


def _load_report(scan_result: dict) -> dict:
    p = scan_result.get("report")
    if p and Path(p).exists():
        try:
            return json.loads(Path(p).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pass
    return {}


# --------------------------------------------------------------------------- analysis

def analyze(scan_result: dict, cfg: dict, dockerfile: Path | None = None,
            context: Path | None = None, vendored: dict[str, str] | None = None,
            include_all: bool = False) -> dict:
    report = _load_report(scan_result)
    history = report.get("history") or []
    findings = (report.get("findings") or []) if include_all else (scan_result.get("blocking") or [])
    osi = scan_result.get("os") or report.get("os") or {}
    family = (osi.get("family") or "").lower()

    stages = parse_dockerfile(dockerfile) if dockerfile else []
    base_ref, instrs = _final_base(stages)
    base_n, base_how = base_boundary(history, base_ref) if history else (0, "unknown")

    # layer index (1-based among real layers) -> step + Dockerfile line
    layers, n = {}, 0
    for h in history:
        if not h["diff_id"]:
            continue
        n += 1
        step = {"n": n, "diff_id": h["diff_id"], "created_by": h["created_by"],
                "size_mb": h.get("size_mb", 0), "origin": "base" if n <= base_n else "dockerfile",
                "dockerfile_line": None}
        if step["origin"] == "dockerfile":
            ns = _norm_step(h["created_by"])
            for ln, text in instrs:
                nt = _norm_step(text)
                if nt and (ns == nt or ns.startswith(nt[:60]) or nt.startswith(ns[:60])):
                    step["dockerfile_line"] = ln
                    break
        layers[h["diff_id"]] = step
    if base_n == 0 and layers and base_how == "unknown":
        for s in layers.values():
            s["origin"] = "unknown"

    manifests: dict[str, str] = {}
    if context and context.is_dir():
        import fixer  # lazy: fixer imports this module
        for p in fixer.find_manifests(context):
            try:
                manifests[p.relative_to(context).as_posix()] = p.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                pass

    vendored = vendored or {}
    groups: dict[tuple, dict] = {}
    for f in findings:
        key = (f["package"], f["installed"], f["pkg_class"], f.get("path", ""), f.get("layer", ""))
        g = groups.setdefault(key, {
            "package": f["package"], "installed": f["installed"], "class": f["pkg_class"],
            "type": f["pkg_type"], "path": f.get("path", ""), "layer": layers.get(f.get("layer", "")),
            "severity": f["severity"], "cvss": f.get("cvss"), "ids": [], "fixed_strings": [],
            "statuses": set()})
        g["ids"].append(f["id"])
        if RANK[f["severity"]] > RANK[g["severity"]]:
            g["severity"] = f["severity"]
        if (f.get("cvss") or 0) > (g["cvss"] or 0):
            g["cvss"] = f.get("cvss")
        if f.get("fixed"):
            g["fixed_strings"].append(f["fixed"])
        if f.get("status"):
            g["statuses"].add(f["status"])

    import fixer
    causes = []
    for g in groups.values():
        fix_to = needed_fix(g["installed"], g["fixed_strings"])
        layer = g["layer"]
        origin = layer["origin"] if layer else "unknown"
        decl = find_declarations(g["package"], manifests) if g["class"] == "language" else []
        bundled = fixer.is_pip_bundled({"pkg_class": g["class"], "pkg_type": g["type"],
                                        "path": g["path"], "package": g["package"],
                                        "installed": g["installed"]}, vendored)
        if g["class"] == "language" and "/setuptools/_vendor/" in "/" + (g["path"] or ""):
            kind = "setuptools-vendored"
            cause = "vendored inside setuptools (setuptools/_vendor), not installed by your app"
            action = ("upgrade setuptools to its newest release in the final stage, which vendors "
                      "fixed copies (`pip install --upgrade setuptools`); upgrading "
                      f"{g['package']} itself does not touch this copy")
        elif bundled:
            kind = "pip-vendored"
            cause = "vendored inside pip (pip/_vendor), not installed by your app"
            action = ("remove pip from the final stage (`RUN python -m pip uninstall -y pip`, after "
                      "the last pip install), or upgrade pip to a release that vendors "
                      f"{g['package']} {fix_to or '(fixed)'}")
        elif g["class"] == "os":
            kind = "base-os" if origin == "base" else "app-os" if origin == "dockerfile" else "os"
            cause = {"base-os": f"OS package inherited from the base image{' ' + base_ref if base_ref else ''}",
                     "app-os": "OS package installed by a step in your Dockerfile",
                     "os": "OS package"}[kind]
            up = PKG_MANAGER.get(family, "the distro's upgrade command")
            action = (f"upgrade {g['package']} to {fix_to} or later (`{up.split(' && rm')[0]}` "
                      "in the final stage, or a newer base image tag)") if fix_to else ""
            if g["package"] == "linux-libc-dev" or g["package"].endswith("-dev"):
                action += ("; or remove it (build headers are rarely needed at runtime: "
                           f"`apt-get purge -y --auto-remove {g['package']}`)") if action else ""
        else:
            if decl:
                kind = "direct"
                cause = "direct dependency, declared in " + ", ".join(f"{r}:{ln}" for r, ln, _ in decl[:3])
                action = (f"raise the pin in {decl[0][0]} to {g['package']}>={fix_to} (keep other "
                          "pins compatible with it)") if fix_to else ""
            elif origin == "base":
                kind = "base-lang"
                cause = "language package shipped with the base image"
                action = (f"upgrade it in a RUN step of the final stage (e.g. "
                          f"`pip install --upgrade '{g['package']}>={fix_to}'`)") if fix_to else ""
            else:
                kind = "transitive"
                cause = ("transitive dependency (not declared in any manifest"
                         + (" found" if manifests else "; pass -f/--context to check") + ")")
                action = (f"add an explicit constraint {g['package']}>={fix_to}, or upgrade the "
                          "package that pulls it in") if fix_to else ""
        if not action:
            st = "/".join(sorted(g["statuses"])) or "no fix"
            action = (f"no fixed version published ({st}); track it, or add a reasoned, expiring "
                      "entry to the ignore list")
        causes.append({
            "package": g["package"], "installed": g["installed"], "class": g["class"],
            "type": g["type"], "path": g["path"], "severity": g["severity"], "cvss": g["cvss"],
            "count": len(g["ids"]), "ids": g["ids"][:8], "fix_to": fix_to, "kind": kind,
            "cause": cause, "action": action, "declared": decl[:3],
            "layer": ({k: layer[k] for k in ("n", "origin", "created_by", "dockerfile_line")}
                      if layer else None)})
    causes.sort(key=lambda c: (-RANK[c["severity"]], -c["count"], c["package"]))

    by_origin = {"base image": 0, "your Dockerfile": 0, "pip (vendored)": 0, "unknown layer": 0}
    for c in causes:
        k = ("pip (vendored)" if c["kind"] in ("pip-vendored", "setuptools-vendored") else
             "base image" if c["layer"] and c["layer"]["origin"] == "base" else
             "your Dockerfile" if c["layer"] and c["layer"]["origin"] == "dockerfile" else
             "unknown layer")
        by_origin[k] += c["count"]

    layer_rows: dict[int, dict] = {}
    for c in causes:
        if c["layer"]:
            row = layer_rows.setdefault(c["layer"]["n"], {**c["layer"], "packages": 0, "findings": 0,
                                                          "CRITICAL": 0, "HIGH": 0})
            row["packages"] += 1
            row["findings"] += c["count"]
            if c["severity"] in ("CRITICAL", "HIGH"):
                row[c["severity"]] += 1

    details = sorted(findings, key=lambda f: (-RANK[f["severity"]], -(f.get("cvss") or 0)))
    return {
        "image": scan_result.get("image", ""), "image_id": scan_result.get("image_id", ""),
        "os": osi, "eol": bool(osi.get("eol")), "base_image": base_ref,
        "base_layers": base_n, "base_how": base_how, "total_layers": n,
        "policy": scan_result.get("policy", ""), "scope": "all findings" if include_all else "blocking",
        "findings": len(findings), "by_origin": by_origin, "layers": sorted(layer_rows.values(),
                                                                          key=lambda r: r["n"]),
        "causes": causes, "plan": fix_plan(causes, osi, base_ref, family),
        "details": [{k: f.get(k) for k in ("id", "severity", "cvss", "cvss_vector", "cvss_source",
                                           "package", "installed", "fixed", "status", "cwe",
                                           "published", "source", "title", "description", "url",
                                           "path")} for f in details[:50]],
    }


def fix_plan(causes: list[dict], osi: dict, base_ref: str, family: str) -> list[str]:
    plan = []
    if osi.get("eol"):
        plan.append(f"{osi.get('family')} {osi.get('version')} is END OF LIFE and gets no security "
                    "fixes: move the base image to a supported release of the distro.")
    os_c = [c for c in causes if c["class"] == "os" and c["fix_to"]]
    if os_c:
        n = sum(c["count"] for c in os_c)
        up = PKG_MANAGER.get(family, "the distro's upgrade command")
        plan.append(f"OS packages ({len(os_c)} package{'s' if len(os_c) != 1 else ''}, {n} findings): rebuild on the newest patch "
                    f"tag of {base_ref or 'the base image'} with `docker build --pull`, and add "
                    f"`RUN {up}` right after FROM in the final stage.")
        dev = [c["package"] for c in os_c if c["package"].endswith("-dev")]
        if dev:
            plan.append("Build headers in the runtime image (" + ", ".join(sorted(set(dev))[:5])
                        + "): remove them, or use a multi-stage build so they never ship.")
    direct = [c for c in causes if c["kind"] == "direct" and c["fix_to"]]
    by_file: dict[str, list[str]] = {}
    for c in direct:
        by_file.setdefault(c["declared"][0][0], []).append(f"{c['package']}>={c['fix_to']}")
    for f, pins in by_file.items():
        plan.append(f"{f}: raise " + ", ".join(dict.fromkeys(pins))
                    + " (raise any pins that constrain these too).")
    trans = [c for c in causes if c["kind"] == "transitive" and c["fix_to"]]
    if trans:
        plan.append("Transitive packages: add constraints " + ", ".join(
            dict.fromkeys(f"{c['package']}>={c['fix_to']}" for c in trans)) + ".")
    base_l = [c for c in causes if c["kind"] == "base-lang" and c["fix_to"]]
    if base_l:
        plan.append("Tools shipped by the base image: upgrade " + ", ".join(
            dict.fromkeys(f"{c['package']}>={c['fix_to']}" for c in base_l)) + " in a RUN step.")
    if any(c["kind"] == "setuptools-vendored" for c in causes):
        plan.append("Copies vendored inside setuptools: upgrade setuptools to its newest release "
                    "in the final stage (`pip install --upgrade setuptools`).")
    if any(c["kind"] == "pip-vendored" for c in causes):
        plan.append("pip's vendored copies: uninstall pip in the final stage after the last "
                    "pip install (`RUN python -m pip uninstall -y pip`).")
    nofix = [c for c in causes if not c["fix_to"]]
    if nofix:
        plan.append(f"{len(nofix)} package(s) have no published fix yet: track them or add "
                    "reasoned, expiring ignore entries.")
    return plan


# --------------------------------------------------------------------------- output

def _where(c: dict) -> str:
    lay = c["layer"]
    if not lay:
        return "layer unknown"
    src = {"base": "base image", "dockerfile": "your Dockerfile", "unknown": "?"}[lay["origin"]]
    line = f" (Dockerfile line {lay['dockerfile_line']})" if lay.get("dockerfile_line") else ""
    return f"layer #{lay['n']}, {src}{line}: {lay['created_by'][:90]}"


def format_report(a: dict, details: int = 10, max_causes: int = MAX_CAUSES) -> str:
    bar = "=" * 78
    osi = a["os"]
    out = [bar, f"ROOT CAUSE REPORT  {a['image']}",
           "deterministic: Trivy vulnerability databases + image history + Dockerfile/manifests "
           "(no AI)", bar,
           f"  image id:    {a['image_id'][:19]}",
           f"  os:          {osi.get('family', '?')} {osi.get('version', '?')}"
           + ("   ** END OF LIFE: no more security updates **" if a["eol"] else ""),
           f"  base image:  {a['base_image'] or '(no Dockerfile given)'}"
           + (f"  -> layers 1-{a['base_layers']} of {a['total_layers']} ({a['base_how']})"
              if a["base_layers"] else f"  ({a['base_how']})"),
           f"  policy:      {a['policy']}",
           f"  {a['scope']}: {a['findings']} findings from {len(a['causes'])} root causes "
           "(one per vulnerable package)"]
    origin = ", ".join(f"{k} {v}" for k, v in a["by_origin"].items() if v)
    if origin:
        out.append(f"  introduced by: {origin}")

    if a["layers"]:
        out += ["", "WHERE THEY COME FROM (layers that add vulnerable packages)",
                f"  {'LAYER':<6}{'FROM':<11}{'PKGS':>5}{'CVES':>7}{'CRIT':>6}{'HIGH':>6}  STEP"]
        for r in a["layers"]:
            src = {"base": "base", "dockerfile": "Dockerfile"}.get(r["origin"], "?")
            out.append(f"  #{r['n']:<5}{src:<11}{r['packages']:>5}{r['findings']:>7}"
                       f"{r['CRITICAL']:>6}{r['HIGH']:>6}  {r['created_by'][:60]}")

    out += ["", "ROOT CAUSES (fix the package and every CVE listed under it goes away)"]
    for i, c in enumerate(a["causes"][:max_causes], 1):
        cv = f", max CVSS {c['cvss']:.1f}" if c["cvss"] else ""
        out += [f"  {i:>2}. {c['package']} {c['installed']}  [{c['class']}/{c['type']}]  "
                f"{c['severity']}, {c['count']} CVE{'s' if c['count'] != 1 else ''}{cv}",
                f"      cause:  {c['cause']}",
                f"      origin: {_where(c)}"]
        if c["path"]:
            out.append(f"      file:   {c['path']}")
        for rel, ln, text in c["declared"][:2]:
            out.append(f"      declared: {rel}:{ln}  {text}")
        out += [f"      fix:    {c['action']}",
                f"      cves:   {', '.join(c['ids'][:6])}" + (" ..." if c["count"] > 6 else "")]
    if len(a["causes"]) > max_causes:
        out.append(f"  ... {len(a['causes']) - max_causes} more root causes in the JSON report")

    if details and a["details"]:
        out += ["", f"TOP FINDINGS (detail, highest severity first; {min(details, len(a['details']))} "
                    f"of {a['findings']})"]
        for d in a["details"][:details]:
            cv = f"CVSS {d['cvss']:.1f}" if d.get("cvss") else "CVSS -"
            out.append(f"  {d['id']}  {d['severity']}  {cv}"
                       + (f" ({d['cvss_source']})" if d.get("cvss_source") else "")
                       + (f"  published {d['published']}" if d.get("published") else ""))
            out.append(f"      package {d['package']} {d['installed']} -> fixed in "
                       f"{d['fixed'] or 'not yet'}" + (f"  [{d['status']}]" if d.get("status") else ""))
            if d.get("cvss_vector"):
                out.append(f"      {explain_vector(d['cvss_vector'])}")
            if d.get("cwe"):
                out.append(f"      weakness: {', '.join(d['cwe'][:3])}")
            text = d.get("title") or ""
            desc = d.get("description") or ""
            if desc and desc[:60] not in text:
                text = (text + ". " if text else "") + desc
            if text:
                out.append(f"      {text[:220]}")
            if d.get("url"):
                out.append(f"      {d['url']}" + (f"  (source: {d['source']})" if d.get("source") else ""))

    if a["plan"]:
        out += ["", "RECOMMENDED FIX PLAN"]
        out += [f"  {i}. {p}" for i, p in enumerate(a["plan"], 1)]
    out.append(bar)
    return "\n".join(out)


def format_brief(a: dict, limit: int = 8) -> str:
    """Short version for the push hook."""
    out = [f"  root causes ({len(a['causes'])} packages; deterministic):"]
    for c in a["causes"][:limit]:
        lay = c["layer"]
        src = ({"base": "base image", "dockerfile": "Dockerfile"}.get(lay["origin"], "?")
               + (f" line {lay['dockerfile_line']}" if lay.get("dockerfile_line") else "")
               if lay else "?")
        out.append(f"    - {c['package']} {c['installed']} ({c['count']} CVEs, {c['severity']}, "
                   f"from {src}): {c['action'][:140]}")
    if len(a["causes"]) > limit:
        out.append(f"    ... {len(a['causes']) - limit} more")
    return "\n".join(out)


def prompt_summary(a: dict, limit: int = 40) -> str:
    """Root-cause lines for the repair model's prompt."""
    lines = []
    for c in a["causes"][:limit]:
        lay = c["layer"]
        where = (f"layer #{lay['n']} {lay['origin']}"
                 + (f" (Dockerfile line {lay['dockerfile_line']})" if lay.get("dockerfile_line") else "")
                 if lay else "layer ?")
        lines.append(f"- {c['package']} {c['installed']}: {c['cause']}; {where}; "
                     f"needs >= {c['fix_to'] or 'n/a'}; suggested: {c['action']}")
    return "\n".join(lines + ["Plan:"] + [f"* {p}" for p in a["plan"]])


def save(a: dict, cfg: dict, text: str) -> Path:
    d = redredoak.reports_dir(cfg) / redredoak._slug(a["image"] or "image")
    d.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    p = d / f"rootcause-{stamp}.json"
    p.write_text(json.dumps(a, indent=2), encoding="utf-8")
    p.with_suffix(".txt").write_text(text + "\n", encoding="utf-8")
    return p


REMAINING_FIELDS = ("id", "severity", "cvss", "package", "installed", "fixed", "pkg_class",
                    "pkg_type", "target", "path", "title", "url", "cwe", "published",
                    "cvss_vector", "description")


def format_remaining(image: str, remaining: list[dict], causes: list[dict] | None = None,
                     nonblocking: int | None = None, report: str = "", max_pkgs: int = 15,
                     per_pkg: int = 5) -> str:
    """End-of-run summary: every vulnerability that still blocks the image, grouped by package,
    with its details and what to do about it (deterministic, no AI)."""
    bar = "=" * 78
    if not remaining:
        head = [bar, f"VULNERABILITIES STILL LEFT  {image}  none blocking the policy", bar]
        if nonblocking:
            head.append(f"  {nonblocking} lower-severity or unfixable finding(s) remain below the "
                        "policy threshold (see the JSON report)." + (f"\n  report: {report}" if report else ""))
            head.append(bar)
        return "\n".join(head)
    by_sev: dict[str, int] = {}
    for f in remaining:
        by_sev[f.get("severity", "UNKNOWN")] = by_sev.get(f.get("severity", "UNKNOWN"), 0) + 1
    sev_txt = ", ".join(f"{s} {n}" for s, n in sorted(by_sev.items(),
                                                       key=lambda kv: -redredoak.RANK.get(kv[0], 0)))
    groups: dict[tuple[str, str], list[dict]] = {}
    for f in remaining:
        groups.setdefault((f.get("package", "?"), f.get("installed", "")), []).append(f)
    order = sorted(groups.items(), key=lambda kv: (
        -max(redredoak.RANK.get(f.get("severity"), 0) for f in kv[1]), -len(kv[1]), kv[0][0]))
    cause_of = {(c.get("package"), c.get("installed")): c for c in causes or []}
    out = [bar, f"VULNERABILITIES STILL LEFT  {image}", f"  {len(remaining)} blocking finding(s) "
           f"({sev_txt}) in {len(groups)} package(s)", bar]
    for (pkg, ver), fs in order[:max_pkgs]:
        fs = sorted(fs, key=lambda f: (-redredoak.RANK.get(f.get("severity"), 0),
                                       -(f.get("cvss") or 0), f.get("id", "")))
        need = needed_fix(ver, [f.get("fixed", "") for f in fs])
        kind = fs[0].get("pkg_type") or fs[0].get("pkg_class") or ""
        where = fs[0].get("path") or fs[0].get("target") or ""
        out.append(f"\n  {pkg} {ver}  ({kind}{', ' + where if where else ''})")
        out.append(f"    {len(fs)} CVE(s), worst {fs[0].get('severity')}"
                   + (f"; upgrade to >= {need} to clear all of them" if need else "; no fixed version yet"))
        c = cause_of.get((pkg, ver))
        if c:
            out.append(f"    why:  {c['cause']}")
            out.append(f"    fix:  {c['action']}")
        for f in fs[:per_pkg]:
            cv = f"{f['cvss']:.1f}" if f.get("cvss") is not None else "  - "
            meta = [f"fixed in {f.get('fixed') or 'n/a'}"]
            if f.get("published"):
                meta.append(f"published {f['published']}")
            if f.get("cwe"):
                meta.append(", ".join(f["cwe"][:2]))
            out.append(f"    - {f.get('severity', ''):<8} {cv:>4}  {f.get('id', ''):<18} {'; '.join(meta)}")
            text = f.get("title") or f.get("description") or ""
            if text:
                out.append(f"        {text[:160]}")
            if f.get("cvss_vector"):
                out.append(f"        {explain_vector(f['cvss_vector'])}")
            if f.get("url"):
                out.append(f"        {f['url']}")
        if len(fs) > per_pkg:
            out.append(f"    ... {len(fs) - per_pkg} more CVE(s) in {pkg}: "
                       + ", ".join(f.get("id", "") for f in fs[per_pkg:per_pkg + 8])
                       + (" ..." if len(fs) > per_pkg + 8 else ""))
    if len(order) > max_pkgs:
        rest = order[max_pkgs:]
        out.append(f"\n  ... {len(rest)} more package(s), {sum(len(fs) for _, fs in rest)} finding(s): "
                   + ", ".join(p for (p, _), _ in rest[:12]) + (" ..." if len(rest) > 12 else ""))
    if nonblocking:
        out.append(f"\n  plus {nonblocking} lower-severity or unfixable finding(s) below the policy threshold.")
    out.append("\n  next: rerun with more --attempts, apply the fixes above by hand, or add a "
               "reasoned, expiring entry to the ignore list.")
    if report:
        out.append(f"  full list: {report}")
    out.append(bar)
    return "\n".join(out)
