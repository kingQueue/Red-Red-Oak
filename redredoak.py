#!/usr/bin/env python3
"""Local container image vulnerability scanner.

A local stand-in for GCP Artifact Analysis container scanning. It uses Trivy as the
engine (a native `trivy` binary if one is on PATH, otherwise the aquasec/trivy
container) and adds what GCP gives you on top of it:

  * OS-package and language-package vulnerabilities (Debian, Ubuntu, Alpine, RHEL...,
    plus Java, Go, Python, Node, Ruby, Rust, PHP, .NET)
  * severity, CVSS score and whether a fix is available for every finding
  * an SBOM (CycloneDX) for each scanned image
  * a history of scans and `rescan`, the local equivalent of continuous analysis
  * a policy gate (exit code 1) so a push can be blocked before it happens

Standard library only. Exit codes: 0 = passed, 1 = blocked by policy, 2 = scan error.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CONFIG_PATH = Path(os.environ.get("REDREDOAK_CONFIG", ROOT / "redredoak.config.json"))

SEVERITIES = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}
REPORT_SCHEMA = 2  # bump when the stored report format changes (older cached reports are rescanned)

DEFAULTS: dict = {
    "enabled": True,
    "engine": "auto",                    # auto | native | docker
    "trivy_image": "aquasec/trivy:latest",  # pin a digest here for reproducible scans
    "fail_on": "HIGH",                   # block at this severity and above
    "fixable_only": True,                # only block on findings that have a fix
    "pkg_types": "os,library",
    "reports_dir": "reports",
    "cache_hours": 6,                    # reuse findings for an unchanged image ID
    "sbom": True,
    "block_eol_os": True,                # block images whose OS no longer gets security fixes
    "timeout_sec": 900,
    "ollama_url": "http://127.0.0.1:11434",
    "fix_provider": "ollama",            # ollama | openai (any OpenAI-compatible API) | anthropic
    "fix_model": "",                     # empty: ollama picks the first installed of fix_models
    "fix_base_url": "",                  # empty: ollama_url / the provider's public endpoint
    "fix_api_key_env": "",               # env var holding the key (default OPENAI_API_KEY / ANTHROPIC_API_KEY)
    "fix_models": ["qwen3-coder:30b", "qwen3:30b-a3b-instruct-2507-q4_K_M", "qwen4:latest"],
    "fix_num_ctx": 32768,
    "fix_max_tokens": 16000,
    "fix_temperature": 0.1,
    "fix_model_timeout_sec": 900,
    "fix_max_attempts": 4,
    "fix_build_timeout_sec": 1800,
    "fix_remove_pip_at_runtime": True,
    "fix_rules": True,                   # try rule-based fixes (no AI) before asking a model
    "fix_smoke": True,                   # rebuilt image must still run before it is accepted
    "fix_allow_code": False,             # also let the model edit application source files
    "fix_smoke_seconds": 8,
    "fix_smoke_cmd": "",                 # command that must exit 0 in the rebuilt image
    "fix_generate_tests": True,          # model-made library upgrades come with unit + functional tests
    "fix_tests_dir": "tests/redredoak",  # where those tests are written (inside the build context)
    "fix_test_attempts": 3,              # tries to get tests that pass on the original image
    "fix_test_timeout_sec": 600,
    "fix_test_cmd": "",                  # your own test command, run inside the rebuilt image too
    "ignore": [],                        # [{"id": "CVE-..", "reason": "..", "expires": "YYYY-MM-DD", "image": "glob"}]
}


class ScanError(Exception):
    pass


# --------------------------------------------------------------------------- config

def load_config(path: Path = CONFIG_PATH) -> dict:
    cfg = dict(DEFAULTS)
    if path.exists():
        try:
            cfg.update(json.loads(path.read_text(encoding="utf-8")))
        except json.JSONDecodeError as e:
            raise ScanError(f"{path} is not valid JSON: {e}") from e
    cfg["fail_on"] = str(cfg["fail_on"]).upper()
    if cfg["fail_on"] not in RANK:
        raise ScanError(f"fail_on must be one of {SEVERITIES}, got {cfg['fail_on']!r}")
    return cfg


def reports_dir(cfg: dict) -> Path:
    p = Path(cfg["reports_dir"])
    return p if p.is_absolute() else ROOT / p


# --------------------------------------------------------------------------- docker / trivy

def _run(cmd: list[str], timeout: int, what: str) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout)
    except FileNotFoundError as e:
        raise ScanError(f"{what}: '{cmd[0]}' was not found on PATH") from e
    except subprocess.TimeoutExpired as e:
        raise ScanError(f"{what} timed out after {timeout}s") from e


def docker_ok() -> tuple[bool, str]:
    try:
        r = _run(["docker", "info", "--format", "{{.ServerVersion}}"], 30, "docker info")
    except ScanError as e:
        return False, str(e)
    if r.returncode != 0:
        return False, (r.stderr.strip().splitlines() or ["docker daemon is not reachable"])[-1]
    return True, r.stdout.strip()


def pick_engine(cfg: dict) -> str:
    eng = cfg["engine"]
    if eng == "native" or (eng == "auto" and shutil.which("trivy")):
        return "native"
    return "docker"


def trivy_cmd(cfg: dict, args: list[str]) -> list[str]:
    if pick_engine(cfg) == "native":
        return ["trivy", *args, "--cache-dir", str(ROOT / ".cache" / "trivy")]
    return ["docker", "run", "--rm",
            "-v", "/var/run/docker.sock:/var/run/docker.sock",
            "-v", "redredoak-trivy-cache:/root/.cache/",
            cfg["trivy_image"], *args]


def inspect_image(image: str) -> dict:
    r = _run(["docker", "image", "inspect", image], 60, "docker image inspect")
    if r.returncode != 0:
        raise ScanError(f"image '{image}' is not in the local Docker engine "
                        f"(build or pull it first): {r.stderr.strip()}")
    info = json.loads(r.stdout)[0]
    return {
        "id": info.get("Id", ""),
        "repo_tags": info.get("RepoTags") or [],
        "repo_digests": info.get("RepoDigests") or [],
        "created": info.get("Created", ""),
        "os": info.get("Os", ""),
        "arch": info.get("Architecture", ""),
        "size_mb": round((info.get("Size") or 0) / 1_048_576, 1),
    }


def local_tags(repo: str) -> list[str]:
    r = _run(["docker", "image", "ls", repo, "--format", "{{.Repository}}:{{.Tag}}"], 60,
             "docker image ls")
    return [t for t in r.stdout.split() if not t.endswith(":<none>")]


def run_trivy_json(cfg: dict, image: str) -> dict:
    args = ["image", "--format", "json", "--quiet", "--scanners", "vuln",
            "--pkg-types", cfg["pkg_types"], "--image-src", "docker", image]
    r = _run(trivy_cmd(cfg, args), int(cfg["timeout_sec"]), "trivy scan")
    if r.returncode != 0:
        raise ScanError(f"trivy failed (exit {r.returncode}): {r.stderr.strip()[-1500:]}")
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError as e:
        raise ScanError(f"trivy returned non-JSON output: {r.stdout[:300]!r}") from e


def run_trivy_sbom(cfg: dict, image: str, out: Path) -> Path | None:
    args = ["image", "--format", "cyclonedx", "--quiet", "--image-src", "docker", image]
    r = _run(trivy_cmd(cfg, args), int(cfg["timeout_sec"]), "trivy sbom")
    if r.returncode != 0 or not r.stdout.strip():
        return None
    out.write_text(r.stdout, encoding="utf-8")
    return out


# --------------------------------------------------------------------------- findings

def _cvss(v: dict) -> float | None:
    scores = []
    for src, data in (v.get("CVSS") or {}).items():
        s = data.get("V3Score") or data.get("V40Score") or data.get("V2Score")
        if s:
            scores.append((0 if src == "nvd" else 1, float(s)))
    if not scores:
        return None
    nvd = [s for k, s in scores if k == 0]
    return nvd[0] if nvd else max(s for _, s in scores)


def _cvss_vector(v: dict) -> dict:
    cv = v.get("CVSS") or {}
    for src in ["nvd", *[k for k in cv if k != "nvd"]]:
        d = cv.get(src) or {}
        vec = d.get("V3Vector") or d.get("V40Vector") or d.get("V2Vector")
        if vec:
            return {"cvss_vector": vec, "cvss_source": src}
    return {"cvss_vector": "", "cvss_source": ""}


def image_history(report: dict) -> list[dict]:
    """The image's build history, oldest first; each layer-producing step carries its diff ID,
    so a finding's layer can be traced to the Dockerfile instruction that created it."""
    meta = report.get("Metadata") or {}
    ic = meta.get("ImageConfig") or {}
    diff_ids = list((ic.get("rootfs") or {}).get("diff_ids") or meta.get("DiffIDs") or [])
    sizes = {l.get("DiffID"): l.get("Size") or 0 for l in meta.get("Layers") or []}
    out, i = [], 0
    for h in ic.get("history") or []:
        empty = bool(h.get("empty_layer"))
        did = "" if empty or i >= len(diff_ids) else diff_ids[i]
        if not empty:
            i += 1
        out.append({"created_by": re.sub(r"\s+", " ", h.get("created_by") or "").strip()[:400],
                    "empty": empty, "diff_id": did,
                    "size_mb": round(sizes.get(did, 0) / 1_048_576, 1) if did else 0})
    return out


def os_info(report: dict) -> dict:
    o = (report.get("Metadata") or {}).get("OS") or {}
    return {"family": o.get("Family", ""), "version": o.get("Name", ""), "eol": bool(o.get("EOSL"))}


def normalize(report: dict) -> list[dict]:
    """Flatten a Trivy JSON report into GCP-style findings."""
    seen, out = set(), []
    for res in report.get("Results") or []:
        klass = "os" if res.get("Class") == "os-pkgs" else "language"
        for v in res.get("Vulnerabilities") or []:
            key = (v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"),
                   res.get("Target"))
            if key in seen:
                continue
            seen.add(key)
            sev = (v.get("Severity") or "UNKNOWN").upper()
            out.append({
                "id": v.get("VulnerabilityID", ""),
                "severity": sev if sev in RANK else "UNKNOWN",
                "cvss": _cvss(v),
                "package": v.get("PkgName", ""),
                "installed": v.get("InstalledVersion", ""),
                "fixed": v.get("FixedVersion") or "",
                "pkg_class": klass,
                "pkg_type": res.get("Type", ""),
                "target": res.get("Target", ""),
                "path": v.get("PkgPath", ""),
                "title": (v.get("Title") or v.get("Description") or "")[:200],
                "url": v.get("PrimaryURL", ""),
                "status": v.get("Status", ""),
                "layer": (v.get("Layer") or {}).get("DiffID", ""),
                **_cvss_vector(v),
                "cwe": v.get("CweIDs") or [],
                "published": (v.get("PublishedDate") or "")[:10],
                "source": (v.get("DataSource") or {}).get("Name", ""),
                "description": re.sub(r"\s+", " ", v.get("Description") or "")[:400],
            })
    out.sort(key=lambda f: (-RANK[f["severity"]], -(f["cvss"] or 0), f["package"], f["id"]))
    return out


def _ignore_entry(f: dict, image: str, cfg: dict, today: dt.date) -> dict | None:
    for e in cfg.get("ignore") or []:
        if e.get("id") != f["id"]:
            continue
        if e.get("package") and e["package"] != f["package"]:
            continue
        if not fnmatch.fnmatch(image, e.get("image", "*")):
            continue
        exp = e.get("expires")
        if exp and dt.date.fromisoformat(exp) < today:
            continue  # expired exceptions stop applying
        return e
    return None


def apply_policy(findings: list[dict], cfg: dict, image: str,
                 today: dt.date | None = None) -> tuple[list[dict], list[dict]]:
    today = today or dt.date.today()
    floor = RANK[cfg["fail_on"]]
    blocking, ignored = [], []
    for f in findings:
        if RANK[f["severity"]] < floor:
            continue
        if cfg.get("fixable_only", True) and not f["fixed"]:
            continue
        e = _ignore_entry(f, image, cfg, today)
        if e:
            ignored.append({**f, "ignore_reason": e.get("reason", "")})
        else:
            blocking.append(f)
    return blocking, ignored


def counts(findings: list[dict]) -> dict:
    c = {s: {"total": 0, "fixable": 0} for s in reversed(SEVERITIES)}
    for f in findings:
        c[f["severity"]]["total"] += 1
        c[f["severity"]]["fixable"] += bool(f["fixed"])
    return c


def counts_line(c: dict) -> str:
    return ", ".join(f"{s.lower()} {v['total']} ({v['fixable']} fixable)"
                     for s, v in c.items() if s != "UNKNOWN" or v["total"])


# --------------------------------------------------------------------------- history

def _slug(image: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", image).strip("_")[:120] or "image"


def _index_path(cfg: dict) -> Path:
    return reports_dir(cfg) / "index.jsonl"


def read_index(cfg: dict) -> list[dict]:
    p = _index_path(cfg)
    if not p.exists():
        return []
    rows = []
    for line in p.read_text(encoding="utf-8").splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return rows


def cached_findings(cfg: dict, image_id: str) -> tuple[list[dict], str, dict] | None:
    hours = float(cfg.get("cache_hours") or 0)
    if hours <= 0:
        return None
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours)
    for row in reversed(read_index(cfg)):
        if row.get("image_id") != image_id:
            continue
        if dt.datetime.fromisoformat(row["scanned_at"]) < cutoff:
            return None
        rp = Path(row["report"])
        if rp.exists():
            data = json.loads(rp.read_text(encoding="utf-8"))
            if data.get("schema", 1) < REPORT_SCHEMA:
                return None
            return data["findings"], str(rp), data.get("os") or {}
        return None
    return None


# --------------------------------------------------------------------------- scan

def scan(image: str, cfg: dict, use_cache: bool = True, sbom: bool | None = None) -> dict:
    ok, msg = docker_ok()
    if not ok:
        raise ScanError(f"Docker is not running ({msg}). Start Docker Desktop and retry.")
    meta = inspect_image(image)
    engine = pick_engine(cfg)

    hit = cached_findings(cfg, meta["id"]) if use_cache else None
    if hit:
        findings, report_path, osi = hit
        sbom_path, cached = None, True
    else:
        raw = run_trivy_json(cfg, image)
        findings, osi = normalize(raw), os_info(raw)
        cached = False
        now = dt.datetime.now(dt.timezone.utc)
        d = reports_dir(cfg) / _slug(image)
        d.mkdir(parents=True, exist_ok=True)
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        report_path = str(d / f"{stamp}.json")
        sbom_path = None
        if cfg.get("sbom", True) if sbom is None else sbom:
            sp = run_trivy_sbom(cfg, image, d / f"{stamp}.cdx.json")
            sbom_path = str(sp) if sp else None
        Path(report_path).write_text(json.dumps({
            "schema": REPORT_SCHEMA, "image": image, "image_meta": meta,
            "scanned_at": now.isoformat(), "engine": engine, "os": osi,
            "counts": counts(findings), "sbom": sbom_path, "history": image_history(raw),
            "findings": findings}, indent=2), encoding="utf-8")
        with _index_path(cfg).open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"image": image, "image_id": meta["id"],
                                 "scanned_at": now.isoformat(), "report": report_path}) + "\n")

    blocking, ignored = apply_policy(findings, cfg, image)
    eol_block = bool(osi.get("eol")) and cfg.get("block_eol_os", True)
    return {
        "image": image, "image_id": meta["id"], "engine": engine, "cached": cached,
        "counts": counts(findings), "total": len(findings),
        "blocking": blocking, "ignored": ignored, "os": osi, "eol_block": eol_block,
        "passed": not blocking and not eol_block,
        "policy": f"block on {cfg['fail_on']}+"
                  + (" with a fix available" if cfg.get("fixable_only", True) else ""),
        "report": report_path, "sbom": sbom_path,
    }


def format_findings(rows: list[dict], limit: int = 25) -> str:
    if not rows:
        return "  (none)"
    lines = [f"  {'SEVERITY':<9} {'CVSS':>4}  {'ID':<20} {'PACKAGE':<28} {'INSTALLED':<20} FIXED IN"]
    for f in rows[:limit]:
        cv = f"{f['cvss']:.1f}" if f["cvss"] is not None else "-"
        lines.append(f"  {f['severity']:<9} {cv:>4}  {f['id']:<20} {f['package'][:28]:<28} "
                     f"{f['installed'][:20]:<20} {f['fixed'] or '-'}")
    if len(rows) > limit:
        lines.append(f"  ... and {len(rows) - limit} more (see the JSON report)")
    return "\n".join(lines)


def format_result(r: dict, verbose: bool = False) -> str:
    head = "PASS" if r["passed"] else "BLOCKED"
    out = [f"[{head}] {r['image']}  ({r['image_id'][:19]}, {r['engine']}"
           + (", cached" if r["cached"] else "") + ")",
           f"  {r['total']} vulnerabilities: {counts_line(r['counts'])}",
           f"  policy: {r['policy']}"]
    osi = r.get("os") or {}
    if osi.get("eol"):
        out.append(f"  END OF LIFE: {osi['family']} {osi['version']} no longer gets security "
                   "updates, so CVE results are incomplete. Move to a supported base image"
                   + ("." if r.get("eol_block") else " (allowed: block_eol_os is false)."))
    if r["blocking"]:
        out += [f"  {len(r['blocking'])} finding(s) violate the policy:",
                format_findings(r["blocking"])]
    if r["ignored"]:
        out.append(f"  {len(r['ignored'])} finding(s) allowed by the ignore list")
    out.append(f"  report: {r['report']}" + (f"\n  sbom:   {r['sbom']}" if r["sbom"] else ""))
    if verbose and r["passed"]:
        data = json.loads(Path(r["report"]).read_text(encoding="utf-8"))
        out += ["  all findings:", format_findings(data["findings"], limit=60)]
    return "\n".join(out)


# --------------------------------------------------------------------------- CLI

def cmd_scan(a, cfg) -> int:
    if a.fail_on:
        cfg["fail_on"] = a.fail_on.upper()
    if a.all_severities:
        cfg["fixable_only"] = False
    images: list[str] = []
    for img in a.images:
        images += (local_tags(img) or [img]) if a.all_tags else [img]
    rc = 0
    results = []
    for img in images:
        try:
            r = scan(img, cfg, use_cache=not a.no_cache, sbom=False if a.no_sbom else None)
        except ScanError as e:
            print(f"[ERROR] {img}: {e}", file=sys.stderr)
            rc = 2
            continue
        results.append(r)
        if not a.json:
            print(format_result(r, verbose=a.verbose))
        if not r["passed"] and rc == 0:
            rc = 1
    if a.json:
        print(json.dumps(results, indent=2))
    return rc


def cmd_rescan(a, cfg) -> int:
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=a.days)
    images = sorted({r["image"] for r in read_index(cfg)
                     if dt.datetime.fromisoformat(r["scanned_at"]) >= cutoff})
    if not images:
        print(f"No images scanned in the last {a.days} days.")
        return 0
    rc = 0
    for img in images:
        try:
            r = scan(img, cfg, use_cache=False, sbom=False)
        except ScanError as e:
            print(f"[SKIP] {img}: {e}")
            continue
        print(format_result(r))
        if not r["passed"]:
            rc = 1
    return rc


def cmd_db_update(a, cfg) -> int:
    for flag in ("--download-db-only", "--download-java-db-only"):
        r = _run(trivy_cmd(cfg, ["image", flag]), int(cfg["timeout_sec"]), "trivy db update")
        print(f"{flag}: {'ok' if r.returncode == 0 else r.stderr.strip()[-500:]}")
        if r.returncode != 0:
            return 2
    return 0


def cmd_doctor(a, cfg) -> int:
    ok, msg = docker_ok()
    print(f"config:  {CONFIG_PATH} ({'found' if CONFIG_PATH.exists() else 'defaults'})")
    print(f"docker:  {'ok, server ' + msg if ok else 'NOT RUNNING: ' + msg}")
    eng = pick_engine(cfg)
    print(f"engine:  {eng}" + (f" ({cfg['trivy_image']})" if eng == "docker" else
                               f" ({shutil.which('trivy')})"))
    if ok or eng == "native":
        r = _run(trivy_cmd(cfg, ["--version"]), 600, "trivy --version")
        print("trivy:   " + (r.stdout.strip().replace("\n", " | ") if r.returncode == 0
                             else "FAILED " + r.stderr.strip()[-300:]))
    print(f"policy:  block on {cfg['fail_on']}+"
          + (" with a fix available" if cfg["fixable_only"] else "")
          + f"; {len(cfg['ignore'])} ignore entr{'y' if len(cfg['ignore']) == 1 else 'ies'}")
    prov = cfg.get("fix_provider") or "ollama"
    key_env = cfg.get("fix_api_key_env") or {"openai": "OPENAI_API_KEY",
                                             "anthropic": "ANTHROPIC_API_KEY",
                                             "gemini": "GEMINI_API_KEY"}.get(prov, "")
    print(f"repair:  provider {prov}, model {cfg.get('fix_model') or ('first installed of ' + ', '.join(cfg['fix_models']) if prov == 'ollama' else 'provider default')}"
          + (f", key ${key_env} {'set' if os.environ.get(key_env) else 'NOT set'}" if key_env else "")
          + "  (test it: redredoak.py model-check)")
    return 0 if ok else 2


def _model_parser() -> argparse.ArgumentParser:
    mp = argparse.ArgumentParser(add_help=False)
    g = mp.add_argument_group("repair model (local or cloud)")
    g.add_argument("--provider", choices=["ollama", "openai", "anthropic", "gemini"],
                   help="ollama (local, default) | openai (any OpenAI-compatible API, local or "
                        "cloud) | anthropic | gemini (Google, key $GEMINI_API_KEY)")
    g.add_argument("--model", help="model name/id (ollama default: first installed of fix_models; "
                                   "anthropic default: claude-opus-5-5; gemini default: gemini-3.5-flash-lite; openai: required)")
    g.add_argument("--base-url", help="API endpoint, e.g. http://127.0.0.1:11434, "
                   "https://api.openai.com/v1, http://localhost:1234/v1, https://openrouter.ai/api/v1")
    g.add_argument("--api-key", help="API key (prefer --api-key-env: a key typed on the command "
                                     "line ends up in shell history)")
    g.add_argument("--api-key-env", metavar="VAR", help="environment variable holding the key "
                   "(default OPENAI_API_KEY / ANTHROPIC_API_KEY)")
    g.add_argument("--num-ctx", type=int, help="context window for Ollama (default fix_num_ctx)")
    g.add_argument("--max-tokens", type=int, help="max output tokens (anthropic; default 16000)")
    g.add_argument("--temperature", type=float, help="sampling temperature (default 0.1)")
    g.add_argument("--model-timeout", type=int, help="seconds to wait for a reply (default 900)")
    return mp


def apply_model_args(a, cfg: dict) -> None:
    """CLI model flags override the config for this run only (nothing is written to disk)."""
    for attr, key in (("provider", "fix_provider"), ("model", "fix_model"),
                      ("base_url", "fix_base_url"), ("api_key_env", "fix_api_key_env"),
                      ("num_ctx", "fix_num_ctx"), ("max_tokens", "fix_max_tokens"),
                      ("temperature", "fix_temperature"), ("model_timeout", "fix_model_timeout_sec")):
        v = getattr(a, attr, None)
        if v is not None:
            cfg[key] = v
    if getattr(a, "provider", None) and not getattr(a, "base_url", None):
        cfg["fix_base_url"] = ""  # a provider switch must not inherit another provider's URL
    if getattr(a, "api_key", None):
        cfg["_api_key"] = a.api_key


def cmd_report(a, cfg) -> int:
    import rootcause
    r = scan(a.image, cfg, use_cache=not a.no_cache, sbom=False)
    dockerfile = Path(a.dockerfile) if a.dockerfile else None
    context = Path(a.context) if a.context else (dockerfile.resolve().parent if dockerfile else None)
    vendored = {}
    if r["blocking"] or a.all:
        import fixer
        vendored = fixer.pip_vendored(a.image)
    an = rootcause.analyze(r, cfg, dockerfile, context, vendored, include_all=a.all)
    text = rootcause.format_report(an, details=a.details)
    path = rootcause.save(an, cfg, text)
    if a.json:
        print(json.dumps(an, indent=2))
    else:
        print(format_result(r))
        print(text)
        print(f"root-cause report: {path} (+ .txt)")
    return 0 if r["passed"] else 1


CI_TEMPLATE = """# Red Red Oak: scan every Docker image in this repository, with approval gates.
# Added by `redredoak.py ci-init`. Runs only when the repository has a Dockerfile.
# Setup: Settings > Environments > `redredoak-fix` and `redredoak-push`, each with you as a
# required reviewer. Optional: GEMINI_API_KEY secret on redredoak-fix (AI for what the rules
# can't fix), REGISTRY_IMAGE variable + GCP_WORKLOAD_IDENTITY_PROVIDER / GCP_SERVICE_ACCOUNT
# secrets to push. Docs: https://github.com/kingQueue/Red-Red-Oak#cicd-github-actions
name: redredoak

on:
  push:
    branches: [{branches}]
  workflow_dispatch:

permissions:
  contents: write   # the fix job pushes a redredoak/fix-* branch
  actions: read     # approval jobs check their environment has required reviewers
  id-token: write   # keyless Google Cloud auth for the push

concurrency:
  group: redredoak-${{{{ github.ref }}}}
  cancel-in-progress: false

jobs:
  redredoak:
    uses: kingQueue/Red-Red-Oak/.github/workflows/redredoak.yml@{ref}
{with_block}    secrets: inherit
"""


def cmd_ci_init(a, cfg) -> int:
    """Write .github/workflows/redredoak.yml into another repository."""
    import ci_detect
    root = Path(a.repo).resolve()
    if not root.is_dir():
        raise ScanError(f"not a folder: {root}")
    target = root / ".github" / "workflows" / "redredoak.yml"
    if target.exists() and not a.force:
        raise ScanError(f"{target} already exists (pass --force to replace it)")
    found = ci_detect._list(a.dockerfiles) or ci_detect.find(root, ci_detect._list(ci_detect.DEFAULT_EXCLUDE))
    with_lines = [f"      redredoak_ref: {a.ref}"] if a.ref != "v1" else []
    if a.dockerfiles:
        with_lines.append(f"      dockerfiles: {', '.join(ci_detect._list(a.dockerfiles))}")
    if a.push_branches != "prod":
        with_lines.append(f"      push_branches: {a.push_branches}")
    with_block = ("    with:\n" + "\n".join(with_lines) + "\n") if with_lines else ""
    text = CI_TEMPLATE.format(branches=", ".join(ci_detect._list(a.branches)), ref=a.ref,
                              with_block=with_block)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {target}")
    if found:
        imgs = ci_detect.plan(found, "", "<sha>", root.name, "", [])
        print("images it will scan:")
        for i in imgs:
            print(f"  {i['dockerfile']}  ->  {i['image']}")
    else:
        print("no Dockerfile found yet: the workflow will skip cleanly until you add one")
    print("""
next, on github.com in that repository:
  1. Settings > Environments > New environment `redredoak-fix`: tick Required reviewers, add yourself
  2. the same for `redredoak-push`
  3. optional: on redredoak-fix add the secret GEMINI_API_KEY (without it only the rule-based fixes run)
  4. optional, to push: variable REGISTRY_IMAGE and secrets GCP_WORKLOAD_IDENTITY_PROVIDER, GCP_SERVICE_ACCOUNT
then commit and push the workflow file.""")
    return 0


def cmd_model_check(a, cfg) -> int:
    import llm
    apply_model_args(a, cfg)
    client = llm.from_config(cfg)
    print(f"model:   {client.describe()}")
    secs, reply = client.ping()
    ok = reply.get("ok") is True
    print(f"reply:   {json.dumps(reply)} in {secs:.1f}s -> {'OK' if ok else 'unexpected reply'}")
    return 0 if ok else 2


def cmd_run(a, cfg) -> int:
    """Every step in one command, with a live status bar: preflight, database update, build (if
    needed), scan, root-cause report, then repair, rebuild, rescan and verify."""
    import fixer
    import progress
    dockerfile, context = fixer.fix_options(a, cfg)
    bar = progress.StatusBar(enabled=not a.no_progress)
    with bar:
        bar.stage("preflight")
        ok, msg = docker_ok()
        if not ok:
            raise ScanError(f"Docker is not running ({msg}). Start Docker Desktop and retry.")
        bar.log(f"docker: ok, server {msg}; engine: {pick_engine(cfg)}")

        if not a.skip_db_update:
            bar.stage("db")
            for flag in ("--download-db-only", "--download-java-db-only"):
                r = _run(trivy_cmd(cfg, ["image", flag]), int(cfg["timeout_sec"]), "trivy db update")
                if r.returncode != 0:  # not fatal: the scan fetches the database itself
                    bar.log(f"warning: trivy {flag} failed: {r.stderr.strip()[-300:]}", file=sys.stderr)

        exists = _run(["docker", "image", "inspect", a.image], 60,
                      "docker image inspect").returncode == 0
        if not dockerfile.is_file():
            raise ScanError(f"Dockerfile not found: {dockerfile.resolve()} (pass -f; for a scan and "
                            f"report without a Dockerfile use `report {a.image}`)")
        if a.build or not exists:
            bar.stage("build", a.image)
            bar.log(f"building {a.image} from {dockerfile}"
                    + ("" if exists else " (the image is not in the local Docker engine)"))
            ok, blog = fixer.docker_build(dockerfile, context, a.image,
                                          int(cfg.get("fix_build_timeout_sec", 1800)))
            if not ok:
                raise ScanError("docker build failed:\n" + blog[-1500:])

        s = fixer.repair(a.image, dockerfile, context, cfg, max_attempts=a.attempts,
                         retag=not a.no_retag, log=bar.log, stage=bar.stage)
        rc = fixer.print_summary(s, out=bar.log)
        bar.done({"nothing_to_fix": f"PASS: {a.image} meets the policy",
                  "report_only": "BLOCKED: root-cause report saved (no repair requested)",
                  "fixed": f"FIXED: {a.image} now meets the policy",
                  "partial": "PARTIAL: some findings fixed, the image still fails the policy",
                  "failed": "FAILED: no attempt improved the image"}[s["status"]])
    return rc


def main(argv: list[str] | None = None) -> int:
    global CONFIG_PATH
    p = argparse.ArgumentParser(prog="redredoak", description=__doc__.split("\n")[0])
    p.add_argument("--config", help="config file (default: redredoak.config.json next to this "
                                    "script, or $REDREDOAK_CONFIG)")
    p.add_argument("--no-banner", action="store_true", help="don't print the startup banner (the one-line advisory is still shown)")
    sub = p.add_subparsers(dest="cmd", required=True)
    model_args = _model_parser()

    s = sub.add_parser("scan", help="scan local images and apply the policy")
    s.add_argument("images", nargs="+")
    s.add_argument("--fail-on", choices=[x.lower() for x in SEVERITIES[1:]] + SEVERITIES[1:])
    s.add_argument("--all-severities", action="store_true",
                   help="also block on findings with no fix available")
    s.add_argument("-a", "--all-tags", action="store_true", help="scan every local tag of the repo")
    s.add_argument("--no-cache", action="store_true")
    s.add_argument("--no-sbom", action="store_true")
    s.add_argument("--json", action="store_true")
    s.add_argument("-v", "--verbose", action="store_true", help="list all findings")
    s.set_defaults(fn=cmd_scan)

    r = sub.add_parser("rescan", help="re-scan recently scanned images against today's CVE data")
    r.add_argument("--days", type=int, default=30)
    r.set_defaults(fn=cmd_rescan)

    rp = sub.add_parser("report", help="root-cause report for an image (deterministic, no AI)")
    rp.add_argument("image")
    rp.add_argument("-f", "--dockerfile", help="Dockerfile the image was built from (maps layers "
                    "to Dockerfile lines and finds the base image)")
    rp.add_argument("--context", help="build context to search for manifests (default: the "
                    "Dockerfile's folder)")
    rp.add_argument("--all", action="store_true", help="analyze every finding, not only blocking ones")
    rp.add_argument("--details", type=int, default=10, help="CVEs shown in detail (default 10)")
    rp.add_argument("--no-cache", action="store_true")
    rp.add_argument("--json", action="store_true")
    rp.set_defaults(fn=cmd_report)

    f = sub.add_parser("fix", parents=[model_args],
                       help="root-cause report, then repair (rules first, then a model), rebuild, rescan, verify")
    f.add_argument("image")
    f.add_argument("-f", "--dockerfile", default="Dockerfile")
    f.add_argument("--context", help="build context (default: the Dockerfile's folder)")
    f.add_argument("--report-only", action="store_true",
                   help="stop after the root-cause report (no model is contacted)")
    f.add_argument("--details", type=int, help="CVEs shown in detail in the report (default 10)")
    f.add_argument("--attempts", type=int, help="max repair attempts (default: fix_max_attempts)")
    f.add_argument("--smoke-cmd", help="command that must exit 0 inside the rebuilt image "
                   "(default: the image's own CMD must keep running)")
    f.add_argument("--no-smoke", action="store_true", help="skip the runtime check")
    f.add_argument("--test-cmd", help="your test command, run inside every rebuilt image before the "
                    "rescan (with the generated tests for changed libraries)")
    f.add_argument("--no-generated-tests", action="store_true",
                    help="don't have the model write tests for the libraries it upgrades")
    f.add_argument("--rules-only", "--no-ai", dest="rules_only", action="store_true",
                   help="only the rule-based fixes (no AI): no model is contacted")
    f.add_argument("--no-rules", action="store_true",
                   help="skip the rule-based fixes and go straight to the model")
    f.add_argument("--allow-code-edits", action="store_true",
                   help="also let the model edit application source files (for fixes that "
                        "need code changes, e.g. an API removed in the patched version)")
    f.add_argument("--no-retag", action="store_true",
                   help="leave the verified image as the candidate tag only")
    f.set_defaults(fn=lambda a, cfg: __import__("fixer").cmd_fix(a, cfg))

    rn = sub.add_parser("run", aliases=["all"], parents=[model_args],
                        help="every step in one command with a live status bar: preflight, DB "
                             "update, build if needed, scan, root-cause report, repair, verify")
    rn.add_argument("image")
    rn.add_argument("-f", "--dockerfile", default="Dockerfile")
    rn.add_argument("--context", help="build context (default: the Dockerfile's folder)")
    rn.add_argument("--build", action="store_true",
                    help="rebuild the image from the Dockerfile first (automatic if it is missing)")
    rn.add_argument("--skip-db-update", action="store_true",
                    help="don't refresh the vulnerability databases first")
    rn.add_argument("--report-only", action="store_true",
                    help="stop after the root-cause report (no model is contacted)")
    rn.add_argument("--details", type=int, help="CVEs shown in detail in the report (default 10)")
    rn.add_argument("--attempts", type=int, help="max repair attempts (default: fix_max_attempts)")
    rn.add_argument("--smoke-cmd", help="command that must exit 0 inside the rebuilt image")
    rn.add_argument("--no-smoke", action="store_true", help="skip the runtime check")
    rn.add_argument("--test-cmd", help="your test command, run inside every rebuilt image before the "
                    "rescan (with the generated tests for changed libraries)")
    rn.add_argument("--no-generated-tests", action="store_true",
                    help="don't have the model write tests for the libraries it upgrades")
    rn.add_argument("--rules-only", "--no-ai", dest="rules_only", action="store_true",
                   help="only the rule-based fixes (no AI): no model is contacted")
    rn.add_argument("--no-rules", action="store_true",
                   help="skip the rule-based fixes and go straight to the model")
    rn.add_argument("--allow-code-edits", action="store_true",
                   help="also let the model edit application source files (for fixes that "
                        "need code changes, e.g. an API removed in the patched version)")
    rn.add_argument("--no-retag", action="store_true",
                    help="leave the verified image as the candidate tag only")
    rn.add_argument("--no-progress", action="store_true", help="no status bar or stage lines")
    rn.set_defaults(fn=cmd_run)

    mc = sub.add_parser("model-check", parents=[model_args],
                        help="send a tiny request to the configured repair model")
    mc.set_defaults(fn=cmd_model_check)

    ci = sub.add_parser("ci-init", help="add the GitHub Actions workflow to another repository")
    ci.add_argument("repo", nargs="?", default=".", help="path to the repository (default: here)")
    ci.add_argument("--branches", default="develop, main, prod",
                    help="branches whose pushes run it (default: develop, main, prod)")
    ci.add_argument("--push-branches", default="prod",
                    help="branches where the push approval is offered (default: prod)")
    ci.add_argument("--dockerfiles", default="",
                    help="comma list of Dockerfiles (default: found automatically on every run)")
    ci.add_argument("--ref", default="v1", help="Red Red Oak version to use: a release tag like v1 or v1.2.0, or a branch (default: v1)")
    ci.add_argument("--force", action="store_true", help="replace an existing workflow file")
    ci.set_defaults(fn=cmd_ci_init)

    __import__("fixtests").add_parser(sub)
    aa = sub.add_parser("ai-audit", help="static audit of LLM/agent code (prompt injection, tool "
                        "permissions, secrets in prompts, eval gate, ...) plus malicious/typosquat "
                        "dependency checks; no Docker needed")
    __import__("aiaudit").add_arguments(aa)
    aa.set_defaults(fn=lambda a, cfg: __import__("aiaudit").cmd_ai_audit(a, {**cfg, "reports_dir": str(reports_dir(cfg))}))

    sub.add_parser("db-update", help="download the vulnerability databases").set_defaults(fn=cmd_db_update)
    sub.add_parser("doctor", help="check Docker, the engine and the config").set_defaults(fn=cmd_doctor)

    a = p.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):  # CVE text has non-ASCII; never crash on a cp1252 pipe
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    if a.config:
        CONFIG_PATH = Path(a.config)
    import banner
    if not (a.no_banner or getattr(a, "json", False) or os.environ.get("REDREDOAK_NO_BANNER")):
        banner.show()  # includes the advisory
    else:
        banner.show_advisory()  # stderr, so --json output on stdout stays valid
    try:
        cfg = load_config(CONFIG_PATH)
        if not cfg.get("enabled", True) and a.cmd == "scan":
            print("redredoak is disabled in the config; skipping.")
            return 0
        return a.fn(a, cfg)
    except ScanError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    # fixer/llm/rootcause `import redredoak`; make that this module so ScanError is one class
    sys.modules.setdefault("redredoak", sys.modules[__name__])
    sys.exit(main())
