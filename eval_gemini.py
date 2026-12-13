"""Live model evaluation: images the rule-based fixer can't repair, and whether the model can.

Each case in tests/gemini/ is built so the deterministic rules (autopatch.py) fall short:
  version-caps  ranges with upper caps (rules never rewrite ranges or caps)
  eol-buster    an end-of-life Debian base (rules can't pick a new release; apt fails)
  api-break     the patched library removed an API the app uses (needs a code change)

For every case the real repair runs (scan -> root-cause report -> rules -> model loop), on a
copy of the fixture, and the result is proven the usual way: rebuild, runtime check, rescan.

  python eval_gemini.py --rules-only     no key needed: proves the rules alone don't fix them
  python eval_gemini.py                  live: needs GEMINI_API_KEY (costs a few API calls)
  python eval_gemini.py --provider anthropic --case api-break

A case passes the live run when the rules did not fix everything and the final image is
FIXED by a model attempt. Exit code 0 only when every selected case passes. With no API key
the live run is skipped (exit 0) unless --require-key is given.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

import fixer
import llm
import redredoak

ROOT = Path(__file__).resolve().parent
CASES_DIR = ROOT / "tests" / "gemini"


def load_cases(names: list[str] | None) -> dict[str, dict]:
    cases = json.loads((CASES_DIR / "cases.json").read_text(encoding="utf-8"))
    if names:
        missing = [n for n in names if n not in cases]
        if missing:
            raise SystemExit(f"unknown case(s): {', '.join(missing)}; have: {', '.join(cases)}")
        cases = {n: cases[n] for n in names}
    return cases


def run_case(name: str, case: dict, a, work: Path) -> dict:
    src, ctx = CASES_DIR / name, work / name
    shutil.copytree(src, ctx)
    image = f"redredoak-eval/{name}:original"
    log_lines: list[str] = []

    def log(msg=""):
        line = f"[{name}] {msg}"
        log_lines.append(str(msg))
        print(line, flush=True)

    t0 = time.time()
    log(f"building the vulnerable original {image}")
    ok, build_log = fixer.docker_build(ctx / "Dockerfile", ctx, image, 1800)
    if not ok:
        return {"case": name, "passed": False, "error": "the fixture itself failed to build",
                "tail": build_log[-1500:], "seconds": round(time.time() - t0)}

    cfg = redredoak.load_config()
    cfg.update(case.get("config") or {})
    cfg["reports_dir"] = str(work / "reports")
    cfg["fix_rules"] = True
    if a.rules_only:
        cfg["_rules_only"] = True
    else:
        cfg["fix_provider"] = a.provider
        if a.model:
            cfg["fix_model"] = a.model
    if a.attempts:
        cfg["fix_max_attempts"] = a.attempts
    try:
        s = fixer.repair(image, ctx / "Dockerfile", ctx, cfg, retag=False, log=log)
    except redredoak.ScanError as e:
        return {"case": name, "passed": False, "error": str(e), "seconds": round(time.time() - t0)}

    rules = s.get("rules") or {}
    rules_fixed = rules.get("result") == "fixed everything"
    model_attempts = [x for x in s.get("attempts", []) if x.get("by") == "model"]
    won = next((x for x in model_attempts if not x.get("error") and x.get("blocking") == 0
                and not x.get("eol")), None)
    if a.rules_only:
        passed = s["status"] != "fixed"
        verdict = ("as expected: the rules alone could not fix it" if passed
                   else "UNEXPECTED: the rules fixed it, so this case does not test the model")
    else:
        passed = (not rules_fixed) and s["status"] == "fixed" and won is not None
        verdict = (f"fixed by the model on attempt {won['attempt']}" if passed
                   else "the rules fixed it on their own (case is not testing the model)" if rules_fixed
                   else f"NOT fixed: final status {s['status']}")
    return {
        "case": name, "passed": passed, "verdict": verdict, "why": case.get("why", ""),
        "status": s["status"], "rules": rules.get("result"), "rules_notes": rules.get("notes", []),
        "rules_left": rules.get("left", []), "model": s.get("model"),
        "attempts": [{k: x.get(k) for k in ("attempt", "by", "error", "blocking", "fixed",
                                            "introduced", "eol", "analysis", "fixups")}
                     for x in s.get("attempts", [])],
        "original_blocking": s.get("original_blocking"), "remaining": len(s.get("remaining", [])),
        "runtime_check": s.get("runtime_check"), "diff": s.get("diff", ""),
        "seconds": round(time.time() - t0),
    }


def markdown(results: list[dict], a) -> str:
    mode = "rules only (no AI)" if a.rules_only else f"live model: {a.provider}" + (
        f" / {a.model}" if a.model else "")
    out = [f"## Red Red Oak model evaluation ({mode})", "",
           "| Case | Result | Rules (no AI) | Final | Original blocking | Time |",
           "|---|---|---|---|---|---|"]
    for r in results:
        out.append(f"| `{r['case']}` | {'PASS' if r['passed'] else 'FAIL'}: {r.get('verdict') or r.get('error')} "
                   f"| {r.get('rules', '-')} | {r.get('status', '-')} | {r.get('original_blocking', '-')} "
                   f"| {r['seconds']} s |")
    for r in results:
        out += ["", f"### {r['case']}", "", r.get("why", "")]
        if r.get("error"):
            out += ["", f"Error: {r['error']}", "", "```", r.get("tail", ""), "```"]
            continue
        for x in r.get("attempts", []):
            who = "rules" if x["by"] == "rules" else f"model attempt {x['attempt']}"
            res = x.get("error") or (f"{x.get('blocking')} blocking left, {x.get('fixed')} fixed, "
                                     f"{x.get('introduced')} introduced"
                                     + (", OS still EOL" if x.get("eol") else ""))
            out.append(f"- **{who}**: {res}" + (f" — {x['analysis'][:300]}" if x.get("analysis") else ""))
            for fx in x.get("fixups") or []:
                out.append(f"  - fixed up by Red Red Oak: {fx}")
        if r.get("diff"):
            out += ["", "<details><summary>Kept diff (verified by rebuild + runtime check + rescan)</summary>",
                    "", "```diff", r["diff"].rstrip(), "```", "</details>"]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--case", action="append", help="run only this case (repeatable)")
    ap.add_argument("--rules-only", action="store_true",
                    help="no model: check that the rules alone do NOT fix the cases")
    ap.add_argument("--provider", default="gemini", choices=llm.PROVIDERS)
    ap.add_argument("--model", default="", help="model id (default: the provider's default)")
    ap.add_argument("--attempts", type=int, default=4, help="model attempts per case (default 4)")
    ap.add_argument("--require-key", action="store_true",
                    help="fail instead of skipping when the provider's API key is not set")
    ap.add_argument("--out", help="also write the markdown report here")
    ap.add_argument("--keep", action="store_true", help="keep the work folder and eval images")
    a = ap.parse_args(argv)

    if not a.rules_only and a.provider != "ollama":
        key_env = llm.DEFAULT_KEY_ENV.get(a.provider, "")
        if key_env and not os.environ.get(key_env):
            msg = f"{key_env} is not set: the live {a.provider} evaluation was skipped"
            print(("ERROR: " if a.require_key else "SKIPPED: ") + msg)
            return 2 if a.require_key else 0
        if key_env and os.environ.get("GITHUB_ACTIONS"):
            print(f"::add-mask::{os.environ[key_env]}")

    cases = load_cases(a.case)
    work = Path(tempfile.mkdtemp(prefix="redredoak-eval-"))
    results = []
    try:
        for name, case in cases.items():
            results.append(run_case(name, case, a, work))
    finally:
        if not a.keep:
            for name in cases:
                redredoak._run(["docker", "rmi", "-f", f"redredoak-eval/{name}:original",
                                f"redredoak-fix/{redredoak._slug(f'redredoak-eval/{name}:original').lower()}:candidate"],
                               120, "cleanup")
            shutil.rmtree(work, ignore_errors=True)
        else:
            print(f"work folder kept: {work}")

    report = markdown(results, a)
    print("\n" + report)
    if a.out:
        Path(a.out).write_text(report, encoding="utf-8")
        Path(a.out).with_suffix(".json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(report)
    return 0 if results and all(r["passed"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
