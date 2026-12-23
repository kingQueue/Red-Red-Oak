"""Turn a `redredoak run` log into the GitHub Actions job summary (Markdown) for scan-gate.yml.

    python ci_summary.py scan LOG RC IMAGE [--push-allowed]
    python ci_summary.py fix  LOG RC IMAGE [--push-allowed] [--branch NAME]

Writes to $GITHUB_STEP_SUMMARY when set, otherwise stdout. Standard library only.
"""
from __future__ import annotations

import argparse
import os
import re
import sys

MARK = "VULNERABILITIES STILL LEFT"


def remaining_block(log: str) -> str:
    """The end-of-run summary block, from the bar above the marker to the closing bar."""
    lines = log.splitlines()
    idx = [i for i, l in enumerate(lines) if MARK in l]
    if not idx:
        return ""
    start = idx[-1]
    if start > 0 and set(lines[start - 1].strip()) == {"="}:
        start -= 1
    bars = [j for j in range(idx[-1] + 1, len(lines)) if set(lines[j].strip()) == {"="}]
    end = bars[-1] + 1 if bars else len(lines)  # the block's closing bar is the last one
    return "\n".join(lines[start:end])


def headline(log: str) -> str:
    for l in log.splitlines():
        if re.match(r"^\[(PASS|BLOCKED|FIXED|PARTIAL|FAILED|UNTESTED)\]", l.strip()):
            return l.strip()
    m = re.search(r"^\s*(\d+) blocking finding\(s\)", log, re.M)
    return f"{m.group(1)} blocking finding(s)" if m else ""


def diff_block(log: str) -> str:
    m = re.search(r"Changes kept \(review before committing\):\n(.*?)\nbackup:", log, re.S)
    return m.group(1).strip() if m else ""


def tests_block(log: str) -> list[str]:
    """The tests part of a fix: what was written, the original/repaired runs, and verify-fix's result."""
    lines, out, take = log.splitlines(), [], False
    for l in lines:
        if l.startswith("Tests for the changed libraries:"):
            out.append(l.strip())
            take = True
            continue
        if take and l.startswith("  ") and not l.startswith("   "):
            out.append(l.strip())
            continue
        take = False
        st = l.strip()
        if re.match(r"^(PASSED|FAILED): \d+ test", st) or re.match(r"^\[(VERIFIED|FAILED|BLOCKED)\] (tests|the tests)", st):
            out.append(("verify-fix: " if not st.startswith("[") else "") + st)
    return out


def fixed_by(log: str) -> str:
    """'rules (no AI)', 'rules + model <name>' or 'model <name>', from the fix summary line."""
    m = re.search(r"^Rule-based fixes \(no AI\): (.*)$", log, re.M)
    if not m:
        return ""
    text = m.group(1).strip()
    if "; then model " in text:
        res, model = text.split("; then model ", 1)
        return (f"model {model} (rules: {res})" if res.startswith(("reverted", "nothing"))
                else f"rules (no AI), then model {model}")
    return f"rules only, no AI ({text})"


def render(mode: str, log: str, rc: int, image: str, push_allowed: bool, branch: str = "",
           decision: bool = True) -> str:
    out = [f"## Red Red Oak {'scan' if mode == 'scan' else 'fix + rescan'}: `{image}`", ""]
    if rc == 0:
        status = "PASS: meets the vulnerability policy" if mode == "scan" else \
                 "FIXED: the tests pass on the fixed image and the rescan confirms every blocking finding is gone"
    elif rc == 1:
        status = "BLOCKED: fails the vulnerability policy" if mode == "scan" else \
                 "NOT FIXED: findings remain, or the tests for the changed libraries do not pass"
    else:
        status = f"ERROR (exit {rc}): see the job log"
    out += [f"**{status}**", ""]
    h = headline(log)
    if h:
        out += [f"`{h}`", ""]
    if mode == "fix":
        who = fixed_by(log)
        if who:
            out += [f"Fixed by: {who}", ""]
        t = tests_block(log)
        if t:
            out += ["### Tests (run before every rescan)", ""] + [f"- {x}" for x in t] + [""]
        d = diff_block(log)
        if d:
            out += ["### Changes made (verified by rebuild + rescan)", "", "```diff", d, "```", ""]
            if branch:
                out += [f"The changed files were pushed to branch `{branch}`. Open a pull request "
                        "from it to keep them.", ""]
    block = remaining_block(log)
    if block:
        out += ["### What is left", "", "```text", block, "```", ""]
    if not decision:  # used as a plain step (action.yml): no approval gates to explain
        out += ["Full reports: the `reports-dir` output of this step."]
        return "\n".join(out) + "\n"
    out += ["### Your decision", ""]
    if mode == "scan" and rc == 0:
        out.append("- **Push:** approve the `redredoak-push` environment in *Review deployments* "
                   "above to push this exact image." if push_allowed else
                   "- Pushing is off for this branch (it only runs on `prod` with a registry set).")
    elif mode == "scan" and rc == 1:
        out += ["- **Fix and rescan:** approve the `redredoak-fix` environment in *Review "
                "deployments* above. Rule-based fixes (no AI) run first; Gemini is asked only about what "
                "they leave, and only if `GEMINI_API_KEY` is set. The image is rebuilt and "
                "rescanned and you get a new report. Nothing is sent to Gemini unless you approve.",
                "- **Leave it:** reject the deployment. The image is not pushed."]
    elif mode == "fix" and rc == 0:
        out.append("- **Push the fixed image:** approve `redredoak-push` in *Review deployments*."
                   if push_allowed else "- Pushing is off for this branch.")
    else:
        out.append("- The image is still blocked and will not be pushed. Apply the fixes above by "
                   "hand, or rerun the workflow and approve another fix attempt.")
    out += ["", "Full reports: the `redredoak-*` artifacts of this run."]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["scan", "fix"])
    p.add_argument("log")
    p.add_argument("rc", type=int)
    p.add_argument("image")
    p.add_argument("--push-allowed", action="store_true")
    p.add_argument("--branch", default="")
    p.add_argument("--no-decision", action="store_true", help="omit the approval instructions")
    a = p.parse_args(argv)
    with open(a.log, encoding="utf-8", errors="replace") as fh:
        log = fh.read()
    md = render(a.mode, log, a.rc, a.image, a.push_allowed, a.branch, not a.no_decision)
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(md)
    else:
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
