"""Post (or update) the OWASP report as one pull-request comment.

    python pr_comment.py REPORTS_DIR

Needs GITHUB_TOKEN (pull-requests: write), GITHUB_REPOSITORY, GITHUB_EVENT_PATH and a pull_request
event; otherwise it says why and exits 0 so the build is never failed by the comment. The comment
carries a hidden marker, so later runs edit it instead of adding new ones. Standard library only.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

MARKER = "<!-- redredoak-owasp-report -->"
API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
LIMIT = 60000  # GitHub's comment limit is 65536 characters


def body(reports: Path) -> str:
    audit = json.loads((reports / "ai-audit.json").read_text(encoding="utf-8"))
    md = (reports / "owasp-report.md").read_text(encoding="utf-8")
    head = (f"{MARKER}\n**Red Red Oak AI audit: {audit['status'].upper()}** — {len(audit['findings'])} finding(s), "
            f"{audit['blocking']} blocking (fail on {audit['fail_on']}). Full results: the job summary, "
            "`ai-audit.json` and `ai-audit.sarif`.\n\n")
    text = head + md
    if len(text) > LIMIT:
        text = text[:LIMIT] + "\n\n…cut to fit a comment; the full report is in the job summary and owasp-report.md.\n"
    return text


def _call(method: str, url: str, token: str, payload: dict | None = None):
    req = urllib.request.Request(url, method=method, data=json.dumps(payload).encode() if payload else None,
                                 headers={"Authorization": f"Bearer {token}",
                                          "Accept": "application/vnd.github+json",
                                          "X-GitHub-Api-Version": "2022-11-28",
                                          "User-Agent": "redredoak"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode() or "null")


def post(reports: Path, env=os.environ, call=_call) -> str:
    token, repo, event_path = env.get("GITHUB_TOKEN"), env.get("GITHUB_REPOSITORY"), env.get("GITHUB_EVENT_PATH")
    if not (token and repo and event_path and Path(event_path).exists()):
        return "skipped: not running in GitHub Actions with a token"
    event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    pr = (event.get("pull_request") or {}).get("number") or (
        event.get("issue", {}).get("number") if event.get("issue", {}).get("pull_request") else None)
    if not pr:
        return "skipped: not a pull request event"
    text = body(reports)
    try:
        comments, page = [], 1
        while True:
            batch = call("GET", f"{API}/repos/{repo}/issues/{pr}/comments?per_page=100&page={page}", token) or []
            comments += batch
            if len(batch) < 100 or page >= 10:
                break
            page += 1
        mine = next((c for c in comments if MARKER in (c.get("body") or "")), None)
        if mine:
            call("PATCH", f"{API}/repos/{repo}/issues/comments/{mine['id']}", token, {"body": text})
            return f"updated comment {mine['id']} on #{pr}"
        made = call("POST", f"{API}/repos/{repo}/issues/{pr}/comments", token, {"body": text})
        return f"posted comment {made.get('id')} on #{pr}"
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        code = getattr(e, "code", "")
        hint = " (give the job `permissions: pull-requests: write`)" if code in (403, 404) else ""
        return f"could not comment: {e}{hint}"


if __name__ == "__main__":
    msg = post(Path(sys.argv[1]))
    print(("::warning::" if msg.startswith("could not") else "") + f"OWASP PR comment: {msg}")
