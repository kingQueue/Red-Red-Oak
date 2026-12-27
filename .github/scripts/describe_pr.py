#!/usr/bin/env python3
"""Write a pull request's description from its commits when nobody wrote one.

Run by .github/workflows/pr-description.yml. The text sits between two hidden markers. Later runs
replace only what is between them, and a description without markers is never touched.

    PR_NUMBER=9     that pull request
    PR_NUMBER=      every pull request, open or closed, that has no description
"""

from __future__ import annotations

import json
import os
import re
import urllib.request

START = "<!-- pr-description:start (written from the commits; edits between the markers are lost) -->"
END = "<!-- pr-description:end -->"
MAX_COMMITS = 30
MAX_LENGTH = 60_000  # GitHub allows 65,536 characters
TRAILER = re.compile(r"^(co-authored-by|signed-off-by|reviewed-by):", re.IGNORECASE)


def clean(text: str) -> str:
    """Commit text that cannot close the markers, notify anyone or choose the release's version."""
    text = text.replace("<!--", "").replace("-->", "").replace("@", "@\u200b")
    return re.sub(r"\[(minor|major)\]", r"\1", text)


def unwrap(body: str) -> str:
    """Join lines that a commit message wrapped, because GitHub shows each one as a line break."""
    lines: list[str] = []
    for raw in body.splitlines():
        line = raw.strip()
        if TRAILER.match(line):
            continue
        starts_block = re.match(r"([-*#>|]|\d+\.) ?", line)
        if line and lines and lines[-1] and not starts_block:
            lines[-1] += " " + line
        else:
            lines.append(line)
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def describe(pull: dict, commits: list[dict], note: str = "") -> str:
    own = [item for item in commits if len(item["parents"]) < 2]  # leave merge commits out
    parts = ["## What changes"]
    for item in reversed(own[-MAX_COMMITS:]):  # newest first
        subject, _, body = item["commit"]["message"].partition("\n")
        parts.append(f"### {clean(subject.strip())}")
        if text := unwrap(clean(body)):
            parts.append(text)
        parts.append(f"Commit {item['sha'][:7]}")
    if not own:
        parts.append("Only merge commits; no new changes.")
    if len(own) > MAX_COMMITS:
        parts.append(f"...and {len(own) - MAX_COMMITS} older commits.")
    files = pull["changed_files"]
    parts.append(
        f"**Size:** {files} file{'' if files == 1 else 's'} changed, "
        f"{pull['additions']} lines added, {pull['deletions']} removed."
    )
    if note:
        parts.append(note)
    text = "\n\n".join(parts)
    if len(text) > MAX_LENGTH:
        text = text[:MAX_LENGTH] + "\n\n...shortened."
    return f"{START}\n{text}\n{END}"


def updated(current: str | None, generated: str) -> str | None:
    """The new description, or None to leave the current one alone."""
    current = current or ""
    if not current.strip():
        return generated
    start, end = current.find(START), current.find(END)
    if start == -1 or end < start:
        return None
    result = current[:start] + generated + current[end + len(END) :]
    return None if result == current.replace("\r\n", "\n") else result


def api(path: str, body: dict | None = None):
    request = urllib.request.Request(
        f"{os.environ.get('GITHUB_API_URL', 'https://api.github.com')}"
        f"/repos/{os.environ['GITHUB_REPOSITORY']}/{path}",
        data=None if body is None else json.dumps(body).encode(),
        method="GET" if body is None else "PATCH",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def pages(path: str) -> list[dict]:
    items: list[dict] = []
    for page in range(1, 11):
        batch = api(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}")
        items += batch
        if len(batch) < 100:
            break
    return items


def main() -> None:
    number = os.environ.get("PR_NUMBER", "").strip()
    if number:
        numbers = [int(number)]
    else:
        numbers = [
            item["number"]
            for item in pages("pulls?state=all")
            if not (item["body"] or "").strip()
        ]
    for current in numbers:
        pull = api(f"pulls/{current}")
        note = os.environ.get("RELEASE_NOTE", "") if pull["base"]["ref"] == "release" else ""
        body = updated(pull["body"], describe(pull, pages(f"pulls/{current}/commits"), note))
        if body is None:
            print(f"#{current}: left as it is")
        else:
            api(f"pulls/{current}", {"body": body})
            print(f"#{current}: description written")


if __name__ == "__main__":
    main()
