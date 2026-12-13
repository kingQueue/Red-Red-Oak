"""Find the Dockerfiles in a repository and plan one scan-gate run per image (used by redredoak.yml).

    python ci_detect.py [--dockerfiles LIST] [--exclude GLOBS] [--image NAME] [--tag TAG]
                        [--branch NAME] [--push-branches LIST] [--root DIR]

Prints GitHub Actions outputs to stdout (`count=N`, `images=<JSON>`, `summary=...`), each entry
{"dockerfile", "context", "image", "suffix", "allow_push"}. With no Dockerfile it prints count=0
and the caller skips the gate, so the workflow stays green in repositories without images.

  --dockerfiles  comma/newline list of Dockerfiles; empty = find them (git ls-files, else a walk)
  --exclude      comma/newline globs to skip when finding (default: examples, tests, vendored code)
  --image        image name without tag, e.g. us-central1-docker.pkg.dev/P/R/app. Empty: the
                 repository name, local only, so pushing is off
  --push-branches  branches on which the push approval is offered (needs --image)
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path

DEFAULT_EXCLUDE = ("examples/**, **/examples/**, test/**, tests/**, **/test/**, **/tests/**, "
                   "**/testdata/**, **/fixtures/**, **/node_modules/**, **/vendor/**, "
                   "**/.redredoak-backup/**, .redredoak/**")
NAME = re.compile(r"(^|/)(Dockerfile|Containerfile|[^/]+\.(dockerfile|Dockerfile)|Dockerfile\.[^/]+)$")
SKIP_SUFFIXES = (".md", ".txt", ".bak", ".orig", ".j2", ".tmpl", ".template", ".dockerignore")


def _list(text: str) -> list[str]:
    return [x.strip() for x in re.split(r"[,\n]", text or "") if x.strip()]


def _files(root: Path) -> list[str]:
    try:
        r = subprocess.run(["git", "-C", str(root), "ls-files"], capture_output=True, text=True,
                           timeout=60)
        if r.returncode == 0:
            return r.stdout.splitlines()
    except (OSError, subprocess.TimeoutExpired):
        pass
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", ".venv", "venv")]
        for f in filenames:
            out.append(Path(dirpath, f).relative_to(root).as_posix())
    return out


def _excluded(path: str, globs: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(path, g) or fnmatch.fnmatchcase("/" + path, "/" + g.lstrip("/"))
               or (g.startswith("**/") and fnmatch.fnmatchcase(path, g[3:]))
               for g in globs)


def find(root: Path, exclude: list[str]) -> list[str]:
    found = []
    for f in _files(root):
        if NAME.search(f) and not f.lower().endswith(SKIP_SUFFIXES) and not _excluded(f, exclude):
            if (root / f).is_file():
                found.append(f)
    return sorted(found, key=lambda p: (p.count("/"), p))


def slug(path: str) -> str:
    """'services/api/Dockerfile' -> 'services-api'; 'Dockerfile.worker' -> 'worker'; root -> 'app'."""
    p = Path(path)
    parts = [x for x in p.parent.as_posix().split("/") if x not in ("", ".")]
    name = p.name
    variant = ""
    if name.lower().startswith("dockerfile."):
        variant = name.split(".", 1)[1]
    elif name.lower().endswith(".dockerfile"):
        variant = name.rsplit(".", 1)[0]
    s = "-".join(parts + ([variant] if variant else [])) or "app"
    return re.sub(r"[^a-z0-9._-]+", "-", s.lower()).strip("-._") or "app"


def plan(dockerfiles: list[str], image: str, tag: str, repo: str, branch: str,
         push_branches: list[str]) -> list[dict]:
    base = (image or repo.rsplit("/", 1)[-1] or "app").lower()
    allow = bool(image) and branch in push_branches
    many = len(dockerfiles) > 1
    out = []
    for df in dockerfiles:
        s = slug(df)
        plain = not many or Path(df).name == df and df.lower() in ("dockerfile", "containerfile")
        out.append({"dockerfile": df, "context": Path(df).parent.as_posix() if "/" in df else ".",
                    "image": f"{base}:{tag}" if plain else f"{base}-{s}:{tag}",
                    "suffix": "" if plain else f"-{s}", "allow_push": allow})
    return out


def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--dockerfiles", default="")
    p.add_argument("--exclude", default="")
    p.add_argument("--image", default="")
    p.add_argument("--tag", default=os.environ.get("GITHUB_SHA", "local"))
    p.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", Path.cwd().name))
    p.add_argument("--branch", default=os.environ.get("GITHUB_REF_NAME", ""))
    p.add_argument("--push-branches", default="prod")
    p.add_argument("--root", default=".")
    a = p.parse_args(argv)
    root = Path(a.root)
    given = _list(a.dockerfiles)
    if given:
        missing = [d for d in given if not (root / d).is_file()]
        if missing:
            print(f"::error::Dockerfile not found: {', '.join(missing)}", file=sys.stderr)
            return 2
        dockerfiles = given
    else:
        dockerfiles = find(root, _list(a.exclude or DEFAULT_EXCLUDE))
    images = plan(dockerfiles, a.image.strip(), a.tag, a.repo, a.branch, _list(a.push_branches))
    if images:
        summary = f"{len(images)} image(s): " + ", ".join(f"{i['dockerfile']} -> {i['image']}" for i in images)
    else:
        summary = "No Dockerfile found, so there is nothing to scan; the gate is skipped."
    print(f"count={len(images)}")
    # never an empty matrix: GitHub rejects one even on a skipped job (count=0 skips the gate)
    print(f"images={json.dumps(images or [{'dockerfile': ''}], separators=(',', ':'))}")
    print(f"summary={summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
