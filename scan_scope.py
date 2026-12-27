#!/usr/bin/env python3
"""What the `only-changed` input of action.yml scans: the changes since the last passing run.

The comparison is with the last commit whose run of this same workflow PASSED on the branch (for a
pull request, on its base branch), not with the previous push. A failed or cancelled run therefore
hides nothing: its changes stay in scope until a run passes.

Everything is scanned when that commit cannot be found, when the run was started by hand or by a
schedule, in fix mode, and when the workflow file or a policy file changed.

Prints `base=` (the commit, empty = audit all code), `container=` (true/false) and `reason=` lines
for $GITHUB_OUTPUT. Anything unexpected means a full scan, never a skipped one.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

# Files that decide which third-party packages an image contains.
PACKAGE_FILES = re.compile(
    r"(^|/)("
    r"[^/]*(Dockerfile|Containerfile)[^/]*|\.dockerignore|[^/]*\.dockerignore"
    r"|[^/]*requirements[^/]*\.(txt|in)|constraints[^/]*\.txt|pyproject\.toml|setup\.(py|cfg)"
    r"|poetry\.lock|uv\.lock|pdm\.lock|Pipfile(\.lock)?|environment\.ya?ml"
    r"|package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?"
    r"|\.npmrc|\.yarnrc(\.yml)?|pip\.conf|go\.(mod|sum|work)|Gemfile(\.lock)?|[^/]*\.gemspec"
    r"|Cargo\.(toml|lock)|composer\.(json|lock)|pom\.xml|[^/]*\.gradle(\.kts)?|gradle\.lockfile"
    r"|libs\.versions\.toml|[^/]*\.(csproj|fsproj|vbproj|props|targets)|packages\.(config|lock\.json)"
    r"|mix\.(exs|lock)|pubspec\.(yaml|lock)|Package\.(swift|resolved)"
    r"|[^/]*\.(sh|bash|whl|jar|war|ear|gem|nupkg|apk|deb|rpm|tgz|tar|gz|xz|bz2|zip|so|exe|dll)"
    r")$|(^|/)requirements/|(^|/)(vendor|third_party|node_modules)/", re.I)
POLICY_FILES = (".redredoak.json", ".redredoak-ai.json", ".trivyignore", ".trivyignore.yaml")


def git(*args: str) -> str | None:
    try:
        r = subprocess.run(["git", "-c", "core.quotepath=off", *args], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def workflow_file(ref: str) -> str:
    """owner/repo/.github/workflows/x.yml@refs/heads/main -> .github/workflows/x.yml"""
    return "/".join(ref.split("@", 1)[0].split("/")[2:])


def fetch_runs(env, branch: str) -> list[dict]:
    query = urllib.parse.urlencode({"branch": branch, "event": "push", "status": "success", "per_page": 1})
    name = workflow_file(env["GITHUB_WORKFLOW_REF"]).rsplit("/", 1)[-1]
    url = (f"{env.get('GITHUB_API_URL', 'https://api.github.com')}/repos/{env['GITHUB_REPOSITORY']}"
           f"/actions/workflows/{urllib.parse.quote(name)}/runs?{query}")
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                               "Authorization": f"Bearer {env['GITHUB_TOKEN']}"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)["workflow_runs"]


def scope(env, runs=fetch_runs) -> dict:
    def full(reason):
        return {"base": "", "container": "true", "reason": f"full scan: {reason}"}

    event = env.get("GITHUB_EVENT_NAME", "")
    if env.get("ONLY_CHANGED", "false") != "true":
        return full("only-changed is off")
    if env.get("MODE") == "fix":
        return full("fix mode")
    if event == "push" and env.get("GITHUB_REF_TYPE", "branch") == "branch":
        branch = env.get("GITHUB_REF_NAME", "")
    elif event == "pull_request":
        branch = env.get("GITHUB_BASE_REF", "")
    else:
        return full(f"started by {event or 'an unknown event'}")
    try:
        # `event=push` matters: a fork's pull request can come from a branch with the same name.
        found = [r["head_sha"] for r in runs(env, branch)
                 if r.get("event") == "push" and r.get("conclusion") == "success"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        return full(f"could not look up the last passing run ({type(e).__name__}; the job needs "
                    "`actions: read`)")
    if not found:
        return full(f"no passing run on {branch} yet")
    base = found[0]
    if not re.fullmatch(r"[0-9a-f]{40,64}", base):
        return full("the last passing run has no usable commit")
    if git("cat-file", "-e", f"{base}^{{commit}}") is None:
        git("fetch", "--no-tags", "--depth=1", "origin", base)
    out = git("diff", "--name-only", "--no-renames", base, "HEAD")
    if out is None:
        return full(f"could not compare with {base[:7]}")
    changed = [x for x in out.splitlines() if x]
    own = {workflow_file(env.get("GITHUB_WORKFLOW_REF", "")), env.get("CONFIG", ""), env.get("MANIFEST", "")}
    own = {os.path.normpath(x).replace(os.sep, "/") for x in own if x}
    rules = [f for f in changed if f in own or f.rsplit("/", 1)[-1] in POLICY_FILES]
    if rules:
        return full(f"{rules[0]} changed")
    if env.get("IMAGE_INPUT"):
        packages = "the image was built outside this action"
    else:
        dockerfile = os.path.normpath(env.get("DOCKERFILE") or "Dockerfile").replace(os.sep, "/")
        hit = next((f for f in changed if f == dockerfile or PACKAGE_FILES.search(f)), None)
        packages = f"{hit} changed" if hit else ""
    since = f"since {base[:7]}, the last commit that passed"
    if packages:
        return {"base": base, "container": "true",
                "reason": f"{len(changed)} changed file(s) {since}; image scanned because {packages}"}
    return {"base": base, "container": "false",
            "reason": f"{len(changed)} changed file(s) {since}; image scan skipped because no "
                      "Dockerfile, dependency or package file changed"}


def main() -> int:
    r = scope(os.environ)
    for k, v in r.items():
        print(f"{k}={' '.join(str(v).split())}")
    print(f"Red Red Oak {r['reason']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
