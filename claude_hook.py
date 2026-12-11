#!/usr/bin/env python3
"""Claude Code PreToolUse hook: scan an image before Claude pushes it.

Wired to the Bash and PowerShell tools. When a command contains `docker push IMAGE`
(or `docker image push`), the image is scanned with redredoak.py first:
  * passes  -> the push goes ahead, with a one-line summary shown
  * blocked -> the push is denied and Claude is told which CVEs to fix
  * error   -> the push is denied (fail closed: GCP scanning is off, so nothing else checks)
Commands that build and push in one step (`buildx build --push`, `compose push`) are
denied with instructions to build locally, scan, then push.
Anything that isn't a push exits 0 immediately.
"""
from __future__ import annotations

import json
import re
import shlex
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

SEPARATORS = {";", "&&", "||", "|", "&", "(", ")"}
DOCKER = {"docker", "docker.exe"}
# docker global flags that take a value
GLOBAL_VALUE_FLAGS = {"-c", "--context", "-H", "--host", "--config", "-l", "--log-level",
                      "--tlscacert", "--tlscert", "--tlskey"}
PUSH_VALUE_FLAGS = {"--platform"}


def _tokens(segment: str) -> list[str]:
    try:
        lex = shlex.shlex(segment, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        return list(lex)
    except ValueError:
        return segment.split()


def _split_commands(command: str) -> list[list[str]]:
    cmds: list[list[str]] = []
    for line in re.split(r"\r?\n", command):
        cur: list[str] = []
        for t in _tokens(line):
            if t in SEPARATORS:
                if cur:
                    cmds.append(cur)
                cur = []
            else:
                cur.append(t)
        if cur:
            cmds.append(cur)
    return cmds


def find_pushes(command: str) -> tuple[list[tuple[str, bool]], list[str]]:
    """Return ([(image, all_tags)], [problems]) for every docker push in `command`."""
    pushes: list[tuple[str, bool]] = []
    problems: list[str] = []
    for toks in _split_commands(command):
        for i, t in enumerate(toks):
            base = t.replace("\\", "/").rsplit("/", 1)[-1].lower()
            if base == "docker-compose" and "push" in toks[i + 1:]:
                problems.append("compose")
                break
            if base not in DOCKER:
                continue
            j = i + 1
            while j < len(toks) and toks[j].startswith("-"):
                j += 2 if toks[j] in GLOBAL_VALUE_FLAGS else 1
            rest = toks[j:]
            if not rest:
                break
            if rest[0] == "image" and len(rest) > 1:
                rest = rest[1:]
            sub = rest[0]
            if sub == "push":
                all_tags, k = False, 1
                image = None
                while k < len(rest):
                    a = rest[k]
                    if a in ("-a", "--all-tags"):
                        all_tags = True
                    elif a in PUSH_VALUE_FLAGS:
                        k += 1
                    elif not a.startswith("-") and image is None:
                        image = a
                    k += 1
                if image:
                    pushes.append((image, all_tags))
            elif sub in ("build", "buildx", "builder"):
                args = " ".join(rest)
                if re.search(r"(^|\s)--push(\s|=|$)", args) or re.search(
                        r"--output[= ]\S*(push=true|type=registry)", args):
                    problems.append("build-push")
            elif sub == "compose" and "push" in rest[1:]:
                problems.append("compose")
            break
    return pushes, problems


def _deny(reason: str, short: str) -> None:
    print(json.dumps({
        "hookSpecificOutput": {"hookEventName": "PreToolUse",
                               "permissionDecision": "deny",
                               "permissionDecisionReason": reason},
        "systemMessage": short,
    }))


def handle(payload: dict) -> int:
    command = (payload.get("tool_input") or {}).get("command") or ""
    if "docker" not in command.lower():
        return 0
    pushes, problems = find_pushes(command)
    if not pushes and not problems:
        return 0

    import redredoak  # imported lazily so non-push commands stay fast

    cfg = redredoak.load_config()
    if not cfg.get("enabled", True):
        return 0

    if problems:
        why = {
            "build-push": "this command builds and pushes in one step, so the image can't be "
                          "scanned before it reaches the registry",
            "compose": "`compose push` pushes several images without a local scan",
        }
        _deny("redredoak: push blocked because "
              + "; ".join(why[p] for p in dict.fromkeys(problems))
              + ". Build locally (`docker build -t IMAGE .` or `buildx build --load`), "
              "then run `docker push IMAGE` for each image; each push is scanned first.",
              "redredoak: blocked a push that skips the local scan")
        return 0

    reports, blocked, errors = [], [], []
    for image, all_tags in pushes:
        images = (redredoak.local_tags(image) or [image]) if all_tags else [image]
        for img in images:
            try:
                r = redredoak.scan(img, cfg)
            except redredoak.ScanError as e:
                msg = f"{img}: {e}"
                if "not in the local Docker engine" in str(e) and len(_split_commands(command)) > 1:
                    msg += (" -- This hook runs before the whole command, so an image built or "
                            "tagged earlier in the same command doesn't exist yet. Run the "
                            "build/tag as one command, then `docker push` as a separate command.")
                errors.append(msg)
                continue
            text = redredoak.format_result(r)
            if not r["passed"] and r["blocking"]:
                try:  # deterministic root causes; never let this break the gate
                    import rootcause
                    text += "\n" + rootcause.format_brief(rootcause.analyze(r, cfg))
                except Exception:
                    pass
            reports.append(text)
            if not r["passed"]:
                blocked.append(img)

    if errors or blocked:
        parts = []
        if blocked:
            parts.append("redredoak blocked the push: " + ", ".join(blocked)
                         + " violate the policy (vulnerable packages and/or an end-of-life OS). Fix them in the Dockerfile (update the base "
                         "image or bump the listed packages to the 'FIXED IN' version), rebuild, "
                         "and push again. A finding that truly can't be fixed yet goes in the "
                         "'ignore' list of redredoak.config.json with a reason and expiry date, "
                         "which the user should approve. To repair automatically with the local model "
                         "(rebuilds, rescans and verifies): python "
                         f"\"{Path(__file__).resolve().parent.as_posix()}/redredoak.py\" fix IMAGE "
                         "-f PATH/TO/Dockerfile (add --report-only for the full root-cause report without a model, "
                         "or --provider openai|anthropic --model M to use a cloud model)")
        if errors:
            parts.append("redredoak could not scan, so the push was blocked (fail closed): "
                         + " | ".join(errors))
        reason = "\n\n".join(parts + reports)
        short = "redredoak: push blocked (" + (f"{len(blocked)} image(s) failed policy" if blocked
                                             else "scan error") + ")"
        _deny(reason, short)
        return 0

    print(json.dumps({
        "systemMessage": "redredoak: " + "; ".join(
            f"{img} passed" for img, _ in pushes) + " (local scan before push)",
        "hookSpecificOutput": {"hookEventName": "PreToolUse",
                               "additionalContext": "\n\n".join(reports)},
    }))
    return 0


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except json.JSONDecodeError:
        return 0
    try:
        return handle(payload)
    except Exception as e:  # never let a crash silently let a push through
        command = (payload.get("tool_input") or {}).get("command") or ""
        pushes, problems = find_pushes(command) if "docker" in command.lower() else ([], [])
        if pushes or problems:
            _deny(f"redredoak hook crashed ({type(e).__name__}: {e}); push blocked.",
                  "redredoak: hook error, push blocked")
        return 0


if __name__ == "__main__":
    sys.exit(main())
