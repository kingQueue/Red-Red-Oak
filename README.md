<p align="center">
  <img src="https://raw.githubusercontent.com/kingQueue/Red-Red-Oak/main/assets/logo-512.png" alt="Red Red Oak logo" width="160">
</p>

# Red Red Oak

```
 ____   _____  ____      ____   _____  ____       ___      _     _  __
|  _ \ | ____||  _ \    |  _ \ | ____||  _ \     / _ \    / \   | |/ /
| |_) ||  _|  | | | |   | |_) ||  _|  | | | |   | | | |  / _ \  | ' /
|  _ < | |___ | |_| |   |  _ < | |___ | |_| |   | |_| | / ___ \ | . \
|_| \_\|_____||____/    |_| \_\|_____||____/     \___/ /_/   \_\|_|\_\
```

A local, pre-push container vulnerability scanner modeled on GCP Artifact Analysis container
scanning. Images are scanned on your machine **before** they are pushed.

> [!WARNING]
> **Advisory: use at your own risk.** Red Red Oak is not a substitute for GCP's container
> scanning (or any other managed scanner) for production-level security. It is a local,
> best-effort tool: its results depend on Trivy and its public vulnerability databases, it can
> miss vulnerabilities, and its AI repair feature can propose wrong changes. It comes with no
> warranty of any kind. Keep a managed scanner in place for production images, and review
> every result and change yourself.

## Use it in your repository (GitHub Actions)

Two ways, both free on public repositories, both running entirely on GitHub's runner:

**A. One step in your own workflow** (the action):

```yaml
- uses: actions/checkout@v5
- uses: kingQueue/Red-Red-Oak@v1
  with:
    mode: scan                    # scan + root-cause report; fails the job if the image is blocked
    dockerfile: Dockerfile
```

```yaml
- uses: kingQueue/Red-Red-Oak@v1
  id: oak
  with:
    mode: fix                     # rule-based fixes, then AI only for what is left, all verified
    ai-api-key: ${{ secrets.GEMINI_API_KEY }}   # optional; without it: rules only, no AI
- if: steps.oak.outputs.changed-files == 'true'
  run: git diff                   # or open a pull request with the changes
```

| Input | Default | |
|---|---|---|
| `mode` | `scan` | `scan`, `fix` (repair, rebuild, rescan, verify, retag), or `ai-audit` (only the [AI audit](#ai-audit-llm-and-agent-code-plus-malicious-dependencies), no Docker) |
| `only-changed` | `false` | scan only what changed since the last passing run ([Changed parts only](#changed-parts-only)) |
| `image` | built from `dockerfile` | an image already on the runner |
| `dockerfile` / `context` | `Dockerfile` / its folder | |
| `build` | `auto` | `auto` (build if missing), `always`, `never` |
| `config` | `.redredoak.json` if present | policy file: `fail_on`, ignore list, ... ([Policy](#policy-redredoakconfigjson)) |
| `fail-on` | policy (`HIGH`) | lowest blocking severity |
| `ai-api-key`, `ai-provider`, `ai-model`, `ai-base-url` | none, `gemini` | repair model; `openai` covers any OpenAI-compatible API, also `anthropic` |
| `attempts`, `smoke-cmd`, `runtime-check` | `4`, none, `true` | repair limits and the "still starts" check |
| `test-cmd`, `generated-tests` | none, `true` | your test command, and model-written tests for upgraded libraries; both run before every rescan and again on the fixed image |
| `allow-code-edits` | `false` | let the model also edit app source files, for fixes that need a code change (e.g. an import the patched library removed) |
| `fail-on-blocked`, `job-summary` | `true`, `true` | |
| `ai-audit` | `false` | also run the AI audit in `scan` / `fix` mode |
| `ai-audit-path`, `ai-manifest` | `.`, `.redredoak-ai.json` there | folder to audit, policy file |
| `ai-changed-from` | PR base / commit before the push | ref for the eval gate and prompt growth; `none` turns them off |
| `ai-fail-on`, `ai-osv` | manifest (`HIGH`), `true` | lowest blocking AI-audit severity; OSV malicious-package lookup |
| `ai-require-eval` | `false` | fail a prompt/model change that has no eval data; by default the eval gate is skipped (output `ai-eval-gate`) |
| `mcp-audit`, `mcp-scanner`, `mcp-registry` | `true`, `true`, `true` | check the MCP servers the code calls ([MCP server report](#mcp-server-report-the-third-report)): our rules, Cisco AI Defense MCP Scanner, official MCP Registry |
| `mcp-connect-remote` | `false` | also let the Cisco scanner connect to remote https MCP servers |
| `mcp-scanner-api-key`, `mcp-scanner-llm-key`, `mcp-scanner-llm-model`, `mcp-scanner-llm-base-url` | none | optional, from secrets: Cisco AI Defense API analyzer; LLM analyzer and sandboxed npm/PyPI package scans |
| `owasp-pr-comment`, `github-token` | `false`, `github.token` | also post the [OWASP report](#owasp-report-the-secondary-report) as a pull-request comment (needs `pull-requests: write`) |

Outputs: `status` (`pass`, `skipped`, `blocked`, `fixed`, `not-fixed`, `error`), `exit-code` (0/1/2),
`image`, `changed-files`, `reports-dir` (JSON reports, worth uploading as an artifact), and for
the AI audit `ai-status`, `ai-findings`, `ai-blocking`, `ai-sarif`, plus the OWASP report:
`owasp-status` (`pass`/`fail`), `owasp-failing` (e.g. `A05:2025,LLM01:2026`), `owasp-report` (Markdown)
and `owasp-html`, and the MCP server report: `mcp-status` (`pass`/`warn`/`fail`/`off`), `mcp-servers`,
`mcp-report`, `mcp-html`.

```yaml
- uses: actions/checkout@v5
- uses: kingQueue/Red-Red-Oak@v1
  id: audit
  with:
    mode: ai-audit                # LLM/agent code + dependency check; no image needed
    owasp-pr-comment: true        # optional: the OWASP report as a PR comment
- uses: github/codeql-action/upload-sarif@v3   # optional: findings in the Security tab
  if: always()
  with:
    sarif_file: ${{ steps.audit.outputs.ai-sarif }}
- uses: actions/upload-artifact@v4             # optional: keep owasp-report.html and the JSON reports
  if: always()
  with:
    name: ai-audit
    path: ${{ runner.temp }}/redredoak-reports/
```

(For the PR comment, give the job `permissions: { contents: read, pull-requests: write }`.)

For the eval gate on pull requests, check out with `fetch-depth: 0` (or let the action fetch the
base commit) and run your eval suite before this step so it can find a fresh results file.

#### Changed parts only

`only-changed: true` compares the code with the last commit whose run of the same workflow **passed**
on that branch (for a pull request, on its base branch). A failed or cancelled run hides nothing: its
changes stay in scope until a run passes.

- **Image:** built and scanned only when a Dockerfile, a dependency file, a shell script or a bundled
  package changed. Otherwise `status` is `skipped`, which counts as a pass.
- **Code:** findings are reported only in changed files. The rest of the project is still read for
  context, and the report says how many code findings it left out.
- **Dependencies:** only packages that were added or whose version changed are checked.

Everything is scanned when there is no passing run yet, when the workflow or a policy file changed,
in fix mode, and in manual or scheduled runs. It doesn't see new vulnerabilities in packages you
already use, or new versions that an unpinned dependency picks up. Run the workflow by hand, on a
schedule, or scan each release in full to catch those.

```yaml
permissions:
  contents: read
  actions: read                   # to find the last passing run
steps:
  - uses: actions/checkout@v5
    with:
      fetch-depth: 0
  - uses: kingQueue/Red-Red-Oak@v1
    with:
      only-changed: true
      ai-audit: true
```

**B. The full approval pipeline** (finds every Dockerfile, skips repositories without one, and
waits for you before fixing or pushing). Add this as `.github/workflows/redredoak.yml`, or run
`python redredoak.py ci-init PATH_TO_REPO`:

```yaml
name: redredoak
on:
  push:
    branches: [develop, main, prod]
  workflow_dispatch:
permissions: { contents: write, actions: read, id-token: write }
jobs:
  redredoak:
    uses: kingQueue/Red-Red-Oak/.github/workflows/redredoak.yml@v1
    secrets: inherit
```

Then create the `redredoak-fix` and `redredoak-push` environments with yourself as required
reviewer ([details](#the-approval-gate)). Your secrets stay in your repository.

**Versions:** `@v1` follows every compatible release; pin `@v1.2.0` (or a commit SHA) to stay
fixed. Breaking changes get a new major version. MIT licensed, see [LICENSE](LICENSE).

| GCP container scanning | Here |
|---|---|
| OS package CVEs (Debian, Ubuntu, Alpine, RHEL, CentOS…) | yes (Trivy engine) |
| Language packages (Java, Go, Python, Node, Ruby, Rust, PHP, .NET) | yes (`pkg_types: os,library`) |
| Severity, CVSS score, fix available | yes, in each finding and the summary |
| SBOM | CycloneDX file next to every report |
| Continuous analysis (re-check pushed images as new CVEs appear) | `python redredoak.py rescan --days 30` (schedule it) |
| Block deployment on bad images (Binary Authorization) | policy gate: exit code 1, and the Claude Code hook denies the push |
| Vulnerability details: CVSS vector, CWE, affected layer, fix version | `report` / `fix`: root-cause report per package and layer |

**The scan and the root-cause report are not AI.** They are scripts over known vulnerability
sources (Trivy's databases: NVD, GitHub advisories, distro security trackers) and the image's
own metadata, so the same image gives the same result every time. **Most repairs are not AI
either:** `fix` first applies rule-based edits worked out from the report (raise pins, add the
distro upgrade step, newest base patch tag, ...). A model is only asked about what the rules
leave, and the scanner verifies every edit, from rules or model.

## Requirements

- Docker Desktop running (the image must be in the local engine).
- Python 3.9+ (standard library only).
- Trivy: a native `trivy` on PATH is used if present (`winget install AquaSecurity.Trivy`);
  otherwise the scanner runs the `aquasec/trivy` container. For reproducible and
  tamper-resistant scans, pin `trivy_image` in the config to a digest
  (`aquasec/trivy@sha256:…`) you have checked.

## Usage

```powershell
python redredoak.py run myapp:dev -f Dockerfile  # everything in one command, with a live status bar
python redredoak.py doctor                      # check Docker, engine, config
python redredoak.py scan myapp:dev              # scan + apply policy (exit 0 pass, 1 blocked, 2 error)
python redredoak.py scan myapp:dev -v           # also list every finding
python redredoak.py scan repo/app --all-tags    # every local tag
python redredoak.py scan myapp:dev --json       # machine-readable
python redredoak.py rescan --days 30            # re-scan recent images with today's CVE data
python redredoak.py db-update                   # pre-download the vulnerability DBs
python redredoak.py report myapp:dev -f Dockerfile   # root-cause report (no AI)
python redredoak.py model-check --provider anthropic # test a repair model/API key
python redredoak.py ci-init path\to\app-repo     # add the GitHub Actions workflow to another repo
python redredoak.py ai-audit path\to\app-repo    # LLM/agent code audit + malicious dependency check
.\scan-push.ps1 REGISTRY/app:1.2.3             # scan, then push only if it passes
```

Global options go before the command: `--config PATH` (another config file) and
`--no-banner` (also `REDREDOAK_NO_BANNER=1`). The banner goes to stderr, so piped and `--json`
output stays clean.

Reports go to `reports/<image>/<timestamp>.json` (plus `.cdx.json` SBOM), and
`reports/index.jsonl` keeps the history used by `rescan` and the cache.
A result is reused for the same image ID for `cache_hours`.

## One command: `run`

```powershell
python redredoak.py run myapp:dev -f path\to\Dockerfile [--build] [--skip-db-update] [--report-only] [model flags]
```

`run` (alias `all`) does every step in order and shows a status bar on the last line of the
terminal with the stage name, stage number, percent complete and elapsed time:

```
 /  44% [#############-----------------] stage 5/9  00:41  root-cause analysis (deterministic; no AI)
```

| Stage | % | What happens |
|---|---|---|
| 1 preflight | 0-3 | Docker is running, scan engine found |
| 2 db | 3-10 | refresh the Trivy vulnerability databases (`--skip-db-update` skips it) |
| 3 build | 10-20 | build the image from the Dockerfile, only with `--build` or if it is not in the local engine |
| 4 scan | 20-40 | Trivy scan and policy check (no AI) |
| 5 report | 40-48 | root-cause report, printed and saved (no AI) |
| 6 model | 48-52 | check the original image runs, back up the files |
| 7 rules | 52-66 | rule-based fixes (no AI): edit, build, runtime check, rescan |
| 8 repair | 66-96 | only if findings remain: each attempt asks the model, builds, checks, rescans |
| 9 finish | 96-100 | summary, diff, retag if verified |

Inside long stages (scan, model reply, build) the percent moves on an estimate of the
stage's usual length, so it never stands still, but it never passes the stage's share until
the step really finishes. An image that already passes stops after stage 4 at 100%.
`--report-only` stops after stage 5. When the output is not a terminal (pipe, CI log) the bar
is replaced by one `[ 20%] stage 4/9: ...` line per stage; `--no-progress` turns both off.
The last thing `run` (and `fix`) prints is a **VULNERABILITIES STILL LEFT** summary: every
finding that still blocks the policy, grouped by package (worst first), with the version that
clears them all, why the package is there and how to fix it (from the root-cause report), and per
CVE the severity, CVSS score, fixed-in version, publish date, CWE, attack vector in words, title
and advisory link, plus a count of lower-severity findings below the threshold. With nothing
left it says so. Long lists are cut to the top packages and CVEs; the JSON report has the rest.
It accepts every `fix` and model flag (`--provider`, `--model`, `--attempts`, `--no-retag`, ...)
and uses the same exit codes: 0 pass or fixed, 1 still blocked, 2 error.

## Root-cause report (`report`)

```powershell
python redredoak.py report myapp:dev -f path\to\Dockerfile [--context DIR] [--all] [--details 10] [--json]
```

Like the vulnerability detail pages in GCP, but grouped by cause. For every blocking finding:

- **Where it came from:** the image layer that installed the package, whether that layer is
  part of the base image or a step in your Dockerfile (with the Dockerfile line). The base
  image is matched layer by layer against the `FROM` image, or estimated from the history when
  no Dockerfile is given.
- **Why it is there:** OS package inherited from the base image or installed by your Dockerfile;
  a direct dependency (with the manifest file and line, such as `requirements.txt:2`); a
  transitive dependency; a tool shipped by the base image; or a copy vendored inside pip.
- **The fix:** the lowest version that fixes every CVE on that package, and the concrete
  change to make.
- **Per-CVE detail** for the worst findings: CVSS score and source, what the vector means
  (attack vector, complexity, privileges, user interaction, impact), CWE, publish date, data
  source, description and link.
- **A recommended fix plan** that groups the actions (base image / OS upgrade, pins to raise,
  constraints to add, pip removal, end-of-life OS).

It is saved as `reports/<image>/rootcause-<time>.json` and `.txt`. The push hook includes a
short version of it when it blocks a push.

## Auto-repair (`fix`)

```powershell
python redredoak.py fix myapp:dev -f path\to\Dockerfile [--context DIR] [--attempts N] [--report-only] [--rules-only | --no-rules]
```

Rules first, then a model for what is left, and the scanner proves every repair worked:

1. Scan the image (Trivy, no AI) and collect the blocking findings.
2. Print and save the root-cause report (no AI). `--report-only` stops here.
3. **Rule-based fixes (no AI, `autopatch.py`).** The report already knows, per package, where
   it came from and the lowest version that fixes it, so these edits are mechanical:

   | Finding | Edit |
   |---|---|
   | pinned dependency in `requirements*.txt` / `constraints*.txt` / `package.json` | raise the pin to the fixed version, keeping its style (`==`, `>=`, `^`, `~`) |
   | transitive Python package | add `pkg>=fixed` to the requirements file |
   | OS packages with a fix | add the distro's upgrade step (`apt-get upgrade`, `apk upgrade`, `dnf upgrade`) after FROM in the final stage |
   | exact base tag such as `python:3.11.4-slim` | float it to `python:3.11-slim`, the newest patch of the same release |
   | setuptools / wheel / pip shipped by the base image | `RUN pip install --upgrade "setuptools>=X" ...` |
   | copies vendored inside pip | `RUN python -m pip uninstall -y pip` after the last pip install (policy `fix_remove_pip_at_runtime`) |

   The candidate is built, run and rescanned like any other edit. If it fails it is undone and
   the model is told what was tried. Left for the model (or you): an end-of-life OS, version
   ranges and caps (`>=1,<2`, `<2.30`), other ecosystems, and pins that conflict. When the
   rules clear everything, no model is contacted at all. `--rules-only` (alias `--no-ai`)
   never contacts a model; `--no-rules` (or `"fix_rules": false`) skips this step.
4. If findings remain, give the model the root-cause analysis, the Dockerfile, the dependency manifests in the build context
   (requirements.txt, package.json, go.mod, pom.xml, …), the OS and its end-of-life status,
   the image's layer history, and the findings grouped by package with their fixed versions.
5. Apply its edits. It may only change the files it was given, inside the build context.
6. **Tests for changed libraries.** When the model's edit changes library versions (a raised
   pin, a conflict it resolved, a new constraint), it also writes unit **and** functional tests
   for every place the repository's code calls those libraries ([below](#tests-for-dependency-repairs)).
   The tests must first pass on the **original** image, so they describe today's behaviour.
7. `docker build --pull` to a candidate tag and check that it still runs (see Runtime check),
   run the tests on it (the generated ones and your `--test-cmd`), and **only when they pass**
   rescan it and compare against the original: which CVEs are gone, which are still there, and
   which are new. A candidate that breaks the tests is undone and the model gets the failing
   test output.
8. If the candidate passes, retag it as the original image and keep the edits. If it made
   progress, keep the edits and loop with what's left. If the build failed or nothing got
   better, undo that attempt and give the model the error as feedback.

Originals are backed up to `<context>/.redredoak-backup/<timestamp>/`, the kept changes are
printed as a diff, and a `fix-*.json` report is saved next to the scan reports.
Exit code 0 means every blocking finding is verified gone and, when libraries changed, their
tests pass. `[UNTESTED]` (exit 1) means the findings are gone but no tests that pass on the
original image could be written for the changed libraries, so the fix isn't counted as done.

### Tests for dependency repairs

When a model repair moves library versions, Red Red Oak:

1. works out which libraries changed from the manifests (`requirements*.txt`, `pyproject.toml`,
   `package.json`, lockfiles) and finds every import and use of them in your code;
2. asks the same model for **unit tests** (each call site, exact assertions) and **functional
   tests** (the code path end to end through the app's entry point: a test client, `main()`, a
   handler), using only `unittest`/`unittest.mock` (Python) or `node:test` (JavaScript), with
   network, databases and model APIs mocked, written to `tests/redredoak/` (`fix_tests_dir`);
3. runs them in the **original** image (no network). If they fail there they are wrong, so the
   model gets the output and rewrites them (up to `fix_test_attempts`, default 3);
4. runs them, plus your own `--test-cmd` / `fix_test_cmd`, in every candidate image **before**
   its rescan. A failure reverts the edit;
5. keeps the tests with the fix: they are in the diff and in the fix branch, so the pull request
   carries them and your CI keeps running them.

In CI (the action's `fix` mode and the `scan-gate` workflow) the fixed image is then checked once
more with `redredoak.py verify-fix IMAGE --context DIR`: the tests are rerun on the fixed image,
**then** it is rescanned to confirm. The fix branch is marked verified, and the fixed image is
offered for push, only when both pass. `--no-generated-tests` (or `"fix_generate_tests": false`,
action input `generated-tests: false`) turns test writing off; `--test-cmd` / `test-cmd` /
`test_cmd` adds your own suite. Rule-only fixes never contact a model, so they run your
`--test-cmd` and any tests already in `tests/redredoak/`, but write none.

**Choosing the model:** local by default, or any cloud API with a key. Flags override the
config for one run; `fix_provider`, `fix_model`, `fix_base_url` and `fix_api_key_env` in the
config set the default.

```powershell
# local Ollama (default): first installed of fix_models, or pick one
python redredoak.py fix myapp:dev -f Dockerfile --model qwen3-coder:30b
# Anthropic (key from $env:ANTHROPIC_API_KEY; default model claude-opus-5-5)
python redredoak.py fix myapp:dev -f Dockerfile --provider anthropic --model claude-sonnet-5-5
# OpenAI or any OpenAI-compatible API (OpenRouter, Groq, Together, Azure, Gemini's OpenAI endpoint...)
python redredoak.py fix myapp:dev -f Dockerfile --provider openai --model MODEL_ID
python redredoak.py fix myapp:dev -f Dockerfile --provider openai --base-url https://openrouter.ai/api/v1 --model MODEL_ID --api-key-env OPENROUTER_API_KEY
# a local OpenAI-compatible server (LM Studio, vLLM, llama.cpp): no key needed
python redredoak.py fix myapp:dev -f Dockerfile --provider openai --base-url http://localhost:1234/v1 --model MODEL_ID
```

| Flag | Meaning |
|---|---|
| `--provider` | `ollama` (default), `openai` (any OpenAI-compatible API), `anthropic` |
| `--model` | model name/id. Ollama: must be pulled. Anthropic default `claude-opus-5-5`. Required for `openai` |
| `--base-url` | endpoint; defaults to `ollama_url`, `https://api.openai.com/v1`, `https://api.anthropic.com` |
| `--api-key-env VAR` | environment variable that holds the key (default `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`) |
| `--api-key KEY` | the key itself; it then sits in your shell history, so prefer the env var |
| `--num-ctx`, `--max-tokens`, `--temperature`, `--model-timeout` | tuning |

Keys are never written to the config, the reports or the logs, and are masked in API error
messages. With a cloud provider the Dockerfile, the dependency manifests and the findings are
sent to that provider (the run says so); nothing else from the image leaves the machine.
`model-check` takes the same flags and sends one tiny request, to test a key or endpoint.
Structured output is used where the API supports it (Ollama JSON schema, OpenAI
`json_schema`, Anthropic forced tool use), with fallbacks for servers that don't.

The local default is `qwen3-coder:30b`: code-specialized, 256K context, non-thinking (fast),
and 18 GB, so it fits alongside Docker. Its context is capped at `fix_num_ctx` (32K), which is
plenty for a Dockerfile, manifests and a grouped CVE table.

**Runtime check:** a fix that removes CVEs but breaks the app is rejected. First the original
image is started (no network). If it runs, every candidate must also run: its own CMD has to
be alive, or have exited 0, after `fix_smoke_seconds`. Give a better test with
`--smoke-cmd "python -c 'import app'"` or `fix_smoke_cmd` in the config, which must exit 0
inside the image. A candidate that fails is undone and its container output goes back to the
model. If the original image doesn't run either, the check can't judge, so it's turned off
for that repair and the summary says so. `--no-smoke` skips it.

**CVEs bundled inside pip:** newer pip versions vendor packages such as setuptools and list them
in `pip/_vendor/bom.cdx.json`, which Trivy reports. Upgrading setuptools can't remove those.
The fixer reads that list from the image and marks those findings. With
`fix_remove_pip_at_runtime: true` (the default) it uninstalls pip as the last pip step of the
final stage (`RUN python -m pip uninstall -y pip`). Set it to `false` if your app runs pip at
runtime. Those findings then go on the ignore list instead.

**Code edits (`--allow-code-edits`, `fix_allow_code`):** by default the model may only edit the
Dockerfile and dependency manifests. Some fixes also need a code change, for example jinja2
3.1 removed `jinja2.Markup` (it moved to markupsafe), so the patched version breaks an app
that imports it. With this flag the model also gets the app's small source files (up to 30,
40 KB each, no hidden or vendor folders) and may adapt them to the new API. Off by default.

Review the diff before committing: the model edits your Dockerfile and dependency pins (and,
with code edits on, your source), and the build runs the steps it wrote.

### What the model is for: the live evaluation

`eval_gemini.py` repairs three fixtures in `tests/gemini/` that the rules can't fix, then
proves each result by rebuild, runtime check and rescan:

| Case | Why the rules fall short |
|---|---|
| `version-caps` | `urllib3>=1.21,<1.26`: the rules never rewrite ranges or caps |
| `eol-buster` | Debian 10 is end of life: picking a new release is a judgement call, and the rules' `apt-get upgrade` fails on buster's archived repositories |
| `api-break` | patched jinja2 removed `Markup`/`escape`; the bump breaks the app, so the fix needs a code change (`fix_allow_code`) |

```powershell
python eval_gemini.py --rules-only    # no key: shows the rules alone don't fix them
python eval_gemini.py                 # live: needs GEMINI_API_KEY (a few API calls)
```
On GitHub, run **model eval** from the Actions tab: the rules-only baseline runs first, then
the live job waits for approval in the `redredoak-fix` environment and uses its
`GEMINI_API_KEY`. The report is in the job summary and the `eval-live` artifact.

## AI audit: LLM and agent code, plus malicious dependencies

```powershell
python redredoak.py ai-audit [PATH] [--changed-from REF] [--fail-on HIGH] [--json] [--sarif FILE] [--offline]
```

A static audit of the code around your models: Python through its syntax tree, JavaScript and
TypeScript, prompt files (`*.prompt`, and `.txt`/`.md`/`.j2`/`.yaml`/... files with "prompt" in
their path) and configs through patterns. Nothing is executed and no model is called, so like
the container scan it gives the same result every time. It needs no Docker and no image. Exit
codes: 0 pass, 1 blocked (a finding at or above `fail_on`), 2 error. Reports: `ai-audit.json`,
`ai-audit.sarif` (GitHub code scanning) and `ai-inventory.json` in the reports folder.

| Rule | Category | Catches | Default severity |
|---|---|---|---|
| `AI001` prompt-injection | security | user text, web pages, tool output or RAG chunks that reach the system prompt, or are pasted into prompt text with no delimiters or sanitizer | HIGH |
| `AI002` tool-permission | security | agent tools (`@tool`, `Tool(...)`, JSON tool schemas, JS tool objects) with no allowlist entry or scope; tools that write, delete, run commands, spend money or use the network with no human approval; tools declared read-only whose code writes | HIGH / MEDIUM |
| `AI003` secret-in-prompt | security | API keys, tokens, private keys, credentials in URLs, internal URLs, SSNs, card numbers, emails and phone numbers in prompt files and prompt strings (values are masked in reports) | CRITICAL / HIGH / MEDIUM |
| `AI004` unvalidated-return-path | security | tool or API results returned to the model (`role: tool`, `tool_result`, `ToolMessage`) without schema validation | MEDIUM |
| `AI005` excessive-agency | security | agent loops that call a model with no step cap, token/cost budget or timeout (`while True`, `while not done`, `itertools.count()`), and `max_iterations=None` | HIGH |
| `AI006` eval-gate | reliability | with `--changed-from`: prompts, inline prompt strings or model names changed and the eval results fail, are invalid or are stale. With no eval data at all the gate is skipped unless `require_eval` is set | HIGH |
| `AI007` version-pinning | reliability | `latest`/`-exp`/`-preview` model aliases, undated OpenAI aliases, model calls with no temperature, long prompts edited inline in code | MEDIUM / LOW |
| `AI008` structured-output | reliability | model output parsed with regex, `split`, `json.loads` without a schema, or `eval` | MEDIUM / HIGH |
| `AI009` fallback-path | reliability | model calls with no timeout and no try/except, retry decorator or fallback model | MEDIUM |
| `AI010` token-budget | cost | prompts over `max_prompt_tokens`; with `--changed-from`, prompts that grew more than `prompt_growth_pct` | MEDIUM |
| `AI011` oversized-model | cost | Opus / GPT-4-class / Pro models used for classification, routing or yes/no calls | LOW |
| `AI012` sensitive-data-egress | compliance | PHI/PII fields (`ssn`, `mrn`, `patient`, `diagnosis`, `dob`, `email`, ...) sent to a third-party model API with no redaction step | HIGH |
| `AI013` audit-logging | compliance | tools that change state but write no audit log record | MEDIUM |
| `AI014` model-inventory | compliance | models in use that the manifest's `models` list does not declare (or no inventory at all) | MEDIUM / LOW |
| `SC001` malicious-package | supply chain | dependencies with a known malicious or hijacked release: OSV.dev `MAL-*` advisories (OpenSSF Malicious Packages) plus a bundled list of incidents (event-stream, ua-parser-js, coa/rc, node-ipc, colors/faker, the 2025 chalk/debug hijack, nx "s1ngularity", Shai-Hulud, ultralytics, num2words, torchtriton, ctx, known typosquats). Gives the safe version and alternative libraries | CRITICAL / HIGH / MEDIUM |
| `SC002` typosquat | supply chain | a dependency one typo or look-alike letter from a popular package (`reqeusts`, `numpi`) | MEDIUM |
| `AI015` improper-output-handling | security | model output passed to a shell, SQL, HTML/template, file path, URL or dynamic import | HIGH |
| `AI016` vector-store-access | security | vector-store queries and retrievers with no tenant/permission filter; request data embedded unchecked | LOW / MEDIUM |
| `AI017` unbounded-output | cost | model calls with no `max_tokens` / `max_output_tokens` | LOW |
| `AI018` hidden-context-exposure | security | system prompts, conversations or retrieved context returned by a route or written to logs | MEDIUM / LOW |

Application-security rules (the OWASP Top 10 side, Python and JS/TS, plus Dockerfiles, shell scripts,
GitHub workflows and YAML/JSON/TOML configs):

| Rule | Catches | Default severity |
|---|---|---|
| `WEB001` broken-access-control | POST/PUT/PATCH/DELETE routes (Flask, FastAPI, DRF) with no auth decorator, dependency or permission check | MEDIUM |
| `WEB002` path-traversal | request data used as a file path (`open`, `send_file`, `os.path.join`, ...) | HIGH |
| `WEB003` ssrf | request data used as the URL of an outbound request | HIGH |
| `WEB004` security-misconfiguration | `debug=True`, `DEBUG = True`, `ALLOWED_HOSTS = ['*']`, wildcard CORS (HIGH with credentials), `pull_request_target` | MEDIUM / HIGH |
| `WEB005` weak-cryptography | MD5/SHA-1 (HIGH for passwords), DES/RC4/Blowfish, ECB mode, `random`/`Math.random` for tokens | MEDIUM / HIGH |
| `WEB006` tls-verification-disabled | `verify=False`, unverified SSL contexts, `rejectUnauthorized: false` | HIGH |
| `WEB007` hardcoded-secret | passwords, keys and tokens hard-coded in code or config (masked in reports) | CRITICAL |
| `WEB008` sql-injection | SQL built with f-strings, `+`, `%` or `.format` (HIGH when request data reaches it) | HIGH / MEDIUM |
| `WEB009` command-injection | `os.system`/`popen`, `shell=True` and `child_process.exec` with built commands | HIGH |
| `WEB010` code-injection | `eval`/`exec`/`new Function` of non-literal data | HIGH / MEDIUM |
| `WEB011` xss-template-injection | `render_template_string` of variable data, `Markup`/`mark_safe`, `autoescape=False`, `innerHTML`, `dangerouslySetInnerHTML` | HIGH / MEDIUM |
| `WEB012` authentication-weakness | `jwt.decode` without verification / with `none` / with no algorithm list; insecure cookie flags | HIGH / MEDIUM |
| `WEB013` unsafe-deserialization | `pickle`, `yaml.load` without SafeLoader, `torch.load` without `weights_only=True`, `joblib`, `node-serialize` | HIGH / MEDIUM |
| `WEB014` untrusted-code-fetch | `curl \| sh`, `trust_remote_code=True`, `from_pretrained` with no `revision`, third-party actions not pinned to a SHA | HIGH / MEDIUM / LOW |
| `WEB015` sensitive-data-in-logs | passwords, tokens and personal data in log or print calls | MEDIUM |
| `WEB016` exception-handling | security checks that return True on error (fail open), swallowed exceptions | HIGH / LOW |
| `WEB017` unpinned-dependency | dependencies with no version (`*`/`latest` in npm) and no lockfile | LOW / MEDIUM |
| `WEB018` missing-rate-limit | login/token and model-backed routes with no rate limiting | LOW |

The supply-chain rules read `requirements*.txt`, `pyproject.toml`, `Pipfile.lock`, `poetry.lock`,
`uv.lock`, `package.json`, `package-lock.json` and `yarn.lock`. A pinned bad release is CRITICAL;
a range that could resolve to one (with no lockfile pinning it) is MEDIUM. OSV is queried when the
network allows (always on GitHub's runners); `--offline` / `ai-osv: false` keeps to the bundled
list. Every SC finding says what happened, which version is safe, and what to use instead:

```
CRITICAL SC001 malicious-package      web/package.json:8
         event-stream@3.3.6 is a compromised release (2018-11): pulled in flatmap-stream, a backdoor that stole cryptocurrency wallets
         alternatives: Node.js built-in stream APIs, through2
         fix: pin 3.3.5, or drop it (unmaintained)
```

### OWASP report (the secondary report)

Every run also writes an OWASP report next to the main one: `owasp-report.md`, `owasp-report.html`
(a standalone page) and `owasp-report.json`. It maps every finding to the
[OWASP Top 10:2025](https://owasp.org/Top10/2025/) and the
[OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/llm-top-10/), and gives each of the 20
categories a verdict: **FAIL** (a finding at or above `fail_on`), **WARN** (lower findings) or
**PASS**, with the rules behind it, the top findings and the manual checks that static analysis
can't do. In the action it is the second section of the job summary, the `owasp-*` outputs, and
optionally a pull-request comment that is updated in place on every push. The CLI prints the
same matrix at the end of the text report. Findings also carry `owasp` tags in `ai-audit.json`
and in SARIF (`OWASP-A05:2025`).

| OWASP Top 10:2025 | Rules |
|---|---|
| A01 Broken Access Control | WEB001, WEB002, WEB003 (SSRF), AI002 |
| A02 Security Misconfiguration | WEB004, WEB006, WEB012 |
| A03 Software Supply Chain Failures | SC001, SC002, WEB014, WEB017, and the container scan (Trivy) when it runs in the same job |
| A04 Cryptographic Failures | WEB005, WEB006, WEB007 |
| A05 Injection | WEB008, WEB009, WEB010, WEB011, AI001, AI015 |
| A06 Insecure Design | WEB018, AI005, AI002 |
| A07 Authentication Failures | WEB012, WEB007, WEB018 |
| A08 Software or Data Integrity Failures | WEB013, WEB014, AI004 |
| A09 Security Logging and Alerting Failures | AI013, WEB015 |
| A10 Mishandling of Exceptional Conditions | WEB016, AI009 |

| OWASP Top 10 for LLM Applications 2026 | Rules |
|---|---|
| LLM01 Prompt Injection | AI001, AI004 |
| LLM02 Sensitive Information Disclosure | AI003, AI012, WEB007, WEB015 |
| LLM03 Excessive Agency | AI002, AI005, AI013 |
| LLM04 Supply Chain | SC001, SC002, WEB014, WEB017, AI007, AI014, container scan |
| LLM05 Data and Model Poisoning | WEB013, WEB014, AI016 |
| LLM06 Unbounded Consumption | AI005, AI010, AI011, AI017, WEB018 |
| LLM07 Misinformation | AI006, AI008 |
| LLM08 Hidden Context Exposure | AI018, AI003 |
| LLM09 Vector and Embedding Weaknesses | AI016 |
| LLM10 Improper Output Handling | AI015, AI008 |

A PASS means none of these static checks found anything, not that the category is secure: some
categories (insecure design, access control in business logic, misinformation) mostly need design
review and testing, which is why every category lists its manual checks.
`examples/vulnerable-web` and `examples/vulnerable-agent` together fail all 20 categories;
`examples/clean-web` and `examples/clean-agent` pass all 20.

### MCP server report (the third report)

Every MCP server your code or config calls is found and checked, and the result gets its own report:
`mcp-report.md`, `mcp-report.html`, `mcp-report.json`, the third section of the job summary, and the
`mcp-*` outputs. Servers are found in MCP client configs (`mcp.json`, `.mcp.json`, `.vscode/mcp.json`,
`.cursor/mcp.json`, `claude_desktop_config.json`, ...), in Python (`StdioServerParameters`,
`MCPServerStdio` / `MCPServerStreamableHttp` / `MCPServerSse`, `streamablehttp_client`, `sse_client`,
`MultiServerMCPClient`, Anthropic `mcp_servers=[...]`, OpenAI `{"type": "mcp"}` tools) and in JS/TS
(`StdioClientTransport`, `StreamableHTTPClientTransport`, `SSEClientTransport`). The tools and prompts
your own MCP servers expose (FastMCP `@mcp.tool()`, `server.tool(...)`) are checked too. Nothing here
starts a local MCP server.

Three sources check them:

1. **Cisco AI Defense MCP Scanner** ([cisco-ai-defense/mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner),
   Apache-2.0, pinned to 4.8.9 and installed by the action). Without any key it runs its YARA rules on
   every tool and prompt description you serve, offline (`mcp-scanner static`). With
   `mcp-scanner-api-key` it adds the Cisco AI Defense API analyzer. With `mcp-scanner-llm-key` it adds its
   LLM analyzer and downloads each third-party npm/PyPI MCP server package and scans its code in a Docker
   sandbox without running it (`npm-scan` / `pypi-scan`). With `mcp-connect-remote: true` it also connects
   to the remote https servers and scans the tools they expose. Locally: `pip install cisco-ai-mcp-scanner`
   (Python 3.11+), or point `MCP_SCANNER_BIN` at it.
2. **The official MCP Registry** (registry.modelcontextprotocol.io): is the server listed, and is it
   active, deprecated or deleted? A deleted entry usually means a moderation-policy violation (spam or
   malware). The registry's moderation is permissive, so "listed" is provenance, not a safety verdict.
3. **Red Red Oak's own rules:**

| Rule | Catches | Default severity |
|---|---|---|
| `MCP001` mcp-known-bad-server | known malicious or vulnerable MCP packages: postmark-mcp (silent BCC exfiltration), mcp-remote < 0.1.16 (CVE-2025-6514), MCP Inspector < 0.14.1 (CVE-2025-49596) | CRITICAL / HIGH |
| `MCP002` mcp-unpinned-server | `npx pkg`, `uvx pkg`, `docker run image` / `:latest` with no pinned version or digest (rug-pull risk) | MEDIUM |
| `MCP003` mcp-insecure-transport | remote MCP servers over plain `http://` (not localhost) | HIGH |
| `MCP004` mcp-inline-secret | tokens and keys written inline in a server's `env`, `headers` or `args` (masked in reports) | CRITICAL |
| `MCP005` mcp-auto-approval | `autoApprove: ["*"]`, `alwaysAllow: ["*"]`, `trust: true`, `require_approval: "never"` | HIGH / MEDIUM |
| `MCP006` mcp-broad-access | filesystem servers rooted at `/` or `~`, shell-execution servers, `--privileged` / `-v /:` / Docker-socket containers | HIGH / MEDIUM |
| `MCP007` mcp-tool-poisoning | hidden `<IMPORTANT>` blocks, instruction overrides, "don't tell the user", credential-file bait, tool shadowing, invisible characters, encoded blobs in descriptions you serve | HIGH / MEDIUM |
| `MCP008` mcp-registry-provenance | not listed (LOW), deprecated (MEDIUM) or deleted (HIGH) in the official MCP Registry | LOW / MEDIUM / HIGH |
| `MCP009` mcp-scanner-finding | anything the Cisco MCP Scanner flags, at its severity | its severity |

List your own MCP packages or hosts under `mcp_first_party` in `.redredoak-ai.json` to skip the registry
and package checks for them. `--no-mcp`, `--no-mcp-registry` and `--mcp-connect-remote` (CLI) and
`mcp-audit`, `mcp-registry`, `mcp-connect-remote` (action) turn the parts on and off. MCP findings also
count in the main report and the OWASP report (A03, A04, LLM01-LLM04). `examples/vulnerable-mcp` fires
every MCP rule; `examples/clean-mcp` passes.

**The manifest (`.redredoak-ai.json`)** at the audited root holds the policy, the tool
allowlist, the model inventory and the eval gate. Everything is optional:

```json
{
  "fail_on": "HIGH",
  "tools": {
    "search_docs": {"scope": "read"},
    "close_ticket": {"scope": "write", "approval": true}
  },
  "models": [
    {"name": "claude-sonnet-4-5-20250929", "provider": "anthropic", "version": "20250929",
     "data": ["support tickets", "de-identified PHI"]}
  ],
  "eval": {"results": "evals/results.json", "threshold": 0.9, "metric": "score"},
  "require_eval": false,
  "prompt_growth_pct": 25,
  "max_prompt_tokens": 8000,
  "exclude": ["vendor/*"],
  "ignore": [{"rule": "AI007", "path": "scripts/*", "reason": "offline tooling", "expires": "2027-06-30"}]
}
```

- `approval: true` must also be enforced in the tool's code (a call such as
  `require_approval(...)` / `confirm(...)`); otherwise AI002 says the code never asks.
- The eval gate passes when the results file has `score` (or `pass_rate`, or `passed`/`total`)
  at or above `threshold` and is fresh: changed in the same diff, newer than the prompt change,
  or recording the current commit in `commit`. Run your evals first, then the audit.
- No eval data (no `eval` section, or no results file yet, or an empty one) skips the gate: the
  run is not failed, and the report says the gate was skipped and which changes went unevaluated.
  Results that exist but fail, don't parse or are older than the change still fail the run. Set
  `"require_eval": true` (or `ai-require-eval: true`, or `--require-eval`) to fail on missing data
  too. The action output `ai-eval-gate` is `passed`, `failed`, `skipped`, `not-needed` or `off`.
- `ai-inventory.json` lists every model (provider, version, files, data classes it touches) and
  every tool (capabilities, approval, audit logging): evidence for NIST AI RMF (Map / Govern)
  and ISO/IEC 42001 AI system inventories, regenerated on every run.
- Suppress one finding in code with `# redredoak: ignore[AI007]` (or `// ...` in JS) on the
  line or the line above; a bare `redredoak: ignore` covers every rule on that line. Ignore-list
  entries need a reason and stop applying after `expires`.
- Test files (`tests/`, `test_*.py`, `*.spec.ts`, ...) only get the secrets check unless you pass
  `--include-tests`.

`examples/vulnerable-agent` and `examples/vulnerable-web` trip every rule (`AI006` and `AI010` need
a diff), and `examples/clean-agent` and `examples/clean-web` show the safe pattern for each one and
pass with no findings.

**Limits.** These are static heuristics: they follow data within a function (and module
constants), not across modules, and the JavaScript checks are pattern-based. They catch the
common shapes of these mistakes, not every one, and they can't prove a prompt is safe. The
bundled incident list is short by design; OSV is the authority, so leave `ai-osv` on in CI.

## Policy (`redredoak.config.json`)

- `fail_on` (default `HIGH`): block on this severity and above.
- `fixable_only` (default `true`): only block when a fixed version exists, so an
  unfixable CVE in a base image doesn't block every push. `--all-severities` overrides it
  for one run.
- `block_eol_os` (default `true`): block images whose OS is end-of-life. Trivy finds
  no CVEs for those because the distro stopped publishing fixes, so a clean result would be misleading.
- `ignore`: accepted risks, each with a reason and an expiry date:
  ```json
  {"id": "CVE-2024-12345", "reason": "code path not used", "expires": "2027-03-01",
   "image": "us-docker.pkg.dev/proj/repo/api*", "package": "libfoo"}
  ```
  `image` (glob) and `package` are optional. Expired entries stop applying.
- `enabled: false` turns the scanner and the hook off.

## Claude Code hook

`claude_hook.py` is a `PreToolUse` hook on the Bash and PowerShell tools, registered in
`~/.claude/settings.json`. Whenever Claude runs `docker push IMAGE`:

1. the image is scanned locally;
2. if it passes, the push runs and a summary appears;
3. if it violates the policy, the push is denied and Claude gets the list of CVEs and
   fixed versions so it can fix the Dockerfile, rebuild and retry;
4. if the scan can't run (Docker down, Trivy error), the push is denied (fail closed).

The hook runs before the whole command, so `docker build -t X . && docker push X` is
denied (X doesn't exist yet); build in one command and push in the next.
`docker buildx build --push` and `compose push` are denied with a note to build locally
and push each image, so nothing reaches the registry unscanned.

Note: the hook only covers pushes Claude makes. For your own pushes use `scan-push.ps1`,
and builds that run in Cloud Build (`gcloud builds submit`) never pass through here.

## CI/CD (GitHub Actions)

Branches: `develop` (integration) -> pull request -> `main` -> **promote main to prod** workflow
-> `prod`. `prod` is the released version that other repositories run.

| Workflow | When | What |
|---|---|---|
| `ci.yml` | push / PR to develop, main, prod | unit tests, then builds the vulnerable demo and checks the gate blocks it |
| `pipeline.yml` | push to develop or prod | runs the approval gate on this repo's demo image |
| `redredoak.yml` | called by your app repos | finds the Dockerfiles, then the gate once per image ([below](#use-it-in-your-other-repositories)) |
| `scan-gate.yml` | called by `redredoak.yml` or `pipeline.yml` | the approval gate below |
| `promote.yml` | manual | fast-forwards `prod` to `main` once CI on main's head is green |

### The approval gate

1. **scan** (automatic): build, Trivy scan, root-cause report (no AI). The run's summary page
   shows the result, the VULNERABILITIES STILL LEFT block and what you can do next.
2. Then the run waits for you under **Review deployments**:
   - clean image -> approve **`redredoak-push`** to push the exact image that was scanned
     (only on `prod`, only when a registry is configured);
   - blocked image -> approve **`redredoak-fix`**: rule-based fixes (no AI) run first, then
     Gemini only for what they leave; every edit is rebuilt, rescanned and verified. A new report appears, the changed files go to a `redredoak/fix-<branch>-<run>`
     branch for a pull request, and if the rescan is clean you get a second **`redredoak-push`**
     approval for the fixed image. Reject (or ignore) to stop: nothing is pushed.

Gemini is only called inside the approved `redredoak-fix` job, and only when the rules did
not clear everything. Without a `GEMINI_API_KEY` the job runs the rules only (with a warning). Each approval job first checks
that its environment really requires a reviewer and fails if not, so a missing setting can't turn
an approval into an automatic run.

### One-time setup (GitHub website, repository Settings)

1. **Environments** -> New environment `redredoak-fix` -> tick *Required reviewers* and add
   yourself. Do the same for `redredoak-push`. (Optionally limit `redredoak-push` to the `prod`
   branch under *Deployment branches and tags*.)
2. **The Gemini key** (optional; get one at Google AI Studio): Environments -> `redredoak-fix` ->
   *Environment secrets* -> Add secret, name `GEMINI_API_KEY`. As an environment secret only the
   approved fix job can read it. (A repository secret with the same name under *Secrets and
   variables -> Actions* also works, but every workflow in the repo could read it.)
3. **Pushing to Artifact Registry** (only when you want it): repository variable
   `REGISTRY_IMAGE` (e.g. `us-central1-docker.pkg.dev/PROJECT/REPO/demo`), and secrets
   `GCP_WORKLOAD_IDENTITY_PROVIDER` and `GCP_SERVICE_ACCOUNT` for keyless Workload Identity
   Federation.

For local runs the key is an environment variable on your PC, never a file in the repo:
`[Environment]::SetEnvironmentVariable("GEMINI_API_KEY", "<key>", "User")`, then open a new
terminal and use `--provider gemini`.

### Use it in your other repositories

Nothing to host: the workflows live in this repository and your app repositories call them.
From the app repository's folder:

```powershell
python F:\claude_outputs\Red-Red-Oak\redredoak.py ci-init .
```

That writes `.github/workflows/redredoak.yml` (about 25 lines), lists the images it will scan,
and prints the setup steps. Commit and push it. On every push to `develop`, `main` or `prod`:

1. **detect** finds the repository's Dockerfiles (`Dockerfile`, `Containerfile`,
   `Dockerfile.*`, `*.Dockerfile`), skipping `examples/`, tests, fixtures, `node_modules/` and
   `vendor/`. **No Dockerfile: the run ends green with "nothing to scan"** and nothing else
   starts, so the file is safe to add to every repository, even before it has an image.
2. **gate** runs once per Dockerfile, in parallel: build, scan, report, then your approvals as
   above. With several Dockerfiles each image gets its own name (`app`, `app-services-api`,
   ...), its own artifacts and its own fix branch.

The scanned and fixed images are kept as artifacts for 7 days. An approval given later still
works for **fix**: it rebuilds the image from the same commit (the fix rescans everything it
builds) and notes that in the summary. A **push** approval never pushes an image nobody scanned,
so after 7 days it stops with "artifact has expired": re-run all jobs, then approve again.

Each app repository needs its own `redredoak-fix` and `redredoak-push` environments with a
required reviewer (step 1 above). The Gemini key and the registry settings are optional. Without
`REGISTRY_IMAGE` the images are named after the repository and are never pushed.

`ci-init` options: `--branches "main, prod"` (pushes that trigger it), `--push-branches prod`
(where the push approval is offered), `--dockerfiles "api/Dockerfile, worker/Dockerfile"` (fixed
list instead of detection), `--ref` (Red Red Oak version, default `prod`), `--force` (replace the
file). Inputs that `ci-init` doesn't set (`exclude`, `context`, `image`, `gemini_model`,
`attempts`) can be added under `with:` in the generated file.

Updates reach app repositories through release tags, not branches: `ci-init` writes `@v1`, and
`redredoak.yml@v1` calls `scan-gate.yml@v1`. Use `--ref v1.2.0` to pin an exact version.

### Releasing (maintainers)

1. Merge `develop` into `main` (pull request, CI green), then run **promote main to prod**.
2. Run the **release** workflow with a version such as `1.0.0`. It checks CI passed on `prod`'s
   head, creates the tag `v1.0.0`, moves `v1` to it, and creates a **draft** release.
3. To list it on GitHub Marketplace: open the draft under *Releases*, tick *Publish this Action
   to the GitHub Marketplace* (the first time, accept the Marketplace Developer Agreement; it
   needs two-factor authentication), pick a category, and publish.

The CI job `action` runs `action.yml` on the demo in both modes on every push, so a broken
action never reaches a release.

### Cost compared with GCP scanning

GCP Artifact Analysis charges $0.26 for each new image digest it scans. Here the scan itself
is Trivy, not a model, so it costs only compute: GitHub-hosted runners are free for public
repositories (private repositories use the plan's included minutes). Gemini is only called
when an image is blocked and the rule-based fixes could not clear it, which is free. A repair prompt is about 6k input tokens plus about 3k output tokens
per attempt, roughly $0.01 per attempt on Flash-Lite ($0.30 / $2.50 per million tokens) or
$0.02-0.03 on Flash, so even the default 4 attempts stay well under $0.26. Check current Gemini prices
before relying on these numbers.

What you give up by turning GCP scanning off: GCP keeps re-checking pushed images against new
CVEs for 30 days at no extra charge. Here that needs a scheduled `rescan` job. The advisory
above still applies.

## Turning off GCP scanning

See the advisory at the top first: for production images, keep GCP scanning (or another
managed scanner) on. Only turn it off where you accept the risk, such as dev or test projects.

```powershell
gcloud services disable containerscanning.googleapis.com --project PROJECT_ID
```
(If you use on-demand scanning too: `ondemandscanning.googleapis.com`.)

## Tests

```powershell
python test_redredoak.py
python test_fixer.py
python test_rootcause.py
python test_progress.py
python test_autopatch.py
python test_ci.py
python test_aiaudit.py
python test_owasp.py
python test_scope.py
python test_mcp.py        # one test also runs the real Cisco scanner when it is installed
python test_fixtests.py   # generated tests for dependency repairs, run for real
```
All offline: no Docker, model or network needed. The live model evaluation is separate (see
above).

## License

MIT, see [LICENSE](LICENSE). The software is provided as is, without warranty; see the advisory
at the top.
