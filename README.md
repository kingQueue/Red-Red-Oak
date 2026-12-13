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
| `mode` | `scan` | `scan`, or `fix` (repair, rebuild, rescan, verify, retag) |
| `image` | built from `dockerfile` | an image already on the runner |
| `dockerfile` / `context` | `Dockerfile` / its folder | |
| `build` | `auto` | `auto` (build if missing), `always`, `never` |
| `config` | `.redredoak.json` if present | policy file: `fail_on`, ignore list, ... ([Policy](#policy-redredoakconfigjson)) |
| `fail-on` | policy (`HIGH`) | lowest blocking severity |
| `ai-api-key`, `ai-provider`, `ai-model`, `ai-base-url` | none, `gemini` | repair model; `openai` covers any OpenAI-compatible API, also `anthropic` |
| `attempts`, `smoke-cmd`, `runtime-check` | `4`, none, `true` | repair limits and the "still starts" check |
| `allow-code-edits` | `false` | let the model also edit app source files, for fixes that need a code change (e.g. an import the patched library removed) |
| `fail-on-blocked`, `job-summary` | `true`, `true` | |

Outputs: `status` (`pass`, `blocked`, `fixed`, `not-fixed`, `error`), `exit-code` (0/1/2),
`image`, `changed-files`, `reports-dir` (JSON reports, worth uploading as an artifact).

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
6. `docker build --pull` to a candidate tag and check that it still runs (see Runtime check),
   then rescan it and compare against the original: which CVEs are gone, which are still
   there, and which are new.
7. If the candidate passes, retag it as the original image and keep the edits. If it made
   progress, keep the edits and loop with what's left. If the build failed or nothing got
   better, undo that attempt and give the model the error as feedback.

Originals are backed up to `<context>/.redredoak-backup/<timestamp>/`, the kept changes are
printed as a diff, and a `fix-*.json` report is saved next to the scan reports.
Exit code 0 means every blocking finding is verified gone.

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
```
All offline: no Docker, model or network needed. The live model evaluation is separate (see
above).

## License

MIT, see [LICENSE](LICENSE). The software is provided as is, without warranty; see the advisory
at the top.
