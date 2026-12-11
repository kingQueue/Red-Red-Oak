# local_docker_image_vuln_scanner

A local replacement for GCP Artifact Analysis container scanning. Images are scanned on
your machine **before** they are pushed, so you can turn off scanning in GCP (and stop paying
per image scanned).

| GCP container scanning | Here |
|---|---|
| OS package CVEs (Debian, Ubuntu, Alpine, RHEL, CentOS…) | yes (Trivy engine) |
| Language packages (Java, Go, Python, Node, Ruby, Rust, PHP, .NET) | yes (`pkg_types: os,library`) |
| Severity, CVSS score, fix available | yes, in each finding and the summary |
| SBOM | CycloneDX file next to every report |
| Continuous analysis (re-check pushed images as new CVEs appear) | `python vulnscan.py rescan --days 30` (schedule it) |
| Block deployment on bad images (Binary Authorization) | policy gate: exit code 1, and the Claude Code hook denies the push |

## Requirements

- Docker Desktop running (the image must be in the local engine).
- Python 3.9+ (standard library only).
- Trivy: a native `trivy` on PATH is used if present (`winget install AquaSecurity.Trivy`);
  otherwise the scanner runs the `aquasec/trivy` container. For reproducible and
  tamper-resistant scans, pin `trivy_image` in the config to a digest
  (`aquasec/trivy@sha256:…`) you have checked.

## Usage

```powershell
python vulnscan.py doctor                      # check Docker, engine, config
python vulnscan.py scan myapp:dev              # scan + apply policy (exit 0 pass, 1 blocked, 2 error)
python vulnscan.py scan myapp:dev -v           # also list every finding
python vulnscan.py scan repo/app --all-tags    # every local tag
python vulnscan.py scan myapp:dev --json       # machine-readable
python vulnscan.py rescan --days 30            # re-scan recent images with today's CVE data
python vulnscan.py db-update                   # pre-download the vulnerability DBs
.\scan-push.ps1 REGISTRY/app:1.2.3             # scan, then push only if it passes
```

Reports go to `reports/<image>/<timestamp>.json` (plus `.cdx.json` SBOM), and
`reports/index.jsonl` keeps the history used by `rescan` and the cache.
A result is reused for the same image ID for `cache_hours`.

## Auto-repair (`fix`)

```powershell
python vulnscan.py fix myapp:dev -f path\to\Dockerfile [--context DIR] [--model NAME] [--attempts N]
```

A local Ollama model repairs the image, and the scanner proves the repair worked:

1. Scan the image and collect the blocking findings.
2. Give the model the Dockerfile, the dependency manifests in the build context
   (requirements.txt, package.json, go.mod, pom.xml, …), the OS and its end-of-life status,
   the image's layer history, and the findings grouped by package with their fixed versions.
3. Apply its edits. It may only change the files it was given, inside the build context.
4. `docker build --pull` to a candidate tag and check that it still runs (see Runtime check),
   then rescan it and compare against the original: which CVEs are gone, which are still
   there, and which are new.
5. If the candidate passes, retag it as the original image and keep the edits. If it made
   progress, keep the edits and loop with what's left. If the build failed or nothing got
   better, undo that attempt and give the model the error as feedback.

Originals are backed up to `<context>/.vulnscan-backup/<timestamp>/`, the kept changes are
printed as a diff, and a `fix-*.json` report is saved next to the scan reports.
Exit code 0 means every blocking finding is verified gone.

**Model:** `fix_models` in the config is a preference list, and the first one pulled in Ollama is
used. The default is `qwen3-coder:30b`: code-specialized, 256K context, non-thinking (fast),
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

Review the diff before committing: the model edits your Dockerfile and dependency pins, and
the build runs the steps it wrote.

## Policy (`vulnscan.config.json`)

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

## Turning off GCP scanning

```powershell
gcloud services disable containerscanning.googleapis.com --project PROJECT_ID
```
(If you use on-demand scanning too: `ondemandscanning.googleapis.com`.)

## Tests

```powershell
python test_vulnscan.py
python test_fixer.py
```
