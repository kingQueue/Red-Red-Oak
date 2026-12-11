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
```
