#!/usr/bin/env bash
# Shell steps of action.yml for the AI audit, kept in a file so test_aiaudit.py can run them.
#
#   ai_audit_step.sh          the "AI audit" step: run aiaudit.py, set its outputs
#   ai_audit_step.sh result   the "Result" step: decide whether the action fails
#
# Inputs come from the environment (see action.yml); outputs go to $GITHUB_OUTPUT.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "${1:-}" = result ]; then
  RC="${RC:-}"; AI_RC="${AI_RC:-}"; FAIL="${FAIL:-true}"
  if [ "${MODE:-scan}" != ai-audit ]; then
    echo "Red Red Oak: ${STATUS:-} (exit $RC)"
    if [ "${RC:-2}" -ge 2 ]; then echo "::error::Red Red Oak failed; see the log above"; exit 1; fi
  fi
  if [ -n "$AI_RC" ]; then
    echo "Red Red Oak AI audit: ${AI_STATUS:-} (exit $AI_RC)"
    if [ "$AI_RC" -ge 2 ]; then echo "::error::The AI audit failed; see the log above"; exit 1; fi
  fi
  if [ "$FAIL" = true ]; then
    if [ "$RC" = 1 ]; then
      echo "::error::The image still breaks the vulnerability policy (set fail-on-blocked: false to only report)"
      exit 1
    fi
    if [ "$AI_RC" = 1 ]; then
      echo "::error::The AI audit found blocking issues (set fail-on-blocked: false to only report)"
      exit 1
    fi
  fi
  exit 0
fi

: "${GITHUB_OUTPUT:=/dev/null}"
# Cisco MCP Scanner keys: mask them in the log; drop empty ones so the scanner uses its defaults
for v in MCP_SCANNER_API_KEY MCP_SCANNER_LLM_API_KEY MCP_SCANNER_LLM_MODEL MCP_SCANNER_LLM_BASE_URL; do
  if [ -z "${!v:-}" ]; then unset "$v"; elif [ "${v%KEY}" != "$v" ]; then echo "::add-mask::${!v}"; fi
done
REPORTS="${REPORTS:-${RUNNER_TEMP:-/tmp}/redredoak-reports}"
# one folder per audit, so two audits in one job don't overwrite each other's reports
out="$REPORTS/ai-audit"; n=2
while [ -e "$out" ]; do out="$REPORTS/ai-audit-$n"; n=$((n + 1)); done
REPORTS="$out"
mkdir -p "$REPORTS"
ref="${CHANGED_FROM:-}"
only=false
if [ -n "${SCOPE_BASE:-}" ]; then  # only-changed: the last passing commit (scan_scope.py)
  ref="$SCOPE_BASE"; only=true
elif [ "$ref" = none ]; then
  ref=""
elif [ -z "$ref" ] && [ -n "${GITHUB_EVENT_PATH:-}" ] && [ -f "${GITHUB_EVENT_PATH}" ]; then
  ref="$(python3 - <<'PY'
import json, os
e = json.load(open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8"))
name = os.environ.get("GITHUB_EVENT_NAME", "")
if name.startswith("pull_request"):
    print(((e.get("pull_request") or {}).get("base") or {}).get("sha", ""))
elif name == "push":
    print(e.get("before", ""))
PY
)"
  [[ "$ref" =~ ^0+$ ]] && ref=""
fi
if [ -n "$ref" ] && ! git -C "$AUDIT_PATH" cat-file -e "${ref}^{commit}" 2>/dev/null; then
  git -C "$AUDIT_PATH" fetch --no-tags --depth=1 origin "$ref" >/dev/null 2>&1 || {
    echo "::warning::could not fetch $ref; the eval-gate (AI006) and prompt-growth (AI010) checks are skipped"
    ref=""
  }
fi

args=("$HERE/aiaudit.py" "${AUDIT_PATH:-.}" --out "$REPORTS" --json)
[ -n "${MANIFEST:-}" ] && args+=(--manifest "$MANIFEST")
[ -n "$ref" ] && args+=(--changed-from "$ref")
[ "$only" = true ] && [ -n "$ref" ] && args+=(--only-changed)
[ -n "${AI_FAIL_ON:-}" ] && args+=(--fail-on "$AI_FAIL_ON")
[ "${OSV:-true}" = false ] && args+=(--offline)
[ "${SUMMARY:-true}" = true ] && args+=(--summary)
[ -n "${CONTAINER_STATUS:-}" ] && args+=(--container-status "$CONTAINER_STATUS")
[ "${MCP:-true}" = false ] && args+=(--no-mcp)
[ "${MCP_REGISTRY:-true}" = false ] && args+=(--no-mcp-registry)
[ "${MCP_CONNECT_REMOTE:-false}" = true ] && args+=(--mcp-connect-remote)
[ "${REQUIRE_EVAL:-false}" = true ] && args+=(--require-eval)

python3 "${args[@]}" > "$REPORTS/ai-audit.stdout.json"
rc=$?
python3 - "$REPORTS/ai-audit.stdout.json" "$rc" <<'PY'
import json, sys
path, rc = sys.argv[1], int(sys.argv[2])
try:
    r = json.load(open(path, encoding="utf-8"))
except (OSError, ValueError):
    print("AI audit: no report (see the error above)")
    sys.exit(0)
print(f"AI audit: {r['status'].upper()} - {len(r['findings'])} finding(s), {r['blocking']} blocking "
      f"(fail on {r['fail_on']}), {r['files_scanned']} file(s); OSV {r.get('supply_chain', {}).get('osv', 'off')}")
o = r.get("owasp") or {}
for s in o.get("standards", []):
    print(f"{s['title']}: fail {', '.join(s['fail']) or '-'} | warn {', '.join(s['warn']) or '-'} | "
          f"pass {len(s['pass'])}/10")
import os
level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "notice"}
base = os.path.abspath(os.environ.get("AUDIT_PATH") or ".")
esc = lambda t: t.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
prop = lambda t: esc(t).replace(":", "%3A").replace(",", "%2C")
for f in r["findings"][:50]:
    msg = f"{f['rule']} {f['name']}: {f['message']}"
    if f.get("alternatives"):
        msg += " | alternatives: " + ", ".join(f["alternatives"])
    msg += " | fix: " + (f.get("remedy") or f["fix"])
    file = os.path.relpath(os.path.join(base, f["file"])).replace(os.sep, "/")
    print(f"::{level[f['severity']]} file={prop(file)},line={f['line']},title={f['severity']} {f['rule']}::{esc(msg)}")
m = r.get("mcp") or {}
if m:
    sv = m.get("services", {})
    print(f"MCP servers: {m['status'].upper()} - {len(m['servers'])} called, {len(m['tools'])} served, "
          f"{len(m['findings'])} finding(s); Cisco MCP Scanner {sv.get('cisco')} {sv.get('cisco_analyzers') or ''}, "
          f"MCP Registry {sv.get('registry')}")
for n in r.get("notes", []):
    print(f"note: {n}")
PY
case "$rc" in 0) status=pass ;; 1) status=blocked ;; *) status=error ;; esac
read -r findings blocking owasp_status owasp_failing mcp_status mcp_servers mcp_findings eval_gate < <(python3 -c '
import json,sys
try:
    r=json.load(open(sys.argv[1])); o=r.get("owasp") or {}; m=r.get("mcp") or {}
    print(len(r["findings"]), r["blocking"], o.get("status", "none"), ",".join(o.get("failing", [])) or "-",
          m.get("status", "off"), len(m.get("servers", [])), len(m.get("findings", [])),
          (r.get("eval_gate") or {}).get("status", "off").replace(" ", "-"))
except Exception:
    print(0, 0, "none", "-", "off", 0, 0, "off")' "$REPORTS/ai-audit.stdout.json")
[ "$owasp_failing" = - ] && owasp_failing=""
if [ "${OWASP_PR_COMMENT:-false}" = true ] && [ -f "$REPORTS/owasp-report.md" ]; then
  python3 "$HERE/pr_comment.py" "$REPORTS" || true
fi
{
  echo "rc=$rc"
  echo "status=$status"
  echo "findings=$findings"
  echo "blocking=$blocking"
  echo "sarif=$REPORTS/ai-audit.sarif"
  echo "eval-gate=$eval_gate"
  echo "owasp-status=$owasp_status"
  echo "owasp-failing=$owasp_failing"
  echo "owasp-report=$REPORTS/owasp-report.md"
  echo "owasp-html=$REPORTS/owasp-report.html"
  echo "owasp-json=$REPORTS/owasp-report.json"
  echo "mcp-status=$mcp_status"
  echo "mcp-servers=$mcp_servers"
  echo "mcp-findings=$mcp_findings"
  echo "mcp-report=$REPORTS/mcp-report.md"
  echo "mcp-html=$REPORTS/mcp-report.html"
  echo "mcp-json=$REPORTS/mcp-report.json"
} >> "$GITHUB_OUTPUT"
exit 0
