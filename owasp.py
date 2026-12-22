"""OWASP report for `ai-audit`: every finding mapped to the OWASP Top 10:2025 and the OWASP Top 10
for LLM Applications 2026, with a pass / warn / fail verdict and coverage notes per category.

    build(result, container=None) -> dict        the report (also stored in ai-audit.json["owasp"])
    to_markdown(report) / to_html(report)         the secondary report files and job-summary section

Coverage is honest about static analysis: "automated" categories are mostly checkable from code,
"partial" ones also need the manual checks listed with them. Standard library only.
"""
from __future__ import annotations

import html
import json

WEB = "OWASP Top 10:2025"
LLM = "OWASP Top 10 for LLM Applications 2026"

# (id, name, rules, coverage, manual checks static analysis cannot do)
WEB_2025 = [
    ("A01:2025", "Broken Access Control", ["WEB001", "WEB002", "WEB003", "AI002"], "partial",
     ["Object-level authorization (can user A read user B's record by changing an ID?)",
      "Role and tenant boundaries in business logic; deny by default"]),
    ("A02:2025", "Security Misconfiguration", ["WEB004", "WEB006", "WEB012"], "partial",
     ["Security headers (CSP, HSTS, X-Frame-Options) at the edge or framework",
      "Cloud/IaC settings: public buckets, open security groups, default credentials"]),
    ("A03:2025", "Software Supply Chain Failures", ["SC001", "SC002", "WEB017", "WEB014", "MCP001", "MCP002", "MCP008", "TRIVY"], "automated",
     ["Build pipeline hardening: protected branches, signed commits/artifacts, SBOM review"]),
    ("A04:2025", "Cryptographic Failures", ["WEB005", "WEB006", "WEB007", "MCP003", "MCP004"], "partial",
     ["Data classified and encrypted at rest and in transit; key management and rotation"]),
    ("A05:2025", "Injection", ["WEB008", "WEB009", "WEB010", "WEB011", "AI001", "AI015"], "automated",
     ["Injection through stored procedures, ORMs' raw fragments and non-Python/JS languages"]),
    ("A06:2025", "Insecure Design", ["WEB018", "AI005", "AI002"], "partial",
     ["Threat model for each feature; abuse cases (limits, business-logic flows)",
      "Secure design review of trust boundaries between users, services and agents"]),
    ("A07:2025", "Authentication Failures", ["WEB012", "WEB007", "WEB018"], "partial",
     ["MFA, credential-stuffing protection, password policy and recovery flows"]),
    ("A08:2025", "Software or Data Integrity Failures", ["WEB013", "WEB014", "AI004"], "automated",
     ["Signed updates and CI/CD artifact integrity (provenance, SLSA)"]),
    ("A09:2025", "Security Logging and Alerting Failures", ["AI013", "WEB015"], "partial",
     ["Security events actually alert someone; log retention and tamper resistance"]),
    ("A10:2025", "Mishandling of Exceptional Conditions", ["WEB016", "AI009"], "partial",
     ["Resource exhaustion and partial-failure behavior under load (test it)"]),
]
LLM_2026 = [
    ("LLM01:2026", "Prompt Injection", ["AI001", "AI004", "MCP007", "MCP009"], "partial",
     ["Red-team direct and indirect injection against the running app (documents, web pages, tool output)"]),
    ("LLM02:2026", "Sensitive Information Disclosure", ["AI003", "AI012", "WEB007", "WEB015", "MCP004"], "partial",
     ["Training/fine-tuning data free of secrets and personal data; provider data-retention terms"]),
    ("LLM03:2026", "Excessive Agency", ["AI002", "AI005", "AI013", "MCP005", "MCP006"], "automated",
     ["Least-privilege credentials for each tool at runtime"]),
    ("LLM04:2026", "Supply Chain", ["SC001", "SC002", "WEB014", "WEB017", "AI007", "AI014", "MCP001", "MCP002", "MCP008", "TRIVY"], "automated",
     ["Model cards, licenses and provenance of third-party models and datasets"]),
    ("LLM05:2026", "Data and Model Poisoning", ["WEB013", "WEB014", "AI016"], "partial",
     ["Provenance and review of training, fine-tuning and RAG source data"]),
    ("LLM06:2026", "Unbounded Consumption", ["AI005", "AI010", "AI011", "AI017", "WEB018"], "automated",
     ["Per-user quotas and spend alerts at the provider or gateway"]),
    ("LLM07:2026", "Misinformation", ["AI006", "AI008"], "partial",
     ["Grounding and citation checks in the eval suite; human review for high-stakes answers",
      "Tell users the output is AI-generated and can be wrong"]),
    ("LLM08:2026", "Hidden Context Exposure", ["AI018", "AI003"], "partial",
     ["Try to extract the system prompt, retrieved documents and memory through the running app"]),
    ("LLM09:2026", "Vector and Embedding Weaknesses", ["AI016"], "partial",
     ["Per-tenant isolation in the vector store itself; embedding inversion risk for sensitive data"]),
    ("LLM10:2026", "Improper Output Handling", ["AI015", "AI008"], "automated",
     ["Downstream consumers (browsers, other services) also encode model output"]),
]
STANDARDS = [(WEB, "https://owasp.org/Top10/2025/", WEB_2025),
             (LLM, "https://genai.owasp.org/llm-top-10/", LLM_2026)]
RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def tags_for(rule: str) -> list[str]:
    """OWASP category ids a rule maps to, e.g. ['A05:2025', 'LLM10:2026']."""
    return [cid for _, _, cats in STANDARDS for cid, _, rules, _, _ in cats if rule in rules]


def build(result: dict, container: str | None = None) -> dict:
    fail = RANK.get(result.get("fail_on", "HIGH"), 2)
    findings = result.get("findings", [])
    standards = []
    for title, url, cats in STANDARDS:
        rows = []
        for cid, name, rules, coverage, manual in cats:
            hits = [f for f in findings if f["rule"] in rules]
            notes = []
            if "TRIVY" in rules:
                if container in ("blocked", "not-fixed"):
                    hits = hits + [{"rule": "TRIVY", "name": "container-scan", "severity": "HIGH",
                                    "file": "(image)", "line": 0,
                                    "message": f"container image scan: {container}"}]
                notes.append(f"container image scan: {container}" if container else
                             "container image scan not run here (mode scan/fix adds it)")
            worst = max((RANK[h["severity"]] for h in hits), default=-1)
            status = "fail" if worst >= fail else "warn" if hits else "pass"
            rows.append({"id": cid, "name": name, "status": status, "coverage": coverage,
                         "rules": [r for r in rules if r != "TRIVY"], "findings": len(hits),
                         "blocking": sum(1 for h in hits if RANK[h["severity"]] >= fail),
                         "top": [{k: h[k] for k in ("rule", "severity", "file", "line", "message")}
                                 for h in sorted(hits, key=lambda h: -RANK[h["severity"]])[:5]],
                         "manual": manual, "notes": notes})
        standards.append({"title": title, "url": url, "categories": rows,
                          "fail": [r["id"] for r in rows if r["status"] == "fail"],
                          "warn": [r["id"] for r in rows if r["status"] == "warn"],
                          "pass": [r["id"] for r in rows if r["status"] == "pass"]})
    failing = [cid for s in standards for cid in s["fail"]]
    return {"schema": 1, "generated": result.get("generated"), "root": result.get("root"),
            "fail_on": result.get("fail_on"), "status": "fail" if failing else "pass",
            "failing": failing, "standards": standards}


ICON = {"fail": "🔴 FAIL", "warn": "🟡 WARN", "pass": "🟢 PASS"}


def to_markdown(rep: dict, heading: str = "##") -> str:
    out = [f"{heading} OWASP report: {'FAIL' if rep['failing'] else 'PASS'}", "",
           f"Static checks mapped to the {WEB} and the {LLM}. A category fails when it has a finding "
           f"at or above {rep['fail_on']}. *Partial* coverage means the manual checks below it still apply.", ""]
    for s in rep["standards"]:
        out += [f"{heading}# [{s['title']}]({s['url']})", "",
                f"{len(s['fail'])} fail, {len(s['warn'])} warn, {len(s['pass'])} pass", "",
                "| Category | Result | Findings | Coverage | Rules |", "|---|---|---|---|---|"]
        for r in s["categories"]:
            blk = f" ({r['blocking']} blocking)" if r["blocking"] else ""
            out.append(f"| **{r['id']}** {r['name']} | {ICON[r['status']]} | {r['findings']}"
                       f"{blk} | "
                       f"{r['coverage']} | {', '.join(r['rules'])} |")
        out.append("")
        for r in s["categories"]:
            if not r["top"] and r["coverage"] == "automated" and not r["notes"]:
                continue
            out.append(f"<details><summary><b>{r['id']} {r['name']}</b> — {ICON[r['status']]}</summary>\n")
            for h in r["top"]:
                out.append(f"- **{h['severity']}** {h['rule']} `{h['file']}:{h['line']}` {h['message']}")
            if r["findings"] > len(r["top"]):
                out.append(f"- …and {r['findings'] - len(r['top'])} more in ai-audit.json")
            for n in r["notes"]:
                out.append(f"- {n}")
            if r["manual"]:
                out.append("\nManual checks:")
                out += [f"- [ ] {m}" for m in r["manual"]]
            out.append("\n</details>\n")
    return "\n".join(out) + "\n"


def to_html(rep: dict) -> str:
    e = html.escape
    colors = {"fail": "#b42318", "warn": "#b54708", "pass": "#067647"}
    parts = []
    for s in rep["standards"]:
        rows = []
        for r in s["categories"]:
            blk = f" ({r['blocking']} blocking)" if r["blocking"] else ""
            items = "".join(f"<li><b>{e(h['severity'])}</b> {e(h['rule'])} <code>{e(h['file'])}:{h['line']}</code> "
                            f"{e(h['message'])}</li>" for h in r["top"])
            items += "".join(f"<li>{e(n)}</li>" for n in r["notes"])
            manual = "".join(f"<li>{e(m)}</li>" for m in r["manual"])
            rows.append(
                f"<tr><td><b>{e(r['id'])}</b><br>{e(r['name'])}</td>"
                f"<td><span class='pill' style='background:{colors[r['status']]}'>{r['status'].upper()}</span></td>"
                f"<td>{r['findings']}{blk}</td><td>{e(r['coverage'])}</td>"
                f"<td>{e(', '.join(r['rules']))}</td>"
                f"<td><ul>{items or '<li>no findings</li>'}</ul>"
                f"{'<p class=m>Manual checks</p><ul>' + manual + '</ul>' if manual else ''}</td></tr>")
        parts.append(f"<h2><a href='{e(s['url'])}'>{e(s['title'])}</a></h2>"
                     f"<p>{len(s['fail'])} fail · {len(s['warn'])} warn · {len(s['pass'])} pass</p>"
                     "<table><thead><tr><th>Category</th><th>Result</th><th>Findings</th><th>Coverage</th>"
                     "<th>Rules</th><th>Details</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")
    verdict = "FAIL" if rep["failing"] else "PASS"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Red Red Oak OWASP report</title>
<style>
body{{font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem auto;max-width:1200px;padding:0 1rem;color:#1d2939}}
h1{{margin-bottom:.2rem}} .sub{{color:#475467;margin-top:0}}
table{{border-collapse:collapse;width:100%;margin:1rem 0 2rem}} th,td{{border-bottom:1px solid #eaecf0;padding:.55rem;text-align:left;vertical-align:top}}
th{{background:#f9fafb;font-weight:600}} ul{{margin:.2rem 0;padding-left:1.1rem}} code{{background:#f2f4f7;padding:0 .25rem;border-radius:4px}}
.pill{{color:#fff;border-radius:999px;padding:.1rem .6rem;font-weight:600;font-size:.8rem}} .m{{margin:.5rem 0 0;font-weight:600;color:#475467}}
.verdict{{font-size:1.1rem;font-weight:700;color:{'#b42318' if rep['failing'] else '#067647'}}}
</style></head><body>
<h1>Red Red Oak OWASP report</h1>
<p class="sub">{e(str(rep.get('root') or ''))} · generated {e(str(rep.get('generated') or ''))} · fail on {e(str(rep['fail_on']))}</p>
<p class="verdict">{verdict}{(' — failing: ' + e(', '.join(rep['failing']))) if rep['failing'] else ''}</p>
<p>Static checks, mapped to the {e(WEB)} and the {e(LLM)}. <i>Partial</i> coverage means the manual checks still apply:
static analysis cannot prove a category is safe.</p>
{''.join(parts)}
</body></html>
"""


def to_json(rep: dict) -> str:
    return json.dumps(rep, indent=2)
