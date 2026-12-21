"""Combined benchmark report (phase 4).

Merges the unauthenticated scan, authenticated scan and workflow-probe
findings into ONE report. The same issue seen under different auth states
merges into a single finding (context merge-dedupe, auth state excluded
from identity) with every auth context and source noted on the finding
and its occurrences; strongest severity/confidence/evidence wins.
Correlation/attack paths are recomputed over the combined set, so
cross-source chains (mass assignment + BOLA + secret exposure) appear.
"""
from __future__ import annotations
import csv, html, io, json, os
from collections import Counter
from datetime import datetime

from core.correlation import correlate, risk_score
from core.finding import Finding, _merge_group, canonical_type
from core.taxonomy import enrich

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

LIMITATIONS = [
    "DOM XSS is proven only when the headless-browser probe ran and "
    "observed payload execution (see coverage); if it was skipped, DOM "
    "XSS and runtime-constructed routes remain unproven. JSON-only or "
    "DOM reflection without execution is potential, never strong.",
    "Stored-XSS probes use a harmless marker on feedback/comment-like "
    "endpoints only and may be blocked by captchas or moderation.",
    "NoSQL/SQLi probes are generic and non-destructive; a clean result does "
    "not prove the absence of injection (business-logic flaws need manual "
    "testing).",
    "BOLA/mass-assignment probes use throwaway lab accounts and a small ID "
    "range; object ownership is inferred, not known.",
    "Coverage is limited to endpoints discovered from crawling/JS bundles "
    "plus well-known login paths on the target.",
]


def _combined_key(f: Finding) -> tuple:
    scope = "*" if f.is_site_wide else f.endpoint_template
    return (f.canonical_type, f.context.get("host", ""), scope,
            f.method, f.param or "")


def merge_combined(sources):
    """sources: [(label, [finding dicts/Findings])] -> merged [Finding]."""
    groups, order = {}, []
    for label, items in sources:
        for item in items or []:
            f = Finding.from_dict(item) if isinstance(item, dict) else item
            f.context = {**f.context, "source": label}
            occs = f.all_occurrences()
            for occ in occs:
                occ.setdefault("source", label)
                if not occ.get("source"):
                    occ["source"] = label
            f.occurrences = occs
            key = _combined_key(f)
            if key not in groups:
                groups[key] = []
                order.append(key)
            groups[key].append(f)
    merged = []
    for key in order:
        group = groups[key]
        m = _merge_group(group)
        auth_states = sorted({o.get("auth_state", "unknown")
                              for o in m.all_occurrences()} |
                             {f.auth_state for f in group})
        source_labels = sorted({o.get("source", "") for o in m.all_occurrences()
                                if o.get("source")})
        m.context = {**m.context, "auth_states": auth_states,
                     "sources": source_labels}
        merged.append(m)
    return merged


def build_combined(sources, target="", coverage=None, probe_notes=None):
    """sources: [(label, findings)]; coverage: {label: {...}} optional."""
    findings = merge_combined(sources)
    for f in findings:
        enrich(f)
    findings.sort(key=lambda f: (SEV_ORDER[f.severity], f.type))
    corr = correlate(findings)
    counts = Counter(f.severity for f in findings)
    per_source = {}
    for label, items in sources:
        items = list(items or [])
        sev = Counter((i.get("severity") if isinstance(i, dict) else i.severity)
                      for i in items)
        per_source[label] = {
            "findings_reported": len(items),
            "severity_counts": {k: sev.get(k, 0) for k in SEV_ORDER},
            "endpoint_templates_with_findings": len({
                (Finding.from_dict(i) if isinstance(i, dict) else i).endpoint_template
                for i in items}),
        }
    return {
        "generated_at": datetime.now().isoformat(),
        "target": target,
        "combined": True,
        "sources": [label for label, _ in sources],
        "total_findings": len(findings),
        "total_occurrences": sum(f.occurrence_count for f in findings),
        "severity_counts": {k: counts.get(k, 0) for k in SEV_ORDER},
        "per_source": per_source,
        "coverage": coverage or {},
        "probe_notes": probe_notes or [],
        "attack_paths": corr["attack_paths"],
        "limitations": LIMITATIONS,
        "findings": [{**f.to_dict(), "risk_score": risk_score(f),
                      "auth_states": f.context.get("auth_states", [f.auth_state]),
                      "sources": f.context.get("sources", [])}
                     for f in findings],
    }


def combined_csv(data) -> str:
    fields = ["type", "title", "severity", "confidence", "risk_score", "url",
              "method", "param", "endpoint_template", "auth_states", "sources",
              "occurrence_count", "evidence", "remediation"]
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields)
    w.writeheader()
    for f in data["findings"]:
        row = {k: f.get(k, "") for k in fields}
        row["auth_states"] = ",".join(f.get("auth_states") or [])
        row["sources"] = ",".join(f.get("sources") or [])
        w.writerow(row)
    return buf.getvalue()


def combined_html(data) -> str:
    esc = html.escape
    counts = data["severity_counts"]
    per_source = "".join(
        f"<li><b>{esc(label)}:</b> {info['findings_reported']} finding(s) reported, "
        f"{info['endpoint_templates_with_findings']} endpoint template(s) with findings</li>"
        for label, info in data["per_source"].items())
    coverage = "".join(
        f"<li><b>{esc(label)}:</b> {esc(json.dumps(info))}</li>"
        for label, info in (data.get("coverage") or {}).items())
    notes = "".join(f"<li>{esc(n)}</li>" for n in data.get("probe_notes") or [])
    limitations = "".join(f"<li>{esc(x)}</li>" for x in data["limitations"])
    paths = ""
    for ap in data["attack_paths"]:
        steps = " → ".join(esc(s["type"]) for s in ap["steps"])
        targets = ", ".join(ap.get("target_endpoints") or [ap.get("endpoint", "")])
        paths += (f'<div class="card high"><h3>Attack path: {esc(ap["description"])}</h3>'
                  f"<p>{steps}</p><p>Entry: {esc(ap['entry_point'])}</p>"
                  f"<p>Target endpoint(s): {esc(targets)}"
                  f" ({ap.get('variant_count', 1)} variant(s) merged)</p>"
                  f"<p>{esc(ap.get('remediation', ''))}</p></div>")
    rows = ""
    for f in data["findings"]:
        rows += (f'<div class="card {esc(f["severity"])}"><h3>{esc(f["title"])}</h3>'
                 f"<p><b>Severity:</b> {esc(f['severity'])} | <b>Confidence:</b> "
                 f"{esc(f['confidence'])} | <b>Risk:</b> {f['risk_score']} | "
                 f"<b>Occurrences:</b> {f.get('occurrence_count', 1)} | "
                 f"<b>Auth contexts:</b> {esc(', '.join(f.get('auth_states') or []))} | "
                 f"<b>Sources:</b> {esc(', '.join(f.get('sources') or []))}</p>"
                 f"<p><b>{esc(f['method'])}</b> {esc(f['url'])} "
                 f"(param: {esc(str(f.get('param') or '-'))})</p>"
                 f"<pre>{esc(str(f.get('evidence') or ''))}</pre>"
                 f"<p><b>Remediation:</b> {esc(str(f.get('remediation') or ''))}</p></div>")
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>Spyder-Strick Combined Report — {esc(data["target"])}</title><style>
body{{background:#111;color:#eee;font-family:Arial;padding:20px}}h1{{color:#00ff99}}
.card{{background:#1b1b1b;border:1px solid #333;padding:15px;margin-bottom:15px;border-radius:10px}}
.critical{{border-left:5px solid #ff0044}}.high{{border-left:5px solid red}}
.medium{{border-left:5px solid orange}}.low{{border-left:5px solid yellow}}.info{{border-left:5px solid #888}}
pre{{white-space:pre-wrap;word-wrap:break-word}}</style></head><body>
<h1>Spyder-Strick Combined Security Report</h1>
<p><b>Target:</b> {esc(data["target"])} &nbsp; <b>Generated:</b> {esc(data["generated_at"])}</p>
<h2>Executive Summary</h2>
<p>{data["total_findings"]} unique findings ({data["total_occurrences"]} occurrences)
merged from {esc(", ".join(data["sources"]))} — Critical {counts["critical"]},
High {counts["high"]}, Medium {counts["medium"]}, Low {counts["low"]}, Info {counts["info"]}.
Attack paths: {len(data["attack_paths"])}.</p>
<h2>Per-source breakdown</h2><ul>{per_source}</ul>
<h2>Coverage</h2><ul>{coverage or "<li>See per-source breakdown.</li>"}</ul>
<h2>Workflow probe notes</h2><ul>{notes or "<li>None.</li>"}</ul>
<h2>Attack Paths</h2>{paths or "<p>None identified.</p>"}
<h2>Limitations</h2><ul>{limitations}</ul>
<h2>Detailed Findings</h2>{rows or "<p>No findings.</p>"}</body></html>"""


def write_combined(data, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    paths = {}
    paths["json"] = os.path.join(out_dir, "combined-report.json")
    with open(paths["json"], "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    paths["html"] = os.path.join(out_dir, "combined-report.html")
    with open(paths["html"], "w", encoding="utf-8") as fh:
        fh.write(combined_html(data))
    paths["csv"] = os.path.join(out_dir, "combined-report.csv")
    with open(paths["csv"], "w", encoding="utf-8", newline="") as fh:
        fh.write(combined_csv(data))
    return paths
