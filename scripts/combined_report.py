#!/usr/bin/env python3
"""Build the ONE combined benchmark report (phase 4).

Reads <out-dir>/unauthenticated/report_*.json, <out-dir>/authenticated/
report_*.json (either may be missing) and <out-dir>/workflow-probes.json,
merges findings across auth states with context dedupe, recomputes
attack paths, and writes combined-report.{json,html,csv} in <out-dir>.
Individual reports are kept untouched. Coverage numbers are parsed from
each scan's benchmark-console.log when present.
"""
from __future__ import annotations
import glob, json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.combined_report import build_combined, write_combined  # noqa: E402


def _latest_report(directory):
    reports = sorted(glob.glob(os.path.join(directory, "report_*.json")))
    if not reports:
        return None
    with open(reports[-1], encoding="utf-8") as fh:
        return json.load(fh)


def _coverage(directory):
    log = os.path.join(directory, "benchmark-console.log")
    info = {}
    try:
        with open(log, encoding="utf-8", errors="ignore") as fh:
            text = fh.read()
    except OSError:
        return info
    m = re.search(r"Crawled (\d+) URLs, (\d+) forms, (\d+) endpoints, "
                  r"(\d+) JS endpoints; technologies: ([^\n]+)", text)
    if m:
        info.update({"urls_crawled": int(m.group(1)), "forms": int(m.group(2)),
                     "endpoints_discovered": int(m.group(3)),
                     "js_endpoints": int(m.group(4)),
                     "technologies": m.group(5).strip()})
    m = re.search(r"API scan: (\d+) endpoints", text)
    if m:
        info["api_endpoints_tested"] = int(m.group(1))
    return info


def main(argv):
    if len(argv) < 2:
        print("usage: combined_report.py <benchmark-output-dir>", file=sys.stderr)
        return 2
    out_dir = argv[1]
    sources, coverage, target, probe_notes = [], {}, "", []
    for label in ("unauthenticated", "authenticated"):
        directory = os.path.join(out_dir, label)
        report = _latest_report(directory)
        if report is None:
            continue
        target = target or report.get("target", "")
        sources.append((label, report.get("findings", [])))
        cov = _coverage(directory)
        cov["unique_findings"] = report.get("total_findings", 0)
        cov["occurrences"] = report.get("total_occurrences", 0)
        coverage[label] = cov
    probes_path = os.path.join(out_dir, "workflow-probes.json")
    if os.path.exists(probes_path):
        with open(probes_path, encoding="utf-8") as fh:
            probes = json.load(fh)
        target = target or probes.get("target", "")
        sources.append(("workflow-probes", probes.get("findings", [])))
        probe_notes = probes.get("notes", [])
        coverage["workflow-probes"] = {
            "probes_run": len(probe_notes),
            "findings": len(probes.get("findings", [])),
        }
    dom_path = os.path.join(out_dir, "dom-xss-probe.json")
    if os.path.exists(dom_path):
        with open(dom_path, encoding="utf-8") as fh:
            dom = json.load(fh)
        target = target or dom.get("target", "")
        sources.append(("dom-xss-probe", dom.get("findings", [])))
        probe_notes = probe_notes + dom.get("notes", [])
        coverage["dom-xss-probe"] = dom.get("coverage", {})
    if not sources:
        print(f"[!] No scan reports found under {out_dir}", file=sys.stderr)
        return 1
    data = build_combined(sources, target=target, coverage=coverage,
                          probe_notes=probe_notes)
    paths = write_combined(data, out_dir)
    counts = data["severity_counts"]
    print()
    print("========== Combined Benchmark Summary ==========")
    print(f"Unique findings:   {data['total_findings']} "
          f"({data['total_occurrences']} occurrences, merged from "
          f"{', '.join(data['sources'])})")
    print("Severity:          " + ", ".join(
        f"{name}={counts[name]}" for name in
        ("critical", "high", "medium", "low", "info")))
    print(f"Attack paths:      {len(data['attack_paths'])}")
    for ap in data["attack_paths"]:
        targets = ", ".join(ap.get("target_endpoints") or [ap.get("endpoint", "")])
        print(f"  path: {ap['description']} -> {targets}")
    for f in data["findings"]:
        print(f"  [{f['severity']:8}] {f['type']} x{f['occurrence_count']} "
              f"({f['method']} {f['endpoint_template']}) "
              f"auth={','.join(f['auth_states'])} src={','.join(f['sources'])}")
    print(f"Combined JSON:     {paths['json']}")
    print(f"Combined HTML:     {paths['html']}")
    print(f"Combined CSV:      {paths['csv']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
