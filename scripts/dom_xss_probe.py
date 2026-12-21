#!/usr/bin/env python3
"""Standalone DOM XSS probe for the benchmark workflow (phase 5).

Usage: dom_xss_probe.py <target> <out.json> [report-dir]

Drives headless Chrome/Chromium (selenium) to SPA search routes with a
unique harmless marker payload; confirmed only when the payload
actually executes in the browser. Skips cleanly (exit 0, reason
recorded) when selenium/browser/chromedriver is missing — the
benchmark never fails because of this probe, and no driver is ever
downloaded silently. See scanners/dom_xss_scanner.py.
"""
from __future__ import annotations
import glob, json, os, sys, time
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanners.dom_xss_scanner import DEFAULT_ROUTES, run_dom_xss_probe  # noqa: E402


def discovered_routes(report_dir):
    """Extra search-like routes from scan findings, target-origin only."""
    routes = []
    if not report_dir:
        return routes
    for path in glob.glob(os.path.join(report_dir, "**", "report_*.json"),
                          recursive=True):
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception:
            continue
        for f in data.get("findings", []):
            template = f.get("endpoint_template") or ""
            param = f.get("param") or ""
            if param in ("q", "query", "search") and "search" in template.lower():
                route = template.split("?")[0]
                if route.startswith("/") and (route, param) not in routes \
                        and (route, param) not in DEFAULT_ROUTES:
                    routes.append((route, param))
    return routes[:3]


def main(argv):
    if len(argv) < 3:
        print("usage: dom_xss_probe.py <target> <out.json> [report-dir]",
              file=sys.stderr)
        return 2
    target, out_path = argv[1], argv[2]
    report_dir = argv[3] if len(argv) > 3 else None
    routes = DEFAULT_ROUTES + discovered_routes(report_dir)
    try:
        result = run_dom_xss_probe(target, routes=routes)
    except Exception as exc:  # probe failure must not fail the benchmark
        result = {"target": target, "findings": [],
                  "notes": [f"DOM XSS probe error: {type(exc).__name__}"],
                  "coverage": {"browser_probe": "skipped",
                               "reason": f"probe error ({type(exc).__name__})",
                               "browser": None, "routes_tested": 0,
                               "payload_classes": []}}
    result["generated_at"] = int(time.time())
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
    print(f"DOM XSS probe: {len(result['findings'])} finding(s) -> {out_path}")
    for note in result["notes"]:
        print(f"  {note}")
    for f in result["findings"]:
        print(f"  [{f['severity']:8}] {f['title']} "
              f"({f['method']} {urlparse(f['url']).path}"
              f"{urlparse(f['url']).fragment and '#/' or ''}?{f['param']}=)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
