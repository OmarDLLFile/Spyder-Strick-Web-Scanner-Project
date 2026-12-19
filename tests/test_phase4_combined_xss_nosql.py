"""Phase 4: combined report merge/correlation, XSS HTML-context precision,
NoSQL reproducible-differential precision, stored-XSS marker probe."""
from __future__ import annotations
import html, json, os, subprocess
from urllib.parse import parse_qs, urlparse

from core.combined_report import build_combined, combined_csv, combined_html
from core.finding import Finding
from scanners.api_scanner import APIScanner


class Resp:
    def __init__(self, text="", status=200, ctype="application/json"):
        self.text = text
        self.status_code = status
        self.headers = {"Content-Type": ctype}

    def json(self):
        return json.loads(self.text)


class FakeRequester:
    def __init__(self, handler):
        self.handler = handler

    def get(self, url, headers=None, **kw):
        p = urlparse(url)
        return self.handler("GET", p.path, parse_qs(p.query), None, headers or {})

    def post(self, url, json=None, headers=None, **kw):
        p = urlparse(url)
        return self.handler("POST", p.path, parse_qs(p.query), json, headers or {})


def _finding(type_, url, severity, auth, method="GET", evidence="ev", occ=1):
    return Finding(type=type_, url=url, severity=severity, method=method,
                   evidence=evidence, confidence="strong", auth_state=auth,
                   occurrence_count=occ).to_dict()


# -- combined report ----------------------------------------------------------

def _sources():
    unauth = [
        _finding("SQL Injection", "http://x/rest/user/login", "critical",
                 "anonymous", method="POST"),
        _finding("Missing Security Headers", "http://x/", "low", "anonymous", occ=9),
        _finding("Excessive Data Exposure", "http://x/rest/memories", "medium",
                 "anonymous"),
    ]
    auth = [
        _finding("SQL Injection", "http://x/rest/user/login", "critical",
                 "authenticated", method="POST"),
        _finding("Missing Security Headers", "http://x/login", "low",
                 "authenticated", occ=9),
        _finding("Excessive Data Exposure", "http://x/api/Users", "high",
                 "authenticated"),
        _finding("Broken Object Level Authorization", "http://x/rest/basket/1",
                 "high", "authenticated"),
    ]
    probes = [
        _finding("Mass Assignment", "http://x/api/Users", "critical",
                 "authenticated", method="POST"),
        _finding("Broken Object Level Authorization", "http://x/rest/basket/1",
                 "high", "authenticated"),
    ]
    return [("unauthenticated", unauth), ("authenticated", auth),
            ("workflow-probes", probes)]


def test_combined_merges_across_auth_states():
    data = build_combined(_sources(), target="http://x")
    by_type = {}
    for f in data["findings"]:
        by_type.setdefault(f["type"], []).append(f)
    # Same SQLi + headers seen in both scans merge into one finding each,
    # with both auth contexts and sources noted.
    assert len(by_type["SQL Injection"]) == 1
    sqli = by_type["SQL Injection"][0]
    assert sqli["auth_states"] == ["anonymous", "authenticated"]
    assert sqli["sources"] == ["authenticated", "unauthenticated"]
    assert len(by_type["Missing Security Headers"]) == 1
    assert by_type["Missing Security Headers"][0]["occurrence_count"] == 18
    # Probe BOLA merges with scan BOLA; probe mass assignment is first-class.
    assert len(by_type["Broken Object Level Authorization"]) == 1
    assert "workflow-probes" in by_type["Broken Object Level Authorization"][0]["sources"]
    assert len(by_type["Mass Assignment"]) == 1
    assert data["total_findings"] == 6
    assert data["severity_counts"]["critical"] == 2
    assert data["per_source"]["workflow-probes"]["findings_reported"] == 2
    assert data["limitations"]


def test_combined_recomputes_cross_source_attack_paths():
    data = build_combined(_sources(), target="http://x")
    descriptions = [p["description"] for p in data["attack_paths"]]
    assert any("Mass-assignment" in d for d in descriptions), descriptions
    assert any("Injection auth bypass" in d for d in descriptions), descriptions


def test_combined_html_csv_render():
    data = build_combined(_sources(), target="http://x",
                          coverage={"unauthenticated": {"endpoints_discovered": 54}},
                          probe_notes=["mass assignment: admin role granted"])
    page = combined_html(data)
    assert "Combined Security Report" in page
    assert "Per-source breakdown" in page and "Limitations" in page
    assert "endpoints_discovered" in page
    rows = combined_csv(data).strip().splitlines()
    assert rows[0].startswith("type,title,severity")
    assert len(rows) == data["total_findings"] + 1
    assert "anonymous,authenticated" in combined_csv(data) or \
           '"anonymous,authenticated"' in combined_csv(data)


def test_benchmark_script_runs_combined_last():
    script = open(os.path.join(os.path.dirname(__file__), "..",
                               "scripts", "juice-shop-benchmark.sh")).read()
    assert "scripts/combined_report.py" in script
    assert script.index("workflow_probes.py") < script.index("combined_report.py")
    assert subprocess.run(["bash", "-n", "scripts/juice-shop-benchmark.sh"]).returncode == 0


# -- XSS precision --------------------------------------------------------------

def _search_app(mode):
    def handler(method, path, query, body, headers):
        q = query.get("q", [""])[0]
        if "<script>" in q:
            if mode == "html":
                return Resp(f"<html>Results for {q}</html>", ctype="text/html")
            if mode == "json":
                return Resp(json.dumps({"data": [{"name": q}]}))
            if mode == "escaped":
                return Resp(f"<html>Results for {html.escape(q)}</html>",
                            ctype="text/html")
        return Resp(json.dumps({"data": []}))
    return handler


def test_xss_html_reflection_strong_json_potential_escaped_silent():
    for mode, expected in (("html", ("medium", "strong")),
                           ("json", ("low", "potential")),
                           ("escaped", None)):
        api = APIScanner(FakeRequester(_search_app(mode)), auth_state="anonymous")
        findings = [f for f in api._test_injection("http://x/rest/products/search", ["q"])
                    if f.type == "Cross-Site Scripting"]
        if expected is None:
            assert findings == [], mode
        else:
            assert len(findings) == 1, (mode, findings)
            assert (findings[0].severity, findings[0].confidence) == expected, mode
            if mode == "json":
                assert "does not prove DOM XSS" in findings[0].evidence


def test_stored_xss_marker_html_strong_json_potential():
    for ctype, expected in (("text/html", ("high", "strong")),
                            ("application/json", ("low", "potential"))):
        stored = {}

        def handler(method, path, query, body, headers, ctype=ctype):
            if method == "POST":
                stored["comment"] = (body or {}).get("comment", "")
                return Resp("{}", status=201)
            if ctype == "text/html":
                return Resp(f"<html>{stored.get('comment', '')}</html>", ctype=ctype)
            return Resp(json.dumps({"data": [{"comment": stored.get("comment", "")}]}))

        api = APIScanner(FakeRequester(handler), auth_state="authenticated")
        findings = api._test_post_injection("http://x/api/Feedbacks", [])
        xss = [f for f in findings if f.type == "Cross-Site Scripting"]
        assert len(xss) == 1, (ctype, findings)
        assert xss[0].title == "Stored Cross-Site Scripting"
        assert (xss[0].severity, xss[0].confidence) == expected


def test_stored_xss_captcha_rejection_silent():
    def handler(method, path, query, body, headers):
        return Resp('{"error":"captcha"}', status=401)
    api = APIScanner(FakeRequester(handler), auth_state="authenticated")
    assert api._test_stored_xss("http://x/api/Feedbacks") == []


# -- NoSQL precision --------------------------------------------------------------

def test_nosql_login_operator_confirmed_only_with_token():
    def handler(method, path, query, body, headers):
        if isinstance((body or {}).get("email"), dict):
            return Resp(json.dumps({"authentication": {"token": "secret-value"}}))
        return Resp('{"error":"invalid"}', status=401)
    api = APIScanner(FakeRequester(handler), auth_state="anonymous")
    findings = api._test_login_injection("http://x/rest/user/login")
    assert len(findings) == 1
    assert findings[0].type == "NoSQL Injection"
    assert findings[0].confidence == "confirmed"
    assert "secret-value" not in findings[0].evidence


def test_nosql_search_record_growth_strong_size_only_potential_noise_silent():
    # Record-count growth, reproducible -> strong.
    def records_app(method, path, query, body, headers):
        value = (body or {}).get("q")
        if isinstance(value, dict):
            return Resp(json.dumps({"data": [{"name": "x" * 40}] * 30}))
        return Resp(json.dumps({"data": []}))
    api = APIScanner(FakeRequester(records_app), auth_state="anonymous")
    findings = [f for f in api._test_json_search_injection("http://x/rest/search", ["q"])
                if f.type == "NoSQL Injection"]
    assert len(findings) == 1 and findings[0].confidence == "strong"

    # Size growth without record growth -> potential only.
    def size_app(method, path, query, body, headers):
        value = (body or {}).get("q")
        if isinstance(value, dict):
            return Resp(json.dumps({"data": [{"name": "x" * 900}]}))
        return Resp(json.dumps({"data": [{"name": "a"}]}))
    api = APIScanner(FakeRequester(size_app), auth_state="anonymous")
    findings = [f for f in api._test_json_search_injection("http://x/rest/search", ["q"])
                if f.type == "NoSQL Injection"]
    assert len(findings) == 1 and findings[0].confidence == "potential"

    # Non-reproducible size (dynamic noise) -> silent.
    calls = {"n": 0}

    def noisy_app(method, path, query, body, headers):
        value = (body or {}).get("q")
        if isinstance(value, dict):
            calls["n"] += 1
            return Resp(json.dumps({"data": [{"name": "x" * (900 * calls["n"])}]}))
        return Resp(json.dumps({"data": []}))
    api = APIScanner(FakeRequester(noisy_app), auth_state="anonymous")
    findings = [f for f in api._test_json_search_injection("http://x/rest/search", ["q"])
                if f.type == "NoSQL Injection"]
    assert findings == []
