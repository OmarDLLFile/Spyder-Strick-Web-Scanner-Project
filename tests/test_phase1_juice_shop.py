"""Phase-1 Juice Shop benchmark improvements: discovery, sensitive-file
exposure, context merge-dedupe, context-aware correlation, reporting."""
import json, os, shutil, sqlite3, subprocess
from types import SimpleNamespace

from core.correlation import correlate
from core.crawler import Crawler
from core.finding import Finding, dedupe, endpoint_template
from scanners.exposure_scanner import ExposureScanner


def _resp(status=200, text="", content_type="text/html"):
    return SimpleNamespace(status_code=status, text=text,
                           content=text.encode() if isinstance(text, str) else text,
                           headers={"Content-Type": content_type}, cookies=[])


# -- discovery -------------------------------------------------------------

JS_BUNDLE = """
this.http.get('/rest/products/search?q=' + query);
this.http.post(`/api/Users/`, user);
this.http.put(`/rest/basket/${basketId}`, item);
axios.delete('/api/Feedbacks/3');
fetch('/rest/user/login', {method: 'POST', body: payload});
fetch(`/rest/track-order/${orderId}`);
const rel = 'api/Challenges/';
const ext = 'https://evil.example/api/steal';
const asset = '/assets/logo.png';
const style = "styles.css";
"""


def test_extract_rest_and_api_endpoints_with_methods_and_params():
    details = {(d["url"], d["method"]): d for d in Crawler.extract_js_endpoint_details(JS_BUNDLE)}
    assert ("/rest/products/search?q=", "GET") in details
    assert details[("/rest/products/search?q=", "GET")]["params"] == ["q"]
    assert ("/api/Users/", "POST") in details
    assert ("/rest/basket/{id}", "PUT") in details          # template literal
    assert ("/api/Feedbacks/3", "DELETE") in details
    assert ("/rest/user/login", "POST") in details           # fetch + method
    assert ("/rest/track-order/{id}", "GET") in details
    assert ("/api/Challenges/", "GET") in details            # relative route
    urls = {url for url, _method in details}
    assert not any(url.endswith((".png", ".css")) for url in urls)


def test_angular_spa_detection():
    assert "Angular" in Crawler.detect_frameworks(
        '<html><body><app-root ng-version="17.0.0"></app-root>'
        '<script src="main.js" type="module"></script></body></html>')
    assert "Angular" in Crawler.detect_frameworks(
        '<app-root></app-root><script src="polyfills.js"></script>'
        '<script src="main-ABC123.js"></script>')
    assert "Angular" in Crawler.detect_frameworks("platformBrowserDynamic().bootstrapModule(AppModule)")
    assert "Angular" not in Crawler.detect_frameworks("<html><body>plain page</body></html>")


class _FakeRequester:
    def __init__(self, base):
        self.base = base

    def get(self, url, **kwargs):
        if url.rstrip("/") == self.base.rstrip("/"):
            return _resp(text='<html><body><app-root ng-version="17"></app-root>'
                              '<script src="main.js" type="module"></script></body></html>')
        if url.endswith("/main.js"):
            return _resp(text=JS_BUNDLE, content_type="application/javascript")
        return _resp(status=404, text="not found")


def test_crawler_discovers_bundle_endpoints_in_scope_only():
    base = "http://127.0.0.1:3000"
    result = Crawler(_FakeRequester(base), base, depth=1).crawl()
    assert "Angular" in result.technologies
    assert f"{base}/rest/products/search?q=" in result.endpoints
    assert f"{base}/rest/basket/{{id}}" in result.endpoints
    assert not any("evil.example" in e for e in result.endpoints + result.js_endpoints)
    methods = {(d["url"], d["method"]) for d in result.endpoint_details}
    assert (f"{base}/api/Users/", "POST") in methods
    assert (f"{base}/rest/user/login", "POST") in methods


# -- sensitive file exposure ------------------------------------------------

def test_sensitive_file_and_listing_findings():
    scanner = ExposureScanner()
    kdbx = scanner.scan_url("http://127.0.0.1:3000/ftp/incident-support.kdbx",
                            _resp(text="binary", content_type="application/octet-stream"))
    assert [f.type for f in kdbx] == ["Sensitive File Exposure"]
    assert kdbx[0].severity == "high" and kdbx[0].confidence == "confirmed"

    listing = scanner.scan_url(
        "http://127.0.0.1:3000/ftp",
        _resp(text="<html><head><title>Index of /ftp</title></head>"
                   "<body><a href='incident-support.kdbx'>incident-support.kdbx</a></body></html>"))
    assert any(f.type == "Directory Listing" for f in listing)

    for path in ("/.env", "/backup.sql", "/old.bak", "/config/backup.zip"):
        found = scanner.scan_url(f"http://127.0.0.1:3000{path}",
                                 _resp(text="data", content_type="application/octet-stream"))
        assert any(f.type == "Sensitive File Exposure" for f in found), path


def test_exposure_ignores_static_assets_fallbacks_and_404s():
    scanner = ExposureScanner()
    for path in ("/main.js", "/styles.css", "/assets/logo.png", "/favicon.ico"):
        assert scanner.scan_url(f"http://127.0.0.1:3000{path}", _resp(text="x")) == []
    # SPA fallback answering 200 HTML for /.env is not an exposure.
    assert scanner.scan_url("http://127.0.0.1:3000/.env",
                            _resp(text="<!doctype html><html><app-root></app-root></html>")) == []
    assert scanner.scan_url("http://127.0.0.1:3000/.env", _resp(status=404, text="no")) == []


# -- context + merge-dedupe ---------------------------------------------------

BASELINE_URLS = ["http://127.0.0.1:3000/", "http://127.0.0.1:3000/ftp",
                 "http://127.0.0.1:3000/ftp/incident-support.kdbx",
                 "http://127.0.0.1:3000/ftp/quarantine",
                 "http://127.0.0.1:3000/ftp/quarantine/a.url",
                 "http://127.0.0.1:3000/ftp/quarantine/b.url",
                 "http://127.0.0.1:3000/ftp/quarantine/c.url"]


def test_site_wide_findings_merge_with_occurrences():
    findings = []
    for vuln_type, severity, confidence in (
            ("Rate Limiting Missing", "medium", "informational"),
            ("CORS Misconfiguration", "low", "potential"),
            ("Missing Security Headers", "low", "confirmed")):
        for url in BASELINE_URLS:
            findings.append(Finding(type=vuln_type, url=url, evidence=f"{vuln_type} at {url}",
                                    severity=severity, confidence=confidence, scanner="test"))
    merged = dedupe(findings)
    assert len(merged) == 3
    assert all(f.occurrence_count == 7 and len(f.occurrences) == 7 for f in merged)
    assert sum(f.occurrence_count for f in merged) == 21


def test_endpoint_template_normalises_ids_and_query_values():
    assert endpoint_template("http://x/rest/basket/7") == "/rest/basket/{id}"
    assert endpoint_template("http://x/api/users/550e8400-e29b-41d4-a716-446655440000") == "/api/users/{id}"
    assert endpoint_template("http://x/search?q=apple&page=2") == "/search?page&q"
    assert endpoint_template("http://x/ftp/incident-support.kdbx") == "/ftp/incident-support.kdbx"


def test_merge_by_template_keeps_best_severity_confidence_evidence():
    merged = dedupe([
        Finding(type="Broken Object Level Authorization", url="http://x/rest/basket/1",
                param="id", evidence="basket 1", severity="medium", confidence="potential"),
        Finding(type="IDOR", url="http://x/rest/basket/2", param="id",
                evidence="basket 2", severity="high", confidence="strong"),
    ])
    assert len(merged) == 1
    finding = merged[0]
    assert finding.type == "Broken Object Level Authorization"  # synonym canonicalised
    assert finding.severity == "high" and finding.confidence == "strong"
    assert finding.occurrence_count == 2
    assert "basket 1" in finding.evidence and "basket 2" in finding.evidence
    assert finding.context["endpoint_template"] == "/rest/basket/{id}"


def test_different_method_auth_or_param_do_not_merge():
    base = dict(type="SQL Injection", url="http://x/search?q=1", param="q", evidence="err")
    assert len(dedupe([Finding(**base), Finding(**{**base, "method": "POST"})])) == 2
    assert len(dedupe([Finding(**base, auth_state="anonymous"),
                       Finding(**base, auth_state="authenticated")])) == 2
    assert len(dedupe([Finding(**base),
                       Finding(**{**base, "url": "http://x/search?other=1", "param": "other"})])) == 2
    # Same issue, different query value: one unique finding.
    merged = dedupe([Finding(**base), Finding(**{**base, "url": "http://x/search?q=2"})])
    assert len(merged) == 1 and merged[0].occurrence_count == 2


# -- correlation ---------------------------------------------------------------

def _chain_findings(**overrides):
    common = dict(method="GET", auth_state="anonymous")
    common.update(overrides)
    return [
        Finding(type="Missing Authentication", url="http://x/rest/basket/1",
                 evidence="200", confidence="strong", severity="high", **common),
        Finding(type="IDOR", url="http://x/rest/basket/2",
                 evidence="other basket", confidence="strong", severity="high", **common),
        Finding(type="Excessive Data Exposure", url="http://x/rest/basket/3",
                 evidence="fields", confidence="potential", severity="medium", **common),
    ]


def test_correlation_chains_across_id_variants_and_synonyms():
    corr = correlate(_chain_findings())
    assert corr["attack_paths"]
    path = corr["attack_paths"][0]
    assert path["endpoint"] == "/rest/basket/{id}"
    assert [s["type"] for s in path["steps"]] == [
        "Missing Authentication", "Broken Object Level Authorization", "Excessive Data Exposure"]
    assert "/rest/basket/{id}" in corr["by_endpoint"]


def test_correlation_rejects_incompatible_context():
    # Different auth states must not chain.
    mixed = _chain_findings()
    mixed[1].auth_state = "authenticated"
    mixed[1].__post_init__()
    assert correlate(mixed)["attack_paths"] == []
    # Different endpoint templates must not chain.
    elsewhere = _chain_findings()
    elsewhere[2].url = "http://x/rest/products/3"
    elsewhere[2].__post_init__()
    assert correlate(elsewhere)["attack_paths"] == []
    # Different methods must not chain.
    posted = _chain_findings()
    posted[1].method = "POST"
    posted[1].__post_init__()
    assert correlate(posted)["attack_paths"] == []


def test_correlation_directory_listing_to_sensitive_file_beneath_it():
    corr = correlate([
        Finding(type="Directory Listing", url="http://x/ftp", evidence="Index of /ftp",
                severity="medium", confidence="confirmed", auth_state="anonymous"),
        Finding(type="Sensitive File Exposure", url="http://x/ftp/incident-support.kdbx",
                evidence="public kdbx", severity="high", confidence="confirmed",
                auth_state="anonymous"),
    ])
    assert any(p["endpoint"] == "/ftp" for p in corr["attack_paths"])


def test_correlation_site_wide_headers_amplify_endpoint_xss():
    corr = correlate([
        Finding(type="Missing Security Headers", url="http://x/", evidence="no CSP",
                severity="low", confidence="confirmed", auth_state="anonymous"),
        Finding(type="Cross-Site Scripting", url="http://x/rest/products/search?q=x",
                param="q", evidence="reflected", severity="medium",
                confidence="strong", auth_state="anonymous"),
    ])
    assert any("XSS" in p["description"] for p in corr["attack_paths"])


# -- reporter + store ------------------------------------------------------------

def test_reporter_and_store_show_occurrences(tmp_path):
    from core.reporter import ReportGenerator
    from core.store import ScanStore
    rg = ReportGenerator(str(tmp_path))
    rg.target = "http://127.0.0.1:3000"
    for url in BASELINE_URLS:
        rg.add_result(Finding(type="Missing Security Headers", url=url,
                              evidence=f"missing at {url}", severity="low",
                              confidence="confirmed", scanner="headers"))
    paths = rg.generate_all()
    data = json.load(open(paths["json"]))
    assert data["total_findings"] == 1 and data["total_occurrences"] == 7
    assert data["findings"][0]["occurrence_count"] == 7
    assert len(data["findings"][0]["occurrences"]) == 7
    assert "occurrence_count" in open(paths["csv"]).readline()
    html = open(paths["html"]).read()
    assert "Occurrences:</b> 7" in html and "incident-support.kdbx" in html

    store = ScanStore(str(tmp_path / "spyder.db"))
    scan_id = store.save_scan(rg.target, rg.findings())
    rows = store.findings_for_scan(scan_id)
    store.close()
    assert rows[0]["occurrence_count"] == 7
    assert len(json.loads(rows[0]["occurrences"])) == 7


def test_store_migrates_old_database(tmp_path):
    from core.store import ScanStore
    db_path = tmp_path / "old.db"
    conn = sqlite3.connect(db_path)
    conn.executescript("""
        CREATE TABLE scans(id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, started_at TEXT,
          finished_at TEXT, total_findings INTEGER, critical INTEGER, high INTEGER,
          medium INTEGER, low INTEGER, info INTEGER);
        CREATE TABLE findings(id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, type TEXT,
          title TEXT, url TEXT, method TEXT, param TEXT, payload TEXT, evidence TEXT,
          severity TEXT, cvss REAL, cwe TEXT, owasp TEXT, confidence TEXT,
          remediation TEXT, scanner TEXT, dedup_key TEXT);
    """)
    conn.commit(); conn.close()
    store = ScanStore(str(db_path))  # must add new columns, not crash
    scan_id = store.save_scan("http://127.0.0.1:3000", dedupe([
        Finding(type="CORS Misconfiguration", url="http://127.0.0.1:3000/", evidence="*"),
        Finding(type="CORS Misconfiguration", url="http://127.0.0.1:3000/ftp", evidence="*"),
    ]))
    rows = store.findings_for_scan(scan_id)
    store.close()
    assert rows[0]["occurrence_count"] == 2


def test_benchmark_script_is_valid_bash():
    script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "scripts", "juice-shop-benchmark.sh")
    assert os.path.exists(script)
    text = open(script).read()
    assert "127.0.0.1:" in text and "SPYDER_AUTH_TOKEN" in text
    if shutil.which("bash"):
        subprocess.run(["bash", "-n", script], check=True)
