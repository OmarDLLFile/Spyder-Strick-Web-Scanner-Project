"""Phase 2: SPA-fallback fingerprinting, JSON-key precision, authenticated
context checks (BOLA + injection probes), benchmark script contract."""
from __future__ import annotations
import json, os, subprocess
from urllib.parse import parse_qs, urlparse

from scanners.api_scanner import APIScanner, sensitive_keys_in_json
from scanners.exposure_scanner import ExposureScanner

SHELL = "<!DOCTYPE html><html><head><title>Juice Shop</title></head>" \
        "<body><app-root></app-root>" + ("x" * 9900) + "</body></html>"
LISTING = ("<html><head><title>Index of /ftp</title></head><body>"
           "<h1>Index of /ftp</h1>"
           '<a href="incident-support.kdbx">incident-support.kdbx</a>'
           '<a href="quarantine/">quarantine/</a>'
           '<a href="coupons.md">coupons.md</a></body></html>')


class Resp:
    def __init__(self, text="", status=200, ctype="text/html; charset=UTF-8"):
        self.text = text
        self.content = text.encode() if isinstance(text, str) else text
        self.status_code = status
        self.headers = {"Content-Type": ctype}

    def json(self):
        return json.loads(self.text)


class FakeRequester:
    """Routes by path; handler(path, query_dict, headers) -> Resp."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def get(self, url, headers=None, **kwargs):
        parsed = urlparse(url)
        self.calls.append((url, headers))
        return self.handler(parsed.path, parse_qs(parsed.query), headers or {})

    def post(self, url, json=None, **kwargs):
        return Resp("{}", ctype="application/json")


# -- 1. SPA fallback fingerprinting -------------------------------------------

def _shell_app(path, query, headers):
    if path in ("/ftp", "/ftp/"):
        return Resp(LISTING)
    if path == "/ftp/incident-support.kdbx":
        return Resp(b"\x03\xd9\xa2\x9a" + b"k" * 3242,
                    ctype="application/octet-stream")
    return Resp(SHELL)  # root, unknown paths and every probe: same shell


def test_spa_shell_is_not_sensitive_file_exposure():
    scanner = ExposureScanner(FakeRequester(_shell_app))
    findings = scanner.scan_common_paths("http://127.0.0.1:3000")
    types = [f.type for f in findings]
    assert "Sensitive File Exposure" not in types, findings
    assert "Directory Listing" in types  # real /ftp listing survives


def test_real_kdbx_still_flagged():
    scanner = ExposureScanner(FakeRequester(_shell_app))
    findings = scanner.scan_url("http://127.0.0.1:3000/ftp/incident-support.kdbx")
    assert [f.type for f in findings] == ["Sensitive File Exposure"]
    assert findings[0].severity == "high"


def test_html_answer_for_env_rejected_without_baseline():
    scanner = ExposureScanner()  # no requester: content-type rule alone
    assert scanner.scan_url("http://x/.env", Resp(SHELL)) == []
    assert scanner.scan_url("http://x/backup.zip", Resp(SHELL)) == []
    assert scanner.scan_url("http://x/database.sql", Resp(SHELL)) == []


# -- 2. JSON-key precision ------------------------------------------------------

CHALLENGES = {"data": [{"id": 1, "name": "Login Admin",
                        "description": "Log in with the admin password; "
                                       "the token and secret are hidden",
                        "hint": "try a SQL injection"}]}


def test_sensitive_words_in_description_text_do_not_count():
    keys = sensitive_keys_in_json(CHALLENGES)
    assert keys == {"strong": {}, "pii": {}}


def test_real_sensitive_keys_count():
    keys = sensitive_keys_in_json(
        {"data": [{"email": "a@b.c", "passwordHash": "abc123",
                   "accessToken": "tok123", "secretQuestion": "Pet?",
                   "tokenType": "Bearer", "password": ""}]})
    assert set(keys["strong"]) == {"passwordHash", "accessToken"}
    assert set(keys["pii"]) == {"email"}


def _json_app(payload):
    def handler(path, query, headers):
        return Resp(json.dumps(payload), ctype="application/json")
    return FakeRequester(handler)


def test_public_endpoint_with_scary_description_not_flagged():
    api = APIScanner(_json_app(CHALLENGES))
    assert api._test_missing_auth("http://x/api/Challenges") == []
    assert api._test_excessive_data("http://x/api/Challenges") == []


def test_real_keys_flag_missing_auth_and_excessive_data():
    payload = {"data": [{"id": 1, "email": "a@b.c", "password": "secret1"}]}
    api = APIScanner(_json_app(payload))
    missing = api._test_missing_auth("http://x/api/Users")
    assert missing and missing[0].severity == "high"
    excessive = api._test_excessive_data("http://x/api/Users")
    assert excessive and excessive[0].type == "Excessive Data Exposure"


def test_missing_auth_probe_strips_authorization():
    def handler(path, query, headers):
        if headers.get("Authorization") is None and "Authorization" in headers:
            return Resp(json.dumps({"data": [{"password": "x12345"}]}),
                        ctype="application/json")
        return Resp(json.dumps({"data": []}), ctype="application/json")
    api = APIScanner(FakeRequester(handler), auth_state="authenticated")
    findings = api._test_missing_auth("http://x/api/Users")
    assert findings and findings[0].auth_state == "anonymous"


# -- 3. Authenticated BOLA + injection -------------------------------------------

def test_bola_template_endpoint_authenticated():
    def handler(path, query, headers):
        uid = path.rsplit("/", 1)[-1]
        return Resp(json.dumps({"id": int(uid), "email": f"u{uid}@b.c",
                                "UserId": int(uid)}),
                    ctype="application/json")
    api = APIScanner(FakeRequester(handler), auth_state="authenticated")
    findings = api._test_bola("http://x/rest/basket/{id}")
    assert findings and findings[0].type == "Broken Object Level Authorization"
    assert findings[0].auth_state == "authenticated"
    assert findings[0].confidence == "strong"


def test_bola_anonymous_public_objects_not_flagged():
    def handler(path, query, headers):
        uid = path.rsplit("/", 1)[-1]
        return Resp(json.dumps({"id": int(uid), "name": f"Product {uid}"}),
                    ctype="application/json")
    api = APIScanner(FakeRequester(handler), auth_state="anonymous")
    assert api._test_bola("http://x/api/Products/{id}") == []


def test_injection_probes_on_search_param():
    def handler(path, query, headers):
        if "q[$ne]" in query:
            return Resp(json.dumps({"data": [{"name": "a"}] * 50}),
                        ctype="application/json")
        q = query.get("q", [""])[0]
        if "<script>" in q:
            return Resp(f"<html>Results for {q}</html>")
        if "'" in q:
            return Resp("<html>SQLITE_ERROR: near \"'\": syntax error</html>")
        return Resp(json.dumps({"data": []}), ctype="application/json")
    api = APIScanner(FakeRequester(handler), auth_state="authenticated")
    findings = api._test_injection("http://x/rest/products/search", ["q"])
    types = {f.type for f in findings}
    assert {"Cross-Site Scripting", "SQL Injection", "NoSQL Injection"} <= types
    assert all(f.param == "q" and f.auth_state == "authenticated" for f in findings)


def test_boolean_sqli_pair():
    def handler(path, query, headers):
        q = query.get("q", [""])[0]
        if "OR '1'='1" in q:
            return Resp(json.dumps({"data": [{"name": "x" * 50}] * 20}),
                        ctype="application/json")
        return Resp(json.dumps({"data": []}), ctype="application/json")
    api = APIScanner(FakeRequester(handler))
    findings = api._test_injection("http://x/rest/products/search?q=", [])
    sqli = [f for f in findings if f.type == "SQL Injection"]
    assert sqli and sqli[0].confidence == "strong"


def test_injection_quiet_endpoint_no_findings():
    api = APIScanner(_json_app({"data": []}))
    assert api._test_injection("http://x/rest/products/search", ["q"]) == []


# -- 4. Benchmark script contract -------------------------------------------------

def test_benchmark_script_auth_flow_and_no_secret_logging():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    script = os.path.join(root, "scripts", "juice-shop-benchmark.sh")
    assert subprocess.run(["bash", "-n", script]).returncode == 0
    text = open(script, encoding="utf-8").read()
    assert "/api/Users" in text and "/rest/user/login" in text
    assert "unauthenticated" in text and "authenticated" in text
    assert "127.0.0.1" in text
    # Credentials must never be echoed/printed by the script.
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("echo"):
            assert "AUTH_TOKEN" not in stripped and "password" not in stripped.lower()
