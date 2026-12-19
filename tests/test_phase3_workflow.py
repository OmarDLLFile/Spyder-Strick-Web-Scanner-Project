"""Phase 3: severity/precision, POST/JSON injection, workflow probes
(mass assignment, two-user BOLA, JWT), credential-disclosure correlation."""
from __future__ import annotations
import base64, importlib.util, json, os
from urllib.parse import parse_qs, urlparse

from core.correlation import correlate
from core.finding import Finding
from scanners.api_scanner import APIScanner

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_probes():
    spec = importlib.util.spec_from_file_location(
        "workflow_probes", os.path.join(ROOT, "scripts", "workflow_probes.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


wp = _load_probes()


class Resp:
    def __init__(self, text="", status=200, ctype="application/json"):
        self.text = text if isinstance(text, str) else json.dumps(text)
        self.content = self.text.encode()
        self.status_code = status
        self.headers = {"Content-Type": ctype}

    def json(self):
        return json.loads(self.text)


class FakeRequester:
    """handler(method, path, query, json_body, headers) -> Resp"""

    def __init__(self, handler):
        self.handler = handler

    def get(self, url, headers=None, **kwargs):
        p = urlparse(url)
        return self.handler("GET", p.path, parse_qs(p.query), None, headers or {})

    def post(self, url, json=None, headers=None, **kwargs):
        p = urlparse(url)
        return self.handler("POST", p.path, parse_qs(p.query), json, headers or {})


# -- 1. precision / severity ---------------------------------------------------

def test_whoami_empty_object_not_missing_auth():
    def app(method, path, query, body, headers):
        return Resp({"user": {}})
    scanner = APIScanner(FakeRequester(app))
    assert scanner._test_missing_auth("http://127.0.0.1:3000/rest/user/whoami") == []


def test_excessive_data_high_for_authenticated_user_collection():
    users = {"data": [{"id": i, "email": f"u{i}@x.local", "deluxeToken": "t" * 20,
                       "password": "h" * 32, "totpSecret": "s" * 16}
                      for i in range(25)]}
    def app(method, path, query, body, headers):
        return Resp(users)
    scanner = APIScanner(FakeRequester(app), auth_state="authenticated")
    findings = scanner._test_excessive_data(
        "http://127.0.0.1:3000/rest/user/authentication-details/")
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "Broken Access Control" in findings[0].title


def test_excessive_data_single_own_record_stays_medium():
    def app(method, path, query, body, headers):
        return Resp({"data": {"id": 7, "password": "h" * 32}})
    scanner = APIScanner(FakeRequester(app), auth_state="authenticated")
    findings = scanner._test_excessive_data("http://127.0.0.1:3000/rest/saveLoginIp")
    assert findings[0].severity == "medium"


def test_credential_disclosure_correlation_path():
    anon = Finding(type="Missing Authentication",
                   url="http://127.0.0.1:3000/rest/memories", method="GET",
                   severity="high", confidence="strong", auth_state="anonymous",
                   evidence="sensitive JSON keys: deluxeToken, password")
    authd = Finding(type="Excessive Data Exposure",
                    url="http://127.0.0.1:3000/api/Users", method="GET",
                    severity="high", confidence="strong", auth_state="authenticated",
                    evidence="sensitive JSON keys: deluxeToken (25 records)")
    paths = correlate([anon, authd])["attack_paths"]
    assert any("Credential/token disclosure" in p["description"] for p in paths)


# -- 2. POST / JSON injection ---------------------------------------------------

def test_login_sqli_token_confirmed_without_logging_token():
    def app(method, path, query, body, headers):
        if body and "OR 1=1" in str(body.get("email", "")):
            return Resp({"authentication": {"token": "SECRET-TOKEN-VALUE",
                                            "umail": "admin@juice-sh.op"}})
        return Resp({"error": "Invalid email or password."}, status=401)
    scanner = APIScanner(FakeRequester(app))
    findings = scanner._test_post_injection("http://127.0.0.1:3000/rest/user/login", [])
    assert len(findings) == 1
    assert findings[0].type == "SQL Injection"
    assert findings[0].confidence == "confirmed"
    assert findings[0].severity == "critical"
    assert "SECRET-TOKEN-VALUE" not in findings[0].evidence


def test_login_baseline_token_means_no_sqli_finding():
    def app(method, path, query, body, headers):
        return Resp({"authentication": {"token": "always-issued"}})
    scanner = APIScanner(FakeRequester(app))
    assert scanner._test_post_injection("http://127.0.0.1:3000/rest/user/login", []) == []


def test_login_sql_error_strong():
    def app(method, path, query, body, headers):
        if body and "'" in str(body.get("email", "")) and "OR" not in str(body.get("email")):
            return Resp({"error": "SQLITE_ERROR: unrecognized token"}, status=500)
        if body and "OR" in str(body.get("email", "")):
            return Resp({"error": "SQLITE_ERROR: unrecognized token"}, status=500)
        return Resp({"error": "Invalid email or password."}, status=401)
    scanner = APIScanner(FakeRequester(app))
    findings = scanner._test_post_injection("http://127.0.0.1:3000/api/login", [])
    assert findings and findings[0].confidence == "strong"


def test_json_search_nosql_and_xss():
    def app(method, path, query, body, headers):
        value = (body or {}).get("q")
        if isinstance(value, dict):
            return Resp({"data": [{"name": "x" * 300}]})
        if value and "<script>" in str(value):
            return Resp({"data": [{"name": value}]})
        return Resp({"data": []})
    scanner = APIScanner(FakeRequester(app))
    findings = scanner._test_post_injection(
        "http://127.0.0.1:3000/rest/products/search", ["q"])
    types = {f.type for f in findings}
    assert "NoSQL Injection" in types
    assert "Cross-Site Scripting" in types


# -- 3/4/5. workflow probes ------------------------------------------------------

def _mock_call_factory(role="customer", bola=True, none_accepted=False):
    def fake_call(target, method, path, payload=None, token=None):
        if method == "POST" and path == "/api/Users":
            granted = "admin" if (payload or {}).get("role") == "admin" and role == "admin" else "customer"
            return 201, {"data": {"id": 99, "email": payload["email"], "role": granted}}
        if method == "POST" and path == "/rest/user/login":
            return 200, {"authentication": {"token": "lab-token-b", "bid": 9}}
        if path == "/rest/user/whoami":
            if token and token.endswith("."):
                if none_accepted:
                    return 200, {"user": {"id": 1, "email": "a@x.local", "role": "admin"}}
                return 401, {}
            return 200, {"user": {"id": 9, "email": "b@x.local", "role": "customer"}}
        if method == "GET" and path.startswith("/rest/basket/"):
            if bola:
                return 200, {"data": {"id": 1, "UserId": 1,
                                      "Products": [{"name": "Apple Juice"}]}}
            return 403, {}
        if method == "GET" and path.startswith("/api/Users/"):
            return 403, {}
        return 404, {}
    return fake_call


def test_mass_assignment_admin_flagged(monkeypatch):
    monkeypatch.setattr(wp, "call", _mock_call_factory(role="admin"))
    findings, _note = wp.probe_mass_assignment("http://127.0.0.1:3000")
    assert len(findings) == 1
    assert findings[0]["type"] == "Mass Assignment"
    assert findings[0]["severity"] == "critical"


def test_mass_assignment_customer_no_finding(monkeypatch):
    monkeypatch.setattr(wp, "call", _mock_call_factory(role="customer"))
    findings, note = wp.probe_mass_assignment("http://127.0.0.1:3000")
    assert findings == []
    assert "customer" in note


def test_two_user_bola_flagged(monkeypatch):
    monkeypatch.setattr(wp, "call", _mock_call_factory(bola=True))
    findings, _note = wp.probe_bola("http://127.0.0.1:3000", "token-a")
    assert any(f["type"] == "Broken Object Level Authorization" for f in findings)


def test_two_user_bola_forbidden_no_finding(monkeypatch):
    monkeypatch.setattr(wp, "call", _mock_call_factory(bola=False))
    findings, _note = wp.probe_bola("http://127.0.0.1:3000", "token-a")
    assert findings == []


def _jwt(payload, header=None):
    def enc(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    return f"{enc(header or {'alg': 'RS256', 'typ': 'JWT'})}.{enc(payload)}.signature"


def test_jwt_none_accepted_critical(monkeypatch):
    monkeypatch.setattr(wp, "call", _mock_call_factory(none_accepted=True))
    token = _jwt({"data": {"id": 9, "role": "customer"}, "iat": 1000, "exp": 2000})
    findings, note = wp.probe_jwt("http://127.0.0.1:3000", token)
    assert any(f["severity"] == "critical" and f["confidence"] == "confirmed"
               for f in findings)
    assert "ACCEPTED" in note


def test_jwt_none_rejected_and_missing_exp(monkeypatch):
    monkeypatch.setattr(wp, "call", _mock_call_factory(none_accepted=False))
    token = _jwt({"data": {"id": 9, "role": "customer"}, "iat": 1000})
    findings, note = wp.probe_jwt("http://127.0.0.1:3000", token)
    assert len(findings) == 1
    assert findings[0]["severity"] == "low"
    assert "rejected" in note


def test_benchmark_script_runs_workflow_probes_without_secret_echo():
    with open(os.path.join(ROOT, "scripts", "juice-shop-benchmark.sh"),
              encoding="utf-8") as fh:
        script = fh.read()
    assert "workflow_probes.py" in script
    assert "workflow-probes.json" in script
    for line in script.splitlines():
        stripped = line.strip()
        if stripped.startswith("echo"):
            assert "AUTH_TOKEN" not in stripped
            assert "password" not in stripped.lower()
