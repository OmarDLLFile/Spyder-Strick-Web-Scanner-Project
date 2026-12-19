"""API security: OpenAPI/Swagger parsing, BOLA/IDOR (safe GETs, ID variation),
missing auth, mass-assignment probe, GraphQL introspection, excessive data
exposure, and injection probes on discovered GET query parameters.

Precision rules (phase 2, from real Juice Shop evidence): sensitive data is
judged on actual JSON *keys* with non-empty values, never on sensitive words
appearing inside description text; public-by-design content endpoints
(challenges, hints, products, memories...) are not "missing authentication"
just for answering 200. Non-destructive payloads only.
"""
from __future__ import annotations
import json, re, secrets
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from core.finding import Finding
from core.taxonomy import enrich
from scanners.common import redact
from scanners.sqli_scanner import SQL_ERRORS

# Normalised key name -> category. Normalisation lowercases, splits
# camelCase and strips non-alphanumerics, so passwordHash / password_hash /
# PasswordHash all land on "passwordhash".
STRONG_KEYS = {
    "password", "passwordhash", "passwd", "pwd", "passphrase",
    "token", "accesstoken", "refreshtoken", "authtoken", "idtoken",
    "secret", "secretkey", "clientsecret", "apikey", "privatekey",
    "ssn", "socialsecuritynumber", "creditcard", "cardnumber", "cvv",
    "sessionid", "sessiontoken",
}
PII_KEYS = {
    "email", "emailaddress", "phone", "phonenumber", "mobile",
    "address", "streetaddress", "dateofbirth", "dob",
    "firstname", "lastname", "fullname",
}
# Keys that merely *mention* a sensitive concept; their values are labels,
# questions or metadata, not secrets.
BENIGN_KEYS = {
    "secretquestion", "securityquestion", "passwordhint", "tokentype",
    "passwordrepeat", "passwordconfirmation", "secretanswerhint",
    "tokenexpires", "tokenexpiry", "passwordchanged", "passwordreset",
    "emailverified", "phoneverified",
}
_PLACEHOLDER_VALUES = {"", "null", "none", "undefined", "false", "0",
                       "********", "xxxx", "redacted", "[redacted]", "n/a"}
# Endpoints whose content is public by design in typical apps; a 200 there
# is not an authentication finding without actual sensitive keys.
PUBLIC_PATH_MARKERS = (
    "challenge", "hint", "product", "categor", "memor", "feedback",
    "review", "captcha", "security-question", "securityquestion",
    "language", "config", "version", "health", "status", "search",
)
PRIVATE_PATH_MARKERS = (
    "user", "admin", "account", "basket", "order", "wallet", "profile",
    "address", "card", "privacy", "payment", "invoice", "customer",
    "employee", "salary", "document", "file", "download", "export",
)

XSS_MARKER_PREFIX = "spyderxss"


def _normalise_key(key) -> str:
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(key))
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _meaningful(value) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, (list, dict)):
        return len(value) > 0
    text = str(value).strip()
    return text.lower() not in _PLACEHOLDER_VALUES and len(text) >= 3


def sensitive_keys_in_json(data) -> dict:
    """{"strong": {key: count}, "pii": {key: count}} for actual JSON keys
    with meaningful values, searched recursively. Words inside string
    values (descriptions mentioning 'password token secret') never count."""
    found = {"strong": {}, "pii": {}}

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                norm = _normalise_key(key)
                if norm not in BENIGN_KEYS and _meaningful(value):
                    if norm in STRONG_KEYS or norm.endswith(("password", "token", "secret", "apikey")):
                        found["strong"][str(key)] = found["strong"].get(str(key), 0) + 1
                    elif norm in PII_KEYS:
                        found["pii"][str(key)] = found["pii"].get(str(key), 0) + 1
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(data)
    return found


def _json_of(response):
    if not response or response.status_code != 200:
        return None
    try:
        return response.json()
    except Exception:
        return None


def _is_empty_payload(data) -> bool:
    """True for whoami-style empty objects: {}, {"user": {}}, {"data": null}."""
    if data is None:
        return True
    if isinstance(data, dict):
        return all(_is_empty_payload(v) for v in data.values())
    if isinstance(data, list):
        return len(data) == 0 or all(_is_empty_payload(v) for v in data)
    if isinstance(data, str):
        return not data.strip()
    return False


def _record_count(data) -> int:
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        if _is_empty_payload(data):
            return 0
        for value in data.values():
            if isinstance(value, list):
                return len(value)
        return 1
    return 0


class APIScanner:
    def __init__(self, requester, allow_write_probe: bool = False,
                 auth_state: str = "anonymous"):
        self.requester = requester
        self.allow_write_probe = allow_write_probe
        # Identity the session runs as; anonymous probes strip the
        # Authorization header so "missing authentication" is tested for
        # real even during an authenticated scan.
        self.auth_state = auth_state or "anonymous"

    # -- spec handling ----------------------------------------------------
    def load_spec(self, url_or_path: str):
        """Load an OpenAPI spec from a URL (in-scope) or a local file."""
        if url_or_path.startswith(("http://", "https://")):
            resp = self.requester.get(url_or_path)
            if not resp:
                return None
            try:
                return resp.json()
            except Exception:
                return None
        with open(url_or_path, encoding="utf-8") as fh:
            text = fh.read()
            try:
                return json.loads(text)
            except Exception:
                try:
                    import yaml
                    return yaml.safe_load(text)
                except Exception:
                    return None

    def endpoints_from_spec(self, spec, base_url):
        out = []
        if not isinstance(spec, dict):
            return out
        for path, ops in (spec.get("paths") or {}).items():
            for method in (ops or {}):
                out.append({"url": urljoin(base_url, path), "method": method.upper(), "path": path})
        return out

    # -- orchestration ------------------------------------------------------
    # Well-known login paths on the target, probed even if JS discovery
    # missed them. Scope guard still applies to every request.
    WELL_KNOWN_LOGIN_PATHS = ("/rest/user/login", "/api/login", "/api/auth/login", "/login")

    def scan_endpoints(self, endpoints, base_url):
        findings = []
        endpoints = list(endpoints or [])
        known = {(e["url"], e.get("method", "GET")) for e in endpoints}
        for path in self.WELL_KNOWN_LOGIN_PATHS:
            url = urljoin(base_url, path)
            if (url, "POST") not in known:
                endpoints.append({"url": url, "method": "POST", "params": []})
                known.add((url, "POST"))
        for ep in endpoints:
            url, method = ep["url"], (ep.get("method") or "GET").upper()
            params = list(ep.get("params") or [])
            try:
                if method == "GET":
                    findings.extend(self._test_missing_auth(url))
                    findings.extend(self._test_excessive_data(url))
                    findings.extend(self._test_bola(url))
                    findings.extend(self._test_injection(url, params))
                elif method == "POST":
                    findings.extend(self._test_post_injection(url, params))
            except Exception:
                continue  # one endpoint failing must never kill the scan
        return findings

    def _get_anonymous(self, url):
        if self.auth_state == "authenticated":
            try:
                return self.requester.get(url, headers={"Authorization": None})
            except TypeError:
                return self.requester.get(url)
        return self.requester.get(url)

    # -- missing authentication / excessive data ---------------------------
    def _test_missing_auth(self, url):
        resp = self._get_anonymous(url)
        data = _json_of(resp)
        if data is None:
            return []
        keys = sensitive_keys_in_json(data)
        path = urlparse(url).path.lower()
        if keys["strong"]:
            f = Finding(type="Missing Authentication", url=url, method="GET",
                        evidence="Unauthenticated GET returned 200 with sensitive JSON keys: "
                                 f"{', '.join(sorted(keys['strong']))} ({len(resp.text or '')} bytes).",
                        severity="high", confidence="strong", auth_state="anonymous",
                        remediation="Require authentication on all API endpoints; return 401 without a valid token.",
                        scanner="api")
            enrich(f); return [f]
        if keys["pii"]:
            f = Finding(type="Missing Authentication", url=url, method="GET",
                        evidence="Unauthenticated GET returned 200 with personal-data JSON keys: "
                                 f"{', '.join(sorted(keys['pii']))} across {_record_count(data)} record(s).",
                        severity="medium", confidence="strong", auth_state="anonymous",
                        remediation="Require authentication and per-object authorization for personal data.",
                        scanner="api")
            enrich(f); return [f]
        if any(m in path for m in PUBLIC_PATH_MARKERS):
            return []  # public-by-design content; a 200 is expected
        if any(m in path for m in PRIVATE_PATH_MARKERS) and _record_count(data) > 0:
            f = Finding(type="Missing Authentication", url=url, method="GET",
                        evidence="Unauthenticated GET on a private-looking endpoint returned 200 "
                                 f"with {_record_count(data)} record(s) but no sensitive keys; "
                                 "verify this data is meant to be public.",
                        severity="low", confidence="potential", auth_state="anonymous",
                        remediation="Confirm the endpoint is intentionally public; otherwise require authentication.",
                        scanner="api")
            enrich(f); return [f]
        return []

    def _test_excessive_data(self, url):
        resp = self.requester.get(url)
        data = _json_of(resp)
        if data is None:
            return []
        keys = sensitive_keys_in_json(data)
        if keys["strong"]:
            records = _record_count(data)
            path = urlparse(url).path.lower()
            admin_collection = any(m in path for m in (
                "users", "accounts", "customers", "employees",
                "authentication-details", "admin"))
            # A low-privilege authenticated identity receiving secret keys
            # for many records / an admin-like collection is broken access
            # control, not mere over-exposure. A single own record stays
            # medium (e.g. saveLoginIp returning the caller's password hash).
            broken_access = (self.auth_state == "authenticated"
                             and (records >= 5 or admin_collection))
            f = Finding(type="Excessive Data Exposure", url=url, method="GET",
                        title=("Excessive Data Exposure (Broken Access Control)"
                               if broken_access else "Excessive Data Exposure"),
                        evidence="API response contains sensitive JSON keys with values: "
                                 f"{', '.join(sorted(keys['strong']))} "
                                 f"({records} record(s), {len(resp.text or '')} bytes)"
                                 + (f"; a low-privilege authenticated identity received "
                                    f"secret keys across {records} record(s) from an "
                                    "admin-like collection." if broken_access else "."),
                        severity="high" if broken_access else "medium",
                        confidence="strong", auth_state=self.auth_state,
                        remediation="Return only the fields the client needs; never serialize "
                                    "passwords, tokens or secrets. Enforce role-based "
                                    "authorization on user/admin collections.",
                        scanner="api")
            enrich(f)
            if broken_access:
                f.severity = "high"  # taxonomy default must not downgrade
            return [f]
        if len(keys["pii"]) >= 2 and _record_count(data) >= 5:
            f = Finding(type="Excessive Data Exposure", url=url, method="GET",
                        evidence="API response exposes personal-data keys "
                                 f"{', '.join(sorted(keys['pii']))} across {_record_count(data)} records.",
                        severity="low", confidence="potential", auth_state=self.auth_state,
                        remediation="Return only the fields the client needs; use DTOs / field filtering.",
                        scanner="api")
            enrich(f); return [f]
        return []

    # -- BOLA ----------------------------------------------------------------
    def _test_bola(self, url):
        """Vary an object ID (numeric segment or {id} template); different
        object data under the same identity is a BOLA indicator. Safe GETs."""
        parsed = urlparse(url)
        template = "{id}" in parsed.path or "{Id}" in parsed.path
        m = re.search(r"/(\d+)(/|$)", parsed.path)
        if template:
            first = re.sub(r"\{[iI]d\}", "1", parsed.path, count=1)
            second = re.sub(r"\{[iI]d\}", "2", parsed.path, count=1)
            orig_id, other_id = "1", "2"
        elif m:
            orig_id = m.group(1)
            other_id = "1" if orig_id != "1" else "2"
            first = parsed.path
            second = re.sub(r"/\d+(/|$)", f"/{other_id}\\1", parsed.path, count=1)
        else:
            return []
        url_a = parsed._replace(path=first).geturl()
        url_b = parsed._replace(path=second).geturl()
        if url_a == url_b:
            return []
        r1 = self.requester.get(url_a)
        r2 = self.requester.get(url_b)
        if not (r1 and r2 and r1.status_code == 200 and r2.status_code == 200
                and (r1.text or "") != (r2.text or "")):
            return []
        data_b = _json_of(r2)
        keys = sensitive_keys_in_json(data_b) if data_b is not None else {"strong": {}, "pii": {}}
        user_like = bool(keys["strong"] or keys["pii"]) or bool(
            re.search(r'"(user|userid|owner|account|basket|order|email)"\s*:', r2.text or "", re.I))
        if not user_like and self.auth_state != "authenticated":
            return []  # different public objects are normal when anonymous
        f = Finding(type="Broken Object Level Authorization", url=url_b, method="GET", param="id",
                    evidence=f"Changing object ID {orig_id} -> {other_id} returned different "
                             f"{'user-like ' if user_like else ''}data (200, {len(r2.text or '')} bytes) "
                             f"as {self.auth_state} with no authorization change.",
                    severity="high" if user_like else "medium",
                    confidence="strong" if user_like else "potential",
                    auth_state=self.auth_state,
                    remediation="Enforce per-object authorization: verify the caller owns the requested object.",
                    scanner="api")
        enrich(f); return [f]

    # -- injection probes on discovered GET parameters -----------------------
    @staticmethod
    def _param_url(url, param, value):
        parsed = urlparse(url)
        pairs = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k != param]
        pairs.append((param, value))
        return urlunparse(parsed._replace(query=urlencode(pairs)))

    @staticmethod
    def _sql_error(text):
        lowered = (text or "").lower()
        if re.search(r"sqlite[_ ]error|sql syntax|syntax error.*sql|unrecognized token", lowered):
            return "SQLite/SQL"
        for dbms, patterns in SQL_ERRORS.items():
            for pattern in patterns:
                if re.search(pattern, lowered):
                    return dbms
        return None


    @staticmethod
    def _content_type(resp):
        headers = getattr(resp, "headers", None) or {}
        try:
            return (headers.get("Content-Type") or headers.get("content-type") or "").lower()
        except AttributeError:
            return ""

    def _xss_finding(self, resp, payload, url, method, param, stored=False):
        """Reflected/stored XSS with HTML-context analysis (phase 4).

        Unescaped verbatim reflection in a text/html response is strong.
        Reflection inside a JSON string is only potential: without browser
        execution DOM XSS is not proven, and we do not overclaim it.
        Escaped/stripped reflection (&lt;script&gt;) is silent.
        """
        if not resp or payload not in (resp.text or ""):
            return None
        ctype = self._content_type(resp)
        kind = "Stored" if stored else "Reflected"
        if "text/html" in ctype:
            f = Finding(type="Cross-Site Scripting", title=f"{kind} Cross-Site Scripting",
                        url=url, method=method,
                        param=param, payload=payload,
                        evidence=f"Marker payload reflected unescaped in a text/html "
                                 f"response (HTTP {resp.status_code}); the markup "
                                 "context would execute in a browser.",
                        severity="high" if stored else "medium",
                        confidence="strong", auth_state=self.auth_state,
                        remediation="Context-encode all user input on output; set a strict CSP.",
                        scanner="api")
        elif "json" in ctype:
            f = Finding(type="Cross-Site Scripting", title=f"{kind} Cross-Site Scripting",
                        url=url, method=method,
                        param=param, payload=payload,
                        evidence=f"Marker payload reflected inside a JSON response "
                                 f"(HTTP {resp.status_code}). JSON reflection alone "
                                 "does not prove DOM XSS without browser execution; "
                                 "verify how the client renders this field.",
                        severity="low", confidence="potential",
                        auth_state=self.auth_state,
                        remediation="Encode on render in the client (avoid innerHTML "
                                    "with API data); set a strict CSP.",
                        scanner="api")
        else:
            return None
        enrich(f)
        return f

    def _nosql_differential(self, baseline_resp, operator_resp, repeat_resp):
        """(is_finding, confidence) for NoSQL operator probes: the operator
        response must reproducibly return materially more than baseline.
        Clear record-count growth = strong; size-only growth = potential."""
        if not (baseline_resp and operator_resp and repeat_resp):
            return False, ""
        if not (baseline_resp.status_code == operator_resp.status_code
                == repeat_resp.status_code == 200):
            return False, ""
        base_len = len(baseline_resp.text or "")
        op_len = len(operator_resp.text or "")
        if op_len <= base_len + 200:
            return False, ""
        if abs(len(repeat_resp.text or "") - op_len) > max(200, op_len // 10):
            return False, ""  # not reproducible: dynamic noise
        base_records = _record_count(_json_of(baseline_resp))
        op_records = _record_count(_json_of(operator_resp))
        if op_records >= base_records + 5 or (base_records == 0 and op_records >= 3):
            return True, "strong"
        return True, "potential"

    def _test_injection(self, url, params):
        parsed = urlparse(url)
        names = list(dict.fromkeys(
            list(params or []) + [k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)]))
        # Template placeholders are path params, not query params.
        names = [n for n in names if n and "{" not in n][:5]
        findings = []
        for param in names:
            try:
                findings.extend(self._inject_param(url, param))
            except Exception:
                continue
        return findings

    def _inject_param(self, url, param):
        out = []
        baseline = self.requester.get(self._param_url(url, param, "spyderbaseline"))
        base_text = (baseline.text or "") if baseline else ""

        # Reflected XSS: unique marker inside markup must come back verbatim.
        marker = XSS_MARKER_PREFIX + secrets.token_hex(4)
        payload = f"<script>{marker}</script>"
        resp = self.requester.get(self._param_url(url, param, payload))
        f = self._xss_finding(resp, payload, url, "GET", param)
        if f:
            out.append(f)

        # SQLi error-based: DB error that the baseline does not produce.
        for payload in ("'", "' OR '1'='1"):
            resp = self.requester.get(self._param_url(url, param, payload))
            dbms = self._sql_error(resp.text if resp else "")
            if dbms and not self._sql_error(base_text):
                f = Finding(type="SQL Injection", url=url, method="GET", param=param,
                            payload=payload,
                            evidence=f"Database error ({dbms}) triggered by quote payload; "
                                     f"baseline response has no such error (HTTP {resp.status_code}).",
                            severity="high", confidence="strong", auth_state=self.auth_state,
                            remediation="Use parameterised queries / prepared statements everywhere.",
                            scanner="api")
                enrich(f); out.append(f)
                break
        else:
            # Boolean pair: true condition returns materially more than false,
            # and repeating the true condition reproduces it (not dynamic noise).
            r_true = self.requester.get(self._param_url(url, param, "spyder' OR '1'='1"))
            r_false = self.requester.get(self._param_url(url, param, "spyder' OR '1'='2"))
            if (r_true and r_false and r_true.status_code == 200 and r_false.status_code == 200
                    and len(r_true.text or "") > len(r_false.text or "") + 200
                    and not self._sql_error(r_true.text)):
                r_true2 = self.requester.get(self._param_url(url, param, "spyder' OR '1'='1"))
                if r_true2 and (r_true2.text or "") == (r_true.text or ""):
                    f = Finding(type="SQL Injection", url=url, method="GET", param=param,
                                payload="spyder' OR '1'='1 vs spyder' OR '1'='2",
                                evidence=f"Boolean pair differs reproducibly: true {len(r_true.text)} bytes "
                                         f"vs false {len(r_false.text)} bytes; repeat true matches.",
                                severity="high", confidence="strong", auth_state=self.auth_state,
                                remediation="Use parameterised queries / prepared statements everywhere.",
                                scanner="api")
                    enrich(f); out.append(f)

        # NoSQL operator bracket params ($ne/$gt): reproducible material
        # differential vs nonsense baseline required; record-count growth
        # upgrades to strong, size-only stays potential.
        parsed = urlparse(url)
        for operator in ("$ne", "$gt"):
            pairs = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k != param]
            pairs.append((f"{param}[{operator}]", "spyderbaseline"))
            nosql_url = urlunparse(parsed._replace(query=urlencode(pairs)))
            resp = self.requester.get(nosql_url)
            repeat = self.requester.get(nosql_url)
            hit, confidence = self._nosql_differential(baseline, resp, repeat)
            if hit:
                f = Finding(type="NoSQL Injection", url=url, method="GET", param=param,
                            payload=f"{param}[{operator}]=spyderbaseline",
                            evidence=f"Operator query reproducibly returned "
                                     f"{len(resp.text)} bytes / "
                                     f"{_record_count(_json_of(resp))} record(s) vs baseline "
                                     f"{len(base_text)} bytes / "
                                     f"{_record_count(_json_of(baseline))} record(s).",
                            severity="high", confidence=confidence,
                            auth_state=self.auth_state,
                            remediation="Use typed/parameterised queries; never pass raw user input as a query object.",
                            scanner="api")
                enrich(f); out.append(f)
                break
        return out

    # -- POST / JSON injection probes -----------------------------------------
    def _post_anonymous(self, url, payload):
        """POST without the scan identity, so login probes test anonymity.
        Returned tokens are inspected for field presence only, never logged."""
        try:
            return self.requester.post(url, json=payload,
                                       headers={"Authorization": None})
        except TypeError:
            return self.requester.post(url, json=payload)

    @staticmethod
    def _auth_token_fields(data) -> list:
        """Names of token-bearing fields in a JSON response (values ignored)."""
        names = []

        def walk(node, prefix=""):
            if isinstance(node, dict):
                for key, value in node.items():
                    norm = _normalise_key(key)
                    if norm in ("token", "accesstoken", "authtoken", "idtoken",
                                "authentication") and _meaningful(value):
                        names.append(f"{prefix}{key}")
                    walk(value, prefix=f"{prefix}{key}.")
            elif isinstance(node, list):
                for item in node:
                    walk(item, prefix)

        walk(data)
        return names

    def _test_post_injection(self, url, params):
        path = urlparse(url).path.lower()
        login_like = any(m in path for m in ("login", "signin", "sign-in", "/auth"))
        search_like = any(m in path for m in ("search", "query", "filter", "lookup"))
        if login_like:
            return self._test_login_injection(url)
        findings = []
        if any(m in path for m in ("feedback", "comment", "review", "message")):
            findings.extend(self._test_stored_xss(url))
        if search_like or params:
            findings.extend(self._test_json_search_injection(url, params))
        return findings

    def _test_login_injection(self, url):
        out = []
        baseline = self._post_anonymous(url, {
            "email": "spyder-nonexistent@example.local",
            "username": "spyder-nonexistent",
            "password": "spyder-wrong-password",
        })
        base_data = _json_of(baseline) if baseline and baseline.status_code == 200 else None
        base_tokens = self._auth_token_fields(base_data) if base_data else []
        base_error = self._sql_error(baseline.text if baseline else "")
        payloads = [
            ("email", "' OR 1=1--"),
            ("email", "' OR '1'='1'--"),
            ("username", "' OR 1=1--"),
            ("email", "admin'--"),
        ]
        for field, value in payloads:
            body = {"email": "spyder@example.local", "username": "spyder",
                    "password": "spyder-wrong-password"}
            body[field] = value
            resp = self._post_anonymous(url, body)
            if not resp:
                continue
            data = None
            try:
                data = resp.json()
            except Exception:
                data = None
            tokens = self._auth_token_fields(data) if data else []
            if resp.status_code == 200 and tokens and not base_tokens:
                f = Finding(type="SQL Injection", url=url, method="POST", param=field,
                            payload=f"{field}={value}",
                            evidence="Login SQLi payload returned an authentication "
                                     f"object (HTTP 200, token field(s): {', '.join(tokens)}); "
                                     "wrong-credential baseline returned no token. "
                                     "Token value not recorded.",
                            severity="critical", confidence="confirmed",
                            auth_state="anonymous",
                            remediation="Use parameterised queries for credential lookup; "
                                        "never concatenate login input into SQL.",
                            scanner="api")
                enrich(f); f.severity = "critical"; out.append(f)
                break
            dbms = self._sql_error(resp.text or "")
            if dbms and not base_error:
                f = Finding(type="SQL Injection", url=url, method="POST", param=field,
                            payload=f"{field}={value}",
                            evidence=f"Database error ({dbms}) triggered by login payload; "
                                     f"baseline has no such error (HTTP {resp.status_code}).",
                            severity="high", confidence="strong", auth_state="anonymous",
                            remediation="Use parameterised queries for credential lookup.",
                            scanner="api")
                enrich(f); out.append(f)
                break
        if not out:
            out.extend(self._test_login_nosql(url, base_tokens))
        return out



    def _test_login_nosql(self, url, base_tokens):
        """Operator-object login bypass: email/password as {$ne: null} etc.
        Critical/confirmed only when a token field is returned that the
        wrong-credential baseline did not produce. Token never recorded."""
        if base_tokens:
            return []
        probes = [
            {"email": {"$ne": None}, "password": {"$ne": None}},
            {"email": {"$gt": ""}, "password": {"$gt": ""}},
            {"username": {"$ne": None}, "password": {"$ne": None}},
        ]
        for body in probes:
            resp = self._post_anonymous(url, body)
            if not resp or resp.status_code != 200:
                continue
            try:
                data = resp.json()
            except Exception:
                continue
            tokens = self._auth_token_fields(data)
            if tokens:
                field = next(iter(body))
                f = Finding(type="NoSQL Injection", url=url, method="POST",
                            param=field,
                            payload=f"{field}={{'$ne': null}} operator object",
                            evidence="Login with NoSQL operator objects returned an "
                                     f"authentication object (HTTP 200, token field(s): "
                                     f"{', '.join(tokens)}); wrong-credential baseline "
                                     "returned no token. Token value not recorded.",
                            severity="critical", confidence="confirmed",
                            auth_state="anonymous",
                            remediation="Validate credential field types (strings only); "
                                        "never pass raw user objects into queries.",
                            scanner="api")
                enrich(f); f.severity = "critical"
                return [f]
        return []

    def _test_stored_xss(self, url):
        """Stored XSS via a harmless unique marker on feedback/comment-like
        POST endpoints: submit, then retrieve the collection and apply the
        same HTML-context analysis. Marker only, never exfiltration.
        Captcha/moderation rejection simply yields no finding."""
        marker = XSS_MARKER_PREFIX + secrets.token_hex(4)
        payload = f"<script>{marker}</script>"
        body = {field: payload for field in
                ("comment", "message", "feedback", "text", "review")}
        body.update({"rating": 5, "UserId": 1})
        resp = self.requester.post(url, json=body)
        if not resp or resp.status_code not in (200, 201):
            return []
        parsed = urlparse(url)
        candidates = [url]
        parent = parsed.path.rstrip("/").rsplit("/", 1)[0]
        if parent and parent != parsed.path:
            candidates.append(parsed._replace(path=parent).geturl())
        for candidate in candidates:
            got = self.requester.get(candidate)
            f = self._xss_finding(got, payload, candidate, "POST",
                                  "comment", stored=True)
            if f:
                return [f]
        return []

    def _test_json_search_injection(self, url, params):
        out = []
        fields = [p for p in (params or []) if p and "{" not in p][:3] or ["q", "query", "search"]
        for field in fields:
            baseline = self.requester.post(url, json={field: "spyderbaseline"})
            base_text = (baseline.text or "") if baseline else ""
            base_error = self._sql_error(base_text)

            marker = XSS_MARKER_PREFIX + secrets.token_hex(4)
            payload = f"<script>{marker}</script>"
            resp = self.requester.post(url, json={field: payload})
            f = self._xss_finding(resp, payload, url, "POST", field)
            if f:
                out.append(f)

            resp = self.requester.post(url, json={field: "'"})
            dbms = self._sql_error(resp.text if resp else "")
            if dbms and not base_error:
                f = Finding(type="SQL Injection", url=url, method="POST", param=field,
                            payload=f"{field}='",
                            evidence=f"Database error ({dbms}) triggered via JSON field "
                                     f"'{field}'; baseline clean (HTTP {resp.status_code}).",
                            severity="high", confidence="strong",
                            auth_state=self.auth_state,
                            remediation="Use parameterised queries / prepared statements everywhere.",
                            scanner="api")
                enrich(f); out.append(f)
                continue

            for operator in ("$ne", "$gt", "$regex"):
                probe = {field: {operator: "spyderbaseline" if operator != "$regex" else ".*"}}
                resp = self.requester.post(url, json=probe)
                repeat = self.requester.post(url, json=probe)
                hit, confidence = self._nosql_differential(baseline, resp, repeat)
                if hit:
                    f = Finding(type="NoSQL Injection", url=url, method="POST", param=field,
                                payload=f"{field}={{'{operator}': ...}}",
                                evidence=f"NoSQL operator object in JSON field '{field}' "
                                         f"reproducibly returned {len(resp.text)} bytes / "
                                         f"{_record_count(_json_of(resp))} record(s) vs baseline "
                                         f"{len(base_text)} bytes / "
                                         f"{_record_count(_json_of(baseline))} record(s).",
                                severity="high", confidence=confidence,
                                auth_state=self.auth_state,
                                remediation="Validate input types; never pass raw user objects as queries.",
                                scanner="api")
                    enrich(f); out.append(f)
                    break
        return out

    # -- GraphQL / mass assignment -------------------------------------------
    def scan_graphql(self, endpoint_url):
        """Introspection query — only if a GraphQL endpoint was discovered."""
        query = {"query": "{ __schema { types { name } } }"}
        try:
            resp = self.requester.post(endpoint_url, json=query)
        except Exception:
            return []
        if resp and resp.status_code == 200:
            try:
                data = resp.json()
            except Exception:
                return []
            if isinstance(data, dict) and "data" in data and data["data"]:
                f = Finding(type="GraphQL Introspection Enabled", url=endpoint_url, method="POST",
                            evidence=f"Introspection query returned schema data ({str(data)[:200]}).",
                            severity="medium", confidence="confirmed",
                            remediation="Disable introspection in production; require authentication.",
                            scanner="api")
                enrich(f); return [f]
        return []

    def scan_mass_assignment(self, url):
        """Only when allow_write_probe is True (explicit, authorised)."""
        if not self.allow_write_probe:
            return []
        resp = self.requester.post(url, json={"role": "admin", "is_admin": True, "spyder_probe": True})
        if resp and resp.status_code in (200, 201):
            f = Finding(type="Mass Assignment", url=url, method="POST", param="role/is_admin",
                        evidence=f"POST with extra fields 'role'/'is_admin' accepted (HTTP {resp.status_code}). "
                                 "Verify whether the fields were persisted — do not rely on this alone.",
                        severity="medium", confidence="potential",
                        remediation="Use an allowlist of bindable fields; never bind request bodies directly to models.",
                        scanner="api")
            enrich(f); return [f]
        return []
