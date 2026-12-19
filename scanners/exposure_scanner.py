"""Sensitive file / directory-listing exposure checks.

Flags files that should never be publicly reachable (password databases,
backups, SQL dumps, .env, private keys, config) and directory listings such
as a public /ftp index. Ordinary static assets (JS/CSS/images/fonts) are
never flagged. Evidence records status/type/size only — file contents,
which may contain secrets, are never copied into a finding.
"""
from __future__ import annotations
import hashlib, re
from urllib.parse import urljoin, urlparse

from core.finding import Finding
from core.taxonomy import enrich

# extension -> (severity, description)
SENSITIVE_EXTENSIONS = {
    ".kdbx": ("high", "KeePass password database"),
    ".env": ("high", "environment file with likely secrets"),
    ".sql": ("high", "SQL dump"),
    ".dump": ("high", "database dump"),
    ".sqlite": ("high", "SQLite database"),
    ".sqlite3": ("high", "SQLite database"),
    ".db": ("medium", "database file"),
    ".bak": ("medium", "backup file"),
    ".backup": ("medium", "backup file"),
    ".old": ("medium", "old/backup copy of a file"),
    ".pem": ("high", "PEM key/certificate material"),
    ".key": ("high", "private key material"),
    ".p12": ("high", "PKCS#12 key store"),
    ".pfx": ("high", "PKCS#12 key store"),
    ".keystore": ("high", "key store"),
}
SENSITIVE_FILENAMES = {
    ".env": ("high", "environment file with likely secrets"),
    "id_rsa": ("high", "SSH private key"),
    "id_ed25519": ("high", "SSH private key"),
    "wp-config.php": ("high", "WordPress configuration with database credentials"),
    "config.php": ("medium", "application configuration file"),
    "credentials": ("high", "credentials file"),
    ".git-credentials": ("high", "stored Git credentials"),
    ".htpasswd": ("high", "password hash file"),
}
SENSITIVE_PATH_MARKERS = (
    ("/.git/config", "high", "Git repository configuration"),
    ("/.aws/credentials", "high", "AWS credentials file"),
    ("/backup", "medium", "backup location"),
    ("/backups", "medium", "backup location"),
    ("/config/", "medium", "configuration directory"),
)
LISTING_MARKERS = (
    "index of /", "directory listing", "parent directory",
    "<title>index of", "listing directory",
)
# Small, generic probe set for the target root. Each hit still has to pass
# the same content validation as a discovered URL, so SPA fallbacks that
# answer 200 HTML for every path do not produce findings.
COMMON_PATHS = [
    "/.env", "/ftp", "/ftp/", "/backup.zip", "/backup.tar.gz",
    "/database.sql", "/dump.sql", "/.git/config",
]
_HTML_RE = re.compile(r"^\s*(?:<!doctype\s+html|<html[\s>])", re.I)


class ExposureScanner:
    def __init__(self, requester=None):
        self.requester = requester
        self._baselines = {}  # origin -> set of fallback fingerprints

    @staticmethod
    def classify(url):
        """(finding_type, severity, description) for a URL, or None."""
        path = urlparse(url or "").path.lower()
        filename = path.rstrip("/").rsplit("/", 1)[-1]
        if filename in SENSITIVE_FILENAMES:
            severity, description = SENSITIVE_FILENAMES[filename]
            return "Sensitive File Exposure", severity, description
        for ext, (severity, description) in SENSITIVE_EXTENSIONS.items():
            if filename.endswith(ext):
                return "Sensitive File Exposure", severity, description
        if re.search(r"(?:^|[/._-])backup(?:[/._-]|$)", path) and "." in filename:
            return "Sensitive File Exposure", "medium", "backup file"
        for marker, severity, description in SENSITIVE_PATH_MARKERS:
            if marker in path and ("." in filename or path.endswith("/")):
                return "Sensitive File Exposure", severity, description
        return None

    @staticmethod
    def _body_text(response):
        body = getattr(response, "text", "") or ""
        if isinstance(body, bytes):
            body = body.decode("utf-8", "ignore")
        return body

    @staticmethod
    def _is_listing(url, response):
        body = ExposureScanner._body_text(response).lower()
        if any(marker in body for marker in LISTING_MARKERS):
            return True
        # A bare /ftp-style index: many file links, no application shell.
        path = urlparse(url or "").path.lower().rstrip("/")
        if path.endswith(("/ftp", "/files", "/uploads", "/backup", "/backups")):
            links = re.findall(r'href=["\'][^"\']+\.[a-z0-9]{2,5}["\']', body)
            return len(links) >= 3 and "<app-root" not in body
        return False

    @staticmethod
    def _looks_like_spa_fallback(response):
        content_type = ""
        try:
            content_type = (response.headers.get("Content-Type") or "").lower()
        except Exception:
            pass
        return "text/html" in content_type and bool(_HTML_RE.search(ExposureScanner._body_text(response)))

    @staticmethod
    def _content_type(response):
        try:
            return (response.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        except Exception:
            return ""

    @classmethod
    def fingerprint(cls, response):
        """(status, content-type, normalised-body hash, size) for a response.

        Normalisation collapses whitespace and blanks per-request token
        values so the same SPA shell served for every unknown path matches
        itself even if a nonce differs between requests.
        """
        if response is None:
            return None
        body = cls._body_text(response)
        normalised = re.sub(r"\s+", " ", body).strip().lower()
        normalised = re.sub(
            r"(csrf|nonce|token|session)[\"']?\s*[:=]\s*[\"'][^\"']*[\"']",
            r"\1=\'\'", normalised)
        digest = hashlib.sha256(normalised.encode("utf-8", "ignore")).hexdigest()
        size = len(response.content) if getattr(response, "content", None) else len(body)
        return (getattr(response, "status_code", None), cls._content_type(response), digest, size)

    def _fallback_fingerprints(self, url):
        """Fingerprints of the root page and a guaranteed-unknown path.

        An SPA that answers 200 + the same shell for unknown paths (Juice
        Shop serves an identical 9984-byte text/html shell for /.env,
        /backup.zip, ...) is fingerprinted here so those shells are never
        reported as exposed files. Cached per origin.
        """
        parsed = urlparse(url or "")
        if not parsed.netloc or self.requester is None:
            return set()
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if origin in self._baselines:
            return self._baselines[origin]
        prints = set()
        for path in ("/", "/__spyder_fallback_probe_404__"):
            try:
                resp = self.requester.get(origin + path)
            except Exception:
                resp = None
            fp = self.fingerprint(resp) if resp is not None else None
            if fp and fp[0] == 200:
                prints.add(fp)
        self._baselines[origin] = prints
        return prints

    def _matches_fallback(self, url, response):
        fp = self.fingerprint(response)
        if fp is None:
            return False
        for base in self._fallback_fingerprints(url):
            # Same shell: identical normalised body, or same type+size with
            # a near-identical body (dynamic shell furniture).
            if fp[2] == base[2] and fp[1] == base[1]:
                return True
            if fp[1] == base[1] == "text/html" and fp[3] == base[3] and fp[0] == base[0]:
                return True
        return False

    @staticmethod
    def _html_for_non_html_file(url, response):
        """text/html answer for a .env/.sql/.zip/.kdbx-style path is a shell
        or error page, never the file itself. HTML-ish config names
        (wp-config.php) are exempt — they can legitimately render HTML."""
        path = urlparse(url or "").path.lower()
        filename = path.rstrip("/").rsplit("/", 1)[-1]
        if filename.endswith((".php", ".html", ".htm", ".aspx", ".jsp")):
            return False
        return ExposureScanner._content_type(response) == "text/html"

    def scan_url(self, url, response=None):
        if response is None:
            if self.requester is None:
                return []
            response = self.requester.get(url)
        if not response or response.status_code != 200:
            return []
        classified = self.classify(url)
        listing = self._is_listing(url, response)
        if not classified and not listing:
            return []
        # An SPA shell served for every unknown path is not a file exposure:
        # reject by content type, by shell markup, and by fingerprint match
        # against the root / unknown-path baseline.
        if classified and not listing and (
                self._html_for_non_html_file(url, response)
                or self._looks_like_spa_fallback(response)
                or self._matches_fallback(url, response)):
            return []
        if listing and self._matches_fallback(url, response) and not any(
                marker in ExposureScanner._body_text(response).lower() for marker in LISTING_MARKERS):
            return []
        content_type = ""
        try:
            content_type = response.headers.get("Content-Type") or ""
        except Exception:
            pass
        size = len(response.content) if getattr(response, "content", None) else len(response.text or "")
        findings = []
        if listing:
            f = Finding(
                type="Directory Listing", url=url, method="GET",
                evidence=f"Public directory listing at {urlparse(url).path} "
                         f"(HTTP 200, {content_type or 'unknown type'}, {size} bytes).",
                severity="medium", confidence="confirmed",
                remediation="Disable directory listing/autoindex and require authentication "
                            "for file-download areas.",
                scanner="exposure")
            enrich(f)
            findings.append(f)
        if classified:
            _type, severity, description = classified
            f = Finding(
                type="Sensitive File Exposure", url=url, method="GET",
                evidence=f"Publicly reachable {description}: {urlparse(url).path} "
                         f"(HTTP 200, {content_type or 'unknown type'}, {size} bytes; "
                         "contents not recorded).",
                severity=severity, confidence="confirmed",
                remediation="Remove the file from the web root, require authentication, "
                            "and rotate any secrets it may contain.",
                scanner="exposure")
            enrich(f)
            findings.append(f)
        return findings

    def scan_common_paths(self, base_url):
        findings = []
        if self.requester is None:
            return findings
        for path in COMMON_PATHS:
            url = urljoin(base_url, path)
            try:
                response = self.requester.get(url)
            except Exception:
                continue
            findings.extend(self.scan_url(url, response))
        return findings
