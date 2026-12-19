"""Finding model: every vulnerability report carries evidence + confidence.

Confidence levels (never label 'confirmed' without response evidence):
  confirmed      - response proves the vulnerability (e.g. error text / reflected payload / file contents)
  strong         - strong indicator, e.g. boolean-blind difference or auth bypass on GET
  potential      - suspicious behaviour, needs manual verification
  informational  - hardening / exposure note, not a vulnerability by itself

Findings also carry structured context (endpoint template, method, parameter,
auth state) so deduplication can *merge* the same issue seen many times into
one unique finding with an occurrences list, instead of either repeating it
per URL/payload or silently dropping the extra evidence.
"""
from __future__ import annotations
import copy, hashlib, re, uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qsl

CONFIDENCES = ("confirmed", "strong", "potential", "informational")
SEVERITIES = ("critical", "high", "medium", "low", "info")
_CONF_RANK = {name: len(CONFIDENCES) - i for i, name in enumerate(CONFIDENCES)}
_SEV_RANK = {name: len(SEVERITIES) - i for i, name in enumerate(SEVERITIES)}

# Different scanners / wordings for the same vulnerability class. The canonical
# name is used for dedupe + correlation; the original type stays on each
# occurrence so no information is lost.
CANONICAL_TYPES = {
    "blind sql injection": "SQL Injection",
    "sql injection (blind)": "SQL Injection",
    "stored cross-site scripting": "Cross-Site Scripting",
    "reflected cross-site scripting": "Cross-Site Scripting",
    "dom cross-site scripting": "Cross-Site Scripting",
    "xss": "Cross-Site Scripting",
    "idor": "Broken Object Level Authorization",
    "insecure direct object reference": "Broken Object Level Authorization",
    "bola": "Broken Object Level Authorization",
    "unauthenticated access": "Missing Authentication",
    "authentication not required": "Missing Authentication",
    "sensitive file exposure": "Sensitive File Exposure",
    "publicly accessible sensitive file": "Sensitive File Exposure",
    "directory listing": "Directory Listing",
    "directory listing enabled": "Directory Listing",
}

# Issues that are properties of the whole host/configuration rather than of one
# URL. The same one seen on 7 URLs is one finding with 7 occurrences.
SITE_WIDE_TYPES = {
    "Missing Security Headers",
    "Clickjacking",
    "CORS Misconfiguration",
    "Rate Limiting Missing",
    "Technology Fingerprint",
}

_AUTH_ALIASES = {
    "": "unknown",
    "unknown": "unknown",
    "none": "anonymous",
    "unauthenticated": "anonymous",
    "anonymous": "anonymous",
    "anon": "anonymous",
    "authenticated": "authenticated",
    "user": "authenticated",
    "admin": "admin",
    "administrator": "admin",
}

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX_ID_RE = re.compile(r"^[0-9a-f]{16,}$", re.I)
_NUMERIC_RE = re.compile(r"^\d+$")

MAX_OCCURRENCES_KEPT = 50
MAX_EVIDENCE_ITEMS = 5
MAX_EVIDENCE_CHARS = 2000


def canonical_type(vuln_type: str) -> str:
    name = (vuln_type or "Unknown").strip()
    return CANONICAL_TYPES.get(name.lower(), name)


def normalize_auth_state(auth_state: str) -> str:
    value = (auth_state or "").strip().lower()
    return _AUTH_ALIASES.get(value, value or "unknown")


def endpoint_template(url: str) -> str:
    """Path template with object IDs normalised and query *values* dropped.

    /rest/basket/7            -> /rest/basket/{id}
    /api/users/<uuid>?x=1&y=2 -> /api/users/{id}?x&y
    Filenames (incident-support.kdbx) are kept: they are the finding.
    """
    try:
        parsed = urlparse(url or "")
    except Exception:
        return url or "/"
    path = parsed.path or "/"
    segments = []
    for segment in path.split("/"):
        if _NUMERIC_RE.match(segment) or _UUID_RE.match(segment) or _HEX_ID_RE.match(segment):
            segments.append("{id}")
        else:
            segments.append(segment)
    template = "/".join(segments) or "/"
    if len(template) > 1:
        template = template.rstrip("/") or "/"
    param_names = sorted({k for k, _v in parse_qsl(parsed.query, keep_blank_values=True)})
    if param_names:
        template += "?" + "&".join(param_names)
    return template


def _host(url: str) -> str:
    try:
        parsed = urlparse(url or "")
        if parsed.netloc:
            return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    except Exception:
        pass
    return ""


@dataclass
class Finding:
    type: str
    title: str = ""
    url: str = ""
    method: str = "GET"
    param: str = ""
    payload: str = ""
    evidence: str = ""
    severity: str = "medium"
    cvss: float | None = None
    cwe: str = ""
    owasp: str = ""
    confidence: str = "potential"
    remediation: str = ""
    scanner: str = ""
    auth_state: str = "unknown"
    context: dict = field(default_factory=dict)
    occurrences: list = field(default_factory=list)
    occurrence_count: int = 1
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def __post_init__(self):
        self.severity = (self.severity or "medium").lower()
        if self.severity not in SEVERITIES:
            self.severity = "medium"
        self.confidence = (self.confidence or "potential").lower()
        if self.confidence not in CONFIDENCES:
            self.confidence = "potential"
        self.method = (self.method or "GET").upper()
        self.auth_state = normalize_auth_state(self.auth_state)
        if not self.title:
            self.title = self.type
        # AI / humans must never upgrade to confirmed without evidence.
        if self.confidence == "confirmed" and not self.evidence:
            self.confidence = "potential"
        try:
            self.occurrence_count = max(1, int(self.occurrence_count or 1))
        except (TypeError, ValueError):
            self.occurrence_count = 1
        if not isinstance(self.occurrences, list):
            self.occurrences = []
        if not isinstance(self.context, dict):
            self.context = {}
        # Structured context is derived, never trusted from input, so dedupe
        # and correlation always see consistent values. Extra caller-supplied
        # keys are preserved.
        derived = {
            "canonical_type": self.canonical_type,
            "host": _host(self.url),
            "endpoint_template": self.endpoint_template,
            "method": self.method,
            "param": self.param or "",
            "auth_state": self.auth_state,
            "site_wide": self.is_site_wide,
        }
        self.context = {**self.context, **derived}

    @property
    def canonical_type(self) -> str:
        return canonical_type(self.type)

    @property
    def endpoint_template(self) -> str:
        return endpoint_template(self.url)

    @property
    def is_site_wide(self) -> bool:
        return self.canonical_type in SITE_WIDE_TYPES

    @property
    def dedup_key(self) -> str:
        """Identity of the *unique* issue, not of one sighting of it.

        Canonical type + host + endpoint template (or ``*`` for site-wide
        configuration issues) + method + parameter + auth state. Query
        values, payloads and concrete object IDs do not create new findings;
        a different method or auth state does.
        """
        scope = "*" if self.is_site_wide else self.endpoint_template
        raw = "|".join([
            self.canonical_type,
            _host(self.url),
            scope,
            self.method,
            self.param or "",
            self.auth_state,
        ]).lower()
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def occurrence(self) -> dict:
        return {
            "type": self.type,
            "url": self.url,
            "method": self.method,
            "param": self.param or "",
            "payload": self.payload or "",
            "evidence": self.evidence or "",
            "severity": self.severity,
            "confidence": self.confidence,
            "scanner": self.scanner or "",
            "auth_state": self.auth_state,
            "source": (self.context or {}).get("source", ""),
            "timestamp": self.timestamp,
        }

    def all_occurrences(self) -> list:
        if self.occurrences:
            return [dict(o) for o in self.occurrences if isinstance(o, dict)]
        return [self.occurrence()]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["dedup_key"] = self.dedup_key
        d["canonical_type"] = self.canonical_type
        d["endpoint_template"] = self.endpoint_template
        d["occurrence_count"] = max(self.occurrence_count, len(d.get("occurrences") or []), 1)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        d = {k: copy.deepcopy(v) for k, v in (d or {}).items() if k in cls.__dataclass_fields__}
        d.setdefault("type", "Unknown")
        return cls(**d)


def _merge_group(group: list[Finding]) -> Finding:
    """Collapse sightings of one unique issue, keeping the best of each."""
    primary = max(group, key=lambda f: (_SEV_RANK[f.severity], _CONF_RANK[f.confidence],
                                        len(f.evidence or "")))
    merged = Finding.from_dict(primary.to_dict())

    occurrences, seen_occurrences = [], set()
    for finding in group:
        for occ in finding.all_occurrences():
            marker = (occ.get("url", ""), occ.get("method", ""), occ.get("param", ""),
                      occ.get("payload", ""), occ.get("evidence", ""),
                      occ.get("auth_state", ""), occ.get("source", ""))
            if marker in seen_occurrences:
                continue
            seen_occurrences.add(marker)
            occurrences.append(occ)
    merged.occurrences = occurrences[:MAX_OCCURRENCES_KEPT]
    merged.occurrence_count = sum(max(1, f.occurrence_count) for f in group)

    merged.severity = max((f.severity for f in group), key=lambda s: _SEV_RANK[s])
    merged.confidence = max((f.confidence for f in group), key=lambda c: _CONF_RANK[c])
    cvss_values = [f.cvss for f in group if f.cvss is not None]
    merged.cvss = max(cvss_values) if cvss_values else None

    evidence_items = []
    for occ in occurrences:
        text = (occ.get("evidence") or "").strip()
        if text and text not in evidence_items:
            evidence_items.append(text)
    merged.evidence = "\n---\n".join(evidence_items[:MAX_EVIDENCE_ITEMS])[:MAX_EVIDENCE_CHARS]
    if merged.confidence == "confirmed" and not merged.evidence:
        merged.confidence = "potential"

    # Canonical name for the unique finding; originals live on occurrences.
    if merged.title == merged.type:
        merged.title = merged.canonical_type
    merged.type = merged.canonical_type
    for attr in ("cwe", "owasp", "remediation"):
        if not getattr(merged, attr):
            for finding in group:
                if getattr(finding, attr):
                    setattr(merged, attr, getattr(finding, attr))
                    break
    scanners = []
    for finding in group:
        for name in (finding.scanner or "").split(","):
            name = name.strip()
            if name and name not in scanners:
                scanners.append(name)
    merged.scanner = ",".join(scanners)
    merged.timestamp = min(f.timestamp for f in group)
    merged.__post_init__()
    return merged


def dedupe(findings):
    """Merge duplicate findings into unique findings with occurrences.

    Same canonical type + host + endpoint template (site-wide issues: whole
    host) + method + parameter + auth state = one finding. The merged
    finding carries occurrence_count, the occurrence list, the highest
    severity/confidence seen, and distinct evidence (capped).
    """
    groups: dict[str, list[Finding]] = {}
    order: list[str] = []
    for item in findings or []:
        finding = Finding.from_dict(item) if isinstance(item, dict) else item
        key = finding.dedup_key
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(finding)
    return [_merge_group(groups[key]) for key in order]
