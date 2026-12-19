"""Vulnerability correlation + risk scoring + attack-path construction.

Correlation is context-aware: findings only chain when they share a host,
endpoint template (object IDs normalised), HTTP method and auth state.
Site-wide configuration findings (missing headers, CORS, rate limiting) are
the exception — they apply to every endpoint on their host, so they can
amplify an endpoint finding on the same host under the same auth state.
Synonym type names are canonicalised first, so e.g. "IDOR" chains as
Broken Object Level Authorization.
"""
from __future__ import annotations
from collections import defaultdict
from urllib.parse import urlparse

from core.finding import Finding, canonical_type
from core.taxonomy import lookup  # noqa: F401  (kept for backwards-compatible imports)

CONFIDENCE_WEIGHT = {"confirmed": 1.0, "strong": 0.8, "potential": 0.5, "informational": 0.2}
SEVERITY_WEIGHT = {"critical": 10.0, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.5}


def risk_score(f: Finding) -> float:
    """0-10 score: CVSS approx + severity + confidence + exposure."""
    base = f.cvss if f.cvss is not None else SEVERITY_WEIGHT.get(f.severity, 5.0)
    conf = CONFIDENCE_WEIGHT.get(f.confidence, 0.5)
    score = base * (0.5 + 0.5 * conf)
    return round(min(10.0, max(0.0, score)), 1)


# Chains the correlator recognises (ordered canonical type sequences).
CHAINS = [
    (["Missing Authentication", "Broken Object Level Authorization", "Excessive Data Exposure"],
     "Unauthenticated IDOR leading to data exposure"),
    (["Broken Object Level Authorization", "Excessive Data Exposure"],
     "IDOR leading to another user's data"),
    (["Missing Security Headers", "Cross-Site Scripting"],
     "Missing framing/CSP controls amplify XSS impact"),
    (["Cross-Site Scripting", "Insecure Cookie"],
     "XSS can steal session cookies lacking HttpOnly/Secure"),
    (["Missing Authentication", "Admin Interface Exposed"],
     "Unauthenticated access to an administrative interface"),
    (["SQL Injection", "Sensitive Data Exposure"],
     "Injection combined with sensitive data in responses"),
    (["Open Redirect", "Cross-Site Scripting"],
     "Open redirect usable to lend credibility to phishing / XSS delivery"),
    (["Server-Side Request Forgery", "Sensitive Data Exposure"],
     "SSRF can reach internal services and leak data"),
    (["JWT Weakness", "Broken Object Level Authorization"],
     "Weak JWT validation enables forged identities and IDOR"),
    (["Directory Listing", "Sensitive File Exposure"],
     "Directory listing exposes sensitive files for download"),
]


def _host(url: str) -> str:
    parsed = urlparse(url or "")
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}" if parsed.netloc else ""


def _auth_compatible(a: str, b: str) -> bool:
    return a == b or "unknown" in (a, b)


def _cross_endpoint_chains(normalised):
    """Chains whose steps live on different endpoints (combined reports):
    mass assignment -> BOLA / secret exposure, login SQLi -> secret
    exposure, BOLA -> excessive data on another endpoint. Same host and
    compatible auth required; one path per (description, step URLs)."""
    specs = [
        ("Mass Assignment", "Broken Object Level Authorization",
         "Mass-assignment privilege escalation enables access to other users' objects",
         "Allowlist bindable registration fields, enforce per-object authorization, "
         "and audit accounts created with elevated roles."),
        ("Mass Assignment", "Excessive Data Exposure",
         "Mass-assignment privilege escalation exposes user secrets",
         "Allowlist bindable registration fields, enforce role-based authorization "
         "on user collections, and rotate exposed credentials."),
        ("SQL Injection", "Excessive Data Exposure",
         "Injection auth bypass combined with secret-key exposure",
         "Parameterise queries, enforce authorization on user collections, and "
         "rotate exposed credentials."),
        ("SQL Injection", "Missing Authentication",
         "Injection auth bypass plus unauthenticated secret exposure",
         "Parameterise queries, require authentication everywhere, and rotate "
         "exposed credentials."),
        ("Broken Object Level Authorization", "Excessive Data Exposure",
         "BOLA reaches another endpoint exposing secret keys",
         "Enforce per-object and role-based authorization; never serialize "
         "passwords, tokens or secrets."),
    ]
    paths, seen = [], set()
    for type_a, type_b, description, remediation in specs:
        firsts = [f for f in normalised if canonical_type(f.type) == type_a]
        seconds = [f for f in normalised if canonical_type(f.type) == type_b]
        for a in firsts:
            for b in seconds:
                if _host(a.url) != _host(b.url):
                    continue
                if not _auth_compatible(a.auth_state, b.auth_state):
                    continue
                if a.endpoint_template == b.endpoint_template and type_a != "Mass Assignment":
                    continue  # same-endpoint chain already covers this
                if b.severity not in ("high", "critical") and a.severity != "critical":
                    continue  # cross-endpoint chains need a serious second step
                key = (description, a.url, b.url)
                if key in seen:
                    continue
                seen.add(key)
                steps = [a, b]
                paths.append({
                    "entry_point": a.url,
                    "endpoint": b.endpoint_template,
                    "description": description,
                    "steps": [{"type": canonical_type(s.type), "url": s.url,
                               "method": s.method, "auth_state": s.auth_state,
                               "endpoint_template": s.endpoint_template,
                               "severity": s.severity, "confidence": s.confidence,
                               "evidence": s.evidence[:300]} for s in steps],
                    "impact": f"{type_a} / {type_b}",
                    "max_severity": max((s.severity for s in steps),
                                        key=lambda s: SEVERITY_WEIGHT.get(s, 0)),
                    "remediation": remediation,
                })
                break  # one proof per entry finding per chain type
    return paths


def dedupe_attack_paths(paths):
    """Collapse duplicate attack paths into distinct chains.

    Exact duplicates (same canonical step identity: type + endpoint
    template + method + auth per step) merge first. Remaining paths with
    the same description and the same step type/method/auth sequence —
    e.g. one anonymous secret leak chained to three equivalent user
    collections, or two BOLA objects reaching the same secret endpoint —
    collapse into ONE path whose steps list every endpoint/URL variant,
    so summaries never repeat an identical description and the count
    reflects distinct chains. Paths whose step types genuinely differ
    stay separate.
    """
    exact_seen, exact = set(), []
    for path in paths or []:
        key = (path.get("description", ""),
               tuple((canonical_type(s.get("type", "")),
                      s.get("endpoint_template", ""), s.get("method", ""),
                      s.get("auth_state", "")) for s in path.get("steps", [])))
        if key not in exact_seen:
            exact_seen.add(key)
            exact.append(path)

    groups: dict[tuple, list] = {}
    order: list[tuple] = []
    for path in exact:
        steps = path.get("steps", [])
        key = (path.get("description", ""),
               tuple((canonical_type(s.get("type", "")), s.get("method", ""),
                      s.get("auth_state", "")) for s in steps))
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(path)

    merged = []
    for key in order:
        variants = groups[key]
        # Primary variant: most severe, then most confident steps.
        def _strength(p):
            return (max((SEVERITY_WEIGHT.get(s.get("severity"), 0)
                         for s in p.get("steps", [])), default=0),
                    sum(CONFIDENCE_WEIGHT.get(s.get("confidence"), 0)
                        for s in p.get("steps", [])))
        primary = dict(max(variants, key=_strength))
        steps = []
        for idx, step in enumerate(primary.get("steps", [])):
            step = dict(step)
            endpoints, urls = [], []
            for variant in variants:
                if idx < len(variant.get("steps", [])):
                    vstep = variant["steps"][idx]
                    template = vstep.get("endpoint_template", "")
                    if template and template not in endpoints:
                        endpoints.append(template)
                    if vstep.get("url") and vstep["url"] not in urls:
                        urls.append(vstep["url"])
            step["endpoints"] = endpoints
            step["urls"] = urls
            steps.append(step)
        primary["steps"] = steps
        primary["variant_count"] = len(variants)
        primary["target_endpoints"] = steps[-1]["endpoints"] if steps else []
        primary["endpoints"] = sorted({e for s in steps for e in s["endpoints"]})
        primary["max_severity"] = max(
            (s.get("severity") for v in variants for s in v.get("steps", [])),
            key=lambda s: SEVERITY_WEIGHT.get(s, 0), default=primary.get("max_severity"))
        merged.append(primary)
    return merged


def correlate(findings):
    """Group by endpoint template + method + auth; chain compatible types."""
    normalised = [Finding.from_dict(f) if isinstance(f, dict) else f for f in findings or []]

    by_endpoint: dict[str, list] = defaultdict(list)
    seen_in_endpoint: dict[str, set] = defaultdict(set)
    groups: dict[tuple, list] = defaultdict(list)       # (host, template, method, auth)
    site_wide: dict[str, list] = defaultdict(list)      # host -> findings

    for finding in normalised:
        template = finding.endpoint_template
        if finding.id not in seen_in_endpoint[template]:
            seen_in_endpoint[template].add(finding.id)
            by_endpoint[template].append(finding)
        if finding.is_site_wide:
            site_wide[_host(finding.url)].append(finding)
        else:
            groups[(_host(finding.url), template, finding.method, finding.auth_state)].append(finding)

    attack_paths = []
    for (host, template, method, auth_state), group in groups.items():
        # Site-wide findings on this host amplify endpoint findings, but only
        # under a compatible auth state.
        pool = list(group) + [f for f in site_wide.get(host, [])
                              if _auth_compatible(f.auth_state, auth_state)]
        by_type: dict[str, Finding] = {}
        for finding in pool:
            by_type.setdefault(canonical_type(finding.type), finding)
        for chain, description in CHAINS:
            if not all(step in by_type for step in chain):
                continue
            steps = [by_type[step] for step in chain]
            # Context compatibility: one auth state (unknown = unspecified)
            # across the whole chain.
            auth_states = {s.auth_state for s in steps if s.auth_state != "unknown"}
            if len(auth_states) > 1:
                continue
            attack_paths.append({
                "entry_point": steps[0].url,
                "endpoint": template,
                "description": description,
                "steps": [{"type": canonical_type(s.type), "url": s.url,
                           "method": s.method, "auth_state": s.auth_state,
                           "endpoint_template": s.endpoint_template,
                           "severity": s.severity, "confidence": s.confidence,
                           "evidence": s.evidence[:300]} for s in steps],
                "impact": " / ".join(canonical_type(s.type) for s in steps),
                "max_severity": max((s.severity for s in steps),
                                    key=lambda s: SEVERITY_WEIGHT.get(s, 0)),
                "remediation": steps[-1].remediation or "Fix each step in the chain, starting with the entry point.",
            })

    # Directory listing -> sensitive file beneath it: templates differ by
    # design (/ftp vs /ftp/incident-support.kdbx), so chain on parent path
    # with the same host, method and compatible auth state.
    listings = [f for f in normalised if canonical_type(f.type) == "Directory Listing"]
    sensitive = [f for f in normalised if canonical_type(f.type) == "Sensitive File Exposure"]
    for listing in listings:
        for exposed in sensitive:
            if _host(listing.url) != _host(exposed.url):
                continue
            if listing.method != exposed.method:
                continue
            if not _auth_compatible(listing.auth_state, exposed.auth_state):
                continue
            parent = listing.endpoint_template.rstrip("/")
            if not exposed.endpoint_template.startswith(parent + "/"):
                continue
            steps = [listing, exposed]
            attack_paths.append({
                "entry_point": listing.url,
                "endpoint": parent or "/",
                "description": "Directory listing exposes sensitive files for download",
                "steps": [{"type": canonical_type(s.type), "url": s.url,
                           "method": s.method, "auth_state": s.auth_state,
                           "endpoint_template": s.endpoint_template,
                           "severity": s.severity, "confidence": s.confidence,
                           "evidence": s.evidence[:300]} for s in steps],
                "impact": "Directory Listing / Sensitive File Exposure",
                "max_severity": max((s.severity for s in steps),
                                    key=lambda s: SEVERITY_WEIGHT.get(s, 0)),
                "remediation": exposed.remediation or "Disable directory listing and remove sensitive files from the web root.",
            })

    # Credential/token disclosure path (phase 3, real Juice Shop shape):
    # anonymous missing-auth endpoint leaking secret keys + a low-privilege
    # authenticated identity receiving secret keys from a user collection.
    # Auth states differ by design here — that is the chain.
    missing_auth = [f for f in normalised
                    if canonical_type(f.type) == "Missing Authentication"
                    and f.auth_state == "anonymous"
                    and f.severity in ("high", "critical")]
    excessive = [f for f in normalised
                 if canonical_type(f.type) == "Excessive Data Exposure"
                 and f.auth_state == "authenticated"
                 and f.severity in ("high", "critical")]
    for anon in missing_auth:
        for authd in excessive:
            if _host(anon.url) != _host(authd.url):
                continue
            steps = [anon, authd]
            attack_paths.append({
                "entry_point": anon.url,
                "endpoint": authd.endpoint_template,
                "description": "Credential/token disclosure: anonymous secret-key "
                               "exposure plus low-privilege access to user secrets",
                "steps": [{"type": canonical_type(s.type), "url": s.url,
                           "method": s.method, "auth_state": s.auth_state,
                           "endpoint_template": s.endpoint_template,
                           "severity": s.severity, "confidence": s.confidence,
                           "evidence": s.evidence[:300]} for s in steps],
                "impact": "Missing Authentication / Excessive Data Exposure",
                "max_severity": max((s.severity for s in steps),
                                    key=lambda s: SEVERITY_WEIGHT.get(s, 0)),
                "remediation": "Require authentication, enforce role-based authorization "
                               "on user collections, and never serialize passwords, "
                               "tokens or TOTP secrets; rotate exposed credentials.",
            })

    attack_paths.extend(_cross_endpoint_chains(normalised))

    uniq = dedupe_attack_paths(attack_paths)
    return {"by_endpoint": {k: [f.to_dict() for f in v] for k, v in by_endpoint.items()},
            "attack_paths": uniq}
