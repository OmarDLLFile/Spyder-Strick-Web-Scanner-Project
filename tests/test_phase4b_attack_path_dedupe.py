"""Phase 4b: attack-path dedupe — real Juice Shop combined shape.

17 unique findings produced 9 paths with the credential-disclosure
description repeated x3 (one anonymous leak x three authenticated
collections) and the BOLA description repeated x2 (two BOLA objects).
Summaries must list each distinct chain once, with all target endpoints.
"""
from __future__ import annotations

from core.combined_report import build_combined
from core.correlation import correlate, dedupe_attack_paths
from core.finding import Finding


def _f(type_, url, severity, auth, method="GET"):
    return Finding(type=type_, url=url, severity=severity, method=method,
                   evidence="ev", confidence="strong", auth_state=auth)


def _juice_shop_findings():
    return [
        _f("Missing Authentication", "http://x/rest/memories", "high", "anonymous"),
        _f("Excessive Data Exposure", "http://x/rest/memories", "high", "authenticated"),
        _f("Excessive Data Exposure", "http://x/api/Users", "high", "authenticated"),
        _f("Excessive Data Exposure", "http://x/rest/user/authentication-details",
           "high", "authenticated"),
        _f("Broken Object Level Authorization", "http://x/api/Users/1",
           "high", "authenticated"),
        _f("Broken Object Level Authorization", "http://x/rest/basket/1",
           "high", "authenticated"),
        _f("Mass Assignment", "http://x/api/Users", "critical", "authenticated",
           method="POST"),
        _f("SQL Injection", "http://x/rest/user/login", "critical", "anonymous",
           method="POST"),
        _f("Directory Listing", "http://x/ftp", "medium", "anonymous"),
        _f("Sensitive File Exposure", "http://x/ftp/incident-support.kdbx",
           "high", "anonymous"),
    ]


def test_credential_disclosure_collapses_x3_into_one():
    paths = correlate(_juice_shop_findings())["attack_paths"]
    cred = [p for p in paths if p["description"].startswith("Credential/token")]
    assert len(cred) == 1
    assert cred[0]["variant_count"] == 3
    assert set(cred[0]["target_endpoints"]) == {
        "/rest/memories", "/api/Users", "/rest/user/authentication-details"}


def test_bola_path_collapses_x2_into_one():
    paths = correlate(_juice_shop_findings())["attack_paths"]
    bola = [p for p in paths if p["description"].startswith("BOLA reaches")]
    assert len(bola) == 1
    assert bola[0]["variant_count"] == 2
    assert set(bola[0]["steps"][0]["endpoints"]) == {
        "/api/Users/{id}", "/rest/basket/{id}"}


def test_no_repeated_descriptions_and_distinct_chains_kept():
    paths = correlate(_juice_shop_findings())["attack_paths"]
    descriptions = [p["description"] for p in paths]
    assert len(descriptions) == len(set(descriptions)), descriptions
    # Genuinely different chains survive: mass assignment x2 descriptions,
    # SQLi, directory listing, credential, BOLA.
    assert any("Mass-assignment" in d for d in descriptions)
    assert any("Injection auth bypass" in d for d in descriptions)
    assert any("Directory listing" in d for d in descriptions)
    assert len(paths) == 6, descriptions


def test_exact_duplicates_merge_by_canonical_step_identity():
    path = {"entry_point": "http://x/a", "endpoint": "/b",
            "description": "Same chain",
            "steps": [{"type": "IDOR", "url": "http://x/a/1", "method": "GET",
                       "auth_state": "authenticated",
                       "endpoint_template": "/a/{id}", "severity": "high",
                       "confidence": "strong", "evidence": "e"}],
            "impact": "x", "max_severity": "high", "remediation": "r"}
    twin = dict(path, steps=[dict(path["steps"][0], url="http://x/a/2")])
    merged = dedupe_attack_paths([path, twin])
    assert len(merged) == 1
    assert merged[0]["variant_count"] == 1  # exact identity, not a variant


def test_combined_report_descriptions_unique():
    sources = [("authenticated", [f.to_dict() for f in _juice_shop_findings()])]
    data = build_combined(sources, target="http://x")
    descriptions = [p["description"] for p in data["attack_paths"]]
    assert len(descriptions) == len(set(descriptions)), descriptions
