"""
Unit tests for Aegis-VeriCTI Skeptic Engine (all 7 rules + invariants) and pySigma exporter.
"""

from __future__ import annotations

import json
import pytest
from sigma.rule import SigmaRule

from core.sigma_out import (
    build_blocklist_text,
    build_dns_sigma_rule,
    build_stix21_bundle,
    filter_block_domains,
)
from core.skeptic import evaluate_domain, evaluate_naive


def _clean_evidence(**overrides):
    base = {
        "openphish": {"source": "openphish", "status": "MISS", "detail": "Not listed"},
        "urlhaus": {"source": "urlhaus", "status": "MISS", "detail": "Not listed"},
        "threatfox": {"source": "threatfox", "status": "MISS", "detail": "Not listed"},
        "tranco": {
            "source": "tranco",
            "status": "MISS",
            "in_top_100k": False,
            "rank": None,
            "detail": "Not in top 100k",
        },
        "crtsh": {
            "source": "crtsh",
            "status": "MISS",
            "first_seen": None,
            "age_days": None,
            "recent_under_14d": False,
            "detail": "No cert",
        },
    }
    base.update(overrides)
    return base


def test_rule_1_verified_org_domain_is_always_allowed():
    # Even if poisoned into multiple feeds, verified org domain -> ALLOW (Rule 1)
    ev = _clean_evidence(
        openphish={"source": "openphish", "status": "HIT"},
        urlhaus={"source": "urlhaus", "status": "HIT"},
    )
    res = evaluate_domain(
        domain="github.com",
        is_lookalike=False,
        has_mx=True,
        evidence=ev,
        verified_org_domains={"github.com"},
    )
    assert res["decision"] == "ALLOW"
    assert res["matched_rule"] == 1


def test_rule_2_popular_domain_in_feed_gets_review_not_block():
    ev = _clean_evidence(
        openphish={"source": "openphish", "status": "HIT"},
        tranco={"source": "tranco", "status": "HIT", "in_top_100k": True, "rank": 1},
    )
    res = evaluate_domain(
        domain="google.com",
        is_lookalike=False,
        has_mx=True,
        evidence=ev,
    )
    assert res["decision"] == "REVIEW"
    assert res["matched_rule"] == 2
    assert evaluate_naive("google.com", ev) == "BLOCK"


def test_rule_3_lookalike_in_single_feed_is_blocked():
    ev = _clean_evidence(
        openphish={"source": "openphish", "status": "HIT"},
    )
    res = evaluate_domain(
        domain="githuub-login.xyz",
        is_lookalike=True,
        has_mx=False,
        evidence=ev,
    )
    assert res["decision"] == "BLOCK"
    assert res["matched_rule"] == 3


def test_rule_4_non_lookalike_in_two_independent_sources_is_blocked():
    ev = _clean_evidence(
        openphish={"source": "openphish", "status": "HIT"},
        urlhaus={"source": "urlhaus", "status": "HIT"},
    )
    res = evaluate_domain(
        domain="random-evil-host.top",
        is_lookalike=False,
        has_mx=False,
        evidence=ev,
    )
    assert res["decision"] == "BLOCK"
    assert res["matched_rule"] == 4
    assert set(res["independent_feed_hits"]) == {"abuse.ch", "openphish"}


def test_urlhaus_and_threatfox_count_as_one_source_not_two():
    # Crucial invariant: URLhaus + ThreatFox are both abuse.ch -> 1 source -> Rule 5 (REVIEW), NOT Rule 4 (BLOCK)
    ev = _clean_evidence(
        urlhaus={"source": "urlhaus", "status": "HIT"},
        threatfox={"source": "threatfox", "status": "HIT"},
    )
    res = evaluate_domain(
        domain="single-operator-only.example",
        is_lookalike=False,
        has_mx=False,
        evidence=ev,
    )
    assert res["independent_feed_hits"] == ["abuse.ch"]
    assert res["decision"] == "REVIEW"
    assert res["matched_rule"] == 5


def test_rule_5_non_lookalike_in_one_source_gets_review():
    ev = _clean_evidence(
        openphish={"source": "openphish", "status": "HIT"},
    )
    res = evaluate_domain(
        domain="small-local-shop.pk",
        is_lookalike=False,
        has_mx=False,
        evidence=ev,
    )
    assert res["decision"] == "REVIEW"
    assert res["matched_rule"] == 5


def test_rule_6_lookalike_with_mx_or_recent_cert_gets_watch():
    ev_mx = _clean_evidence()
    res_mx = evaluate_domain(
        domain="githvb.com",
        is_lookalike=True,
        has_mx=True,
        evidence=ev_mx,
    )
    assert res_mx["decision"] == "WATCH"
    assert res_mx["matched_rule"] == 6

    ev_cert = _clean_evidence(
        crtsh={
            "source": "crtsh",
            "status": "HIT",
            "first_seen": "2026-12-15T00:00:00+00:00",
            "age_days": 2.0,
            "recent_under_14d": True,
        }
    )
    res_cert = evaluate_domain(
        domain="githvb-auth.com",
        is_lookalike=True,
        has_mx=False,
        evidence=ev_cert,
    )
    assert res_cert["decision"] == "WATCH"
    assert res_cert["matched_rule"] == 6


def test_rule_7_no_evidence_and_unknown_sources_preserved():
    ev = _clean_evidence(
        urlhaus={"source": "urlhaus", "status": "UNKNOWN", "detail": "Timeout"},
        crtsh={"source": "crtsh", "status": "UNKNOWN", "recent_under_14d": False, "detail": "503"},
    )
    res = evaluate_domain(
        domain="quiet-lookalike.example",
        is_lookalike=True,
        has_mx=False,
        evidence=ev,
    )
    assert res["decision"] == "NO EVIDENCE"
    assert res["matched_rule"] == 7
    assert "urlhaus" in res["unknown_sources"]
    assert "crtsh" in res["unknown_sources"]


def test_sigma_export_only_includes_block_and_validates_in_pysigma():
    records = [
        {"domain": "github.com", "decision": "ALLOW"},
        {"domain": "google.com", "decision": "REVIEW"},
        {"domain": "githvb.com", "decision": "WATCH"},
        {"domain": "evil-github-login.xyz", "decision": "BLOCK"},
    ]
    blocked = filter_block_domains(records)
    assert blocked == ["evil-github-login.xyz"]

    yaml_str = build_dns_sigma_rule("github.com", blocked)
    parsed = SigmaRule.from_yaml(yaml_str)
    assert parsed.logsource.category == "dns_query"
    assert "evil-github-login.xyz" in yaml_str
    assert "google.com" not in yaml_str

    blocklist = build_blocklist_text("github.com", blocked)
    assert "evil-github-login.xyz" in blocklist
    assert "github.com\n" not in blocklist

    stix_str = build_stix21_bundle("github.com", records)
    stix_obj = json.loads(stix_str)
    assert stix_obj["type"] == "bundle"
    indicators = [o for o in stix_obj["objects"] if o["type"] == "indicator"]
    assert len(indicators) == 1
    assert "[domain-name:value = 'evil-github-login.xyz']" == indicators[0]["pattern"]

    with pytest.raises(ValueError):
        build_dns_sigma_rule("github.com", [])
