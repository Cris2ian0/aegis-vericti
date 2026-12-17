"""
Step 3: The Skeptic Decision Engine (Core Original Contribution).

Implements the exact 7 ordered rules from Aegis-VeriCTI_Project.md (Section 4):
First match wins:
  1. On the organisation's verified list of its own domains        -> ALLOW
  2. In a threat feed AND in Tranco top 100,000                    -> REVIEW
  3. Lookalike AND in at least one feed source                     -> BLOCK
  4. Not a lookalike, but in two independent sources               -> BLOCK
  5. Not a lookalike, in one source only                           -> REVIEW
  6. Lookalike with MX record, or cert first seen under 14 days    -> WATCH
  7. Anything else                                                 -> NO EVIDENCE

Key invariants:
- URLhaus and ThreatFox count as ONE source (both are run by abuse.ch).
- OpenPhish is the second independent source.
- A failed/timed-out source is recorded as UNKNOWN, never as clean.
- Optional AI explanation ONLY rewrites the reason in plain English; it cannot change a decision.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

import requests


def _count_independent_feed_sources(evidence: dict[str, Any]) -> list[str]:
    """
    Return the list of independent threat feed sources that reported a HIT.

    URLhaus + ThreatFox are merged into a single 'abuse.ch' source.
    OpenPhish is a separate independent source.
    'local_poison_test' (used strictly in Section 8 evaluation) counts as one test feed source.
    """
    hits: list[str] = []

    urlhaus_hit = (evidence.get("urlhaus") or {}).get("status") == "HIT"
    threatfox_hit = (evidence.get("threatfox") or {}).get("status") == "HIT"
    if urlhaus_hit or threatfox_hit:
        hits.append("abuse.ch")

    if (evidence.get("openphish") or {}).get("status") == "HIT":
        hits.append("openphish")

    if (evidence.get("local_poison_test") or {}).get("status") == "HIT":
        hits.append("local_poison_test")

    return hits


def _list_unknown_sources(evidence: dict[str, Any]) -> list[str]:
    """Return every source whose lookup failed, timed out, or lacked credentials."""
    unknown: list[str] = []
    for name, info in evidence.items():
        if isinstance(info, dict) and info.get("status") == "UNKNOWN":
            unknown.append(name)
    return unknown


def evaluate_domain(
    *,
    domain: str,
    is_lookalike: bool,
    has_mx: bool,
    evidence: dict[str, Any],
    verified_org_domains: set[str] | None = None,
) -> dict[str, Any]:
    """
    Evaluate a single domain using the 7 ordered Skeptic rules.

    Returns a JSON-serializable record with:
      domain, decision, matched_rule, reason, independent_feed_hits,
      unknown_sources, evidence, checked_at.
    """
    host = domain.strip().lower().rstrip(".")
    verified = {d.strip().lower().rstrip(".") for d in (verified_org_domains or set()) if d}

    feed_hits = _count_independent_feed_sources(evidence)
    feed_hit_count = len(feed_hits)
    in_any_feed = feed_hit_count >= 1

    tranco_info = evidence.get("tranco") or {}
    in_tranco_100k = bool(tranco_info.get("in_top_100k")) and tranco_info.get("status") == "HIT"

    crtsh_info = evidence.get("crtsh") or {}
    cert_recent_14d = bool(crtsh_info.get("recent_under_14d")) and crtsh_info.get("status") == "HIT"

    unknown_sources = _list_unknown_sources(evidence)

    # ------------------------------------------------------------------
    # Ordered Rules (1..7) — First Match Wins
    # ------------------------------------------------------------------
    if host in verified:
        decision = "ALLOW"
        matched_rule = 1
        reason = "Rule 1: Domain is on the organisation's verified allowlist of its own domains."
    elif in_any_feed and in_tranco_100k:
        decision = "REVIEW"
        matched_rule = 2
        rank = tranco_info.get("rank")
        reason = (
            f"Rule 2: Listed in threat feed ({', '.join(feed_hits)}) AND in Tranco top 100,000 "
            f"(rank #{rank}) — possible compromised site or poisoned feed entry; requires human review."
        )
    elif is_lookalike and in_any_feed:
        decision = "BLOCK"
        matched_rule = 3
        reason = (
            f"Rule 3: Registered lookalike domain with live threat feed hit "
            f"({', '.join(feed_hits)})."
        )
    elif (not is_lookalike) and feed_hit_count >= 2:
        decision = "BLOCK"
        matched_rule = 4
        reason = (
            f"Rule 4: Confirmed by {feed_hit_count} independent threat feed sources "
            f"({', '.join(feed_hits)})."
        )
    elif (not is_lookalike) and feed_hit_count == 1:
        decision = "REVIEW"
        matched_rule = 5
        reason = (
            f"Rule 5: Not a lookalike and listed in only one threat feed source "
            f"({feed_hits[0]}) — insufficient corroboration for automatic blocking."
        )
    elif is_lookalike and (has_mx or cert_recent_14d):
        decision = "WATCH"
        matched_rule = 6
        signals = []
        if has_mx:
            signals.append("active MX record")
        if cert_recent_14d:
            age = crtsh_info.get("age_days")
            signals.append(f"SSL certificate first seen {age} days ago (<14d)")
        reason = (
            f"Rule 6: Registered lookalike with early setup signal ({' and '.join(signals)}), "
            f"but no threat feed listing yet."
        )
    else:
        decision = "NO EVIDENCE"
        matched_rule = 7
        reason = (
            "Rule 7: No threat feed hit or early weaponization signal found "
            "(note: NO EVIDENCE does not mean guaranteed safe)."
        )

    return {
        "domain": host,
        "decision": decision,
        "matched_rule": matched_rule,
        "reason": reason,
        "is_lookalike": is_lookalike,
        "has_mx": has_mx,
        "independent_feed_hits": feed_hits,
        "unknown_sources": unknown_sources,
        "evidence": evidence,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def evaluate_naive(domain: str, evidence: dict[str, Any]) -> str:
    """
    Baseline 'naive' system for Section 8 evaluation:
    Blindly blocks ANY domain present in ANY threat feed.
    """
    feed_hits = _count_independent_feed_sources(evidence)
    return "BLOCK" if len(feed_hits) >= 1 else "NO EVIDENCE"


def explain_with_ai(record: dict[str, Any], api_key: str | None = None) -> str | None:
    """
    Optional plain-English explanation via Gemini API.
    Strictly read-only: NEVER modifies the Skeptic decision.
    """
    key = (api_key or os.getenv("GEMINI_API_KEY", "")).strip()
    if not key:
        return None

    prompt = (
        "Explain this automated Cyber Threat Intelligence decision in 2 short, plain-English "
        "sentences for a SOC analyst. Do NOT change the decision or invent facts.\n\n"
        f"Domain: {record['domain']}\n"
        f"Decision: {record['decision']} (Matched Rule {record['matched_rule']})\n"
        f"Reason: {record['reason']}\n"
        f"Unknown/Unavailable Sources: {record['unknown_sources']}\n"
    )
    try:
        resp = requests.post(
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
            params={"key": key},
            json={"contents": [{"parts": [{"text": prompt}]}]},
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json()
        return (
            data["candidates"][0]["content"]["parts"][0]["text"].strip()
        )
    except Exception:
        return None
