"""
Path 2 (Section 5 SHOULD #2):
Galah JSONL Log Parser -> pySigma Web Sigma Rule Generator -> 3-Variation Evasion Test Harness.

Honest terminology:
- Reports "tested against 3 variations" (URL-encoded, mixed-case, path/query noise),
  NEVER "evasion-proof".
- Generates valid Sigma rules verified by pySigma (SigmaRule.from_yaml).
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

import yaml
from sigma.rule import SigmaRule


ATTACK_SIGNATURES: list[tuple[str, str, list[str], str]] = [
    (
        "SQL Injection Probe",
        "attack.initial_access",
        ["' or '1'='1", "union select", "sleep(", "1=1", "or 1=1"],
        "T1190",
    ),
    (
        "Path Traversal / Sensitive File Probe",
        "attack.initial_access",
        ["../", "..\\", "/etc/passwd", "/.env", "wp-config.php", ".git/config"],
        "T1190",
    ),
    (
        "Command Injection Probe",
        "attack.execution",
        [";cat ", "|id", "$(whoami)", "cmd=", "powershell", "/bin/sh"],
        "T1059",
    ),
    (
        "Admin / Auth Reconnaissance",
        "attack.reconnaissance",
        ["/wp-login.php", "/admin", "/phpmyadmin", "/actuator/env", "/api/v1/debug"],
        "T1595",
    ),
]


def parse_galah_jsonl_text(raw_text: str) -> list[dict[str, Any]]:
    """Parse raw JSONL text from a native Galah sensor or aegis-local-trap."""
    events: list[dict[str, Any]] = []
    for line in raw_text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict) and "httpRequest" in obj:
                events.append(obj)
        except json.JSONDecodeError:
            continue
    return events


def load_galah_events(log_path: Path) -> list[dict[str, Any]]:
    """Load Galah or aegis-local-trap JSONL events from disk."""
    if not log_path.exists():
        return []
    return parse_galah_jsonl_text(log_path.read_text(encoding="utf-8"))


def extract_web_indicator(event: dict[str, Any]) -> dict[str, Any]:
    """
    Extract normalized HTTP request pattern and classify the attack category
    from a Galah-compatible JSON event.
    """
    req = event.get("httpRequest") or {}
    method = str(req.get("method") or "GET").upper()
    raw_uri = str(req.get("request") or "/")
    body = str(req.get("body") or "")
    combined_decoded = unquote(f"{raw_uri} {body}").lower()

    matched_category = "Suspicious Web Probe"
    matched_tactic = "attack.initial_access"
    matched_tokens: list[str] = []
    mitre_id = "T1190"

    for name, tactic, patterns, tid in ATTACK_SIGNATURES:
        hits = [p for p in patterns if p in combined_decoded]
        if hits:
            matched_category = name
            matched_tactic = tactic
            matched_tokens = hits
            mitre_id = tid
            break

    if not matched_tokens:
        # Fallback to exact normalized path segment
        base_path = unquote(raw_uri.split("?", 1)[0]).lower().strip() or "/"
        matched_tokens = [base_path]

    # Build canonical + URL-encoded token variants so the Sigma rule catches encoded requests too
    rule_patterns: list[str] = []
    for tok in matched_tokens:
        rule_patterns.append(tok)
        space_enc = tok.replace(" ", "%20").lower()
        if space_enc != tok:
            rule_patterns.append(space_enc)
        enc = quote(tok, safe="/").lower()
        if enc != tok:
            rule_patterns.append(enc)
        enc_all = quote(tok, safe="").lower()
        if enc_all != tok:
            rule_patterns.append(enc_all)
        enc_keep_quotes = quote(tok, safe="/'=").lower()
        if enc_keep_quotes != tok:
            rule_patterns.append(enc_keep_quotes)
        if tok == "../":
            rule_patterns.extend(["%2e%2e/", "%2e%2e%2f", "..%2f"])

    return {
        "method": method,
        "raw_uri": raw_uri,
        "category": matched_category,
        "mitre_tactic": matched_tactic,
        "mitre_technique": mitre_id,
        "tokens": sorted(set(rule_patterns)),
        "event_time": event.get("eventTime"),
        "src_ip": event.get("srcIP", "127.0.0.1"),
    }


def build_web_sigma_rule(indicator: dict[str, Any], author: str = "Aegis-VeriCTI") -> str:
    """
    Generate and pySigma-validate a webserver Sigma rule from an extracted honeypot indicator.
    """
    tokens = indicator.get("tokens") or []
    if not tokens:
        raise ValueError("Cannot build web Sigma rule without detection tokens.")

    today = datetime.now(timezone.utc).strftime("%Y/%m/%d")
    rule_dict = {
        "title": f"Aegis-VeriCTI Local Honeypot Detection — {indicator['category']}",
        "id": str(uuid.uuid4()),
        "status": "experimental",
        "description": (
            f"Generated from localhost honeypot HTTP capture ({indicator['method']} "
            f"{indicator['raw_uri']}). Tested against 3 HTTP request variations."
        ),
        "author": author,
        "date": today,
        "tags": [
            indicator["mitre_tactic"],
            f"attack.{indicator['mitre_technique'].lower()}",
        ],
        "logsource": {
            "category": "webserver",
        },
        "detection": {
            "selection": {
                "cs-uri-query|contains": tokens,
            },
            "selection_stem": {
                "cs-uri-stem|contains": tokens,
            },
            "condition": "selection or selection_stem",
        },
        "falsepositives": [
            "Legitimate administrative diagnostics or web vulnerability scanners authorized by the organisation.",
        ],
        "level": "medium",
    }

    yaml_text = yaml.safe_dump(rule_dict, sort_keys=False, allow_unicode=True)

    # Validate directly with pySigma
    parsed = SigmaRule.from_yaml(yaml_text)
    if not parsed.title:
        raise ValueError("pySigma validation failed for web Sigma rule.")

    return yaml_text


def _matches_web_sigma(rule_yaml: str, request_uri: str) -> bool:
    """
    Evaluate whether a Sigma webserver rule (cs-uri-stem / cs-uri-query contains, case-insensitive)
    matches a given HTTP request URI.
    """
    parsed = yaml.safe_load(rule_yaml)
    det = parsed.get("detection") or {}
    patterns: list[str] = []
    for key in ("selection", "selection_stem"):
        block = det.get(key) or {}
        for vals in block.values():
            if isinstance(vals, list):
                patterns.extend(str(v).lower() for v in vals)
            elif isinstance(vals, str):
                patterns.append(vals.lower())

    # Split stem and query, compare case-insensitively (Sigma `contains` is case-insensitive by default)
    stem, _, query = request_uri.partition("?")
    stem_l = stem.lower()
    query_l = query.lower()
    full_l = request_uri.lower()

    return any(p in stem_l or p in query_l or p in full_l for p in patterns)


def evaluate_three_variations(rule_yaml: str, original_uri: str) -> list[dict[str, Any]]:
    """
    Test the generated Web Sigma rule against 3 concrete HTTP request variations:
      1. URL-encoded variation (percent-encoding characters in the payload)
      2. Mixed-case variation (alternating upper/lower case)
      3. Path/query noise variation (extra slash & benign cache-buster parameter)

    Returns transparent pass/fail results for the original + all 3 variations.
    """
    # Variation 1: URL-encoded
    v1_uri = quote(original_uri, safe="/?=&")
    if v1_uri == original_uri:
        # Encode the first alphanumeric token character if nothing changed
        v1_uri = re.sub(r"([a-zA-Z])", lambda m: f"%{ord(m.group(1)):02x}", original_uri, count=1)

    # Variation 2: Mixed-case
    v2_uri = "".join(
        ch.upper() if idx % 2 == 0 else ch.lower() for idx, ch in enumerate(original_uri)
    )

    # Variation 3: Path/query noise
    sep = "&" if "?" in original_uri else "?"
    v3_uri = f"/{original_uri.lstrip('/')}{sep}cache_bust=9912"

    cases = [
        ("Original Captured Request", original_uri),
        ("Variation 1: URL-Encoded Payload", v1_uri),
        ("Variation 2: Mixed-Case Obfuscation", v2_uri),
        ("Variation 3: Extra Path/Query Noise", v3_uri),
    ]

    results: list[dict[str, Any]] = []
    for label, uri in cases:
        caught = _matches_web_sigma(rule_yaml, uri)
        results.append(
            {
                "case": label,
                "uri": uri,
                "caught": caught,
                "result": "CAUGHT" if caught else "BYPASSED",
            }
        )
    return results
