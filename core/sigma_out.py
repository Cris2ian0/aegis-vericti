"""
Step 4: Sigma DNS Rule & Blocklist Exporter (using pySigma).

Strict policy:
- ONLY domains with decision == 'BLOCK' are exported.
- Every generated Sigma YAML rule is validated by parsing it with pySigma's SigmaRule.from_yaml.
- Uses exact hostname matching (query field) to avoid blocking entire shared hosting platforms.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from sigma.rule import SigmaRule


def filter_block_domains(records: list[dict[str, Any]]) -> list[str]:
    """Return sorted unique hostnames whose Skeptic decision is strictly BLOCK."""
    blocked = {
        str(rec["domain"]).strip().lower().rstrip(".")
        for rec in records
        if rec.get("decision") == "BLOCK" and rec.get("domain")
    }
    return sorted(blocked)


def build_dns_sigma_rule(
    target_domain: str,
    blocked_domains: list[str],
    *,
    author: str = "Aegis-VeriCTI",
) -> str:
    """
    Generate and pySigma-validate a Sigma DNS query detection rule for BLOCKED domains.
    Raises ValueError if blocked_domains is empty or if pySigma validation fails.
    """
    clean_domains = sorted({d.strip().lower().rstrip(".") for d in blocked_domains if d.strip()})
    if not clean_domains:
        raise ValueError("Cannot build Sigma rule: no BLOCK-verified domains provided.")

    today = datetime.now(timezone.utc).strftime("%Y/%m/%d")
    rule_dict = {
        "title": f"Aegis-VeriCTI Blocked Lookalike/Malicious Domains ({target_domain})",
        "id": str(uuid.uuid4()),
        "status": "experimental",
        "description": (
            f"Detects DNS queries to exact hostnames verified as BLOCK by the Aegis-VeriCTI "
            f"Skeptic engine during investigation of {target_domain}."
        ),
        "author": author,
        "date": today,
        "references": [
            "https://github.com/SigmaHQ/pySigma",
        ],
        "tags": [
            "attack.initial_access",
            "attack.t1566",
            "attack.command_and_control",
        ],
        "logsource": {
            "category": "dns_query",
        },
        "detection": {
            "selection": {
                "query": clean_domains,
            },
            "condition": "selection",
        },
        "falsepositives": [
            "Review any small legitimate domain that shares a similar name and was listed by a single feed.",
        ],
        "level": "high",
    }

    yaml_text = yaml.safe_dump(rule_dict, sort_keys=False, allow_unicode=True)

    # Validate directly with pySigma (0-error guarantee)
    parsed_rule = SigmaRule.from_yaml(yaml_text)
    if not parsed_rule.title:
        raise ValueError("pySigma parsed an invalid rule.")

    return yaml_text


def build_blocklist_text(target_domain: str, blocked_domains: list[str]) -> str:
    """Generate a clean plain-text exact-hostname blocklist for firewall/DNS sinkholes."""
    clean_domains = sorted({d.strip().lower().rstrip(".") for d in blocked_domains if d.strip()})
    now = datetime.now(timezone.utc).isoformat()
    lines = [
        f"# Aegis-VeriCTI Verified Blocklist (Target: {target_domain})",
        f"# Generated: {now}",
        f"# Policy: Strictly BLOCK-verified exact hostnames only ({len(clean_domains)} entries)",
        "",
        *clean_domains,
        "",
    ]
    return "\n".join(lines)


def build_stix21_bundle(target_domain: str, records: list[dict[str, Any]]) -> str:
    """
    Generate an OASIS STIX 2.1 JSON Intelligence Bundle strictly for BLOCK-verified domains.
    Compatible with enterprise TIPs such as OpenCTI and MISP.
    """
    blocked_recs = [r for r in records if r.get("decision") == "BLOCK" and r.get("domain")]
    if not blocked_recs:
        raise ValueError("Cannot build STIX 2.1 bundle: no BLOCK-verified domains provided.")

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'aegis-vericti.local')}"
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now,
            "modified": now,
            "name": "Aegis-VeriCTI Skeptic Engine",
            "identity_class": "system",
        }
    ]

    for rec in blocked_recs:
        dom = str(rec["domain"]).strip().lower().rstrip(".")
        ind_id = f"indicator--{uuid.uuid4()}"
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "name": f"Blocked Domain IOC: {dom}",
                "description": str(rec.get("reason") or f"Verified BLOCK for target {target_domain}"),
                "indicator_types": ["malicious-activity", "anomalous-activity"],
                "pattern": f"[domain-name:value = '{dom}']",
                "pattern_type": "stix",
                "valid_from": now,
                "confidence": 85,
                "labels": [
                    f"target:{target_domain}",
                    f"skeptic-rule:{rec.get('matched_rule', 'unknown')}",
                    *(rec.get("independent_feed_hits") or []),
                ],
            }
        )

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }
    return json.dumps(bundle, indent=2)


def export_defense_artifacts(
    target_domain: str,
    records: list[dict[str, Any]],
    output_dir: Path,
) -> dict[str, str | None]:
    """Write Sigma YAML, STIX 2.1 JSON bundle, and plain-text blocklist for BLOCK records."""
    blocked = filter_block_domains(records)
    if not blocked:
        return {"sigma_path": None, "blocklist_path": None, "stix_path": None, "blocked_count": "0"}

    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_target = target_domain.replace(".", "_")

    sigma_yaml = build_dns_sigma_rule(target_domain, blocked)
    blocklist_txt = build_blocklist_text(target_domain, blocked)
    stix_json = build_stix21_bundle(target_domain, records)

    sigma_path = output_dir / f"sigma_dns_{safe_target}_{stamp}.yml"
    blocklist_path = output_dir / f"blocklist_{safe_target}_{stamp}.txt"
    stix_path = output_dir / f"stix21_{safe_target}_{stamp}.json"

    sigma_path.write_text(sigma_yaml, encoding="utf-8")
    blocklist_path.write_text(blocklist_txt, encoding="utf-8")
    stix_path.write_text(stix_json, encoding="utf-8")

    return {
        "sigma_path": str(sigma_path),
        "blocklist_path": str(blocklist_path),
        "stix_path": str(stix_path),
        "blocked_count": str(len(blocked)),
    }
