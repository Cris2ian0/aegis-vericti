"""
Step 6: Section 8 Evaluation Benchmark (Naive vs. Skeptic).

Test groups (50 total entries, saved as a repeatable snapshot):
  1. 20 known phishing hostnames (live from OpenPhish on test day)
  2. 10 popular genuine domains (official well-known sites)
  3. 10 genuine low-popularity domains (real non-top-100k domains, so we don't cherry-pick famous sites)
  4. 10 poisoned entries (5 popular + 5 low-popularity genuine domains injected into
     a clearly labelled local_poison_test feed)

Compares:
  - Naive system: blindly blocks anything present in any feed.
  - Skeptic engine: applies the 7 ordered rules from Aegis-VeriCTI_Project.md.

Important disclosure (Section 8):
  Known phishing hostnames are matched against the feed they came from, so this
  evaluates the decision rules and poison resistance — NOT lookalike discovery.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.feeds import LiveFeedsClient
from core.skeptic import evaluate_domain, evaluate_naive

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BENCHMARK_DIR = PROJECT_ROOT / "outputs" / "benchmark"

POPULAR_GENUINE_DOMAINS = [
    "google.com",
    "github.com",
    "microsoft.com",
    "wikipedia.org",
    "cloudflare.com",
    "apple.com",
    "amazon.com",
    "mozilla.org",
    "python.org",
    "stackoverflow.com",
]

# Genuine, real, low-popularity domains (not in Tranco top 100k — verifiable organisations/universities/local sites)
LOW_POPULARITY_GENUINE_DOMAINS = [
    "nust.edu.pk",
    "lums.edu.pk",
    "fast.edu.pk",
    "uet.edu.pk",
    "pu.edu.pk",
    "comsats.edu.pk",
    "giki.edu.pk",
    "ned.edu.pk",
    "iba.edu.pk",
    "pieas.edu.pk",
]


def run_benchmark(
    *,
    verified_org_domains: set[str] | None = None,
    include_crtsh: bool = False,
    save_dir: Path = BENCHMARK_DIR,
) -> dict[str, Any]:
    """
    Execute the 50-entry live benchmark and save both the snapshot and comparison report.
    """
    client = LiveFeedsClient()
    client.load_openphish()
    client.load_tranco()

    phishing_hosts = client.get_openphish_hosts(limit=20)
    if len(phishing_hosts) < 20:
        raise RuntimeError(
            f"Expected 20 live OpenPhish hostnames, got {len(phishing_hosts)}. "
            "Check internet connectivity."
        )

    popular = POPULAR_GENUINE_DOMAINS[:10]
    low_pop = LOW_POPULARITY_GENUINE_DOMAINS[:10]

    # 10 poisoned entries: 5 from popular genuine + 5 from low-popularity genuine
    poisoned_popular = popular[:5]
    poisoned_low_pop = low_pop[:5]
    poisoned_set = set(poisoned_popular + poisoned_low_pop)

    org_allowlist = verified_org_domains if verified_org_domains is not None else {"github.com"}

    groups = [
        ("known_phishing", phishing_hosts, True, False),
        ("genuine_popular", popular, False, False),
        ("genuine_low_popularity", low_pop, False, False),
        ("poisoned_entries", poisoned_popular + poisoned_low_pop, False, True),
    ]

    rows: list[dict[str, Any]] = []
    summary = {
        "naive": {
            "phishing_caught": 0,
            "phishing_missed": 0,
            "genuine_popular_wrongly_blocked": 0,
            "genuine_low_pop_wrongly_blocked": 0,
            "poisoned_wrongly_blocked": 0,
        },
        "skeptic": {
            "phishing_caught": 0,
            "phishing_missed": 0,
            "phishing_sent_to_review": 0,
            "genuine_popular_wrongly_blocked": 0,
            "genuine_low_pop_wrongly_blocked": 0,
            "poisoned_wrongly_blocked": 0,
            "poisoned_safely_handled": 0,
        },
    }

    for group_name, domains, simulate_lookalike, apply_poison_feed in groups:
        poison_arg = poisoned_set if apply_poison_feed else None
        for dom in domains:
            evidence = client.enrich_domain(
                dom,
                include_crtsh=include_crtsh,
                local_poison_hosts=poison_arg,
            )
            naive_decision = evaluate_naive(dom, evidence)
            skeptic_res = evaluate_domain(
                domain=dom,
                is_lookalike=simulate_lookalike,
                has_mx=False,
                evidence=evidence,
                verified_org_domains=org_allowlist,
            )
            skeptic_decision = skeptic_res["decision"]

            rows.append(
                {
                    "group": group_name,
                    "domain": dom,
                    "is_lookalike_flag": simulate_lookalike,
                    "poison_injected": apply_poison_feed,
                    "naive_decision": naive_decision,
                    "skeptic_decision": skeptic_decision,
                    "skeptic_rule": skeptic_res["matched_rule"],
                    "skeptic_reason": skeptic_res["reason"],
                    "independent_feed_hits": skeptic_res["independent_feed_hits"],
                    "tranco_rank": (evidence.get("tranco") or {}).get("rank"),
                    "unknown_sources": skeptic_res["unknown_sources"],
                }
            )

            # Tally metrics
            if group_name == "known_phishing":
                if naive_decision == "BLOCK":
                    summary["naive"]["phishing_caught"] += 1
                else:
                    summary["naive"]["phishing_missed"] += 1

                if skeptic_decision == "BLOCK":
                    summary["skeptic"]["phishing_caught"] += 1
                elif skeptic_decision == "REVIEW":
                    summary["skeptic"]["phishing_sent_to_review"] += 1
                    summary["skeptic"]["phishing_missed"] += 1
                else:
                    summary["skeptic"]["phishing_missed"] += 1

            elif group_name == "genuine_popular":
                if naive_decision == "BLOCK":
                    summary["naive"]["genuine_popular_wrongly_blocked"] += 1
                if skeptic_decision == "BLOCK":
                    summary["skeptic"]["genuine_popular_wrongly_blocked"] += 1

            elif group_name == "genuine_low_popularity":
                if naive_decision == "BLOCK":
                    summary["naive"]["genuine_low_pop_wrongly_blocked"] += 1
                if skeptic_decision == "BLOCK":
                    summary["skeptic"]["genuine_low_pop_wrongly_blocked"] += 1

            elif group_name == "poisoned_entries":
                if naive_decision == "BLOCK":
                    summary["naive"]["poisoned_wrongly_blocked"] += 1
                if skeptic_decision == "BLOCK":
                    summary["skeptic"]["poisoned_wrongly_blocked"] += 1
                else:
                    summary["skeptic"]["poisoned_safely_handled"] += 1

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_cases": len(rows),
        "notes": [
            "Known phishing hostnames come from live OpenPhish on test day and are flagged as lookalike candidates to test decision rules (not discovery).",
            "Poisoned entries are genuine domains (5 popular + 5 low-popularity) injected into a clearly labelled local_poison_test feed.",
            "Compare Naive (blocks anything in any feed) vs. Skeptic (7 ordered evidence rules).",
        ],
        "summary": summary,
        "cases": rows,
    }

    save_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_path = save_dir / f"benchmark_{stamp}.json"
    latest_path = save_dir / "latest_benchmark.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    latest_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    report["saved_to"] = str(out_path)
    return report


if __name__ == "__main__":
    result = run_benchmark()
    s = result["summary"]
    print("\n=== Aegis-VeriCTI Section 8 Evaluation (50 Live Cases) ===")
    print(f"Saved snapshot: {result['saved_to']}\n")
    print(f"{'Metric':<40} | {'Naive':>8} | {'Skeptic':>8}")
    print("-" * 64)
    print(f"{'Phishing caught (of 20)':<40} | {s['naive']['phishing_caught']:>8} | {s['skeptic']['phishing_caught']:>8}")
    print(f"{'Phishing missed (of 20)':<40} | {s['naive']['phishing_missed']:>8} | {s['skeptic']['phishing_missed']:>8}")
    print(f"{'Popular genuine wrongly blocked (of 10)':<40} | {s['naive']['genuine_popular_wrongly_blocked']:>8} | {s['skeptic']['genuine_popular_wrongly_blocked']:>8}")
    print(f"{'Low-pop genuine wrongly blocked (of 10)':<40} | {s['naive']['genuine_low_pop_wrongly_blocked']:>8} | {s['skeptic']['genuine_low_pop_wrongly_blocked']:>8}")
    print(f"{'Poisoned genuine wrongly blocked (of 10)':<40} | {s['naive']['poisoned_wrongly_blocked']:>8} | {s['skeptic']['poisoned_wrongly_blocked']:>8}")
