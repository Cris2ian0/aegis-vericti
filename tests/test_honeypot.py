"""
Unit and localhost integration tests for Path 2 (Localhost Web Honeypot + Web Sigma + 3 Variations).
"""

from __future__ import annotations

from pathlib import Path

from sigma.rule import SigmaRule

from honeypot.galah_pipeline import (
    build_web_sigma_rule,
    evaluate_three_variations,
    extract_web_indicator,
    load_galah_events,
)
from honeypot.local_trap import send_local_probe_and_capture


def test_localhost_trap_captures_galah_schema_and_generates_valid_web_sigma(tmp_path: Path):
    log_file = tmp_path / "test_galah.jsonl"
    captured = send_local_probe_and_capture(
        method="GET",
        path="/login?user=' OR '1'='1",
        log_path=log_file,
    )

    assert captured["srcIP"] == "127.0.0.1"
    assert captured["httpRequest"]["method"] == "GET"
    assert log_file.exists()

    events = load_galah_events(log_file)
    assert len(events) == 1

    indicator = extract_web_indicator(events[0])
    assert indicator["category"] == "SQL Injection Probe"
    assert indicator["mitre_technique"] == "T1190"

    yaml_text = build_web_sigma_rule(indicator)
    parsed = SigmaRule.from_yaml(yaml_text)
    assert parsed.logsource.category == "webserver"

    variation_results = evaluate_three_variations(yaml_text, indicator["raw_uri"])
    assert len(variation_results) == 4  # original + 3 variations
    assert variation_results[0]["caught"] is True
    assert variation_results[2]["caught"] is True  # mixed case
    assert variation_results[3]["caught"] is True  # path/query noise


def test_path_traversal_probe_generates_valid_sigma(tmp_path: Path):
    log_file = tmp_path / "traversal.jsonl"
    captured = send_local_probe_and_capture(
        method="GET",
        path="/.env",
        log_path=log_file,
    )
    assert captured["_response_status_observed"] == 200

    indicator = extract_web_indicator(captured)
    assert indicator["category"] == "Path Traversal / Sensitive File Probe"
    yaml_text = build_web_sigma_rule(indicator)
    parsed = SigmaRule.from_yaml(yaml_text)
    assert parsed.logsource.category == "webserver"
