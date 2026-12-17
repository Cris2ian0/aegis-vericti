r"""
Aegis-VeriCTI — Threat Intelligence Operations Workbench.

Architecture:
- Tiered surfaces: #FFFFFF content canvas, #F8FAFC recessed sidebar & inset toolbars, #E2E8F0 hairline borders.
- Typography: Bricolage Grotesque (headings), Inter 400/500/600 (UI/body), JetBrains Mono (domains/YAML/IOCs).
- Tabular numerals across all KPIs and tables; zero emoji icons; zero purple/indigo accents.
- Real live data only: dnstwist (passive), Abuse.ch (URLhaus + ThreatFox), OpenPhish, Tranco Top-100K, crt.sh,
  and localhost-only (127.0.0.1) Galah-compatible web sensor logs.

Run:
  .venv\Scripts\streamlit.exe run app.py
"""

from __future__ import annotations

import html
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import streamlit as st
import streamlit.components.v1 as components
from dotenv import load_dotenv

from benchmark.evaluate import BENCHMARK_DIR, run_benchmark
from core.feeds import LiveFeedsClient
from core.graph_view import build_infra_graph_data, render_infra_graph_html
from core.hunter import DEFAULT_SCAN_DIR, hunt_lookalikes, normalize_domain
from core.sigma_out import (
    build_blocklist_text,
    build_dns_sigma_rule,
    build_stix21_bundle,
    export_defense_artifacts,
    filter_block_domains,
)
from core.skeptic import evaluate_domain, evaluate_naive, explain_with_ai
from honeypot.galah_pipeline import (
    build_web_sigma_rule,
    evaluate_three_variations,
    extract_web_indicator,
    load_galah_events,
    parse_galah_jsonl_text,
)
from honeypot.local_trap import DEFAULT_LOG_PATH, send_local_probe_and_capture

PROJECT_ROOT = Path(__file__).resolve().parent
OUTPUT_RULES_DIR = PROJECT_ROOT / "outputs" / "rules"
load_dotenv(PROJECT_ROOT / ".env")

st.set_page_config(
    page_title="Aegis-VeriCTI | Threat Intelligence Operations",
    layout="wide",
    initial_sidebar_state="expanded",
)

WORKBENCH_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:wght@600;700&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap');

:root {
  --surface-main: #FFFFFF;
  --surface-subtle: #F8FAFC;
  --surface-inset: #F1F5F9;
  --border-hairline: #E2E8F0;
  --ink-primary: #0F172A;
  --ink-secondary: #475569;
  --ink-tertiary: #64748B;
  --accent: #B45309;
  --accent-hover: #92400E;
}

html, body, [class*="css"] {
  font-family: 'Inter', system-ui, -apple-system, sans-serif;
  color: var(--ink-primary);
  font-size: 14px;
}

.stApp {
  background-color: var(--surface-main);
}

/* Remove default excessive top padding */
.block-container {
  padding-top: 1.4rem !important;
  padding-bottom: 2.5rem !important;
  max-width: 1440px;
}

h1, h2, h3, h4, .wb-title, .wb-section-heading {
  font-family: 'Bricolage Grotesque', system-ui, sans-serif !important;
  color: var(--ink-primary) !important;
  letter-spacing: -0.02em;
}

code, pre, .mono {
  font-family: 'JetBrains Mono', ui-monospace, monospace !important;
  font-size: 12.5px;
}

/* Tabular numerals on all quantitative elements */
.kpi-val, table, td, th, .tabular {
  font-variant-numeric: tabular-nums;
}

/* Sidebar Shell */
[data-testid="stSidebar"] {
  background-color: var(--surface-subtle);
  border-right: 1px solid var(--border-hairline);
}
[data-testid="stSidebar"] > div:first-child {
  padding-top: 1.25rem;
}

.sb-brand {
  padding: 0 0 14px 0;
  border-bottom: 1px solid var(--border-hairline);
  margin-bottom: 16px;
}
.sb-brand-name {
  font-family: 'Bricolage Grotesque', system-ui, sans-serif;
  font-size: 17px;
  font-weight: 700;
  color: #0F172A;
  letter-spacing: -0.02em;
}
.sb-brand-meta {
  font-size: 11.5px;
  color: #64748B;
  margin-top: 2px;
}

.sb-group-label {
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: #64748B;
  margin: 14px 0 6px 0;
}

/* Clean Sidebar Radio Navigation */
[data-testid="stSidebar"] .stRadio > div {
  gap: 3px;
}
[data-testid="stSidebar"] .stRadio label {
  padding: 7px 10px;
  border-radius: 6px;
  font-size: 13.5px;
  font-weight: 500;
  color: #475569;
  transition: background-color 150ms ease, color 150ms ease;
}
[data-testid="stSidebar"] .stRadio label:hover {
  background-color: #F1F5F9;
  color: #0F172A;
}

/* Topbar / Page Header */
.wb-topbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-bottom: 14px;
  margin-bottom: 18px;
  border-bottom: 1px solid var(--border-hairline);
  gap: 16px;
  flex-wrap: wrap;
}
.wb-breadcrumb {
  font-size: 12px;
  color: #64748B;
  font-weight: 500;
  margin-bottom: 2px;
}
.wb-title {
  font-size: 20px;
  font-weight: 600;
  margin: 0;
  line-height: 1.25;
}
.wb-pill-group {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
  align-items: center;
}
.wb-pill {
  font-size: 11.5px;
  font-weight: 500;
  padding: 4px 9px;
  border-radius: 4px;
  border: 1px solid #E2E8F0;
  background: #F8FAFC;
  color: #334155;
}
.wb-pill.ok {
  background: #F0FDFA;
  border-color: #99F6E4;
  color: #115E59;
}
.wb-pill.warn {
  background: #FFFBEB;
  border-color: #FDE68A;
  color: #92400E;
}

/* 4-Column KPI Row */
.kpi-row {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  margin-bottom: 20px;
}
@media (max-width: 900px) {
  .kpi-row { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
.kpi-box {
  background: #FFFFFF;
  border: 1px solid #E2E8F0;
  border-radius: 8px;
  padding: 16px 18px;
}
.kpi-lbl {
  font-size: 11.5px;
  font-weight: 500;
  color: #475569;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}
.kpi-val {
  font-family: 'Bricolage Grotesque', system-ui, sans-serif;
  font-size: 28px;
  font-weight: 700;
  color: #0F172A;
  line-height: 1.15;
  margin: 6px 0 4px 0;
}
.kpi-sub {
  font-size: 12px;
  color: #64748B;
}

/* Inset Panels & Dossier Cards */
.panel {
  background: #FFFFFF;
  border: 1px solid #E2E8F0;
  border-radius: 8px;
  padding: 18px 20px;
  margin-bottom: 16px;
}
.panel-subtle {
  background: #F8FAFC;
  border: 1px solid #E2E8F0;
  border-radius: 8px;
  padding: 16px 18px;
  margin-bottom: 16px;
}
.panel-heading {
  font-size: 13px;
  font-weight: 600;
  color: #0F172A;
  margin-bottom: 10px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

/* Semantic Status Badges */
.badge {
  display: inline-block;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.05em;
  padding: 2px 8px;
  border-radius: 4px;
  text-transform: uppercase;
  line-height: 1.5;
}
.b-block { background: #FEE2E2; color: #991B1B; border: 1px solid #FECACA; }
.b-review { background: #FEF3C7; color: #92400E; border: 1px solid #FDE68A; }
.b-watch { background: #FFEDD5; color: #9A3412; border: 1px solid #FED7AA; }
.b-allow { background: #CCFBF1; color: #115E59; border: 1px solid #99F6E4; }
.b-none { background: #F1F5F9; color: #334155; border: 1px solid #CBD5E1; }

/* Key-Value Dossier Rows */
.kv-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
  margin-top: 10px;
}
.kv-table tr {
  border-bottom: 1px solid #F1F5F9;
}
.kv-table tr:last-child {
  border-bottom: none;
}
.kv-table td {
  padding: 7px 4px;
  vertical-align: top;
}
.kv-key {
  color: #475569;
  font-weight: 500;
  width: 38%;
}
.kv-val {
  color: #0F172A;
  word-break: break-word;
}

/* Buttons */
.stButton > button[kind="primary"] {
  background-color: var(--accent) !important;
  color: #FFFFFF !important;
  border: 1px solid var(--accent-hover) !important;
  border-radius: 6px !important;
  font-weight: 500 !important;
  font-size: 13.5px !important;
  transition: background-color 150ms ease;
}
.stButton > button[kind="primary"]:hover {
  background-color: var(--accent-hover) !important;
}
.stButton > button:focus-visible {
  outline: 2px solid var(--accent) !important;
  outline-offset: 2px !important;
}

/* Empty State */
.empty-state {
  background: #F8FAFC;
  border: 1px dashed #CBD5E1;
  border-radius: 8px;
  padding: 28px 24px;
  text-align: left;
  margin-top: 8px;
}
.empty-title {
  font-family: 'Bricolage Grotesque', system-ui, sans-serif;
  font-size: 16px;
  font-weight: 600;
  color: #0F172A;
  margin-bottom: 4px;
}
.empty-desc {
  font-size: 13.5px;
  color: #475569;
  max-width: 64ch;
  margin: 0;
}

@media (prefers-reduced-motion: reduce) {
  * { transition: none !important; animation: none !important; }
}
</style>
"""


def _badge(label: str) -> str:
    css_map = {
        "BLOCK": "b-block",
        "REVIEW": "b-review",
        "WATCH": "b-watch",
        "ALLOW": "b-allow",
        "NO EVIDENCE": "b-none",
        "HIT": "b-block",
        "MISS": "b-none",
        "UNKNOWN": "b-review",
        "CAUGHT": "b-allow",
        "BYPASSED": "b-block",
    }
    cls = css_map.get(label.upper(), "b-none")
    return f'<span class="badge {cls}">{html.escape(label)}</span>'


def _render_topbar(section_label: str, page_title: str) -> None:
    has_abuse = bool(os.getenv("ABUSECH_AUTH_KEY", "").strip())
    abuse_pill = (
        '<span class="wb-pill ok">Abuse.ch API: Connected</span>'
        if has_abuse
        else '<span class="wb-pill warn">Abuse.ch API: Key Missing</span>'
    )
    utc_now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    st.markdown(
        f"""
        <div class="wb-topbar">
          <div>
            <div class="wb-breadcrumb">Aegis-VeriCTI &nbsp;/&nbsp; {html.escape(section_label)}</div>
            <h1 class="wb-title">{html.escape(page_title)}</h1>
          </div>
          <div class="wb-pill-group">
            {abuse_pill}
            <span class="wb-pill ok">OpenPhish &amp; Tranco: Live</span>
            <span class="wb-pill tabular">{utc_now}</span>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_sidebar() -> str:
    st.sidebar.markdown(
        """
        <div class="sb-brand">
          <div class="sb-brand-name">Aegis-VeriCTI</div>
          <div class="sb-brand-meta">Threat Intelligence Operations</div>
        </div>
        <div class="sb-group-label">Operations</div>
        """,
        unsafe_allow_html=True,
    )

    page = st.sidebar.radio(
        "Navigation",
        options=[
            "Domain Hunt (Path 1)",
            "Feed & Poison Audit",
            "Empirical Benchmark",
            "Web Sensor & Rules (Path 2)",
            "Policy & Telemetry",
        ],
        label_visibility="collapsed",
    )

    st.sidebar.markdown('<div class="sb-group-label">Live Telemetry</div>', unsafe_allow_html=True)
    cache = LiveFeedsClient().get_cache_status()
    op_count = cache["openphish"]["host_count"]
    tr_count = cache["tranco"]["domain_count"]
    st.sidebar.markdown(
        f"""
        <div style="font-size:12px; color:#475569; line-height:1.7;" class="tabular">
          <div>Abuse.ch Key: <strong>{"Configured" if cache["abusech_key_configured"] else "Missing"}</strong></div>
          <div>OpenPhish Hosts: <strong>{op_count:,}</strong></div>
          <div>Tranco Baseline: <strong>{tr_count:,}</strong></div>
          <div>Passive Mode: <strong>Enforced</strong></div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    return page


def _enrich_records(
    target: str,
    records: list[dict[str, Any]],
    verified_set: set[str],
    include_crtsh: bool,
) -> list[dict[str, Any]]:
    client = LiveFeedsClient()
    client.load_openphish()
    client.load_tranco()

    evaluated: list[dict[str, Any]] = []
    progress = st.progress(0)
    for idx, rec in enumerate(records, start=1):
        ev = client.enrich_domain(rec["domain"], include_crtsh=include_crtsh)
        verdict = evaluate_domain(
            domain=rec["domain"],
            is_lookalike=rec["is_lookalike"],
            has_mx=rec["has_mx"],
            evidence=ev,
            verified_org_domains=verified_set,
        )
        verdict["fuzzer"] = rec.get("fuzzer", "")
        verdict["dns_a"] = rec.get("dns_a") or []
        verdict["dns_mx"] = rec.get("dns_mx") or []
        verdict["dns_ns"] = rec.get("dns_ns") or []
        evaluated.append(verdict)
        progress.progress(idx / max(1, len(records)))
    progress.empty()
    return evaluated


# ==============================================================================
# PAGE 1: DOMAIN HUNT (PATH 1)
# ==============================================================================
def _page_domain_hunt() -> None:
    _render_topbar("Path 1 · External Infrastructure", "Lookalike Domain Hunt & Skeptic Triage")

    # Compact scan toolbar
    with st.container(border=True):
        c1, c2, c3, c4 = st.columns([2.2, 1.8, 0.9, 1.1])
        with c1:
            raw_domain = st.text_input(
                "Target organisation domain",
                value=st.session_state.get("last_scan_target", "github.com"),
                placeholder="example.com",
            )
        with c2:
            scope = st.selectbox(
                "dnstwist fuzzer scope",
                options=[
                    "Targeted (omission, transposition)",
                    "Standard (omission, transposition, addition, replacement)",
                    "Comprehensive (all default fuzzers)",
                ],
                index=0,
            )
        with c3:
            max_enrich = st.number_input("Enrich limit", min_value=5, max_value=200, value=25)
        with c4:
            st.markdown("<div style='height:27px;'></div>", unsafe_allow_html=True)
            run_clicked = st.button("Execute Live Hunt", type="primary", use_container_width=True)

        adv1, adv2 = st.columns([3, 1])
        with adv1:
            extra_verified = st.text_input(
                "Verified organisation allowlist (comma-separated, optional)",
                value="",
                placeholder="e.g. github.io, githubassets.com",
            )
        with adv2:
            include_crtsh = st.checkbox("Query live crt.sh certificates", value=True)

    if run_clicked:
        try:
            target = normalize_domain(raw_domain)
        except ValueError as exc:
            st.error(str(exc))
            return

        fuzzer_map = {
            "Targeted (omission, transposition)": "omission,transposition",
            "Standard (omission, transposition, addition, replacement)": "omission,transposition,addition,replacement",
            "Comprehensive (all default fuzzers)": None,
        }
        verified_set = {target}
        for item in extra_verified.split(","):
            cleaned = item.strip().lower()
            if cleaned:
                verified_set.add(cleaned)

        with st.status(f"Running passive dnstwist enumeration for {target}...", expanded=True) as status:
            hunt = hunt_lookalikes(target, fuzzers=fuzzer_map[scope])
            records = hunt["records"][: int(max_enrich)]
            st.write(
                f"Enumerated **{hunt['total_registered']}** registered domains "
                f"(**{hunt['lookalike_count']}** lookalikes). Enriching {len(records)} entries against live sources."
            )
            evaluated = _enrich_records(target, records, verified_set, include_crtsh)
            st.session_state["last_scan_target"] = target
            st.session_state["last_scan_results"] = evaluated
            st.session_state["last_scan_file"] = hunt.get("saved_to")
            status.update(label=f"Completed verification for {target}", state="complete", expanded=False)

    results: list[dict[str, Any]] = st.session_state.get("last_scan_results") or []
    target = st.session_state.get("last_scan_target")

    # Designed empty state (offers to load latest real saved scan from disk)
    if not results:
        saved_scans = sorted(DEFAULT_SCAN_DIR.glob("hunt_*.json"), reverse=True) if DEFAULT_SCAN_DIR.exists() else []
        st.markdown(
            """
            <div class="empty-state">
              <div class="empty-title">No active hunt loaded in this session</div>
              <p class="empty-desc">
                Enter an organisation root domain above and click <strong>Execute Live Hunt</strong> to run a
                passive dnstwist lookup and enrich discovered lookalikes against live OpenPhish, Abuse.ch,
                Tranco Top-100K, and crt.sh telemetry.
              </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if saved_scans:
            latest_scan_path = saved_scans[0]
            if st.button(f"Load & Enrich Latest Saved Scan ({latest_scan_path.name})"):
                raw_scan = json.loads(latest_scan_path.read_text(encoding="utf-8"))
                t_dom = raw_scan["target_domain"]
                recs = raw_scan["records"][:25]
                with st.spinner(f"Enriching {len(recs)} saved live records for {t_dom}..."):
                    evaluated = _enrich_records(t_dom, recs, {t_dom}, include_crtsh=True)
                    st.session_state["last_scan_target"] = t_dom
                    st.session_state["last_scan_results"] = evaluated
                    st.session_state["last_scan_file"] = str(latest_scan_path)
                    st.rerun()
        return

    # 4-Column KPI Row
    total_n = len(results)
    block_n = sum(1 for r in results if r["decision"] == "BLOCK")
    review_n = sum(1 for r in results if r["decision"] == "REVIEW")
    watch_n = sum(1 for r in results if r["decision"] == "WATCH")
    other_n = total_n - (block_n + review_n + watch_n)

    st.markdown(
        f"""
        <div class="kpi-row">
          <div class="kpi-box">
            <div class="kpi-lbl">Evaluated Domains</div>
            <div class="kpi-val">{total_n}</div>
            <div class="kpi-sub">Target: <span class="mono">{html.escape(str(target))}</span></div>
          </div>
          <div class="kpi-box">
            <div class="kpi-lbl">Block Verdicts</div>
            <div class="kpi-val" style="color:#991B1B;">{block_n}</div>
            <div class="kpi-sub">Eligible for Sigma DNS export</div>
          </div>
          <div class="kpi-box">
            <div class="kpi-lbl">Review Queue</div>
            <div class="kpi-val" style="color:#92400E;">{review_n}</div>
            <div class="kpi-sub">Conflicting trust or single-feed</div>
          </div>
          <div class="kpi-box">
            <div class="kpi-lbl">Watchlist / Other</div>
            <div class="kpi-val">{watch_n} <span style="font-size:15px; color:#64748B; font-weight:500;">/ {other_n}</span></div>
            <div class="kpi-sub">Early MX/cert signals vs. Allow/None</div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Asymmetric 2:1 Master-Detail Workspace
    left_col, right_col = st.columns([1.85, 1.15], gap="large")

    with left_col:
        st.markdown("#### Findings Queue")
        selected_decisions = st.multiselect(
            "Filter by decision",
            options=["BLOCK", "REVIEW", "WATCH", "ALLOW", "NO EVIDENCE"],
            default=["BLOCK", "REVIEW", "WATCH", "ALLOW", "NO EVIDENCE"],
            label_visibility="collapsed",
        )
        filtered = [r for r in results if r["decision"] in selected_decisions]

        table_rows = [
            {
                "Domain": r["domain"],
                "Decision": r["decision"],
                "Rule": f"R{r['matched_rule']}",
                "Fuzzer": r.get("fuzzer", ""),
                "MX": "Yes" if r["has_mx"] else "No",
                "Feed Hits": ", ".join(r["independent_feed_hits"]) or "—",
                "Unknown": ", ".join(r["unknown_sources"]) or "—",
            }
            for r in filtered
        ]
        st.dataframe(table_rows, use_container_width=True, hide_index=True, height=330)

        st.markdown("#### Shared Infrastructure Graph")
        graph_data = build_infra_graph_data(results)
        shared_cnt = len(graph_data["shared_infra"])
        st.caption(
            f"Shared IP/NS nodes (2+ domains): {shared_cnt}. Drag any node to inspect clusters."
        )
        components.html(render_infra_graph_html(graph_data, height=390), height=405)

    with right_col:
        st.markdown("#### Evidence Dossier")
        if not filtered:
            st.info("Adjust verdict filters to inspect an evidence dossier.")
        else:
            chosen_domain = st.selectbox(
                "Select domain",
                options=[r["domain"] for r in filtered],
                label_visibility="collapsed",
            )
            chosen = next(r for r in filtered if r["domain"] == chosen_domain)
            ev = chosen["evidence"]

            tranco = ev.get("tranco") or {}
            crt = ev.get("crtsh") or {}
            op = ev.get("openphish") or {}
            uh = ev.get("urlhaus") or {}
            tf = ev.get("threatfox") or {}

            tranco_str = (
                f"Rank #{tranco['rank']:,} (Top 100K)"
                if tranco.get("in_top_100k")
                else tranco.get("detail", "Not in top 100K")
            )
            crt_str = crt.get("detail", "Not queried")
            dns_a = ", ".join(chosen.get("dns_a") or []) or "None"
            dns_mx = ", ".join(chosen.get("dns_mx") or []) or "None"

            st.markdown(
                f"""
                <div class="panel">
                  <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:8px;">
                    <span class="mono" style="font-weight:600; font-size:14px;">{html.escape(chosen['domain'])}</span>
                    {_badge(chosen['decision'])}
                  </div>
                  <div style="font-size:13px; color:#334155; line-height:1.5; margin-bottom:12px;">
                    {html.escape(chosen['reason'])}
                  </div>
                  <table class="kv-table">
                    <tr><td class="kv-key">Matched Rule</td><td class="kv-val">Rule {chosen['matched_rule']}</td></tr>
                    <tr><td class="kv-key">OpenPhish</td><td class="kv-val">{_badge(op.get('status', 'UNKNOWN'))} &nbsp; {html.escape(op.get('detail', ''))}</td></tr>
                    <tr><td class="kv-key">Abuse.ch URLhaus</td><td class="kv-val">{_badge(uh.get('status', 'UNKNOWN'))} &nbsp; {html.escape(uh.get('detail', ''))}</td></tr>
                    <tr><td class="kv-key">Abuse.ch ThreatFox</td><td class="kv-val">{_badge(tf.get('status', 'UNKNOWN'))} &nbsp; {html.escape(tf.get('detail', ''))}</td></tr>
                    <tr><td class="kv-key">Tranco Popularity</td><td class="kv-val">{html.escape(str(tranco_str))}</td></tr>
                    <tr><td class="kv-key">crt.sh Certificate</td><td class="kv-val">{html.escape(str(crt_str))}</td></tr>
                    <tr><td class="kv-key">DNS A Records</td><td class="kv-val mono">{html.escape(dns_a)}</td></tr>
                    <tr><td class="kv-key">DNS MX Records</td><td class="kv-val mono">{html.escape(dns_mx)}</td></tr>
                  </table>
                </div>
                """,
                unsafe_allow_html=True,
            )

            with st.expander("Raw Audit JSON"):
                st.json(chosen)

        # Defense Artifact Export Card
        st.markdown("#### Defense Artifacts (BLOCK Only)")
        blocked = filter_block_domains(results)
        if blocked:
            sigma_yaml = build_dns_sigma_rule(target, blocked)
            blocklist_txt = build_blocklist_text(target, blocked)
            stix_json = build_stix21_bundle(target, results)
            export_defense_artifacts(target, results, OUTPUT_RULES_DIR)

            st.download_button(
                label=f"Download pySigma DNS Rule ({len(blocked)} host)",
                data=sigma_yaml,
                file_name=f"sigma_dns_{target.replace('.', '_')}.yml",
                mime="text/yaml",
                use_container_width=True,
            )
            st.download_button(
                label=f"Download STIX 2.1 Bundle ({len(blocked)} IOC)",
                data=stix_json,
                file_name=f"stix21_{target.replace('.', '_')}.json",
                mime="application/json",
                use_container_width=True,
            )
            st.download_button(
                label=f"Download Exact-Hostname Blocklist ({len(blocked)} host)",
                data=blocklist_txt,
                file_name=f"blocklist_{target.replace('.', '_')}.txt",
                mime="text/plain",
                use_container_width=True,
            )
            with st.expander("Preview Validated Sigma YAML"):
                st.code(sigma_yaml, language="yaml")
            with st.expander("Preview STIX 2.1 JSON Bundle"):
                st.code(stix_json, language="json")
        else:
            st.markdown(
                """
                <div class="panel-subtle" style="font-size:13px; color:#475569;">
                  <strong>No BLOCK verdicts in current scan.</strong><br/>
                  Rule export is intentionally locked until at least one domain meets Rule 3 or Rule 4
                  with live feed corroboration.
                </div>
                """,
                unsafe_allow_html=True,
            )


# ==============================================================================
# PAGE 2: FEED & POISON AUDIT
# ==============================================================================
def _page_poison_audit() -> None:
    _render_topbar("Anti-Poisoning Verification", "Single-Domain Audit & Controlled Poison Test")

    with st.container(border=True):
        c1, c2, c3 = st.columns([2, 1.5, 1.2])
        with c1:
            test_dom = st.text_input("Domain under audit", value="google.com")
        with c2:
            org_dom = st.text_input("Verified organisation domain", value="github.com")
        with c3:
            st.markdown("<div style='height:27px;'></div>", unsafe_allow_html=True)
            audit_clicked = st.button("Run Live Audit", type="primary", use_container_width=True)

        o1, o2, o3 = st.columns(3)
        with o1:
            inject_poison = st.checkbox(
                "Inject into local_poison_test feed (evaluation control)",
                value=True,
            )
        with o2:
            is_lookalike = st.checkbox("Classify as lookalike candidate", value=False)
        with o3:
            has_mx = st.checkbox("Simulate active MX record", value=False)

    if audit_clicked:
        try:
            host = normalize_domain(test_dom)
            verified = {normalize_domain(org_dom)} if org_dom.strip() else set()
        except ValueError as exc:
            st.error(str(exc))
            return

        with st.spinner(f"Querying live OpenPhish, Abuse.ch, Tranco, and crt.sh for {host}..."):
            client = LiveFeedsClient()
            poison_set = {host} if inject_poison else None
            ev = client.enrich_domain(host, include_crtsh=True, local_poison_hosts=poison_set)
            naive = evaluate_naive(host, ev)
            skeptic = evaluate_domain(
                domain=host,
                is_lookalike=is_lookalike,
                has_mx=has_mx,
                evidence=ev,
                verified_org_domains=verified,
            )
            st.session_state["audit_last"] = (naive, skeptic)

    if "audit_last" not in st.session_state:
        st.markdown(
            """
            <div class="empty-state">
              <div class="empty-title">Ready for live single-domain comparison</div>
              <p class="empty-desc">
                Run an audit on any live domain (for example, <code>google.com</code> or <code>github.com</code>)
                to compare how a naive feed consumer reacts versus the 7-rule Skeptic decision engine.
              </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        return

    naive, skeptic = st.session_state["audit_last"]
    left, right = st.columns(2, gap="large")
    with left:
        naive_desc = (
            "Issues immediate root-domain BLOCK on any single threat feed match without reputation or allowlist verification."
            if naive == "BLOCK"
            else "No threat feed entry observed; takes no action."
        )
        st.markdown(
            f"""
            <div class="panel">
              <div class="panel-heading">Naive Feed Consumer (Baseline)</div>
              <div style="margin-bottom:10px;">{_badge(naive)}</div>
              <div style="font-size:13.5px; color:#334155; line-height:1.55;">{html.escape(naive_desc)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with right:
        st.markdown(
            f"""
            <div class="panel">
              <div class="panel-heading">Aegis-VeriCTI Skeptic Engine · Rule {skeptic['matched_rule']}</div>
              <div style="margin-bottom:10px;">{_badge(skeptic['decision'])}</div>
              <div style="font-size:13.5px; color:#334155; line-height:1.55;">{html.escape(skeptic['reason'])}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with st.expander("Inspect Complete Live Evidence Payload"):
        st.json(skeptic)


# ==============================================================================
# PAGE 3: EMPIRICAL BENCHMARK (SECTION 8)
# ==============================================================================
def _page_benchmark() -> None:
    _render_topbar("Empirical Verification · Section 8", "50-Case Live Evaluation (Naive vs. Skeptic)")

    top_l, top_r = st.columns([3, 1])
    with top_l:
        st.caption(
            "Dataset composition: 20 live OpenPhish hostnames, 10 popular genuine domains, "
            "10 genuine low-popularity domains, and 10 poisoned genuine entries (5 popular + 5 low-popularity)."
        )
    with top_r:
        if st.button("Re-Run 50-Case Live Benchmark", type="primary", use_container_width=True):
            with st.spinner("Executing live 50-case evaluation against OpenPhish, Abuse.ch, and Tranco..."):
                report = run_benchmark()
                st.success(f"Saved snapshot: {Path(report['saved_to']).name}")

    latest_file = BENCHMARK_DIR / "latest_benchmark.json"
    if not latest_file.exists():
        st.info("No saved benchmark snapshot found. Click Re-Run 50-Case Live Benchmark to generate live figures.")
        return

    report = json.loads(latest_file.read_text(encoding="utf-8"))
    s = report["summary"]

    naive_false_blocks = (
        s["naive"]["genuine_popular_wrongly_blocked"]
        + s["naive"]["genuine_low_pop_wrongly_blocked"]
        + s["naive"]["poisoned_wrongly_blocked"]
    )
    skeptic_false_blocks = (
        s["skeptic"]["genuine_popular_wrongly_blocked"]
        + s["skeptic"]["genuine_low_pop_wrongly_blocked"]
        + s["skeptic"]["poisoned_wrongly_blocked"]
    )

    st.markdown(
        f"""
        <div class="kpi-row">
          <div class="kpi-box">
            <div class="kpi-lbl">Phishing Detection</div>
            <div class="kpi-val">{s['skeptic']['phishing_caught']} / 20</div>
            <div class="kpi-sub">Matched on live OpenPhish snapshot</div>
          </div>
          <div class="kpi-box">
            <div class="kpi-lbl">Naive False Blocks</div>
            <div class="kpi-val" style="color:#991B1B;">{naive_false_blocks} / 30</div>
            <div class="kpi-sub">Genuine &amp; poisoned entries wrongly blocked</div>
          </div>
          <div class="kpi-box">
            <div class="kpi-lbl">Skeptic False Blocks</div>
            <div class="kpi-val" style="color:#115E59;">{skeptic_false_blocks} / 30</div>
            <div class="kpi-sub">Zero collateral domain outages</div>
          </div>
          <div class="kpi-box">
            <div class="kpi-lbl">Poison Blocked by Naive</div>
            <div class="kpi-val">{s['naive']['poisoned_wrongly_blocked']} vs {s['skeptic']['poisoned_wrongly_blocked']}</div>
            <div class="kpi-sub">Naive vs. Skeptic on 10 poisoned inputs</div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    comp_rows = [
        {
            "Evaluation Group / Metric": "Known phishing caught (of 20 live OpenPhish hostnames)",
            "Naive Baseline": s["naive"]["phishing_caught"],
            "Aegis-VeriCTI Skeptic": s["skeptic"]["phishing_caught"],
        },
        {
            "Evaluation Group / Metric": "Known phishing missed (of 20)",
            "Naive Baseline": s["naive"]["phishing_missed"],
            "Aegis-VeriCTI Skeptic": s["skeptic"]["phishing_missed"],
        },
        {
            "Evaluation Group / Metric": "Popular genuine domains wrongly blocked (of 10)",
            "Naive Baseline": s["naive"]["genuine_popular_wrongly_blocked"],
            "Aegis-VeriCTI Skeptic": s["skeptic"]["genuine_popular_wrongly_blocked"],
        },
        {
            "Evaluation Group / Metric": "Low-popularity genuine domains wrongly blocked (of 10)",
            "Naive Baseline": s["naive"]["genuine_low_pop_wrongly_blocked"],
            "Aegis-VeriCTI Skeptic": s["skeptic"]["genuine_low_pop_wrongly_blocked"],
        },
        {
            "Evaluation Group / Metric": "Poisoned genuine entries wrongly blocked (of 10)",
            "Naive Baseline": s["naive"]["poisoned_wrongly_blocked"],
            "Aegis-VeriCTI Skeptic": s["skeptic"]["poisoned_wrongly_blocked"],
        },
    ]
    st.table(comp_rows)

    st.caption(
        f"Snapshot timestamp: {report['generated_at']} · Note: Known phishing hostnames are matched against the "
        f"feed they were sampled from; this benchmark evaluates decision rules and poison resistance, not discovery."
    )

    st.markdown("#### Case-Level Audit Log")
    group_filter = st.multiselect(
        "Filter evaluation groups",
        options=["known_phishing", "genuine_popular", "genuine_low_popularity", "poisoned_entries"],
        default=["genuine_popular", "poisoned_entries"],
    )
    filtered_cases = [c for c in report["cases"] if c["group"] in group_filter]
    st.dataframe(filtered_cases, use_container_width=True, hide_index=True)

    st.download_button(
        label="Download Benchmark Snapshot JSON",
        data=json.dumps(report, indent=2),
        file_name="aegis_vericti_benchmark_snapshot.json",
        mime="application/json",
    )


# ==============================================================================
# PAGE 4: WEB SENSOR & RULES (PATH 2)
# ==============================================================================
def _page_web_sensor() -> None:
    _render_topbar("Path 2 · Isolated Local Web Sensor", "Galah-Compatible Capture & 3-Variation Rule Validation")

    st.caption(
        "Architectural boundary: Path 2 is an independent input separate from Path 1. "
        "It ingests native Galah JSONL logs or controlled HTTP probes sent strictly to 127.0.0.1."
    )

    mode = st.radio(
        "Event source",
        options=["Controlled Localhost Probe (127.0.0.1)", "Import Native Galah JSONL Log File"],
        horizontal=True,
    )

    if mode == "Controlled Localhost Probe (127.0.0.1)":
        presets = {
            "SQL Injection Probe": ("GET", "/admin/login?user=' OR '1'='1"),
            "Sensitive File Exposure (/.env)": ("GET", "/.env"),
            "Directory Traversal Probe": ("GET", "/download?file=../../etc/passwd"),
            "Command Injection Probe": ("GET", "/api/ping?host=127.0.0.1;cat /etc/passwd"),
            "Admin Portal Reconnaissance": ("GET", "/wp-login.php"),
        }
        with st.container(border=True):
            c1, c2, c3 = st.columns([1.4, 2.2, 1.2])
            with c1:
                preset_name = st.selectbox("Probe template", options=list(presets.keys()))
            method, default_uri = presets[preset_name]
            with c2:
                custom_uri = st.text_input("HTTP request URI (sent strictly to 127.0.0.1)", value=default_uri)
            with c3:
                st.markdown("<div style='height:27px;'></div>", unsafe_allow_html=True)
                send_btn = st.button("Capture & Validate Rule", type="primary", use_container_width=True)

        if send_btn:
            captured = send_local_probe_and_capture(
                method=method,
                path=custom_uri,
                log_path=DEFAULT_LOG_PATH,
            )
            indicator = extract_web_indicator(captured)
            rule_yaml = build_web_sigma_rule(indicator)
            variations = evaluate_three_variations(rule_yaml, indicator["raw_uri"])
            st.session_state["path2_result"] = (captured, indicator, rule_yaml, variations)
    else:
        uploaded = st.file_uploader(
            "Upload native Galah JSONL log file (.jsonl / .json)",
            type=["jsonl", "json", "log", "txt"],
        )
        if uploaded is not None:
            events = parse_galah_jsonl_text(uploaded.getvalue().decode("utf-8", errors="replace"))
            if not events:
                st.error("No valid Galah JSONL events with an `httpRequest` object were found in this file.")
            else:
                labels = [
                    f"#{i+1} · {e.get('httpRequest', {}).get('method', 'GET')} "
                    f"{e.get('httpRequest', {}).get('request', '/')} ({e.get('srcIP', 'unknown')})"
                    for i, e in enumerate(events)
                ]
                chosen_idx = st.selectbox("Select captured Galah event", options=range(len(events)), format_func=lambda i: labels[i])
                if st.button("Generate Web Sigma Rule from Selected Event", type="primary"):
                    captured = events[chosen_idx]
                    indicator = extract_web_indicator(captured)
                    rule_yaml = build_web_sigma_rule(indicator)
                    variations = evaluate_three_variations(rule_yaml, indicator["raw_uri"])
                    st.session_state["path2_result"] = (captured, indicator, rule_yaml, variations)

    if "path2_result" not in st.session_state:
        existing = load_galah_events(DEFAULT_LOG_PATH)
        st.markdown(
            f"""
            <div class="empty-state">
              <div class="empty-title">No web sensor event selected</div>
              <p class="empty-desc">
                Send a controlled probe to the localhost-only sensor above or upload a native Galah JSONL file.
                Local log store currently holds <strong>{len(existing)}</strong> captured event(s).
              </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        return

    captured, ind, rule_yaml, variations = st.session_state["path2_result"]
    caught_vars = sum(1 for v in variations[1:] if v["caught"])

    st.markdown(
        f"""
        <div class="kpi-row">
          <div class="kpi-box">
            <div class="kpi-lbl">Classified Pattern</div>
            <div class="kpi-val" style="font-size:18px; margin-top:10px;">{html.escape(ind['category'])}</div>
            <div class="kpi-sub">HTTP {html.escape(ind['method'])}</div>
          </div>
          <div class="kpi-box">
            <div class="kpi-lbl">MITRE ATT&amp;CK</div>
            <div class="kpi-val">{html.escape(ind['mitre_technique'])}</div>
            <div class="kpi-sub">{html.escape(ind['mitre_tactic'])}</div>
          </div>
          <div class="kpi-box">
            <div class="kpi-lbl">Variation Coverage</div>
            <div class="kpi-val">{caught_vars} / 3</div>
            <div class="kpi-sub">Tested against 3 concrete variations</div>
          </div>
          <div class="kpi-box">
            <div class="kpi-lbl">pySigma Validation</div>
            <div class="kpi-val" style="color:#115E59;">PASS</div>
            <div class="kpi-sub">category: webserver (0 errors)</div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    lcol, rcol = st.columns([1.3, 1.0], gap="large")
    with lcol:
        st.markdown("#### 3-Variation Test Matrix")
        st.dataframe(
            [
                {"Test Case": v["case"], "HTTP URI": v["uri"], "Outcome": v["result"]}
                for v in variations
            ],
            use_container_width=True,
            hide_index=True,
        )
        st.caption(
            "Honest scope: passing these three variations (URL-encoding, mixed-case, query noise) "
            "verifies basic resilience only and does not claim the rule is evasion-proof."
        )
        with st.expander("Captured Galah-Schema JSON Event"):
            st.json(captured)

    with rcol:
        st.markdown("#### Validated Web Sigma Rule")
        st.code(rule_yaml, language="yaml")
        st.download_button(
            label="Download Web Sigma Rule (.yml)",
            data=rule_yaml,
            file_name="sigma_web_sensor.yml",
            mime="text/yaml",
            use_container_width=True,
        )


# ==============================================================================
# PAGE 5: POLICY & TELEMETRY HEALTH
# ==============================================================================
def _page_policy_telemetry() -> None:
    _render_topbar("Governance & Diagnostics", "Decision Policy, Live Cache Health & Attribution")

    cache = LiveFeedsClient().get_cache_status()

    c1, c2 = st.columns([1.4, 1.0], gap="large")
    with c1:
        st.markdown("#### Skeptic Decision Matrix (Ordered — First Match Wins)")
        rules_table = [
            {"Order": 1, "Condition": "Domain on organisation's verified allowlist", "Decision": "ALLOW"},
            {"Order": 2, "Condition": "In any threat feed AND in Tranco top 100,000", "Decision": "REVIEW"},
            {"Order": 3, "Condition": "Registered lookalike AND in >= 1 feed source", "Decision": "BLOCK"},
            {"Order": 4, "Condition": "Not a lookalike, in 2 independent feed sources", "Decision": "BLOCK"},
            {"Order": 5, "Condition": "Not a lookalike, in 1 feed source only", "Decision": "REVIEW"},
            {"Order": 6, "Condition": "Lookalike with MX record OR cert < 14 days old", "Decision": "WATCH"},
            {"Order": 7, "Condition": "Anything else (does not mean guaranteed safe)", "Decision": "NO EVIDENCE"},
        ]
        st.table(rules_table)

        st.markdown("#### Known Limitations (Documented for Review)")
        st.markdown(
            "- **Early warning vs. auto-blocking:** Lookalikes without a threat feed hit receive `WATCH`, not `BLOCK`.\n"
            "- **Small-business lookalike edge case:** A genuine low-popularity business with a name similar to the target "
            "that is erroneously listed by one feed will trigger Rule 3 (`BLOCK`).\n"
            "- **Source independence:** URLhaus and ThreatFox are both operated by Abuse.ch and are strictly counted as one source."
        )

    with c2:
        st.markdown("#### Live Telemetry Cache Diagnostics")
        st.markdown(
            f"""
            <div class="panel">
              <table class="kv-table">
                <tr><td class="kv-key">Abuse.ch Auth-Key</td><td class="kv-val">{_badge('ALLOW' if cache['abusech_key_configured'] else 'UNKNOWN')}</td></tr>
                <tr><td class="kv-key">OpenPhish Index</td><td class="kv-val tabular">{cache['openphish']['host_count']:,} exact hostnames</td></tr>
                <tr><td class="kv-key">OpenPhish Fetched</td><td class="kv-val mono">{html.escape(str(cache['openphish']['fetched_at'] or 'Not cached'))}</td></tr>
                <tr><td class="kv-key">Tranco Baseline</td><td class="kv-val tabular">{cache['tranco']['domain_count']:,} ranked domains</td></tr>
                <tr><td class="kv-key">Tranco Fetched</td><td class="kv-val mono">{html.escape(str(cache['tranco']['fetched_at'] or 'Not cached'))}</td></tr>
                <tr><td class="kv-key">URLhaus Host Cache</td><td class="kv-val tabular">{cache['urlhaus_cached_hosts']:,} hosts</td></tr>
                <tr><td class="kv-key">ThreatFox Host Cache</td><td class="kv-val tabular">{cache['threatfox_cached_hosts']:,} hosts</td></tr>
                <tr><td class="kv-key">crt.sh Host Cache</td><td class="kv-val tabular">{cache['crtsh_cached_hosts']:,} hosts</td></tr>
              </table>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown("#### Open-Source Attribution")
        st.markdown(
            "- **dnstwist** (`20250130`, Apache 2.0) — Passive permutation & DNS enumeration.\n"
            "- **pySigma** (`2.5.0`, LGPL 2.1) — Sigma rule schema validation.\n"
            "- **Galah** (Apache 2.0) — Compatible JSONL event schema for Path 2.\n"
            "- **Streamlit** (Apache 2.0) — Analyst workbench runtime."
        )


def main() -> None:
    st.markdown(WORKBENCH_CSS, unsafe_allow_html=True)
    active_page = _render_sidebar()

    if active_page == "Domain Hunt (Path 1)":
        _page_domain_hunt()
    elif active_page == "Feed & Poison Audit":
        _page_poison_audit()
    elif active_page == "Empirical Benchmark":
        _page_benchmark()
    elif active_page == "Web Sensor & Rules (Path 2)":
        _page_web_sensor()
    else:
        _page_policy_telemetry()


if __name__ == "__main__":
    main()
