# Aegis-VeriCTI — Viva Defense & 3-Minute Live Demo Guide

## 1. Your 1-Sentence Pitch
> *"Blindly trusting a threat feed can block genuine websites. Aegis-VeriCTI hunts registered lookalike domains, checks live multi-source evidence before deciding to block, and proves with real numbers how well it resists poisoned data."*

---

## 2. 3-Minute Live Demo Script

1. **Start the Workbench:**
   ```powershell
   .\.venv\Scripts\streamlit.exe run app.py
   ```
2. **Tab 1 — Lookalike Hunt (Path 1) (60 seconds):**
   * Enter `github.com`, select **Fast (omission, transposition)**, and click **Run Live Hunt & Verification**.
   * Point out that `dnstwist` runs **passively** (never visits suspect sites), finds live registered lookalikes + MX records, enriches them against live OpenPhish, Abuse.ch, Tranco Top-100K, and `crt.sh`, and maps shared IP/NS infrastructure in the interactive graph.
   * Click any domain in the **Evidence Audit Inspector** to show the exact rule number and JSON evidence trail.
3. **Tab 2 — Poison Tester (45 seconds):**
   * Keep `google.com` with **Inject into local_poison_test feed** checked, and click **Compare Naive vs. Skeptic**.
   * Show side-by-side: **Naive** immediately issues **BLOCK** (outage!), while **Aegis-VeriCTI** issues **REVIEW (Rule 2)** because `google.com` is in Tranco Top 100K (`rank #1`).
4. **Tab 3 — Section 8 Benchmark (45 seconds):**
   * Show your saved live 50-case comparison table:
     * **20/20** live OpenPhish phishing hostnames caught by both.
     * **10/10** poisoned genuine domains wrongly blocked by Naive → **0/10** wrongly blocked by Skeptic.
     * **Highlight your real-world finding:** Even *without* synthetic poisoning, live Abuse.ch flagged `github.com` (because attackers host malware files on GitHub repos). Naive blindly blocked `github.com` (**1/10 popular genuine wrongly blocked**), while Aegis-VeriCTI safely prevented that outage (**0/10**).
5. **Tab 4 — Local Honeypot (Path 2) (30 seconds):**
   * Explain honestly: *Path 2 is a separate localhost (`127.0.0.1`) input — finding a fake domain does not route its attacker to my laptop.*
   * Fire the **SQL Injection Probe**, show the captured Galah-schema JSONL event, the `pySigma`-validated **Web Sigma Rule**, and the **3-Variation Evasion Test** table (*tested against 3 variations — not claimed evasion-proof*).

---

## 3. Answers to All 6 Viva Questions (Section 11)

### Q1: What is the difference between an IOC and a TTP?
* **IOC (Indicator of Compromise):** A specific, static artifact left behind by an attack—like a domain (`evil-login.xyz`), IP address, URL, or file hash. IOCs are easy for attackers to change.
* **TTP (Tactics, Techniques, and Procedures):** *How* the attacker operates—their behavior and methods (e.g., MITRE ATT&CK `T1566` Phishing, `T1190` Exploit Public-Facing Application). Path 1 primarily handles domain IOCs with early-warning behavioral signals (MX/cert age), while Path 2 generates webserver behavior rules mapped to MITRE techniques.

### Q2: What is threat feed poisoning?
* Threat feed poisoning happens when an attacker (or a noisy automated reporter) submits **legitimate domains or IPs**—like `google.com`, a bank, or a university portal—into a public threat feed. If a defender's SOAR or firewall blindly blocks everything in the feed, the defender causes a **self-inflicted denial-of-service outage**.

### Q3: Why are URLhaus and ThreatFox counted as one source?
* Because **both are operated by Abuse.ch**. Counting two feeds from the same operator as "two independent confirmations" would create a false sense of corroboration—if Abuse.ch has a false positive or ingestion error, both can reflect it. OpenPhish is operated independently, so it counts as the second source.

### Q4: Why can a popular site get `REVIEW` instead of `BLOCK`?
* Two reasons: (1) It could be a **poisoned feed entry**, OR (2) the popular site (like `github.com` or a shared hosting platform) could be **legitimate overall, with one compromised page or abused repository**. Blocking the entire root domain causes massive collateral damage; `REVIEW` tells a human analyst to block the specific malicious URL path instead of the whole site.

### Q5: What can your system not detect?
* Be honest—this shows real engineering maturity:
  1. **Zero-day lookalikes before any feed lists them:** Rule 6 only flags them as `WATCH` (early warning), never auto-`BLOCK`.
  2. **Small legitimate lookalikes wrongly listed by one feed:** A genuine small business outside Tranco top 100K with a name similar to the target that gets wrongly listed by one feed will hit Rule 3 (`BLOCK`).
  3. **Intent:** The system detects technical signals (DNS, MX, SSL age, feed matches), not an attacker's future intentions.
  4. **Evasion-proofness:** Path 2 tests rules against 3 concrete HTTP variations; it does not claim to stop every possible bypass.

### Q6: Which parts did you reuse, and which are yours?
* **Reused open-source tools (credited with licences):** `dnstwist` (Apache 2.0, passive lookalike enumeration), `pySigma` (LGPL 2.1, Sigma rule validation), `Streamlit` (Apache 2.0, web UI), plus live public feeds (`Abuse.ch`, `OpenPhish`, `Tranco`, `crt.sh`).
* **My original engineering:**
  1. The **7-rule deterministic Skeptic Engine** (`core/skeptic.py`) with source-independence and `UNKNOWN` fail-safe handling.
  2. The **live multi-source enrichment & caching pipeline** (`core/feeds.py`) enforcing exact-hostname matching.
  3. The **pySigma DNS & Web rule export + 3-variation test harness** (`core/sigma_out.py`, `honeypot/`).
  4. The **Shared Infrastructure Graph** (`core/graph_view.py`) and **Analyst Workbench UI** (`app.py`).
  5. The **50-case empirical Naive vs. Skeptic benchmark** (`benchmark/evaluate.py`).
