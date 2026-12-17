# Aegis-VeriCTI

**Lookalike domain hunting with evidence-checked, poison-resistant decisions.**

See [Aegis-VeriCTI_Project.md](./Aegis-VeriCTI_Project.md) for the full course specification, architecture, 7-rule Skeptic specification, and viva preparation notes.

## Quickstart (Windows PowerShell)

1. **Activate virtual environment:**
   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```
2. **Add your free Abuse.ch Auth-Key** (get one at https://auth.abuse.ch) to `.env`:
   ```text
   ABUSECH_AUTH_KEY=your_key_here
   ```
   *(OpenPhish, Tranco, and crt.sh work immediately without a key; URLhaus & ThreatFox record `UNKNOWN` until the key is added.)*
3. **Run unit tests (all 7 Skeptic rules + pySigma validation):**
   ```powershell
   pytest
   ```
4. **Run a live lookalike hunt (CLI):**
   ```powershell
   python -m core.hunter github.com --fuzzers omission,transposition
   ```
5. **Run the Section 8 live benchmark (50 cases, Naive vs. Skeptic):**
   ```powershell
   python -m benchmark.evaluate
   ```
6. **Launch the Streamlit Command Center:**
   ```powershell
   streamlit run app.py
   ```

## Open-Source Credits & Licences

- **dnstwist** (`20250130`, Apache 2.0) — https://github.com/elceef/dnstwist
- **pySigma** (`2.5.0`, LGPL 2.1) — https://github.com/SigmaHQ/pySigma
- **Streamlit** (Apache 2.0) — https://github.com/streamlit/streamlit
- **Live Data Sources:** Abuse.ch (URLhaus & ThreatFox, non-profit fair use), OpenPhish Community Feed (non-commercial), Tranco Top-1M, and `crt.sh`.
