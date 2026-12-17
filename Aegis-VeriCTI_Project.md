# Aegis-VeriCTI
**Lookalike domain hunting with evidence-checked, poison-resistant decisions**
Course: CTI (CY429L) semester project · Master specification · 17 December 2026

## 1. What it does
You enter an organisation's domain. The system finds registered lookalikes, gathers evidence from live sources, gives each one a decision with reasons, and writes a Sigma rule for the ones it blocks.

**Pitch:** "Blindly trusting a threat feed can block genuine sites. My system asks for proof before it blocks, and I measured how often it is wrong."

It runs on real, live data. It is a working student system, not a certified production product. It does not claim to be first of its kind, or to know an attacker's intentions.

## 2. Proof so far (checked 17 December 2026)

| Item | What was checked | Source |
|---|---|---|
| dnstwist 20250130 | Installed; help runs; Apache 2.0; commit 3413953 | https://github.com/elceef/dnstwist |
| pySigma 2.5.0 | Installed; a sample DNS rule parsed with 0 errors; LGPL 2.1 | https://github.com/SigmaHQ/pySigma |
| Galah | Downloaded; Apache 2.0; commit 8f77b85. **Not run** | https://github.com/0x4D31/galah |
| abuse.ch | Free Auth-Key required; free use is for non-profit purposes within fair use | https://nhimg.org/abuse-ch-feeds-guide |
| OpenPhish community feed | Updated every 12 hours; non-commercial use only | https://github.com/openphish/public_feed |
| Tranco | Free popularity ranking | https://tranco-list.eu |

**Not yet tested:** live calls to abuse.ch, OpenPhish, Tranco and crt.sh, a live dnstwist scan, and the full pipeline. The project has no accuracy figures until you run section 8.

## 3. Architecture

```text
PATH 1 (core)
Organisation domain
   -> dnstwist: registered lookalikes + DNS/MX
   -> enrichment: crt.sh, Tranco, URLhaus, ThreatFox, OpenPhish
   -> Skeptic engine: ALLOW / REVIEW / BLOCK / WATCH / NO EVIDENCE
   -> Sigma rule + blocklist (BLOCK only)
   -> Streamlit dashboard

PATH 2 (optional, separate input)
Your own test request -> Galah on localhost -> web Sigma rule -> 3 variation tests
```

A fake domain does not send its attacker to your honeypot. The two paths share only the dashboard.

## 4. The Skeptic engine (your own work)

Rules are checked **in this order**; the first match wins. Ordered rules are used instead of points because every decision can be explained in one sentence.

| # | Condition | Decision |
|---|---|---|
| 1 | On the organisation's verified list of its own domains | ALLOW |
| 2 | In a threat feed AND in Tranco top 100,000 | REVIEW (possible hack or bad feed entry) |
| 3 | Lookalike AND in at least one feed source | BLOCK |
| 4 | Not a lookalike, but in two independent sources | BLOCK |
| 5 | Not a lookalike, in one source only | REVIEW |
| 6 | Lookalike with MX record, or certificate first seen under 14 days ago | WATCH |
| 7 | Anything else | NO EVIDENCE (this does not mean safe) |

- **URLhaus and ThreatFox count as ONE source**, because both are run by abuse.ch. OpenPhish is the second.
- A source that fails or times out is recorded as `UNKNOWN`, never as clean.
- Feed matches use the exact hostname. A bad page on a shared hosting service must not block the whole service.
- AI only rewrites the reasons in plain English. It cannot change a decision.
- **Limitation:** a genuine small business with a similar name, wrongly listed by one feed, will be blocked. Report this in your results.
- **Limitation:** BLOCK needs feed evidence. Early warning before any feed listing is WATCH only.

Each result is saved as JSON: domain, decision, matched rule number, evidence, source, time checked.

## 5. Scope

### MUST be done
1. dnstwist wrapper that returns registered lookalikes.
2. Live connectors for URLhaus, ThreatFox, OpenPhish, Tranco and crt.sh, with caching and error handling.
3. Skeptic engine exactly as in section 4, with a test for every rule.
4. Sigma DNS rule and blocklist export, for BLOCK only.
5. Streamlit page: enter domain, see results and reasons, download rules.
6. Evaluation in section 8.

### SHOULD be done (only after all MUST items work)
1. Galah on `127.0.0.1`, attacked only by you.
2. Web Sigma rule from its logs, tested against three variations.
3. Graph of domains sharing IPs or name servers.
4. Plain-English AI explanations.

### Not included
Scanning other people's servers, running malware, exposing the honeypot to the internet, predicting attackers' next moves, detecting fake exploit code.

## 6. Setup: reuse, don't rewrite

```bash
git clone https://github.com/YOUR_NAME/aegis-vericti   # create this empty repo first
cd aegis-vericti
python -m venv .venv
# Windows:      .venv\Scripts\activate
# Linux / Mac:  source .venv/bin/activate
pip install dnstwist==20250130 pysigma==2.5.0 streamlit requests python-dotenv pyyaml pytest
dnstwist --registered --format json github.com
```

Only for Path 2: `git clone https://github.com/0x4D31/galah` (needs Go or Docker, plus an AI API key).

Install libraries as packages instead of copying their code. If you edit any tool's source, keep its licence file, mark your changes and credit it in the README.

`.env` (add it to `.gitignore` before your first commit):
```text
ABUSECH_AUTH_KEY=your_key
```

```text
aegis-vericti/
  app.py              dashboard
  core/hunter.py      dnstwist wrapper
  core/feeds.py       live sources + cache
  core/skeptic.py     decision rules
  core/sigma_out.py   rule + blocklist export
  benchmark/evaluate.py
  tests/test_skeptic.py
  requirements.txt  .env  .gitignore  README.md
```

## 7. Your manual jobs
- Install Python, Git and VS Code.
- Get the abuse.ch key at https://auth.abuse.ch
- Run each module and report full errors (remove keys first).
- Build and hand-check the test lists.
- Open the evidence for several BLOCK results and confirm each one in the source.
- Ask your instructor whether AI-written code is allowed.

## 8. Evaluation (this is your proof)

| Test group | Count | Where from |
|---|---|---|
| Known phishing hostnames | 20 | OpenPhish, saved on the day of the test |
| Popular genuine domains | 10 | Official sites |
| Genuine **low-popularity** domains | 10 | Local businesses you have verified |
| Poisoned entries | 10 | Genuine domains you add to a **local, clearly labelled** test feed, mixed from both genuine groups |

- Run two systems on the same data: **naive** (block anything in any feed) and **Skeptic**.
- Report phishing caught, phishing missed and genuine domains wrongly blocked, as counts.
- Include low-popularity domains: testing only famous sites makes the result look good by design.
- Known phishing hostnames are matched against the feed they came from, so this measures the decision rules, not discovery. Say so.
- Save the data snapshot so the results can be repeated.

**Done means:** a live scan works from the dashboard, every decision shows its evidence, all rule tests pass, exported rules load in pySigma, and the comparison table is filled with your real numbers.

## 9. Safety rules
- Never open a suspicious domain in your browser.
- Use DNS, certificate and feed lookups. dnstwist options that fetch pages or banners (`--lsh`, `--phash`, `--banners`) contact the suspect server, so leave them off.
- Treat every output as a lead for a human, not as an accusation against a domain owner.
- Do not publish a list calling named domains malicious.

## 10. Build order
| Step | Finished when |
|---|---|
| 1. Hunter | Lookalikes are saved as JSON |
| 2. Feeds | One known listed host is found in a live source |
| 3. Skeptic | Every rule test passes |
| 4. Export | A Sigma file loads without errors |
| 5. Dashboard | One full scan works end to end |
| 6. Evaluation | Comparison table is filled |
| 7. Path 2 | Optional |

## 11. Viva questions to prepare
1. What is the difference between an IOC and a TTP?
2. What is threat feed poisoning?
3. Why are URLhaus and ThreatFox counted as one source?
4. Why can a popular site get REVIEW instead of BLOCK?
5. What can your system not detect?
6. Which parts did you reuse, and which are yours?
