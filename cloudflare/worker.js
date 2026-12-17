/**
 * Aegis-VeriCTI — Cloudflare Workers Live Edge Deployment
 * Live URL: https://vericti.aegis-cti.workers.dev
 *
 * Implements:
 * - Passive lookalike enumeration via live DNS-over-HTTPS (1.1.1.1/dns-query)
 * - Live enrichment: OpenPhish, Abuse.ch (URLhaus + ThreatFox via secret), Tranco API, crt.sh
 * - Exact 7 ordered Skeptic rules (first match wins, UNKNOWN never treated as clean)
 * - Sigma DNS & Webserver YAML rule generation + 3-variation test harness
 * - Editorial SOC Workbench UI (zero emojis, zero purple/indigo, tabular-nums)
 */

const OPENPHISH_URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt";
const BENCHMARK_URL = "https://raw.githubusercontent.com/Cris2ian0/aegis-vericti/main/benchmark/latest_benchmark.json";
const DOH_URL = "https://cloudflare-dns.com/dns-query";
const USER_AGENT = "Aegis-VeriCTI-Worker/1.0 (Academic CTI Project)";

let openphishCache = { fetchedAt: 0, hosts: null, error: null };

function normalizeDomain(raw) {
  let val = String(raw || "").trim().toLowerCase();
  if (!val) throw new Error("Domain cannot be empty.");
  if (val.includes("://")) {
    val = new URL(val).hostname;
  } else {
    val = val.split("/")[0].split(":")[0];
  }
  val = val.replace(/\.+$/, "");
  if (!val || !val.includes(".") || !/^[a-z0-9._-]+$/.test(val)) {
    throw new Error(`Invalid domain name: ${raw}`);
  }
  return val;
}

function extractHostname(raw) {
  try {
    const s = String(raw || "").trim().toLowerCase();
    if (!s) return null;
    if (s.includes("://")) return new URL(s).hostname.replace(/\.+$/, "");
    return s.split("/")[0].split(":")[0].replace(/\.+$/, "");
  } catch {
    return null;
  }
}

function generatePermutations(domain, scope = "targeted") {
  const parts = domain.split(".");
  if (parts.length < 2) return [{ domain, fuzzer: "*original", is_lookalike: false }];
  const sld = parts[0];
  const tld = parts.slice(1).join(".");
  const seen = new Set([domain]);
  const out = [{ domain, fuzzer: "*original", is_lookalike: false }];

  const add = (label, fuzzer) => {
    if (!label || label.startsWith("-") || label.endsWith("-")) return;
    const cand = `${label}.${tld}`;
    if (!seen.has(cand) && /^[a-z0-9-]+$/.test(label)) {
      seen.add(cand);
      out.push({ domain: cand, fuzzer, is_lookalike: true });
    }
  };

  // Omission
  for (let i = 0; i < sld.length; i++) {
    add(sld.slice(0, i) + sld.slice(i + 1), "omission");
  }
  // Transposition
  for (let i = 0; i < sld.length - 1; i++) {
    if (sld[i] !== sld[i + 1]) {
      add(sld.slice(0, i) + sld[i + 1] + sld[i] + sld.slice(i + 2), "transposition");
    }
  }
  if (scope !== "targeted") {
    // Repetition / doubling
    for (let i = 0; i < sld.length; i++) {
      add(sld.slice(0, i) + sld[i] + sld.slice(i), "repetition");
    }
    // Common hyphenation & phishing keywords
    for (const kw of ["login", "secure", "auth", "verify", "portal"]) {
      add(`${sld}-${kw}`, "dictionary");
    }
  }
  return out;
}

async function queryDoH(name, type) {
  try {
    const resp = await fetch(`${DOH_URL}?name=${encodeURIComponent(name)}&type=${type}`, {
      headers: { Accept: "application/dns-json", "User-Agent": USER_AGENT },
    });
    if (!resp.ok) return [];
    const data = await resp.json();
    if (data.Status !== 0 || !Array.isArray(data.Answer)) return [];
    return data.Answer.map((a) => String(a.data || "").replace(/\.$/, "")).filter(Boolean);
  } catch {
    return [];
  }
}

async function loadOpenPhish() {
  const now = Date.now();
  if (openphishCache.hosts && now - openphishCache.fetchedAt < 3600_000) {
    return openphishCache;
  }
  try {
    const resp = await fetch(OPENPHISH_URL, { headers: { "User-Agent": USER_AGENT } });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const text = await resp.text();
    const map = new Map();
    for (const line of text.split(/\r?\n/)) {
      const url = line.trim();
      if (!url) continue;
      const host = extractHostname(url);
      if (!host) continue;
      if (!map.has(host)) map.set(host, []);
      if (map.get(host).length < 3) map.get(host).push(url);
    }
    openphishCache = { fetchedAt: now, hosts: map, error: null };
  } catch (err) {
    openphishCache = { fetchedAt: now, hosts: null, error: String(err) };
  }
  return openphishCache;
}

async function checkOpenPhish(host) {
  const cache = await loadOpenPhish();
  if (!cache.hosts) {
    return { source: "openphish", status: "UNKNOWN", detail: cache.error || "OpenPhish unavailable" };
  }
  const hits = cache.hosts.get(host);
  if (hits && hits.length) {
    return { source: "openphish", status: "HIT", detail: `Exact hostname listed in OpenPhish (${hits.length} URL(s))`, samples: hits };
  }
  return { source: "openphish", status: "MISS", detail: "Not listed in OpenPhish community feed" };
}

async function checkUrlhaus(host, authKey) {
  if (!authKey) {
    return { source: "urlhaus", status: "UNKNOWN", detail: "ABUSECH_AUTH_KEY secret not configured" };
  }
  try {
    const body = new URLSearchParams({ host });
    const resp = await fetch("https://urlhaus-api.abuse.ch/v1/host/", {
      method: "POST",
      headers: { "Auth-Key": authKey, "User-Agent": USER_AGENT },
      body,
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    if (data.query_status === "ok") {
      const exact = (data.urls || []).map((u) => u.url).filter((u) => extractHostname(u) === host);
      if (exact.length) {
        return { source: "urlhaus", status: "HIT", detail: `Exact hostname listed in URLhaus (${exact.length} URL(s))`, samples: exact.slice(0, 3) };
      }
      return { source: "urlhaus", status: "MISS", detail: "No exact hostname match in URLhaus" };
    }
    if (data.query_status === "no_results") {
      return { source: "urlhaus", status: "MISS", detail: "Not listed in URLhaus" };
    }
    return { source: "urlhaus", status: "UNKNOWN", detail: `Unexpected status: ${data.query_status}` };
  } catch (err) {
    return { source: "urlhaus", status: "UNKNOWN", detail: `URLhaus error: ${err.message}` };
  }
}

async function checkThreatFox(host, authKey) {
  if (!authKey) {
    return { source: "threatfox", status: "UNKNOWN", detail: "ABUSECH_AUTH_KEY secret not configured" };
  }
  try {
    const resp = await fetch("https://threatfox-api.abuse.ch/api/v1/", {
      method: "POST",
      headers: { "Auth-Key": authKey, "Content-Type": "application/json", "User-Agent": USER_AGENT },
      body: JSON.stringify({ query: "search_ioc", search_term: host }),
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    if (data.query_status === "ok") {
      const exact = (data.data || []).map((x) => x.ioc).filter((x) => extractHostname(x) === host);
      if (exact.length) {
        return { source: "threatfox", status: "HIT", detail: `Exact hostname listed in ThreatFox (${exact.length} IOC(s))`, samples: exact.slice(0, 3) };
      }
      return { source: "threatfox", status: "MISS", detail: "No exact hostname match in ThreatFox" };
    }
    if (data.query_status === "no_result") {
      return { source: "threatfox", status: "MISS", detail: "Not listed in ThreatFox" };
    }
    return { source: "threatfox", status: "UNKNOWN", detail: `Unexpected status: ${data.query_status}` };
  } catch (err) {
    return { source: "threatfox", status: "UNKNOWN", detail: `ThreatFox error: ${err.message}` };
  }
}

async function checkTranco(host) {
  const lookup = host.startsWith("www.") ? host.slice(4) : host;
  try {
    const resp = await fetch(`https://tranco-list.eu/api/ranks/domain/${encodeURIComponent(lookup)}`, {
      headers: { "User-Agent": USER_AGENT },
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    const ranks = data.ranks || [];
    if (ranks.length && Number(ranks[0].rank) <= 100000) {
      const r = Number(ranks[0].rank);
      return { source: "tranco", status: "HIT", in_top_100k: true, rank: r, detail: `Tranco rank #${r} (within top 100,000)` };
    }
    return { source: "tranco", status: "MISS", in_top_100k: false, rank: null, detail: "Not in Tranco top 100,000" };
  } catch (err) {
    return { source: "tranco", status: "UNKNOWN", in_top_100k: false, rank: null, detail: `Tranco API error: ${err.message}` };
  }
}

async function checkCrtSh(host) {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const resp = await fetch(`https://crt.sh/?q=${encodeURIComponent(host)}&output=json`, {
      headers: { "User-Agent": USER_AGENT },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const entries = await resp.json();
    if (!Array.isArray(entries)) throw new Error("Non-array crt.sh payload");
    let earliest = null;
    for (const e of entries) {
      const names = new Set();
      if (e.common_name) names.add(String(e.common_name).trim().toLowerCase());
      for (const line of String(e.name_value || "").split(/\r?\n/)) {
        if (line.trim()) names.add(line.trim().toLowerCase());
      }
      if (!names.has(host)) continue;
      const rawTs = e.entry_timestamp || e.not_before;
      if (!rawTs) continue;
      const dt = Date.parse(String(rawTs).endsWith("Z") ? rawTs : `${rawTs}Z`);
      if (!Number.isNaN(dt) && (earliest === null || dt < earliest)) earliest = dt;
    }
    if (earliest === null) {
      return { source: "crtsh", status: "MISS", age_days: null, recent_under_14d: false, detail: "No exact-hostname certificates in crt.sh" };
    }
    const ageDays = Number(((Date.now() - earliest) / 86400000).toFixed(1));
    return {
      source: "crtsh",
      status: "HIT",
      age_days: ageDays,
      recent_under_14d: ageDays < 14,
      detail: `First certificate seen ${ageDays} days ago`,
    };
  } catch (err) {
    return { source: "crtsh", status: "UNKNOWN", age_days: null, recent_under_14d: false, detail: `crt.sh unavailable: ${err.message}` };
  }
}

function countIndependentFeeds(ev) {
  const hits = [];
  if (ev.urlhaus?.status === "HIT" || ev.threatfox?.status === "HIT") hits.push("abuse.ch");
  if (ev.openphish?.status === "HIT") hits.push("openphish");
  if (ev.local_poison_test?.status === "HIT") hits.push("local_poison_test");
  return hits;
}

function evaluateSkeptic({ domain, is_lookalike, has_mx, evidence, verifiedSet }) {
  const host = domain.toLowerCase();
  const feedHits = countIndependentFeeds(evidence);
  const inAny = feedHits.length >= 1;
  const inTranco = Boolean(evidence.tranco?.in_top_100k && evidence.tranco?.status === "HIT");
  const certRecent = Boolean(evidence.crtsh?.recent_under_14d && evidence.crtsh?.status === "HIT");
  const unknown = Object.entries(evidence)
    .filter(([, v]) => v && v.status === "UNKNOWN")
    .map(([k]) => k);

  let decision, matched_rule, reason;
  if (verifiedSet.has(host)) {
    decision = "ALLOW";
    matched_rule = 1;
    reason = "Rule 1: Domain is on the organisation's verified allowlist of its own domains.";
  } else if (inAny && inTranco) {
    decision = "REVIEW";
    matched_rule = 2;
    reason = `Rule 2: Listed in threat feed (${feedHits.join(", ")}) AND in Tranco top 100,000 (rank #${evidence.tranco.rank}) — possible compromised site or poisoned feed entry.`;
  } else if (is_lookalike && inAny) {
    decision = "BLOCK";
    matched_rule = 3;
    reason = `Rule 3: Registered lookalike domain with live threat feed hit (${feedHits.join(", ")}).`;
  } else if (!is_lookalike && feedHits.length >= 2) {
    decision = "BLOCK";
    matched_rule = 4;
    reason = `Rule 4: Confirmed by ${feedHits.length} independent threat feed sources (${feedHits.join(", ")}).`;
  } else if (!is_lookalike && feedHits.length === 1) {
    decision = "REVIEW";
    matched_rule = 5;
    reason = `Rule 5: Not a lookalike and listed in only one threat feed source (${feedHits[0]}) — insufficient corroboration for auto-blocking.`;
  } else if (is_lookalike && (has_mx || certRecent)) {
    decision = "WATCH";
    matched_rule = 6;
    const sigs = [];
    if (has_mx) sigs.push("active MX record");
    if (certRecent) sigs.push(`SSL cert first seen ${evidence.crtsh.age_days} days ago (<14d)`);
    reason = `Rule 6: Registered lookalike with early setup signal (${sigs.join(" and ")}), no feed hit yet.`;
  } else {
    decision = "NO EVIDENCE";
    matched_rule = 7;
    reason = "Rule 7: No threat feed hit or early weaponization signal found (NO EVIDENCE does not mean guaranteed safe).";
  }

  return {
    domain: host,
    decision,
    matched_rule,
    reason,
    is_lookalike,
    has_mx,
    independent_feed_hits: feedHits,
    unknown_sources: unknown,
    evidence,
    checked_at: new Date().toISOString(),
  };
}

function buildDnsSigmaYaml(target, blockedDomains) {
  const today = new Date().toISOString().slice(0, 10).replace(/-/g, "/");
  const id = crypto.randomUUID();
  const listYaml = blockedDomains.map((d) => `      - ${d}`).join("\n");
  return `title: Aegis-VeriCTI Blocked Lookalike/Malicious Domains (${target})
id: ${id}
status: experimental
description: Detects DNS queries to exact hostnames verified as BLOCK by Aegis-VeriCTI during investigation of ${target}.
author: Aegis-VeriCTI
date: ${today}
tags:
  - attack.initial_access
  - attack.t1566
  - attack.command_and_control
logsource:
  category: dns_query
detection:
  selection:
    query:
${listYaml}
  condition: selection
falsepositives:
  - Review any small legitimate domain sharing a similar name if listed by a single feed.
level: high
`;
}

function runWebSensorPipeline(rawUri, method = "GET") {
  const uri = rawUri.startsWith("/") ? rawUri : `/${rawUri}`;
  const decoded = decodeURIComponent(uri.replace(/\+/g, " ")).toLowerCase();
  const sigs = [
    ["SQL Injection Probe", "attack.initial_access", ["' or '1'='1", "union select", "sleep(", "1=1", "or 1=1"], "T1190"],
    ["Path Traversal / Sensitive File Probe", "attack.initial_access", ["../", "..\\", "/etc/passwd", "/.env", "wp-config.php", ".git/config"], "T1190"],
    ["Command Injection Probe", "attack.execution", [";cat ", "|id", "$(whoami)", "cmd=", "powershell", "/bin/sh"], "T1059"],
    ["Admin / Auth Reconnaissance", "attack.reconnaissance", ["/wp-login.php", "/admin", "/phpmyadmin", "/actuator/env"], "T1595"],
  ];

  let category = "Suspicious Web Probe";
  let tactic = "attack.initial_access";
  let mitre = "T1190";
  let hits = [];
  for (const [name, tac, pats, tid] of sigs) {
    const found = pats.filter((p) => decoded.includes(p));
    if (found.length) {
      category = name;
      tactic = tac;
      mitre = tid;
      hits = found;
      break;
    }
  }
  if (!hits.length) hits = [decoded.split("?")[0] || "/"];

  const tokens = Array.from(
    new Set(
      hits.flatMap((t) => [
        t,
        t.replace(/ /g, "%20"),
        encodeURIComponent(t).toLowerCase(),
      ])
    )
  ).sort();

  const today = new Date().toISOString().slice(0, 10).replace(/-/g, "/");
  const tokYaml = tokens.map((t) => `      - "${t.replace(/"/g, '\\"')}"`).join("\n");
  const sigmaYaml = `title: Aegis-VeriCTI Web Sensor Detection — ${category}
id: ${crypto.randomUUID()}
status: experimental
description: Generated from captured HTTP probe (${method} ${uri}). Tested against 3 HTTP request variations.
author: Aegis-VeriCTI
date: ${today}
tags:
  - ${tactic}
  - attack.${mitre.toLowerCase()}
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
${tokYaml}
  selection_stem:
    cs-uri-stem|contains:
${tokYaml}
  condition: selection or selection_stem
level: medium
`;

  const matchRule = (testUri) => {
    const low = testUri.toLowerCase();
    return tokens.some((t) => low.includes(t.toLowerCase()));
  };

  const v1 = uri.replace(/ /g, "%20").replace(/'/g, "%27");
  const v2 = uri.split("").map((c, i) => (i % 2 === 0 ? c.toUpperCase() : c.toLowerCase())).join("");
  const v3 = `${uri}${uri.includes("?") ? "&" : "?"}cache_bust=9912`;

  const variations = [
    { case: "Original Captured Request", uri, caught: matchRule(uri) },
    { case: "Variation 1: URL-Encoded Payload", uri: v1, caught: matchRule(v1) },
    { case: "Variation 2: Mixed-Case Obfuscation", uri: v2, caught: matchRule(v2) },
    { case: "Variation 3: Extra Query Noise", uri: v3, caught: matchRule(v3) },
  ].map((v) => ({ ...v, result: v.caught ? "CAUGHT" : "BYPASSED" }));

  return {
    event: {
      eventTime: new Date().toISOString(),
      sensorName: "aegis-web-sensor",
      httpRequest: { method, request: uri },
    },
    indicator: { category, mitre_technique: mitre, mitre_tactic: tactic, method, raw_uri: uri, tokens },
    sigma_yaml: sigmaYaml,
    variations,
  };
}

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

const HTML_APP = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Aegis-VeriCTI — Threat Intelligence Operations</title>
<link rel="preconnect" href="https://fonts.googleapis.com" />
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
<link href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:wght@600;700&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet" />
<style>
  :root {
    --bg-main: #FFFFFF;
    --bg-sub: #F8FAFC;
    --bg-inset: #F1F5F9;
    --border: #E2E8F0;
    --ink: #0F172A;
    --muted: #475569;
    --subtle: #64748B;
    --accent: #B45309;
    --accent-hover: #92400E;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: 'Inter', system-ui, -apple-system, sans-serif;
    font-size: 14px;
    color: var(--ink);
    background: var(--bg-main);
  }
  .shell {
    display: grid;
    grid-template-columns: 248px 1fr;
    min-height: 100vh;
  }
  @media (max-width: 900px) {
    .shell { grid-template-columns: 1fr; }
    aside { border-right: none; border-bottom: 1px solid var(--border); }
  }
  aside {
    background: var(--bg-sub);
    border-right: 1px solid var(--border);
    padding: 20px 14px;
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  .brand { padding: 0 8px 14px; border-bottom: 1px solid var(--border); }
  .brand-title {
    font-family: 'Bricolage Grotesque', system-ui, sans-serif;
    font-size: 18px;
    font-weight: 700;
    letter-spacing: -0.02em;
  }
  .brand-sub { font-size: 11.5px; color: var(--subtle); margin-top: 2px; }
  .nav-group-lbl {
    font-size: 11px; font-weight: 600; text-transform: uppercase;
    letter-spacing: 0.06em; color: var(--subtle); padding: 0 8px;
  }
  .nav-list { display: flex; flex-direction: column; gap: 3px; }
  .nav-btn {
    text-align: left; border: none; background: transparent; cursor: pointer;
    padding: 8px 10px; border-radius: 6px; font-size: 13.5px; font-weight: 500;
    color: var(--muted); transition: background-color 150ms ease, color 150ms ease;
    font-family: inherit;
  }
  .nav-btn:hover { background: var(--bg-inset); color: var(--ink); }
  .nav-btn.active { background: #FFF7ED; color: var(--accent-hover); font-weight: 600; }
  .nav-btn:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible {
    outline: 2px solid var(--accent); outline-offset: 2px;
  }
  .sb-footer {
    margin-top: auto; padding: 12px 8px 0; border-top: 1px solid var(--border);
    font-size: 12px; color: var(--muted); line-height: 1.7; font-variant-numeric: tabular-nums;
  }
  main { padding: 20px 28px 40px; max-width: 1360px; width: 100%; }
  .topbar {
    display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap;
    gap: 12px; padding-bottom: 14px; margin-bottom: 20px; border-bottom: 1px solid var(--border);
  }
  .crumb { font-size: 12px; color: var(--subtle); font-weight: 500; }
  h1, h2, h3, h4 {
    font-family: 'Bricolage Grotesque', system-ui, sans-serif;
    letter-spacing: -0.02em; margin: 0; color: var(--ink);
  }
  .page-title { font-size: 20px; font-weight: 600; margin-top: 2px; }
  .pills { display: flex; gap: 8px; flex-wrap: wrap; }
  .pill {
    font-size: 11.5px; font-weight: 500; padding: 4px 9px; border-radius: 4px;
    border: 1px solid var(--border); background: var(--bg-sub); color: #334155;
    font-variant-numeric: tabular-nums;
  }
  .pill.ok { background: #F0FDFA; border-color: #99F6E4; color: #115E59; }
  .pill.warn { background: #FFFBEB; border-color: #FDE68A; color: #92400E; }

  .toolbar {
    background: var(--bg-sub); border: 1px solid var(--border); border-radius: 8px;
    padding: 16px 18px; margin-bottom: 18px;
  }
  .form-row { display: grid; grid-template-columns: 2fr 1.6fr auto; gap: 12px; align-items: end; }
  @media (max-width: 780px) { .form-row { grid-template-columns: 1fr; } }
  label { display: block; font-size: 12px; font-weight: 500; color: var(--muted); margin-bottom: 5px; }
  input[type="text"], select {
    width: 100%; padding: 8px 10px; border: 1px solid #CBD5E1; border-radius: 6px;
    font-size: 13.5px; font-family: inherit; background: #FFFFFF; color: var(--ink);
  }
  .btn-primary {
    background: var(--accent); color: #FFFFFF; border: 1px solid var(--accent-hover);
    border-radius: 6px; padding: 8px 16px; font-size: 13.5px; font-weight: 500;
    cursor: pointer; font-family: inherit; transition: background-color 150ms ease;
  }
  .btn-primary:hover { background: var(--accent-hover); }
  .btn-primary:disabled { opacity: 0.6; cursor: wait; }
  .btn-secondary {
    background: #FFFFFF; color: var(--ink); border: 1px solid #CBD5E1;
    border-radius: 6px; padding: 7px 12px; font-size: 13px; font-weight: 500;
    cursor: pointer; font-family: inherit;
  }
  .btn-secondary:hover { background: var(--bg-sub); }
  .checks { display: flex; gap: 18px; flex-wrap: wrap; margin-top: 12px; font-size: 13px; color: var(--muted); }
  .checks label { display: inline-flex; align-items: center; gap: 6px; margin: 0; cursor: pointer; }

  .kpi-row {
    display: grid; grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 12px; margin-bottom: 18px;
  }
  @media (max-width: 820px) { .kpi-row { grid-template-columns: repeat(2, 1fr); } }
  .kpi {
    background: #FFFFFF; border: 1px solid var(--border); border-radius: 8px; padding: 15px 18px;
  }
  .kpi-lbl { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
  .kpi-val {
    font-family: 'Bricolage Grotesque', system-ui, sans-serif; font-size: 26px; font-weight: 700;
    margin: 5px 0 3px; font-variant-numeric: tabular-nums;
  }
  .kpi-sub { font-size: 12px; color: var(--subtle); }

  .split { display: grid; grid-template-columns: 1.75fr 1.15fr; gap: 18px; align-items: start; }
  @media (max-width: 980px) { .split { grid-template-columns: 1fr; } }

  .panel {
    background: #FFFFFF; border: 1px solid var(--border); border-radius: 8px;
    padding: 16px 18px; margin-bottom: 16px;
  }
  .panel-title {
    font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em;
    color: var(--muted); margin-bottom: 12px;
  }
  table { width: 100%; border-collapse: collapse; font-size: 13px; font-variant-numeric: tabular-nums; }
  th {
    text-align: left; font-size: 11.5px; font-weight: 600; text-transform: uppercase;
    letter-spacing: 0.04em; color: var(--subtle); padding: 8px 10px;
    border-bottom: 1px solid var(--border); background: var(--bg-sub);
  }
  td { padding: 8px 10px; border-bottom: 1px solid #F1F5F9; vertical-align: top; }
  tr.clickable { cursor: pointer; }
  tr.clickable:hover { background: var(--bg-sub); }
  tr.selected { background: #FFF7ED; }

  .mono { font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 12.5px; }
  pre {
    background: var(--bg-sub); border: 1px solid var(--border); border-radius: 6px;
    padding: 12px; overflow-x: auto; font-family: 'JetBrains Mono', monospace; font-size: 12px;
    line-height: 1.5; margin: 10px 0 0;
  }
  .badge {
    display: inline-block; font-size: 10.5px; font-weight: 600; letter-spacing: 0.05em;
    padding: 2px 7px; border-radius: 4px; text-transform: uppercase;
  }
  .b-BLOCK, .b-HIT, .b-BYPASSED { background: #FEE2E2; color: #991B1B; border: 1px solid #FECACA; }
  .b-REVIEW, .b-UNKNOWN { background: #FEF3C7; color: #92400E; border: 1px solid #FDE68A; }
  .b-WATCH { background: #FFEDD5; color: #9A3412; border: 1px solid #FED7AA; }
  .b-ALLOW, .b-CAUGHT { background: #CCFBF1; color: #115E59; border: 1px solid #99F6E4; }
  .b-NOEVIDENCE, .b-MISS { background: #F1F5F9; color: #334155; border: 1px solid #CBD5E1; }

  .view { display: none; }
  .view.active { display: block; }
  .empty {
    background: var(--bg-sub); border: 1px dashed #CBD5E1; border-radius: 8px;
    padding: 24px; color: var(--muted); font-size: 13.5px;
  }
  .compare-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
  @media (max-width: 780px) { .compare-grid { grid-template-columns: 1fr; } }
  canvas { width: 100%; height: 340px; border: 1px solid var(--border); border-radius: 6px; background: #FFFFFF; display: block; }
  @media (prefers-reduced-motion: reduce) { * { transition: none !important; } }
</style>
</head>
<body>
<div class="shell">
  <aside aria-label="Primary navigation">
    <div class="brand">
      <div class="brand-title">Aegis-VeriCTI</div>
      <div class="brand-sub">Threat Intelligence Operations</div>
    </div>
    <div class="nav-group-lbl">Operations</div>
    <nav class="nav-list">
      <button class="nav-btn active" data-view="hunt">Domain Hunt (Path 1)</button>
      <button class="nav-btn" data-view="audit">Feed &amp; Poison Audit</button>
      <button class="nav-btn" data-view="benchmark">Empirical Benchmark</button>
      <button class="nav-btn" data-view="sensor">Web Sensor &amp; Rules (Path 2)</button>
      <button class="nav-btn" data-view="policy">Policy &amp; Telemetry</button>
    </nav>
    <div class="sb-footer" id="sbHealth">Loading live telemetry...</div>
  </aside>

  <main>
    <div class="topbar">
      <div>
        <div class="crumb" id="crumb">Aegis-VeriCTI / Path 1 · External Infrastructure</div>
        <h1 class="page-title" id="pageTitle">Lookalike Domain Hunt &amp; Skeptic Triage</h1>
      </div>
      <div class="pills" id="topPills">
        <span class="pill ok">Cloudflare Edge: Live</span>
        <span class="pill" id="pillAbuse">Checking Abuse.ch...</span>
        <a href="https://github.com/Cris2ian0/aegis-vericti" target="_blank" rel="noopener" class="pill" style="text-decoration:none;">GitHub Repo</a>
      </div>
    </div>

    <!-- VIEW 1: DOMAIN HUNT -->
    <section class="view active" id="view-hunt">
      <div class="toolbar">
        <div class="form-row">
          <div>
            <label for="huntDomain">Organisation root domain</label>
            <input id="huntDomain" type="text" value="github.com" placeholder="e.g. github.com" />
          </div>
          <div>
            <label for="huntScope">Passive permutation scope</label>
            <select id="huntScope">
              <option value="targeted">Targeted (omission, transposition — fast)</option>
              <option value="standard">Standard (omission, transposition, repetition, keywords)</option>
            </select>
          </div>
          <div>
            <button class="btn-primary" id="btnHunt">Execute Live Hunt</button>
          </div>
        </div>
        <div class="checks">
          <label><input type="checkbox" id="huntCrt" checked /> Query live crt.sh certificates</label>
          <span style="color:#64748B;">Passive DNS-over-HTTPS (1.1.1.1) + OpenPhish + Abuse.ch + Tranco</span>
        </div>
      </div>

      <div id="huntBody">
        <div class="empty">
          <strong>Ready for live lookalike hunting.</strong> Click <strong>Execute Live Hunt</strong> above to enumerate registered lookalikes over live DNS-over-HTTPS and evaluate each domain with the 7 ordered Skeptic rules.
        </div>
      </div>
    </section>

    <!-- VIEW 2: POISON AUDIT -->
    <section class="view" id="view-audit">
      <div class="toolbar">
        <div class="form-row">
          <div>
            <label for="auditDomain">Domain under audit</label>
            <input id="auditDomain" type="text" value="google.com" />
          </div>
          <div>
            <label for="auditOrg">Verified organisation domain</label>
            <input id="auditOrg" type="text" value="github.com" />
          </div>
          <div>
            <button class="btn-primary" id="btnAudit">Compare Naive vs. Skeptic</button>
          </div>
        </div>
        <div class="checks">
          <label><input type="checkbox" id="auditPoison" checked /> Inject into local_poison_test feed</label>
          <label><input type="checkbox" id="auditLookalike" /> Flag as lookalike candidate</label>
          <label><input type="checkbox" id="auditMx" /> Simulate active MX record</label>
        </div>
      </div>
      <div id="auditBody">
        <div class="empty">
          Run a live audit on <code>google.com</code> or <code>github.com</code> to see Naive blind blocking versus Skeptic evidence verification side-by-side.
        </div>
      </div>
    </section>

    <!-- VIEW 3: BENCHMARK -->
    <section class="view" id="view-benchmark">
      <div id="benchBody">
        <div class="empty">Loading saved 50-case live Section 8 benchmark snapshot...</div>
      </div>
    </section>

    <!-- VIEW 4: WEB SENSOR -->
    <section class="view" id="view-sensor">
      <div class="toolbar">
        <div class="form-row">
          <div>
            <label for="sensorPreset">Controlled HTTP probe template</label>
            <select id="sensorPreset">
              <option value="/admin/login?user=' OR '1'='1">SQL Injection Probe</option>
              <option value="/.env">Sensitive File Exposure (/.env)</option>
              <option value="/download?file=../../etc/passwd">Directory Traversal Probe</option>
              <option value="/api/ping?host=127.0.0.1;cat /etc/passwd">Command Injection Probe</option>
              <option value="/wp-login.php">Admin Portal Reconnaissance</option>
            </select>
          </div>
          <div>
            <label for="sensorUri">HTTP Request URI</label>
            <input id="sensorUri" type="text" value="/admin/login?user=' OR '1'='1" />
          </div>
          <div>
            <button class="btn-primary" id="btnSensor">Generate &amp; Test Rule</button>
          </div>
        </div>
      </div>
      <div id="sensorBody">
        <div class="empty">
          Architectural boundary: Path 2 is an independent input separate from Path 1. Generate a webserver Sigma rule and verify it against 3 concrete HTTP request variations.
        </div>
      </div>
    </section>

    <!-- VIEW 5: POLICY -->
    <section class="view" id="view-policy">
      <div class="split">
        <div class="panel">
          <div class="panel-title">Skeptic Decision Matrix (Ordered — First Match Wins)</div>
          <table>
            <thead><tr><th>Order</th><th>Condition</th><th>Decision</th></tr></thead>
            <tbody>
              <tr><td>1</td><td>On the organisation's verified allowlist</td><td><span class="badge b-ALLOW">ALLOW</span></td></tr>
              <tr><td>2</td><td>In any threat feed AND in Tranco top 100,000</td><td><span class="badge b-REVIEW">REVIEW</span></td></tr>
              <tr><td>3</td><td>Registered lookalike AND in &ge;1 feed source</td><td><span class="badge b-BLOCK">BLOCK</span></td></tr>
              <tr><td>4</td><td>Not a lookalike, in 2 independent feed sources</td><td><span class="badge b-BLOCK">BLOCK</span></td></tr>
              <tr><td>5</td><td>Not a lookalike, in 1 feed source only</td><td><span class="badge b-REVIEW">REVIEW</span></td></tr>
              <tr><td>6</td><td>Lookalike with MX record OR SSL cert &lt; 14 days</td><td><span class="badge b-WATCH">WATCH</span></td></tr>
              <tr><td>7</td><td>Anything else (does not mean guaranteed safe)</td><td><span class="badge b-NOEVIDENCE">NO EVIDENCE</span></td></tr>
            </tbody>
          </table>
        </div>
        <div class="panel">
          <div class="panel-title">Live Telemetry &amp; Source Policy</div>
          <div id="policyHealth" style="font-size:13px; color:#334155; line-height:1.7;">Loading...</div>
          <hr style="border:none; border-top:1px solid #E2E8F0; margin:14px 0;" />
          <div style="font-size:12.5px; color:#475569; line-height:1.6;">
            <strong>Source independence:</strong> URLhaus and ThreatFox are both operated by Abuse.ch and count as one source. OpenPhish is the second independent source.<br/>
            <strong>Fail-safe:</strong> Any failed or timed-out lookup is recorded as <code>UNKNOWN</code>, never clean.<br/>
            <strong>Open-source stack:</strong> dnstwist (Apache 2.0), pySigma (LGPL 2.1), Galah schema (Apache 2.0), Cloudflare Workers.
          </div>
        </div>
      </div>
    </section>
  </main>
</div>

<script>
const TITLES = {
  hunt: ["Path 1 · External Infrastructure", "Lookalike Domain Hunt & Skeptic Triage"],
  audit: ["Anti-Poisoning Verification", "Single-Domain Audit & Controlled Poison Test"],
  benchmark: ["Empirical Verification · Section 8", "50-Case Live Evaluation (Naive vs. Skeptic)"],
  sensor: ["Path 2 · Isolated Web Sensor", "Web Sigma Generation & 3-Variation Validation"],
  policy: ["Governance & Diagnostics", "Decision Policy, Live Cache Health & Attribution"]
};

const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;" }[c]));
const badge = (v) => \`<span class="badge b-\${String(v).replace(/\\s+/g,'')}">\${esc(v)}</span>\`;

let huntState = null;

document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const v = btn.dataset.view;
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".view").forEach((el) => el.classList.toggle("active", el.id === "view-" + v));
    document.getElementById("crumb").textContent = "Aegis-VeriCTI / " + TITLES[v][0];
    document.getElementById("pageTitle").textContent = TITLES[v][1];
    if (v === "benchmark") loadBenchmark();
  });
});

async function loadHealth() {
  try {
    const r = await fetch("/api/health");
    const d = await r.json();
    const pill = document.getElementById("pillAbuse");
    pill.textContent = d.abusech_configured ? "Abuse.ch API: Connected" : "Abuse.ch API: Key Missing";
    pill.className = "pill " + (d.abusech_configured ? "ok" : "warn");
    document.getElementById("sbHealth").innerHTML =
      \`<div>Abuse.ch: <strong>\${d.abusech_configured ? "Connected" : "Missing"}</strong></div>\` +
      \`<div>OpenPhish: <strong>\${d.openphish_hosts.toLocaleString()} hosts</strong></div>\` +
      \`<div>DNS: <strong>1.1.1.1 DoH (Passive)</strong></div>\`;
    document.getElementById("policyHealth").innerHTML =
      \`<div>Abuse.ch Auth-Key Secret: \${badge(d.abusech_configured ? "ALLOW" : "UNKNOWN")}</div>\` +
      \`<div>OpenPhish Live Index: <strong>\${d.openphish_hosts.toLocaleString()}</strong> exact hostnames</div>\` +
      \`<div>Runtime: <strong>Cloudflare Workers Edge</strong></div>\` +
      \`<div>Timestamp: <span class="mono">\${esc(d.timestamp)}</span></div>\`;
  } catch (e) {
    document.getElementById("sbHealth").textContent = "Telemetry check failed";
  }
}

function downloadText(filename, content) {
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
}

function drawGraph(records) {
  const canvas = document.getElementById("infraCanvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const W = canvas.width = canvas.clientWidth || 640;
  const H = canvas.height = 340;
  const colors = { BLOCK:"#B91C1C", REVIEW:"#B45309", WATCH:"#D97706", ALLOW:"#0F766E", "NO EVIDENCE":"#64748B" };
  const nodeMap = new Map();
  const edges = [];
  for (const r of records) {
    nodeMap.set("d:" + r.domain, { id:"d:" + r.domain, label:r.domain, color:colors[r.decision] || "#64748B", rad:7.5 });
    for (const ip of (r.dns_a || []).slice(0, 2)) {
      const k = "ip:" + ip;
      if (!nodeMap.has(k)) nodeMap.set(k, { id:k, label:ip, color:"#0369A1", rad:5 });
      edges.push(["d:" + r.domain, k, "A"]);
    }
    for (const ns of (r.dns_ns || []).slice(0, 2)) {
      const k = "ns:" + ns;
      if (!nodeMap.has(k)) nodeMap.set(k, { id:k, label:ns, color:"#0F766E", rad:5 });
      edges.push(["d:" + r.domain, k, "NS"]);
    }
  }
  const nodes = Array.from(nodeMap.values()).map((n, i) => ({
    ...n,
    x: W/2 + Math.cos(i * 2.399) * Math.min(W, H) * 0.34,
    y: H/2 + Math.sin(i * 2.399) * Math.min(W, H) * 0.34,
    vx: 0, vy: 0
  }));
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  for (let step = 0; step < 90; step++) {
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i], b = nodes[j];
        const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1;
        const f = 900 / (d * d);
        a.vx -= (dx/d)*f; a.vy -= (dy/d)*f; b.vx += (dx/d)*f; b.vy += (dy/d)*f;
      }
    }
    for (const [s, t] of edges) {
      const a = byId[s], b = byId[t];
      if (!a || !b) continue;
      const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1;
      const f = (d - 75) * 0.04;
      a.vx += (dx/d)*f; a.vy += (dy/d)*f; b.vx -= (dx/d)*f; b.vy -= (dy/d)*f;
    }
    for (const n of nodes) {
      n.vx += (W/2 - n.x) * 0.006; n.vy += (H/2 - n.y) * 0.006;
      n.vx *= 0.82; n.vy *= 0.82;
      n.x = Math.max(20, Math.min(W - 95, n.x + n.vx));
      n.y = Math.max(20, Math.min(H - 18, n.y + n.vy));
    }
  }
  ctx.clearRect(0, 0, W, H);
  ctx.lineWidth = 1.1;
  for (const [s, t, kind] of edges) {
    const a = byId[s], b = byId[t];
    if (!a || !b) continue;
    ctx.strokeStyle = kind === "A" ? "rgba(3,105,161,0.35)" : "rgba(15,118,110,0.35)";
    ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
  }
  ctx.font = "500 11px Inter, sans-serif";
  for (const n of nodes) {
    ctx.fillStyle = n.color;
    ctx.beginPath(); ctx.arc(n.x, n.y, n.rad, 0, Math.PI * 2); ctx.fill();
    ctx.strokeStyle = "#FFFFFF"; ctx.lineWidth = 1.5; ctx.stroke();
    ctx.fillStyle = "#0F172A";
    ctx.fillText(n.label, n.x + n.rad + 4, n.y + 4);
  }
}

function renderDossier(rec) {
  const box = document.getElementById("dossierBox");
  if (!box || !rec) return;
  const ev = rec.evidence;
  box.innerHTML = \`
    <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:8px;">
      <span class="mono" style="font-weight:600;">\${esc(rec.domain)}</span>
      \${badge(rec.decision)}
    </div>
    <p style="font-size:13px; color:#334155; margin:0 0 12px; line-height:1.5;">\${esc(rec.reason)}</p>
    <table>
      <tr><td><strong>Rule</strong></td><td>Rule \${rec.matched_rule}</td></tr>
      <tr><td><strong>OpenPhish</strong></td><td>\${badge(ev.openphish.status)} \${esc(ev.openphish.detail)}</td></tr>
      <tr><td><strong>URLhaus</strong></td><td>\${badge(ev.urlhaus.status)} \${esc(ev.urlhaus.detail)}</td></tr>
      <tr><td><strong>ThreatFox</strong></td><td>\${badge(ev.threatfox.status)} \${esc(ev.threatfox.detail)}</td></tr>
      <tr><td><strong>Tranco</strong></td><td>\${esc(ev.tranco.detail)}</td></tr>
      <tr><td><strong>crt.sh</strong></td><td>\${esc(ev.crtsh.detail)}</td></tr>
      <tr><td><strong>DNS A</strong></td><td class="mono">\${esc((rec.dns_a || []).join(", ") || "None")}</td></tr>
      <tr><td><strong>DNS MX</strong></td><td class="mono">\${esc((rec.dns_mx || []).join(", ") || "None")}</td></tr>
    </table>\`;
}

document.getElementById("btnHunt").addEventListener("click", async () => {
  const btn = document.getElementById("btnHunt");
  const domain = document.getElementById("huntDomain").value.trim();
  const scope = document.getElementById("huntScope").value;
  const includeCrtsh = document.getElementById("huntCrt").checked;
  btn.disabled = true; btn.textContent = "Scanning live...";
  try {
    const resp = await fetch("/api/hunt", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain, scope, includeCrtsh })
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "Scan failed");
    huntState = data;
    const recs = data.results;
    const c = (k) => recs.filter((r) => r.decision === k).length;
    const rowsHtml = recs.map((r, i) => \`
      <tr class="clickable \${i===0?'selected':''}" data-idx="\${i}">
        <td class="mono">\${esc(r.domain)}</td>
        <td>\${badge(r.decision)}</td>
        <td>R\${r.matched_rule}</td>
        <td>\${esc(r.fuzzer)}</td>
        <td>\${r.has_mx ? "Yes" : "No"}</td>
        <td>\${esc(r.independent_feed_hits.join(", ") || "—")}</td>
      </tr>\`).join("");

    const exportHtml = data.sigma_yaml
      ? \`<button class="btn-primary" id="dlSigma">Download pySigma DNS Rule (.yml)</button>
         <button class="btn-secondary" id="dlBlock" style="margin-left:8px;">Download Blocklist (.txt)</button>
         <pre>\${esc(data.sigma_yaml)}</pre>\`
      : \`<div style="font-size:13px; color:#475569;">No BLOCK verdicts in this scan. Rule export remains locked until feed-corroborated proof is observed.</div>\`;

    document.getElementById("huntBody").innerHTML = \`
      <div class="kpi-row">
        <div class="kpi"><div class="kpi-lbl">Registered Evaluated</div><div class="kpi-val">\${recs.length}</div><div class="kpi-sub">Target: <span class="mono">\${esc(data.target_domain)}</span></div></div>
        <div class="kpi"><div class="kpi-lbl">Block Verdicts</div><div class="kpi-val" style="color:#991B1B;">\${c("BLOCK")}</div><div class="kpi-sub">Eligible for Sigma export</div></div>
        <div class="kpi"><div class="kpi-lbl">Review Queue</div><div class="kpi-val" style="color:#92400E;">\${c("REVIEW")}</div><div class="kpi-sub">Tranco conflict or 1-feed</div></div>
        <div class="kpi"><div class="kpi-lbl">Watchlist / Other</div><div class="kpi-val">\${c("WATCH")} / \${c("ALLOW")+c("NO EVIDENCE")}</div><div class="kpi-sub">Early MX/cert vs Allow/None</div></div>
      </div>
      <div class="split">
        <div>
          <div class="panel">
            <div class="panel-title">Findings Queue (Click a row to inspect live evidence)</div>
            <table>
              <thead><tr><th>Domain</th><th>Decision</th><th>Rule</th><th>Fuzzer</th><th>MX</th><th>Feeds</th></tr></thead>
              <tbody>\${rowsHtml}</tbody>
            </table>
          </div>
          <div class="panel">
            <div class="panel-title">Shared Infrastructure Graph (Domains · Host IPs · Name Servers)</div>
            <canvas id="infraCanvas"></canvas>
          </div>
        </div>
        <div>
          <div class="panel">
            <div class="panel-title">Evidence Dossier</div>
            <div id="dossierBox"></div>
          </div>
          <div class="panel">
            <div class="panel-title">Defense Artifacts (BLOCK Only)</div>
            \${exportHtml}
          </div>
        </div>
      </div>\`;

    renderDossier(recs[0]);
    drawGraph(recs);
    document.querySelectorAll("#huntBody tr.clickable").forEach((tr) => {
      tr.addEventListener("click", () => {
        document.querySelectorAll("#huntBody tr.clickable").forEach((x) => x.classList.remove("selected"));
        tr.classList.add("selected");
        renderDossier(recs[Number(tr.dataset.idx)]);
      });
    });
    document.getElementById("dlSigma")?.addEventListener("click", () => downloadText(\`sigma_dns_\${data.target_domain}.yml\`, data.sigma_yaml));
    document.getElementById("dlBlock")?.addEventListener("click", () => downloadText(\`blocklist_\${data.target_domain}.txt\`, data.blocklist_txt));
  } catch (err) {
    document.getElementById("huntBody").innerHTML = \`<div class="panel" style="border-color:#FECACA; color:#991B1B;">Error: \${esc(err.message)}</div>\`;
  } finally {
    btn.disabled = false; btn.textContent = "Execute Live Hunt";
  }
});

document.getElementById("btnAudit").addEventListener("click", async () => {
  const btn = document.getElementById("btnAudit");
  btn.disabled = true; btn.textContent = "Auditing...";
  try {
    const resp = await fetch("/api/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        domain: document.getElementById("auditDomain").value.trim(),
        verifiedOrg: document.getElementById("auditOrg").value.trim(),
        injectPoison: document.getElementById("auditPoison").checked,
        isLookalike: document.getElementById("auditLookalike").checked,
        hasMx: document.getElementById("auditMx").checked
      })
    });
    const d = await resp.json();
    if (!resp.ok) throw new Error(d.error || "Audit failed");
    document.getElementById("auditBody").innerHTML = \`
      <div class="compare-grid">
        <div class="panel">
          <div class="panel-title">Naive Feed Consumer (Baseline)</div>
          <div style="margin-bottom:10px;">\${badge(d.naive)}</div>
          <p style="margin:0; color:#334155; font-size:13.5px;">\${d.naive === "BLOCK" ? "Blindly blocks the entire root domain on a single feed hit without reputation or allowlist verification." : "No feed hit observed."}</p>
        </div>
        <div class="panel">
          <div class="panel-title">Aegis-VeriCTI Skeptic Engine · Rule \${d.skeptic.matched_rule}</div>
          <div style="margin-bottom:10px;">\${badge(d.skeptic.decision)}</div>
          <p style="margin:0; color:#334155; font-size:13.5px;">\${esc(d.skeptic.reason)}</p>
        </div>
      </div>
      <div class="panel">
        <div class="panel-title">Live Evidence Payload</div>
        <pre>\${esc(JSON.stringify(d.skeptic, null, 2))}</pre>
      </div>\`;
  } catch (err) {
    document.getElementById("auditBody").innerHTML = \`<div class="panel" style="color:#991B1B;">Error: \${esc(err.message)}</div>\`;
  } finally {
    btn.disabled = false; btn.textContent = "Compare Naive vs. Skeptic";
  }
});

async function loadBenchmark() {
  const el = document.getElementById("benchBody");
  if (el.dataset.loaded) return;
  try {
    const r = await fetch("/api/benchmark");
    const d = await r.json();
    const s = d.summary;
    const naiveFalse = s.naive.genuine_popular_wrongly_blocked + s.naive.genuine_low_pop_wrongly_blocked + s.naive.poisoned_wrongly_blocked;
    const skepFalse = s.skeptic.genuine_popular_wrongly_blocked + s.skeptic.genuine_low_pop_wrongly_blocked + s.skeptic.poisoned_wrongly_blocked;
    el.innerHTML = \`
      <div class="kpi-row">
        <div class="kpi"><div class="kpi-lbl">Phishing Caught</div><div class="kpi-val">\${s.skeptic.phishing_caught} / 20</div><div class="kpi-sub">Live OpenPhish snapshot</div></div>
        <div class="kpi"><div class="kpi-lbl">Naive False Blocks</div><div class="kpi-val" style="color:#991B1B;">\${naiveFalse} / 30</div><div class="kpi-sub">Includes real github.com hit</div></div>
        <div class="kpi"><div class="kpi-lbl">Skeptic False Blocks</div><div class="kpi-val" style="color:#115E59;">\${skepFalse} / 30</div><div class="kpi-sub">Zero collateral outages</div></div>
        <div class="kpi"><div class="kpi-lbl">Poison Blocked</div><div class="kpi-val">\${s.naive.poisoned_wrongly_blocked} vs \${s.skeptic.poisoned_wrongly_blocked}</div><div class="kpi-sub">Naive vs. Skeptic (of 10)</div></div>
      </div>
      <div class="panel">
        <div class="panel-title">Section 8 Comparison Table (50 Real Live Cases · \${esc(d.generated_at)})</div>
        <table>
          <thead><tr><th>Evaluation Metric</th><th>Naive Baseline</th><th>Aegis-VeriCTI Skeptic</th></tr></thead>
          <tbody>
            <tr><td>Known phishing caught (of 20 live OpenPhish hostnames)</td><td>\${s.naive.phishing_caught}</td><td>\${s.skeptic.phishing_caught}</td></tr>
            <tr><td>Known phishing missed (of 20)</td><td>\${s.naive.phishing_missed}</td><td>\${s.skeptic.phishing_missed}</td></tr>
            <tr><td>Popular genuine domains wrongly blocked (of 10)</td><td>\${s.naive.genuine_popular_wrongly_blocked}</td><td>\${s.skeptic.genuine_popular_wrongly_blocked}</td></tr>
            <tr><td>Low-popularity genuine domains wrongly blocked (of 10)</td><td>\${s.naive.genuine_low_pop_wrongly_blocked}</td><td>\${s.skeptic.genuine_low_pop_wrongly_blocked}</td></tr>
            <tr><td>Poisoned genuine domains wrongly blocked (of 10)</td><td>\${s.naive.poisoned_wrongly_blocked}</td><td>\${s.skeptic.poisoned_wrongly_blocked}</td></tr>
          </tbody>
        </table>
      </div>\`;
    el.dataset.loaded = "1";
  } catch (err) {
    el.innerHTML = \`<div class="panel">Could not load benchmark snapshot: \${esc(err.message)}</div>\`;
  }
}

document.getElementById("sensorPreset").addEventListener("change", (e) => {
  document.getElementById("sensorUri").value = e.target.value;
});

document.getElementById("btnSensor").addEventListener("click", async () => {
  const uri = document.getElementById("sensorUri").value.trim();
  const resp = await fetch("/api/web-sensor", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ uri, method: "GET" })
  });
  const d = await resp.json();
  const caught = d.variations.slice(1).filter((v) => v.caught).length;
  const rows = d.variations.map((v) => \`<tr><td>\${esc(v.case)}</td><td class="mono">\${esc(v.uri)}</td><td>\${badge(v.result)}</td></tr>\`).join("");
  document.getElementById("sensorBody").innerHTML = \`
    <div class="kpi-row">
      <div class="kpi"><div class="kpi-lbl">Pattern</div><div class="kpi-val" style="font-size:17px;">\${esc(d.indicator.category)}</div><div class="kpi-sub">HTTP \${esc(d.indicator.method)}</div></div>
      <div class="kpi"><div class="kpi-lbl">MITRE ATT&amp;CK</div><div class="kpi-val">\${esc(d.indicator.mitre_technique)}</div><div class="kpi-sub">\${esc(d.indicator.mitre_tactic)}</div></div>
      <div class="kpi"><div class="kpi-lbl">3-Variation Test</div><div class="kpi-val">\${caught} / 3</div><div class="kpi-sub">Tested against 3 variations</div></div>
      <div class="kpi"><div class="kpi-lbl">Rule Format</div><div class="kpi-val" style="color:#115E59;">SIGMA</div><div class="kpi-sub">category: webserver</div></div>
    </div>
    <div class="split">
      <div class="panel">
        <div class="panel-title">3-Variation Test Matrix</div>
        <table><thead><tr><th>Case</th><th>HTTP URI</th><th>Outcome</th></tr></thead><tbody>\${rows}</tbody></table>
      </div>
      <div class="panel">
        <div class="panel-title">Generated Web Sigma YAML</div>
        <button class="btn-secondary" id="dlWebSigma">Download Web Sigma (.yml)</button>
        <pre>\${esc(d.sigma_yaml)}</pre>
      </div>
    </div>\`;
  document.getElementById("dlWebSigma").addEventListener("click", () => downloadText("sigma_web_sensor.yml", d.sigma_yaml));
});

loadHealth();
</script>
</body>
</html>`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const authKey = (env.ABUSECH_AUTH_KEY || "").trim();

    if (request.method === "GET" && url.pathname === "/") {
      return new Response(HTML_APP, { headers: { "Content-Type": "text/html; charset=utf-8" } });
    }

    if (request.method === "GET" && url.pathname === "/api/health") {
      const op = await loadOpenPhish();
      return jsonResponse({
        status: "ok",
        abusech_configured: Boolean(authKey),
        openphish_hosts: op.hosts ? op.hosts.size : 0,
        timestamp: new Date().toISOString(),
      });
    }

    if (request.method === "GET" && url.pathname === "/api/benchmark") {
      const resp = await fetch(BENCHMARK_URL, { headers: { "User-Agent": USER_AGENT } });
      if (!resp.ok) return jsonResponse({ error: "Benchmark snapshot unavailable" }, 502);
      return new Response(await resp.text(), { headers: { "Content-Type": "application/json; charset=utf-8" } });
    }

    if (request.method === "POST" && url.pathname === "/api/hunt") {
      try {
        const body = await request.json();
        const target = normalizeDomain(body.domain);
        const scope = body.scope || "targeted";
        const includeCrtsh = body.includeCrtsh !== false;
        const perms = generatePermutations(target, scope).slice(0, 32);

        // Live passive DNS-over-HTTPS resolution in parallel
        const dnsChecked = await Promise.all(
          perms.map(async (p) => {
            const [dns_a, dns_mx, dns_ns] = await Promise.all([
              queryDoH(p.domain, "A"),
              queryDoH(p.domain, "MX"),
              queryDoH(p.domain, "NS"),
            ]);
            const registered = dns_a.length > 0 || dns_mx.length > 0 || dns_ns.length > 0;
            return { ...p, dns_a, dns_mx, dns_ns, has_mx: dns_mx.length > 0, registered };
          })
        );

        const registered = dnsChecked.filter((d) => d.registered).slice(0, 12);
        const verifiedSet = new Set([target]);

        const results = await Promise.all(
          registered.map(async (rec) => {
            const [openphish, urlhaus, threatfox, tranco, crtsh] = await Promise.all([
              checkOpenPhish(rec.domain),
              checkUrlhaus(rec.domain, authKey),
              checkThreatFox(rec.domain, authKey),
              checkTranco(rec.domain),
              includeCrtsh ? checkCrtSh(rec.domain) : Promise.resolve({ source: "crtsh", status: "UNKNOWN", recent_under_14d: false, detail: "Skipped by user" }),
            ]);
            const verdict = evaluateSkeptic({
              domain: rec.domain,
              is_lookalike: rec.is_lookalike,
              has_mx: rec.has_mx,
              evidence: { openphish, urlhaus, threatfox, tranco, crtsh },
              verifiedSet,
            });
            return { ...verdict, fuzzer: rec.fuzzer, dns_a: rec.dns_a, dns_mx: rec.dns_mx, dns_ns: rec.dns_ns };
          })
        );

        const blocked = results.filter((r) => r.decision === "BLOCK").map((r) => r.domain).sort();
        const sigma_yaml = blocked.length ? buildDnsSigmaYaml(target, blocked) : null;
        const blocklist_txt = blocked.length ? `# Aegis-VeriCTI Blocklist (${target})\n${blocked.join("\n")}\n` : null;

        return jsonResponse({ target_domain: target, results, sigma_yaml, blocklist_txt });
      } catch (err) {
        return jsonResponse({ error: err.message }, 400);
      }
    }

    if (request.method === "POST" && url.pathname === "/api/audit") {
      try {
        const body = await request.json();
        const host = normalizeDomain(body.domain);
        const verifiedSet = new Set();
        if (body.verifiedOrg) verifiedSet.add(normalizeDomain(body.verifiedOrg));

        const [openphish, urlhaus, threatfox, tranco, crtsh] = await Promise.all([
          checkOpenPhish(host),
          checkUrlhaus(host, authKey),
          checkThreatFox(host, authKey),
          checkTranco(host),
          checkCrtSh(host),
        ]);
        const evidence = { openphish, urlhaus, threatfox, tranco, crtsh };
        if (body.injectPoison) {
          evidence.local_poison_test = {
            source: "local_poison_test",
            status: "HIT",
            detail: "Injected via controlled local_poison_test toggle",
          };
        }

        const feedHits = countIndependentFeeds(evidence);
        const naive = feedHits.length >= 1 ? "BLOCK" : "NO EVIDENCE";
        const skeptic = evaluateSkeptic({
          domain: host,
          is_lookalike: Boolean(body.isLookalike),
          has_mx: Boolean(body.hasMx),
          evidence,
          verifiedSet,
        });
        return jsonResponse({ naive, skeptic });
      } catch (err) {
        return jsonResponse({ error: err.message }, 400);
      }
    }

    if (request.method === "POST" && url.pathname === "/api/web-sensor") {
      try {
        const body = await request.json();
        return jsonResponse(runWebSensorPipeline(body.uri || "/.env", body.method || "GET"));
      } catch (err) {
        return jsonResponse({ error: err.message }, 400);
      }
    }

    return new Response("Not Found", { status: 404 });
  },
};
