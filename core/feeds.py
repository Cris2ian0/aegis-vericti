"""
Step 2: Live Threat Intelligence & Reputation Connectors.

Live sources:
- Abuse.ch URLhaus API (requires free Auth-Key in .env -> ABUSECH_AUTH_KEY)
- Abuse.ch ThreatFox API (requires free Auth-Key in .env -> ABUSECH_AUTH_KEY)
  NOTE: URLhaus + ThreatFox count as ONE source (same operator: abuse.ch).
- OpenPhish Community Feed (independent 2nd source, updated every 12h)
- Tranco Top-1M Popularity List (top 100,000 exact-domain reputation check)
- crt.sh Certificate Transparency logs (live SSL certificate age check)

Design guarantees:
- Every failed/timed-out/unauthenticated lookup returns status 'UNKNOWN', NEVER 'MISS'.
- All threat feed matches use exact hostname matching (no blanket subdomain blocking).
- Local disk cache in data/cache/ prevents rate-limit abuse and speeds up repeat runs.
"""

from __future__ import annotations

import csv
import io
import json
import os
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CACHE_DIR = PROJECT_ROOT / "data" / "cache"

OPENPHISH_URLS = [
    "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
    "https://openphish.com/feed.txt",
]
TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"
URLHAUS_HOST_API = "https://urlhaus-api.abuse.ch/v1/host/"
THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"
CRTSH_API = "https://crt.sh/"

USER_AGENT = "Aegis-VeriCTI/1.0 (Academic CTI Project; non-commercial)"


def _extract_hostname(raw: str) -> str | None:
    """Extract lowercase exact hostname from a URL, host:port, or domain string."""
    text = (raw or "").strip().lower()
    if not text:
        return None
    if "://" in text:
        parsed = urlparse(text)
        host = parsed.hostname
    else:
        host = text.split("/")[0].split(":")[0]
    if not host:
        return None
    return host.rstrip(".")


def _is_cache_fresh(path: Path, ttl_seconds: int) -> bool:
    if not path.exists():
        return False
    age = time.time() - path.stat().st_mtime
    return age < ttl_seconds


class LiveFeedsClient:
    """Fetches, caches, and queries live CTI feeds with strict UNKNOWN error handling."""

    def __init__(
        self,
        cache_dir: Path = CACHE_DIR,
        abusech_auth_key: str | None = None,
        timeout: int = 20,
    ) -> None:
        load_dotenv(PROJECT_ROOT / ".env")
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.abusech_auth_key = (
            abusech_auth_key
            if abusech_auth_key is not None
            else os.getenv("ABUSECH_AUTH_KEY", "").strip()
        )
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})

        self._openphish_map: dict[str, list[str]] | None = None
        self._openphish_error: str | None = None
        self._tranco_map: dict[str, int] | None = None
        self._tranco_error: str | None = None
        self._urlhaus_cache: dict[str, Any] = self._load_json_cache("urlhaus_hosts.json")
        self._threatfox_cache: dict[str, Any] = self._load_json_cache("threatfox_hosts.json")
        self._crtsh_cache: dict[str, Any] = self._load_json_cache("crtsh_hosts.json")

    def _load_json_cache(self, filename: str) -> dict[str, Any]:
        path = self.cache_dir / filename
        if not path.exists():
            return {}
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _save_json_cache(self, filename: str, data: dict[str, Any]) -> None:
        path = self.cache_dir / filename
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    # ------------------------------------------------------------------
    # 1. OpenPhish Community Feed (Independent Source #2)
    # ------------------------------------------------------------------
    def load_openphish(self, force_refresh: bool = False, ttl_seconds: int = 6 * 3600) -> None:
        """Download and index the live OpenPhish community feed by exact hostname."""
        if self._openphish_map is not None and not force_refresh:
            return

        cache_file = self.cache_dir / "openphish_feed.json"
        if not force_refresh and _is_cache_fresh(cache_file, ttl_seconds):
            try:
                cached = json.loads(cache_file.read_text(encoding="utf-8"))
                self._openphish_map = cached.get("hosts", {})
                self._openphish_error = None
                return
            except Exception:
                pass

        last_err = "Unknown error"
        for url in OPENPHISH_URLS:
            try:
                resp = self.session.get(url, timeout=self.timeout)
                resp.raise_for_status()
                hosts: dict[str, list[str]] = {}
                for line in resp.text.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    host = _extract_hostname(line)
                    if not host:
                        continue
                    hosts.setdefault(host, [])
                    if len(hosts[host]) < 5:
                        hosts[host].append(line)

                payload = {
                    "fetched_at": datetime.now(timezone.utc).isoformat(),
                    "source_url": url,
                    "host_count": len(hosts),
                    "hosts": hosts,
                }
                cache_file.write_text(json.dumps(payload), encoding="utf-8")
                self._openphish_map = hosts
                self._openphish_error = None
                return
            except Exception as exc:
                last_err = f"{url}: {exc}"

        self._openphish_map = None
        self._openphish_error = f"OpenPhish fetch failed ({last_err})"

    def get_openphish_hosts(self, limit: int = 50) -> list[str]:
        """Return live hostnames currently listed in OpenPhish (for testing/benchmarking)."""
        self.load_openphish()
        if not self._openphish_map:
            return []
        return list(self._openphish_map.keys())[:limit]

    def check_openphish(self, hostname: str) -> dict[str, Any]:
        host = _extract_hostname(hostname) or hostname.lower()
        self.load_openphish()
        if self._openphish_map is None:
            return {
                "source": "openphish",
                "status": "UNKNOWN",
                "detail": self._openphish_error or "OpenPhish unavailable",
            }
        matches = self._openphish_map.get(host)
        if matches:
            return {
                "source": "openphish",
                "status": "HIT",
                "detail": f"Exact hostname listed in OpenPhish ({len(matches)} URL(s))",
                "samples": matches[:3],
            }
        return {
            "source": "openphish",
            "status": "MISS",
            "detail": "Not listed in OpenPhish community feed",
        }

    # ------------------------------------------------------------------
    # 2. Tranco Top-100K Popularity Baseline
    # ------------------------------------------------------------------
    def load_tranco(self, force_refresh: bool = False, ttl_seconds: int = 24 * 3600) -> None:
        """Download and cache the live Tranco Top-100,000 list."""
        if self._tranco_map is not None and not force_refresh:
            return

        cache_file = self.cache_dir / "tranco_top100k.json"
        if not force_refresh and _is_cache_fresh(cache_file, ttl_seconds):
            try:
                cached = json.loads(cache_file.read_text(encoding="utf-8"))
                self._tranco_map = cached.get("ranks", {})
                self._tranco_error = None
                return
            except Exception:
                pass

        try:
            resp = self.session.get(TRANCO_ZIP_URL, timeout=max(self.timeout, 30))
            resp.raise_for_status()
            ranks: dict[str, int] = {}
            with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
                csv_name = zf.namelist()[0]
                with zf.open(csv_name) as f:
                    reader = csv.reader(io.TextIOWrapper(f, encoding="utf-8"))
                    for row in reader:
                        if len(row) < 2:
                            continue
                        rank = int(row[0])
                        if rank > 100_000:
                            break
                        domain = row[1].strip().lower().rstrip(".")
                        ranks[domain] = rank

            payload = {
                "fetched_at": datetime.now(timezone.utc).isoformat(),
                "source_url": TRANCO_ZIP_URL,
                "count": len(ranks),
                "ranks": ranks,
            }
            cache_file.write_text(json.dumps(payload), encoding="utf-8")
            self._tranco_map = ranks
            self._tranco_error = None
        except Exception as exc:
            self._tranco_map = None
            self._tranco_error = f"Tranco fetch failed: {exc}"

    def check_tranco(self, hostname: str) -> dict[str, Any]:
        host = _extract_hostname(hostname) or hostname.lower()
        self.load_tranco()
        if self._tranco_map is None:
            return {
                "source": "tranco",
                "status": "UNKNOWN",
                "in_top_100k": False,
                "rank": None,
                "detail": self._tranco_error or "Tranco unavailable",
            }

        rank = self._tranco_map.get(host)
        if rank is None and host.startswith("www."):
            rank = self._tranco_map.get(host[4:])

        if rank is not None and rank <= 100_000:
            return {
                "source": "tranco",
                "status": "HIT",
                "in_top_100k": True,
                "rank": rank,
                "detail": f"Tranco rank #{rank} (within top 100,000)",
            }
        return {
            "source": "tranco",
            "status": "MISS",
            "in_top_100k": False,
            "rank": None,
            "detail": "Not in Tranco top 100,000",
        }

    # ------------------------------------------------------------------
    # 3. Abuse.ch URLhaus (Part of Abuse.ch Source #1)
    # ------------------------------------------------------------------
    def check_urlhaus(self, hostname: str, ttl_seconds: int = 6 * 3600) -> dict[str, Any]:
        host = _extract_hostname(hostname) or hostname.lower()
        if not self.abusech_auth_key:
            return {
                "source": "urlhaus",
                "status": "UNKNOWN",
                "detail": "ABUSECH_AUTH_KEY not set in .env (get a free key at https://auth.abuse.ch)",
            }

        cached = self._urlhaus_cache.get(host)
        if cached and (time.time() - cached.get("_ts", 0) < ttl_seconds):
            return {k: v for k, v in cached.items() if k != "_ts"}

        try:
            resp = self.session.post(
                URLHAUS_HOST_API,
                data={"host": host},
                headers={"Auth-Key": self.abusech_auth_key},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json()
            qstatus = data.get("query_status")
            if qstatus == "ok":
                urls = data.get("urls") or []
                exact_urls = [
                    u.get("url")
                    for u in urls
                    if _extract_hostname(u.get("url", "")) == host
                ]
                if exact_urls:
                    res = {
                        "source": "urlhaus",
                        "status": "HIT",
                        "detail": f"Exact hostname listed in URLhaus ({len(exact_urls)} URL(s))",
                        "samples": exact_urls[:3],
                    }
                else:
                    res = {
                        "source": "urlhaus",
                        "status": "MISS",
                        "detail": "URLhaus returned records but no exact hostname match",
                    }
            elif qstatus == "no_results":
                res = {
                    "source": "urlhaus",
                    "status": "MISS",
                    "detail": "Not listed in URLhaus",
                }
            else:
                res = {
                    "source": "urlhaus",
                    "status": "UNKNOWN",
                    "detail": f"Unexpected URLhaus query_status: {qstatus}",
                }
            self._urlhaus_cache[host] = {**res, "_ts": time.time()}
            self._save_json_cache("urlhaus_hosts.json", self._urlhaus_cache)
            return res
        except Exception as exc:
            return {
                "source": "urlhaus",
                "status": "UNKNOWN",
                "detail": f"URLhaus API error: {exc}",
            }

    # ------------------------------------------------------------------
    # 4. Abuse.ch ThreatFox (Part of Abuse.ch Source #1)
    # ------------------------------------------------------------------
    def check_threatfox(self, hostname: str, ttl_seconds: int = 6 * 3600) -> dict[str, Any]:
        host = _extract_hostname(hostname) or hostname.lower()
        if not self.abusech_auth_key:
            return {
                "source": "threatfox",
                "status": "UNKNOWN",
                "detail": "ABUSECH_AUTH_KEY not set in .env (get a free key at https://auth.abuse.ch)",
            }

        cached = self._threatfox_cache.get(host)
        if cached and (time.time() - cached.get("_ts", 0) < ttl_seconds):
            return {k: v for k, v in cached.items() if k != "_ts"}

        try:
            resp = self.session.post(
                THREATFOX_API,
                json={"query": "search_ioc", "search_term": host},
                headers={"Auth-Key": self.abusech_auth_key},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json()
            qstatus = data.get("query_status")
            if qstatus == "ok":
                iocs = data.get("data") or []
                exact_iocs = [
                    item.get("ioc")
                    for item in iocs
                    if _extract_hostname(str(item.get("ioc", ""))) == host
                ]
                if exact_iocs:
                    res = {
                        "source": "threatfox",
                        "status": "HIT",
                        "detail": f"Exact hostname listed in ThreatFox ({len(exact_iocs)} IOC(s))",
                        "samples": exact_iocs[:3],
                    }
                else:
                    res = {
                        "source": "threatfox",
                        "status": "MISS",
                        "detail": "ThreatFox returned entries but no exact hostname match",
                    }
            elif qstatus == "no_result":
                res = {
                    "source": "threatfox",
                    "status": "MISS",
                    "detail": "Not listed in ThreatFox",
                }
            else:
                res = {
                    "source": "threatfox",
                    "status": "UNKNOWN",
                    "detail": f"Unexpected ThreatFox query_status: {qstatus}",
                }
            self._threatfox_cache[host] = {**res, "_ts": time.time()}
            self._save_json_cache("threatfox_hosts.json", self._threatfox_cache)
            return res
        except Exception as exc:
            return {
                "source": "threatfox",
                "status": "UNKNOWN",
                "detail": f"ThreatFox API error: {exc}",
            }

    # ------------------------------------------------------------------
    # 5. Certificate Transparency (crt.sh -> CertSpotter) + RDAP Age Fallback
    # ------------------------------------------------------------------
    def _check_certspotter(self, host: str) -> dict[str, Any] | None:
        try:
            resp = self.session.get(
                "https://api.certspotter.com/v1/issuances",
                params={"domain": host, "include_subdomains": "false", "expand": "dns_names"},
                timeout=10,
            )
            if resp.status_code != 200:
                return None
            entries = resp.json()
            if not isinstance(entries, list):
                return None
            earliest_dt: datetime | None = None
            for entry in entries:
                names = {str(n).strip().lower() for n in (entry.get("dns_names") or [])}
                if host not in names:
                    continue
                raw_ts = entry.get("not_before")
                if not raw_ts:
                    continue
                dt = datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if earliest_dt is None or dt < earliest_dt:
                    earliest_dt = dt
            if earliest_dt is None:
                return None
            age_days = (datetime.now(timezone.utc) - earliest_dt).total_seconds() / 86400.0
            return {
                "source": "crtsh",
                "provider": "certspotter",
                "status": "HIT",
                "first_seen": earliest_dt.isoformat(),
                "age_days": round(age_days, 2),
                "recent_under_14d": age_days < 14.0,
                "detail": f"First certificate seen {age_days:.1f} days ago via CertSpotter ({earliest_dt.date()})",
            }
        except Exception:
            return None

    def _check_rdap_registration(self, host: str) -> dict[str, Any] | None:
        try:
            resp = self.session.get(f"https://rdap.org/domain/{host}", timeout=10)
            if resp.status_code != 200:
                return None
            data = resp.json()
            for ev in data.get("events") or []:
                if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                    dt = datetime.fromisoformat(str(ev["eventDate"]).replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    age_days = (datetime.now(timezone.utc) - dt).total_seconds() / 86400.0
                    return {
                        "source": "crtsh",
                        "provider": "rdap",
                        "status": "HIT",
                        "first_seen": dt.isoformat(),
                        "age_days": round(age_days, 2),
                        "recent_under_14d": age_days < 14.0,
                        "detail": f"Domain registered {age_days:.1f} days ago via ICANN RDAP ({dt.date()})",
                    }
            return None
        except Exception:
            return None

    def check_crtsh(self, hostname: str, ttl_seconds: int = 24 * 3600) -> dict[str, Any]:
        host = _extract_hostname(hostname) or hostname.lower()
        cached = self._crtsh_cache.get(host)
        if cached and (time.time() - cached.get("_ts", 0) < ttl_seconds):
            return {k: v for k, v in cached.items() if k != "_ts"}

        last_err = ""
        for attempt in range(2):
            try:
                resp = self.session.get(
                    CRTSH_API,
                    params={"q": host, "output": "json"},
                    timeout=min(self.timeout, 12),
                )
                if resp.status_code in (502, 503, 429) and attempt == 0:
                    time.sleep(1.0)
                    continue
                resp.raise_for_status()
                entries = resp.json()
                if not isinstance(entries, list):
                    raise ValueError("Non-list response from crt.sh")

                earliest_dt: datetime | None = None
                for entry in entries:
                    names = set()
                    cn = str(entry.get("common_name") or "").strip().lower()
                    if cn:
                        names.add(cn)
                    for line in str(entry.get("name_value") or "").splitlines():
                        line = line.strip().lower()
                        if line:
                            names.add(line)
                    if host not in names:
                        continue
                    raw_ts = entry.get("entry_timestamp") or entry.get("not_before")
                    if not raw_ts:
                        continue
                    try:
                        dt = datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=timezone.utc)
                        if earliest_dt is None or dt < earliest_dt:
                            earliest_dt = dt
                    except ValueError:
                        continue

                if earliest_dt is not None:
                    age_days = (datetime.now(timezone.utc) - earliest_dt).total_seconds() / 86400.0
                    res = {
                        "source": "crtsh",
                        "provider": "crt.sh",
                        "status": "HIT",
                        "first_seen": earliest_dt.isoformat(),
                        "age_days": round(age_days, 2),
                        "recent_under_14d": age_days < 14.0,
                        "detail": f"First certificate seen {age_days:.1f} days ago ({earliest_dt.date()})",
                    }
                    self._crtsh_cache[host] = {**res, "_ts": time.time()}
                    self._save_json_cache("crtsh_hosts.json", self._crtsh_cache)
                    return res
                break
            except Exception as exc:
                last_err = str(exc)

        # Live Fallback #1: CertSpotter CT API
        cs_res = self._check_certspotter(host)
        if cs_res is not None:
            self._crtsh_cache[host] = {**cs_res, "_ts": time.time()}
            self._save_json_cache("crtsh_hosts.json", self._crtsh_cache)
            return cs_res

        # Live Fallback #2: Official ICANN RDAP registration date
        rdap_res = self._check_rdap_registration(host)
        if rdap_res is not None:
            self._crtsh_cache[host] = {**rdap_res, "_ts": time.time()}
            self._save_json_cache("crtsh_hosts.json", self._crtsh_cache)
            return rdap_res

        return {
            "source": "crtsh",
            "status": "UNKNOWN",
            "first_seen": None,
            "age_days": None,
            "recent_under_14d": False,
            "detail": f"CT/RDAP lookup unavailable (crt.sh: {last_err or 'no match'})",
        }

    # ------------------------------------------------------------------
    # Unified Enrichment Helper
    # ------------------------------------------------------------------
    def enrich_domain(
        self,
        hostname: str,
        *,
        include_crtsh: bool = True,
        local_poison_hosts: set[str] | None = None,
    ) -> dict[str, Any]:
        """Query all configured live sources for a single hostname."""
        host = _extract_hostname(hostname) or hostname.lower()
        evidence: dict[str, Any] = {
            "openphish": self.check_openphish(host),
            "urlhaus": self.check_urlhaus(host),
            "threatfox": self.check_threatfox(host),
            "tranco": self.check_tranco(host),
        }
        if include_crtsh:
            evidence["crtsh"] = self.check_crtsh(host)
        else:
            evidence["crtsh"] = {
                "source": "crtsh",
                "status": "UNKNOWN",
                "first_seen": None,
                "age_days": None,
                "recent_under_14d": False,
                "detail": "crt.sh check skipped by caller",
            }

        if local_poison_hosts is not None:
            if host in local_poison_hosts:
                evidence["local_poison_test"] = {
                    "source": "local_poison_test",
                    "status": "HIT",
                    "detail": "Listed in local_poison_test feed (evaluation only)",
                }
            else:
                evidence["local_poison_test"] = {
                    "source": "local_poison_test",
                    "status": "MISS",
                    "detail": "Not in local_poison_test feed",
                }

        return evidence

    def get_cache_status(self) -> dict[str, Any]:
        """Return real live status, entry counts, and timestamps for all local feed caches."""
        status: dict[str, Any] = {
            "abusech_key_configured": bool(self.abusech_auth_key),
            "openphish": {"cached": False, "host_count": 0, "fetched_at": None},
            "tranco": {"cached": False, "domain_count": 0, "fetched_at": None},
            "urlhaus_cached_hosts": len(self._urlhaus_cache),
            "threatfox_cached_hosts": len(self._threatfox_cache),
            "crtsh_cached_hosts": len(self._crtsh_cache),
        }

        op_file = self.cache_dir / "openphish_feed.json"
        if op_file.exists():
            try:
                data = json.loads(op_file.read_text(encoding="utf-8"))
                status["openphish"] = {
                    "cached": True,
                    "host_count": int(data.get("host_count", len(data.get("hosts", {})))),
                    "fetched_at": data.get("fetched_at"),
                }
            except Exception:
                pass

        tr_file = self.cache_dir / "tranco_top100k.json"
        if tr_file.exists():
            try:
                data = json.loads(tr_file.read_text(encoding="utf-8"))
                status["tranco"] = {
                    "cached": True,
                    "domain_count": int(data.get("count", len(data.get("ranks", {})))),
                    "fetched_at": data.get("fetched_at"),
                }
            except Exception:
                pass

        return status


if __name__ == "__main__":
    client = LiveFeedsClient()
    sample_hosts = client.get_openphish_hosts(limit=3)
    print(f"OpenPhish live sample hosts ({len(sample_hosts)}): {sample_hosts}")
    if sample_hosts:
        print("Live lookup on first OpenPhish host:")
        print(json.dumps(client.enrich_domain(sample_hosts[0], include_crtsh=False), indent=2))
    print("Live Tranco check on github.com:")
    print(json.dumps(client.check_tranco("github.com"), indent=2))
