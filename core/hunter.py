"""
Step 1: Live Lookalike Domain Hunter (dnstwist wrapper).

Safety rules enforced:
- Passive DNS/permutation lookups only (--registered --format json).
- NEVER enables --lsh, --phash, or --banners (which contact suspect web servers).
- Never opens any discovered domain in a browser.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCAN_DIR = PROJECT_ROOT / "outputs" / "scans"

# Explicitly forbidden flags that make active HTTP/banner requests to suspect hosts
FORBIDDEN_FLAGS = {"--lsh", "--phash", "--banners", "--ssdeep", "--tlsh"}


def normalize_domain(raw: str) -> str:
    """Normalize a domain or URL into a clean lowercase hostname."""
    value = raw.strip().lower()
    if not value:
        raise ValueError("Domain cannot be empty.")
    if "://" in value:
        parsed = urlparse(value)
        value = parsed.hostname or ""
    else:
        # Strip path or port if user pasted e.g. example.com/login
        value = value.split("/")[0].split(":")[0]
    value = value.rstrip(".")
    if value.startswith("www.") and value.count(".") >= 2:
        value = value[4:]
    if not value or "." not in value or not re.match(r"^[a-z0-9._-]+$", value):
        raise ValueError(f"Invalid domain name: {raw!r}")
    return value


def _resolve_dnstwist_cmd() -> list[str]:
    """Return the command prefix to invoke dnstwist from the active Python environment."""
    venv_scripts = Path(sys.executable).parent
    for candidate in ("dnstwist.exe", "dnstwist"):
        exe_path = venv_scripts / candidate
        if exe_path.exists():
            return [str(exe_path)]
    return [sys.executable, "-m", "dnstwist"]


def hunt_lookalikes(
    target_domain: str,
    *,
    fuzzers: str | None = None,
    threads: int = 20,
    timeout: int = 300,
    save_dir: Path | None = DEFAULT_SCAN_DIR,
) -> dict[str, Any]:
    """
    Run passive dnstwist lookup for registered lookalike domains.

    Parameters
    ----------
    target_domain : str
        Organisation's root domain (e.g. 'github.com').
    fuzzers : str | None
        Optional comma-separated dnstwist fuzzer subset (e.g. 'omission,homoglyph,transposition')
        for faster scans. None runs all default fuzzers.
    threads : int
        Number of DNS lookup worker threads.
    timeout : int
        Subprocess timeout in seconds.
    save_dir : Path | None
        Directory to save the raw + normalized JSON scan snapshot. Pass None to skip saving.
    """
    domain = normalize_domain(target_domain)
    cmd = _resolve_dnstwist_cmd() + [
        "--registered",
        "--format",
        "json",
        "--threads",
        str(max(1, int(threads))),
    ]
    if fuzzers:
        cmd.extend(["--fuzzers", fuzzers])
    cmd.append(domain)

    # Guardrail: verify no active-probing flags ever enter the command
    if any(flag in FORBIDDEN_FLAGS for flag in cmd):
        raise RuntimeError("Active probing flags are disabled by Aegis-VeriCTI safety policy.")

    completed = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )

    if completed.returncode != 0:
        err_msg = (completed.stderr or completed.stdout or "Unknown dnstwist error").strip()
        raise RuntimeError(f"dnstwist failed (exit {completed.returncode}): {err_msg}")

    stdout = completed.stdout.strip()
    if not stdout:
        raw_records: list[dict[str, Any]] = []
    else:
        raw_records = json.loads(stdout)

    checked_at = datetime.now(timezone.utc).isoformat()
    records: list[dict[str, Any]] = []
    seen: set[str] = set()

    for item in raw_records:
        host = str(item.get("domain", "")).strip().lower().rstrip(".")
        if not host or host in seen:
            continue
        seen.add(host)

        fuzzer = str(item.get("fuzzer", "")).strip()
        is_original = fuzzer.startswith("*original") or host == domain
        dns_mx = [str(x) for x in (item.get("dns_mx") or []) if x]
        dns_a = [str(x) for x in (item.get("dns_a") or []) if x]
        dns_aaaa = [str(x) for x in (item.get("dns_aaaa") or []) if x]
        dns_ns = [str(x) for x in (item.get("dns_ns") or []) if x]

        records.append(
            {
                "domain": host,
                "target_domain": domain,
                "fuzzer": fuzzer,
                "is_original": is_original,
                "is_lookalike": not is_original,
                "dns_a": dns_a,
                "dns_aaaa": dns_aaaa,
                "dns_mx": dns_mx,
                "dns_ns": dns_ns,
                "has_mx": len(dns_mx) > 0,
            }
        )

    result: dict[str, Any] = {
        "target_domain": domain,
        "checked_at": checked_at,
        "fuzzers": fuzzers or "all",
        "total_registered": len(records),
        "lookalike_count": sum(1 for r in records if r["is_lookalike"]),
        "records": records,
        "saved_to": None,
    }

    if save_dir is not None:
        save_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        safe_name = domain.replace(".", "_")
        out_path = save_dir / f"hunt_{safe_name}_{stamp}.json"
        out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        result["saved_to"] = str(out_path)

    return result


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="Aegis-VeriCTI Step 1: Passive dnstwist lookalike hunter"
    )
    parser.add_argument("domain", help="Target organisation domain (e.g. github.com)")
    parser.add_argument(
        "--fuzzers",
        default=None,
        help="Optional comma-separated fuzzers (e.g. omission,transposition)",
    )
    parser.add_argument("--threads", type=int, default=20, help="DNS lookup threads")
    args = parser.parse_args()

    scan = hunt_lookalikes(args.domain, fuzzers=args.fuzzers, threads=args.threads)
    print(
        f"Target: {scan['target_domain']} | Registered: {scan['total_registered']} "
        f"| Lookalikes: {scan['lookalike_count']}"
    )
    print(f"Saved JSON: {scan['saved_to']}")
    for rec in scan["records"][:10]:
        mx_tag = " [MX]" if rec["has_mx"] else ""
        print(f"  - {rec['domain']} ({rec['fuzzer']}){mx_tag}")
