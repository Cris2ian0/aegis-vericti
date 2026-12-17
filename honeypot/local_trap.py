"""
Path 2 (Section 5 SHOULD #1): Localhost-only Web Honeypot (127.0.0.1).

Safety guarantees:
- Strictly binds to 127.0.0.1 ONLY (never 0.0.0.0 / never internet-exposed).
- Writes Galah-compatible JSONL event logs so the exact same parser handles
  both native Galah logs (when Go/Docker is installed) and this local Python trap.
- Designed to be probed ONLY by your own local test requests during demos.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOG_PATH = PROJECT_ROOT / "outputs" / "honeypot" / "galah_events.jsonl"

# Realistic decoy responses for common web reconnaissance probes
DECOY_RESPONSES: dict[str, tuple[int, str, str]] = {
    "/.env": (
        200,
        "text/plain",
        "APP_NAME=PortalStaging\nAPP_ENV=staging\nDB_HOST=10.0.0.42\n# decoy honeypot response\n",
    ),
    "/wp-login.php": (
        200,
        "text/html",
        "<!doctype html><html><head><title>Log In &lsaquo; Staging</title></head>"
        "<body><form method='post'><input name='log'><input name='pwd' type='password'></form></body></html>",
    ),
    "/admin": (
        401,
        "text/html",
        "<!doctype html><html><body><h1>401 Unauthorized</h1><p>Admin Portal</p></body></html>",
    ),
}


def _make_handler(log_path: Path):
    class TrapHandler(BaseHTTPRequestHandler):
        def _handle(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""

            base_path = self.path.split("?", 1)[0]
            status, ctype, resp_body = DECOY_RESPONSES.get(
                base_path,
                (
                    200,
                    "text/html",
                    "<!doctype html><html><body><h1>Portal Gateway</h1><p>Service Ready</p></body></html>",
                ),
            )

            event = {
                "eventTime": datetime.now(timezone.utc).isoformat(),
                "sensorName": "aegis-local-trap",
                "srcIP": self.client_address[0],
                "srcPort": self.client_address[1],
                "httpRequest": {
                    "method": self.command,
                    "request": self.path,
                    "protocolVersion": self.request_version,
                    "userAgent": self.headers.get("User-Agent", ""),
                    "headers": dict(self.headers.items()),
                    "body": raw_body,
                },
                "httpResponse": {
                    "status": status,
                    "contentType": ctype,
                },
            }

            log_path.parent.mkdir(parents=True, exist_ok=True)
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event) + "\n")

            encoded = resp_body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Server", "Apache/2.4.52 (Ubuntu)")
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:
            self._handle()

        def do_POST(self) -> None:
            self._handle()

        def do_HEAD(self) -> None:
            self._handle()

        def log_message(self, format: str, *args: Any) -> None:
            # Silence default stderr spam; events are structured in JSONL
            return

    return TrapHandler


def send_local_probe_and_capture(
    *,
    method: str = "GET",
    path: str = "/admin/login?user=' OR '1'='1",
    user_agent: str = "Mozilla/5.0 (compatible; ProbeTest/1.0)",
    body: str = "",
    log_path: Path = DEFAULT_LOG_PATH,
) -> dict[str, Any]:
    """
    Spin up an ephemeral localhost-only (127.0.0.1) trap server, send one controlled
    local test request to it, capture the Galah-schema JSONL event, and shut it down cleanly.
    """
    clean_path = path if path.startswith("/") else f"/{path}"
    server = HTTPServer(("127.0.0.1", 0), _make_handler(log_path))
    port = server.server_address[1]

    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()

    try:
        url = f"http://127.0.0.1:{port}{clean_path}"
        resp = requests.request(
            method=method.upper(),
            url=url,
            headers={"User-Agent": user_agent},
            data=body.encode("utf-8") if body else None,
            timeout=5,
        )
        thread.join(timeout=5)
    finally:
        server.server_close()

    # Return the last logged event
    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    captured = json.loads(lines[-1])
    captured["_response_status_observed"] = resp.status_code
    return captured
