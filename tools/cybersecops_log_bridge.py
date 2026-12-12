#!/usr/bin/env python3
"""Read-only HTTP bridge exposing local Cyber_security lab logs to Dockerized n8n.

Listens on 0.0.0.0:8765 (so Docker n8n can reach it at http://host.docker.internal:8765)
and serves recent lines from logs/pc-security-events.jsonl, logs/tshark-live.jsonl,
and Windows firewall log if present.
"""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE_DIR = Path(__file__).resolve().parent.parent
LOGS_DIR = BASE_DIR / "logs"

ALLOWED_FILES = {
    "events": LOGS_DIR / "pc-security-events.jsonl",
    "tshark": LOGS_DIR / "tshark-live.jsonl",
}


def tail_lines(path: Path, limit: int = 50) -> list[str]:
    if not path.exists():
        return []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        return [line.rstrip("\r\n") for line in lines[-limit:] if line.strip()]
    except OSError:
        return []


class LogBridgeHandler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/healthz":
            self._send_json(200, {"status": "ok", "logs_dir": str(LOGS_DIR)})
            return

        if parsed.path == "/logs/recent":
            qs = parse_qs(parsed.query)
            try:
                limit = max(1, min(200, int(qs.get("limit", ["30"])[0])))
            except ValueError:
                limit = 30

            events_raw = tail_lines(ALLOWED_FILES["events"], limit)
            tshark_raw = tail_lines(ALLOWED_FILES["tshark"], limit)

            events_parsed = []
            for line in events_raw:
                try:
                    events_parsed.append(json.loads(line))
                except json.JSONDecodeError:
                    events_parsed.append({"raw": line})

            self._send_json(
                200,
                {
                    "status": "ok",
                    "counts": {
                        "pc_security_events": len(events_parsed),
                        "tshark_live": len(tshark_raw),
                    },
                    "pc_security_events": events_parsed,
                    "tshark_live_sample": tshark_raw[-10:],
                },
            )
            return

        self._send_json(404, {"error": "not_found", "message": "Use /healthz or /logs/recent"})

    def log_message(self, format: str, *args) -> None:
        return


def main() -> None:
    port = int(os.environ.get("CYBERSECOPS_LOG_BRIDGE_PORT", "8765"))
    server = HTTPServer(("0.0.0.0", port), LogBridgeHandler)
    print(f"CyberSecOps Log Bridge listening on http://0.0.0.0:{port} (Docker: http://host.docker.internal:{port})")
    server.serve_forever()


if __name__ == "__main__":
    main()
