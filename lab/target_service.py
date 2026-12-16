"""Minimal isolated virtual-lab target and decoy HTTP responder.

Intended strictly for the isolated 192.168.100.0/24 Docker/namespace lab.
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from datetime import datetime, timezone


class LabTargetHandler(BaseHTTPRequestHandler):
    role = os.environ.get("AAYVIR_LAB_ROLE", "target-service")

    def do_GET(self) -> None:  # noqa: N802
        zone = "internal_system" if self.role == "protected-target-service" else "external_honeypot"
        payload = {
            "service": self.role,
            "zone": zone,
            "probe_token": self.headers.get("X-Lab-Token", "")[:32],
            "status": "ok",
            "path": self.path,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        if self.path.startswith("/data/"):
            payload["data_classification"] = (
                "live_protected" if zone == "internal_system" else "synthetic_honeypot_dummy"
            )
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        _ = self.rfile.read(min(length, 65536))
        self.do_GET()

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), LabTargetHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
