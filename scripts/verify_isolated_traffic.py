"""Verify bounded synthetic traffic publication inside an isolated Linux network namespace.

Starts an isolated mock target service (127.0.0.1) and the AAYVIR API inside a
loopback-only Linux network namespace with zero default routes, emits bounded HTTP
probe flows against the mock target, estimates flow features from HTTP counts and duration,
submits the flow to POST /api/analyze and confirms that emergency stop rejects scenarios.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _wait_http(opener, url: str, proc: subprocess.Popen, timeout_s: float = 30.0) -> dict:
    deadline = monotonic() + timeout_s
    while True:
        try:
            with opener.open(url, timeout=min(15.0, max(0.1, deadline - monotonic()))) as response:
                return json.load(response)
        except (URLError, TimeoutError) as exc:
            if proc.poll() is not None or monotonic() >= deadline:
                raise RuntimeError(f"Service did not become ready at {url}") from exc
            sleep(0.25)


def run_bounded_http_traffic(opener, target_url: str, *, count: int = 24, max_seconds: float = 5.0) -> dict:
    """Publish bounded HTTP requests exclusively to the isolated lab target."""
    if not 1 <= count <= 50 or not 0 < max_seconds <= 30.0:
        raise ValueError("Traffic publication exceeded lab safety bounds")
    from urllib.parse import urlsplit
    parsed = urlsplit(target_url)
    if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or not parsed.port:
        raise ValueError("Expected a fixed loopback target")
    started = monotonic()
    responses = 0
    bytes_sent = 0
    bytes_received = 0
    payload = b'{"probe":"aayvir-isolated-lab-traffic"}'
    for idx in range(count):
        if monotonic() - started >= max_seconds:
            break
        req = Request(
            f"{target_url}/probe/{idx}",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req, timeout=2) as resp:
            body = resp.read()
            if resp.status == 200:
                responses += 1
            bytes_sent += len(payload) + 120
            bytes_received += len(body) + 120
    elapsed = max(monotonic() - started, 1e-4)
    src_pkts = float(responses * 4)
    dst_pkts = float(responses * 3)
    return {
        "requests_succeeded": responses,
        "elapsed_seconds": round(elapsed, 6),
        "observed_flow": {
            "duration_seconds": elapsed,
            "source_packets": src_pkts,
            "destination_packets": dst_pkts,
            "source_bytes": float(bytes_sent),
            "destination_bytes": float(bytes_received),
            "packets_per_second": (src_pkts + dst_pkts) / elapsed,
            "bytes_per_second": float(bytes_sent + bytes_received) / elapsed,
        },
    }


def _stop_proc(proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def main() -> None:
    if platform.system() != "Linux":
        raise SystemExit("Isolated traffic verification requires a Linux network namespace.")
    interfaces = [name for _, name in socket.if_nameindex()]
    if interfaces != ["lo"]:
        raise SystemExit(f"Expected loopback-only network namespace, found {interfaces}.")
    for family in ("-4", "-6"):
        routes = subprocess.check_output(
            ["ip", family, "-j", "route", "show", "table", "main"], text=True
        )
        if any(route.get("dst") == "default" for route in json.loads(routes)):
            raise SystemExit(f"Unexpected default route for {family}.")

    api_port = _pick_free_port()
    target_port = _pick_free_port()
    opener = build_opener(ProxyHandler({}))

    with TemporaryDirectory() as work:
        db_path = Path(work) / "isolated_traffic.db"
        env = os.environ.copy()
        env["AAYVIR_STORAGE_DATABASE_URL"] = f"sqlite:///{db_path}"
        env["AAYVIR_APP_DEMO_MODE"] = "true"
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")

        target_proc = subprocess.Popen(
            [sys.executable, "lab/target_service.py", "--host", "127.0.0.1", "--port", str(target_port)],
            env=env,
        )
        api_proc = subprocess.Popen(
            [
                sys.executable, "-m", "uvicorn", "aayvir.api.main:app",
                "--host", "127.0.0.1", "--port", str(api_port), "--log-level", "warning",
            ],
            env=env,
        )
        try:
            target_base = f"http://127.0.0.1:{target_port}"
            api_base = f"http://127.0.0.1:{api_port}"
            target_health = _wait_http(opener, f"{target_base}/health", target_proc)
            api_health = _wait_http(opener, f"{api_base}/health", api_proc)
            models = _wait_http(opener, f"{api_base}/api/models/status", api_proc, timeout_s=45)
            if not models.get("ready"):
                raise RuntimeError("Model registry unavailable")

            traffic = run_bounded_http_traffic(opener, target_base, count=24, max_seconds=5.0)
            analyze_req = Request(
                f"{api_base}/api/analyze",
                data=json.dumps({
                    "features": traffic["observed_flow"],
                    "asset_criticality": 80,
                    "behavior_indicators": 2,
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(analyze_req, timeout=20) as resp:
                incident = json.load(resp)

            # Verify emergency stop halts further scenario/analysis execution (HTTP 423)
            stop_req = Request(
                f"{api_base}/api/safety/emergency-stop",
                data=json.dumps({"reason": "Traffic publication verification halt", "operator": "lab_verifier"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(stop_req, timeout=10) as resp:
                stop_entry = json.load(resp)

            halted_status = None
            halted_req = Request(
                f"{api_base}/api/scenarios/run",
                data=json.dumps({
                    "family": "ddos",
                    "base_features": traffic["observed_flow"],
                    "target": "127.0.0.1",
                    "duration_seconds": 2,
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                opener.open(halted_req, timeout=10)
            except HTTPError as exc:
                halted_status = exc.code
            if halted_status != 423:
                raise RuntimeError(f"Expected HTTP 423 after emergency stop, got {halted_status}")

            summary = {
                "checked_at": datetime.now(timezone.utc).isoformat(),
                "kernel_release": platform.release(),
                "interfaces": interfaces,
                "default_routes": [],
                "api_mode": api_health["mode"],
                "target_service": target_health["service"],
                "target_endpoint": target_base,
                "traffic_publication": traffic,
                "analysis_incident_id": incident["incident_id"],
                "analysis_outcome": incident["outcome"],
                "emergency_stop_entry_id": stop_entry["entry_id"],
                "post_stop_scenario_http_status": halted_status,
                "scope": "Isolated Linux network namespace bounded HTTP traffic publication",
            }
            out_path = Path("reports/isolated-lab-traffic.json")
            out_path.parent.mkdir(exist_ok=True)
            out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(summary, indent=2))
        finally:
            _stop_proc(api_proc)
            _stop_proc(target_proc)


if __name__ == "__main__":
    main()
