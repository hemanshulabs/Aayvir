"""Verify the simulation in a Linux network namespace with only loopback available."""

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
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener

from run_acceptance_tests import DDOS_FLOW_FEATURES


def check_local_api(port: int, database_path: Path) -> dict:
    environment = os.environ.copy()
    environment["AAYVIR_STORAGE_DATABASE_URL"] = f"sqlite:///{database_path}"
    environment["AAYVIR_APP_DEMO_MODE"] = "true"
    base = f"http://127.0.0.1:{port}"
    local = build_opener(ProxyHandler({}))
    command = [
        sys.executable, "-m", "uvicorn", "aayvir.api.main:app",
        "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning",
    ]
    with subprocess.Popen(command, env=environment) as server:
        try:
            deadline = monotonic() + 30
            while True:
                try:
                    with local.open(f"{base}/health", timeout=2) as response:
                        health = json.load(response)
                    break
                except URLError as exc:
                    if server.poll() is not None or monotonic() >= deadline:
                        raise RuntimeError("Isolated API did not start.") from exc
                    sleep(0.25)
            if health["mode"] != "simulation-only":
                raise RuntimeError("Isolated API did not report simulation mode.")
            with local.open(f"{base}/api/models/status", timeout=45) as response:
                if not json.load(response)["ready"]:
                    raise RuntimeError("The isolated API was unable to load its development model.")
            request = Request(
                f"{base}/api/analyze",
                data=json.dumps({"features": DDOS_FLOW_FEATURES, "asset_criticality": 100}).encode(),
                headers={"Content-Type": "application/json"},
            )
            with local.open(request, timeout=20) as response:
                incident = json.load(response)
            with local.open(f"{base}/api/incidents/{incident['incident_id']}", timeout=5) as response:
                stored = json.load(response)
            if stored["incident_id"] != incident["incident_id"] or incident["family"] != "ddos":
                raise RuntimeError("Isolated API did not classify and persist the DDoS sample.")
            return {"api_mode": health["mode"], "detected_family": incident["family"], "stored_incident": True}
        finally:
            server.terminate()
            try:
                server.wait(timeout=8)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


def main() -> None:
    if platform.system() != "Linux":
        raise SystemExit("This verification requires a Linux network namespace.")
    interfaces = [name for _, name in socket.if_nameindex()]
    if interfaces != ["lo"]:
        raise SystemExit(f"Expected a loopback-only network namespace, found {interfaces}.")
    for family in ("-4", "-6"):
        routes = subprocess.check_output(
            ["ip", family, "-j", "route", "show", "table", "main"], text=True
        )
        if any(route.get("dst") == "default" for route in json.loads(routes)):
            raise SystemExit(f"Unexpected default route for {family}.")

    # Start the fixed lab gateway only after proving isolation. All requests
    # cross a real loopback socket. No caller can change its destination.
    from wsgiref.simple_server import make_server, WSGIRequestHandler
    from threading import Thread
    from http.server import ThreadingHTTPServer
    from contextlib import ExitStack
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from lab.target_service import LabTargetHandler
    from aayvir.lab.probe import gateway

    class SilentHandler(WSGIRequestHandler):
        def log_message(self, *args):
            pass

    os.environ["AAYVIR_LAB_TRANSPORT"] = "namespace"
    with ExitStack() as stack:
        servers = [stack.enter_context(make_server("127.0.0.1", 18761, gateway, handler_class=SilentHandler))]
        for port, role in [(18762, "protected-target-service"), (18763, "mtd-decoy-zone")]:
            handler = type("LabHandler", (LabTargetHandler,), {"role": role})
            servers.append(stack.enter_context(ThreadingHTTPServer(("127.0.0.1", port), handler)))
        for server in servers:
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            stack.callback(worker.join)
            stack.callback(server.shutdown)
        record_results(interfaces)


def record_results(interfaces):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with TemporaryDirectory() as work:
        api_result = check_local_api(port, Path(work) / "simulation.db")

    directory = Path("reports")
    directory.mkdir(exist_ok=True)
    evidence = directory / "isolated-simulation-acceptance.json"
    subprocess.run(
        [sys.executable, "scripts/run_acceptance_tests.py", "--report", str(evidence)],
        check=True,
    )
    acceptance = json.loads(evidence.read_text(encoding="utf-8"))
    comparison = acceptance["evidence"]["T7"]["comparison"]
    assert comparison["baseline"]["transport"] == comparison["candidate"]["transport"] == "namespace"
    assert comparison["baseline"]["receipt"]["service"] == "protected-target-service"
    assert comparison["candidate"]["receipt"] is None
    summary = {
        "original_receipt": comparison["baseline"]["receipt"],
        "original_http": comparison["baseline"]["http_status"],
        "candidate_http": comparison["candidate"]["http_status"],
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "kernel_release": platform.release(),
        "interfaces": interfaces,
        "default_routes": [],
        "loopback_bind_succeeded": True,
        "http_smoke": api_result,
        "simulation_checks_passed": acceptance["passed"],
        "simulation_checks_total": acceptance["total_demonstrations"],
        "scope": "Isolated loopback HTTP gateway and simulated control outage",
    }
    output = directory / "isolated-simulation.json"
    output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
