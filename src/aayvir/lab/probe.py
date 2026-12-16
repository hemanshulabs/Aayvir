"""Application-level lab controls for a single inert health request.

The default WSGI transport never opens a socket. In isolated runs the same
gateway is served on one fixed endpoint. No request can specify a URL.
"""
import json
import os
from uuid import uuid4

import httpx

from aayvir.core.safety import emergency_stop_manager

CONTAINMENT = {"rate_limit", "restrict_access", "block_traffic", "isolate_simulated_target",
               "redirect_to_decoy", "quarantine"}
ALLOWED = CONTAINMENT | {"increase_monitoring", "log_alert", "require_secondary_signal"}
ENDPOINTS = {"embedded": "http://lab.invalid", "namespace": "http://127.0.0.1:18761",
             "compose": "http://inspection-node:8080"}


def gateway(environ, start_response):
    """Request-scoped rules, with no state shared between unrelated incidents."""
    rules = set(environ.get("HTTP_X_LAB_RULES", "").split(","))
    token = environ.get("HTTP_X_LAB_TOKEN", "")
    status, reached, destination = "200 OK", False, "core"
    receipt = None
    if environ["PATH_INFO"] != "/health" or not token:
        status = "404 Not Found"
    elif rules & {"restrict_access", "block_traffic"}:
        status = "403 Forbidden"
    elif "rate_limit" in rules:
        status = "429 Too Many Requests"
    elif rules & {"isolate_simulated_target", "quarantine"}:
        status = "423 Locked"
    else:
        if "redirect_to_decoy" in rules:
            destination = "decoy"
        # The isolated gateway forwards a fixed benign probe only.
        mode = os.getenv("AAYVIR_LAB_TRANSPORT", "embedded")
        if mode in {"compose", "namespace"}:
            addresses = {
                "compose": {"core": "target-service:8080", "decoy": "mtd-decoy:8080"},
                "namespace": {"core": "127.0.0.1:18762", "decoy": "127.0.0.1:18763"},
            }
            service = addresses[mode][destination]
            with httpx.Client(trust_env=False, timeout=2) as client:
                response = client.get(f"http://{service}/health", headers={"X-Lab-Token": token})
                response.raise_for_status()
                expected = "protected-target-service" if destination == "core" else "mtd-decoy-zone"
                info = response.json()
                if info.get("service") != expected or info.get("probe_token") != token:
                    raise RuntimeError("Unexpected lab responder")
                receipt = {"service": expected, "timestamp": info["timestamp"]}
        reached = destination == "core"
    body = json.dumps({"token": token, "core_reached": reached, "destination": destination,
                       "receipt": receipt, "inspected": "increase_monitoring" in rules}).encode()
    start_response(status, [("Content-Type", "application/json"), ("Content-Length", str(len(body)))])
    return [body]


def probe(actions, timeout=3):
    if emergency_stop_manager.is_engaged():
        raise RuntimeError("Emergency stop engaged")
    mode = os.getenv("AAYVIR_LAB_TRANSPORT", "embedded")
    if mode not in ENDPOINTS:
        raise ValueError("Unsupported lab transport")
    transport = httpx.WSGITransport(app=gateway) if mode == "embedded" else None
    token = uuid4().hex
    try:
        with httpx.Client(transport=transport, trust_env=False, timeout=min(timeout, 3)) as client:
            response = client.get(ENDPOINTS[mode] + "/health", headers={
                "X-Lab-Token": token, "X-Lab-Rules": ",".join(sorted(set(actions) & ALLOWED))})
        if response.status_code not in {200, 403, 423, 429}:
            raise ValueError("Lab gateway unavailable")
        data = response.json()
        if data.get("token") != token or type(data.get("core_reached")) is not bool:
            raise ValueError("Invalid response from lab gateway")
        return dict(data, transport=mode, http_status=response.status_code)
    except httpx.HTTPError as exc:
        raise ValueError("No response from the isolated lab gateway") from exc


if __name__ == "__main__":
    from wsgiref.simple_server import make_server
    compose = os.getenv("AAYVIR_LAB_TRANSPORT") == "compose"
    address = ("0.0.0.0", 8080) if compose else ("127.0.0.1", 18761)
    with make_server(*address, gateway) as server:
        server.serve_forever()
