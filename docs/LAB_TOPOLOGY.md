> Historical reference. See [current implementation and verification](DELIVERY.md) for the December 16 changes and remaining limits.

# AAYVIR Isolated Lab Topology and Operational Safety Guide

This document defines the official isolated virtual lab architecture, network isolation boundary, designated lab ownership, and recovery procedures required before enabling any synthetic lab traffic or real control adapter.

## Verified simulation environment

On 2026-12-13 the acceptance suite passed in an isolated Linux network namespace
inside Ubuntu 24.04 on WSL2. The namespace exposed only `lo`, had no default
routes in either address family, and successfully bound a loopback socket.
The [isolation evidence](../reports/isolated-simulation.json) and
[acceptance results](../reports/isolated-simulation-acceptance.json) describe
the run. To repeat it, run `scripts/verify_isolated_simulation.py` from the
project root inside a Linux network namespace with loopback up, the project
dependencies installed, and the development DDoS artifact available.

The topology below is the planned multi-node design.

---

## 1. Lab Architecture & Topology

The AAYVIR testbed operates strictly within an isolated virtual network boundary. No node inside this boundary has routing or internet egress to production systems or the public internet.

```mermaid
flowchart TD
    subgraph HostSystem["Host Machine / Hypervisor Boundary"]
        subgraph IsolatedLab["Isolated Test Network (192.168.100.0/24 - internal only)"]
            Runner["AAYVIR Core & Scenario Runner\n(192.168.100.10)\n• Synthetic Generator\n• Emergency Cutoff Switch"]
            Inspection["Inline Inspection & Control Node\n(192.168.100.20)\n• Simulated Firewall / IPS\n• Policy Enforcement Point"]
            Target["Target Service Node\n(192.168.100.30)\n• Web/API Mock Services\n• SSH / Decoy Daemon"]
            MTDZone["MTD Virtual Zone\n(192.168.100.128/25)\n• Rotating External Aliases\n• Protected Internal Mapping"]
        end

        Dashboard["AAYVIR Dashboard & API\n(127.0.0.1:8501 / 127.0.0.1:8000)\nHost-only UI"]
    end

    Dashboard -.->|Local Admin / Telemetry| Runner
    Runner -->|Controlled Test Scenarios| Inspection
    Inspection -->|Filtered Traffic| Target
    Inspection -.->|Dynamic Reroute / Block| MTDZone
```

### Node Specifications & Roles

| Node | Interface IP | Purpose | Isolation Rules |
| :--- | :--- | :--- | :--- |
| **AAYVIR Core Runner** | `192.168.100.10` | Executes bounded synthetic scenarios, ML threat routing, and policy selection. | Bound to internal bridge only; emergency stop halts queue immediately. |
| **Inspection & Control** | `192.168.100.20` | Intercepts scenario traffic; applies firewall drops, rate limiting, and IDS alerts. | Ingress/egress bounded strictly to the `192.168.100.0/24` subnet. |
| **Target Service** | `192.168.100.30` | Hosts simulated workloads representing protected assets. | Never connects outwards; no default gateway. |
| **MTD Alias Zone** | `192.168.100.128/25` | Pool of dynamic virtual aliases rotated by Moving Target Defense engine. | Internal mapping maintained on Core Runner; hidden from test logs. |

---

## 2. Lab Ownership & Governance

Before any traffic is published to the lab network or any control adapter is switched from simulation to live execution, the following roles and authorization protocol must be satisfied:

### Designated Roles

1. **Lab Owner / Lead Architect:**
   * **Role:** Custodian of the virtual lab infrastructure and hypervisor settings.
   * **Responsibility:** Authorizes network adapter binding, inspects firewall rule changes, and verifies baseline isolation integrity.
2. **Safety & Compliance Officer:**
   * **Role:** Oversees fail-closed safety configurations and emergency controls.
   * **Responsibility:** Holds authority over the global Emergency Stop mechanism and reviews bypass reports and audit trails.
3. **Scenario Operator / Analyst:**
   * **Role:** Submits bounded attack/defense scenarios through the API or Dashboard.
   * **Responsibility:** Must adhere strictly to approved scenario durations (<=30s) and target allow-lists.

### Authorization Protocol

Live network execution or external adapter activation requires:
1. Written signoff from the **Lab Owner**.
2. Pre-execution verification of zero-egress routing by the **Safety Officer**.
3. Confirmation that `emergency_stop` is armed and operational.

---

## 3. Approved Test Network Boundary

### Permitted Addresses & Subnets

* **Simulation Default:** `127.0.0.1/32`, `localhost`
* **Isolated Virtual Lab Subnet:** `192.168.100.0/24` (Docker network bridge or host-only virtual switch)
* **Target Allow-List:** Must be explicitly enumerated in `config/settings.yaml` under `safety.allowed_targets`.

### Absolute Prohibitions

* **No Production IP Space:** Any target in corporate LAN ranges (e.g. `10.0.0.0/8`, `172.16.0.0/12`) is permanently blocked by validation.
* **No Public Internet:** RFC 1918 non-routable addresses only; default gateway (`0.0.0.0/0`) must be absent or routed to `blackhole`.
* **No External DNS:** Lab nodes must not have access to public recursive DNS resolvers (e.g., `8.8.8.8`, `1.1.1.1`).

---

## 4. Recovery & Reset Procedures

In the event of an abnormal test condition, scenario leak attempt, or hung scenario, follow this recovery protocol:

### Step 1: Immediate Emergency Halt
* **Via Dashboard:** Click **🛑 ENGAGE EMERGENCY STOP** in the web dashboard.
* **Via API:**
  ```bash
  curl -X POST http://127.0.0.1:8000/api/safety/emergency-stop \
       -H "Content-Type: application/json" \
       -d '{"reason": "Immediate lab recovery halt", "operator": "safety_lead"}'
  ```
* **Via System CLI (if containerized):**
  ```powershell
  docker compose -f lab/docker-compose.yml stop
  ```

### Step 2: Teardown & Reset Environment
To return the lab to a clean, deterministic baseline:
```powershell
# 1. Terminate all lab containers and prune virtual networks
docker compose -f lab/docker-compose.yml down -v

# 2. Re-create the isolated internal network bridge
docker network create --internal --subnet=192.168.100.0/24 aayvir-isolated-net

# 3. Spin up fresh target nodes from clean baseline images
docker compose -f lab/docker-compose.yml up -d
```

### Step 3: Verify Clean Baseline Before Resumption
1. Confirm that no orphan sockets or listeners remain on `192.168.100.0/24`.
2. Inspect `logs/aayvir.log` to confirm all previous scenarios reached terminal states (`BLOCKED`, `BYPASSED`, or `OBSERVED`).
3. Disengage the Emergency Stop via Dashboard or `POST /api/safety/resume` with an audit note documenting the recovery verification.
