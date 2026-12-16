> Historical reference. See [current implementation and verification](../docs/DELIVERY.md) for the December 16 changes and remaining limits.

# AAYVIR Isolated Virtual Lab (Docker Packaging)

This directory packages the multi-node virtual lab topology documented in
[`docs/LAB_TOPOLOGY.md`](../docs/LAB_TOPOLOGY.md) on an internal-only Docker bridge
(`192.168.100.0/24` with `internal: true` so containers have zero external internet egress).

## Nodes

| Service | Lab IP | Role |
| --- | --- | --- |
| `core-runner` | `192.168.100.10` | FastAPI analysis engine, safety controller, and SQLite state |
| `dashboard` | `192.168.100.11` | Streamlit evaluator UI (bound to host `127.0.0.1:8501`) |
| `inspection-node` | `192.168.100.20` | Inline inspection mock endpoint |
| `target-service` | `192.168.100.30` | Protected mock HTTP target inside the isolated subnet |
| `mtd-decoy` | `192.168.100.130` | MTD decoy-zone endpoint in `192.168.100.128/25` |

## Commands

```powershell
# Start isolated lab (host bindings strictly on 127.0.0.1:8000 and 127.0.0.1:8501)
docker compose -f lab/docker-compose.yml up -d --build

# Stop / reset
docker compose -f lab/docker-compose.yml down -v
```
