> Historical reference. See [current implementation and verification](DELIVERY.md) for the December 16 changes and remaining limits.

# Lab safety

- Demo mode is enabled by default; targets default to loopback only (`127.0.0.1`, `localhost`).
- The scenario validator rejects targets outside the explicit allow-list and honors the global emergency stop. Its duration is capped.
- Scenario data are synthetic records; no raw packet crafting, exploit execution or arbitrary network publishing exists in this scaffold.
- Any future lab adapter must connect only to the designated isolated test network (`192.168.100.0/24`) and enforce destination, rate/volume and runtime limits.
- Integrate firewall, IDS/IPS or endpoint controls only through approved lab interfaces under the documented governance protocol.
- Consult [`docs/LAB_TOPOLOGY.md`](LAB_TOPOLOGY.md) for full network topology architecture, lab ownership roles, approved test network boundaries, and disaster recovery procedures.
