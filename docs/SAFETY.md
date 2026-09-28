# Lab safety

- Demo mode is enabled by default; targets default to loopback only.
- The scenario validator rejects targets outside the explicit allow-list and honors an
  emergency stop. Its duration is capped.
- Scenario data are synthetic records; no packet crafting, exploit execution or arbitrary
  network publishing exists in this scaffold.
- Any future lab adapter must connect only to the designated isolated network and enforce
  destination, rate/volume and runtime limits. Add a visible stop control and audit every
  action before enabling it.
- Integrate firewall, IDS/IPS or endpoint controls only through approved lab interfaces.
