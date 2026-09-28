# Implementation plan from the requirement specification

1. Inspect dataset inventory, checksums, schemas and labels; finalize family mapping.
2. Implement per-source cleaning, common feature contracts, leakage-resistant splits and
   training-only imbalance handling; train/evaluate the 8 family models.
3. Implement model registry, runtime preprocessing/routing, confidence and configurable
   severity; persist incident/audit records.
4. Implement policy registry versioning and simulated firewall/IDS/access-control
   adapters, then select and configure the actual isolated VM/container lab.
5. Add bounded scenario generation and isolated-lab replay with emergency stop.
6. Capture bypass evidence, classify weakness, persist learning and export vendor feedback.
7. Validate candidates against bypass and benign/regression scenarios; activate only on
   pass and support rollback.
8. Add protected alias mapping and risk-triggered MTD rotation.
9. Connect dashboard filters, incident lifecycle, audit and report export; document all 10
   acceptance scenarios in the specification.

This repository currently establishes the package layout, safe defaults and domain seams;
it does not claim the acceptance scenarios are already implemented.
