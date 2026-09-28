# Architecture

The specification's core path is dataset preparation -> family models -> runtime threat
analysis and severity -> policy selection -> safe control adapter -> outcome. A bypass
creates evidence and a learning case; candidate policy changes pass regression validation
before activation. MTD exposes a rotating alias while its stable identity remains inside the
trusted service boundary. Dashboard and audit storage make each stage reviewable.

`src/aayvir` separates API, shared domain, data preparation, ML, defence policies,
adaptive features, virtual-lab adapters, storage, dashboard and reporting. The current
adapter is a deterministic simulator; it makes no network changes or outbound traffic.

## Trust boundary

Keep raw model artifacts, stable identities, policy configuration and audit data in the
trusted AAYVIR service. Scenario runner targets must be allow-listed lab hosts. Never put
stable identity values into dashboard payloads or external scenario records.
