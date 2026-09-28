"""Load policy definitions and select the first matching simulated policy."""

from pathlib import Path

import yaml


def load_policies(path: str | Path = "config/policies.yaml") -> list[dict]:
    with Path(path).open(encoding="utf-8") as stream:
        return (yaml.safe_load(stream) or {}).get("policies", [])


def select_policy(family: str, severity: str, policies: list[dict]) -> dict:
    for policy in policies:
        if policy.get("status") != "active":
            continue
        if severity in policy.get("severities", []) and (
            family in policy.get("families", []) or "*" in policy.get("families", [])
        ):
            return policy
    raise LookupError(f"No active policy for family={family!r}, severity={severity!r}")
