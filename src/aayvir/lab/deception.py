"""Dual-zone deception engine: isolated Internal Protected Vault vs. External Honeypot Twin.

Provides strict separation between:
- Internal System (protected live zone): reachable only with a valid active MTD alias,
  verified trusted clearance token, and clean security inspection.
- External System (honeypot decoy zone): serves plausible synthetic dummy records embedded
  with traceable canary tokens to unauthorized, unknown/retired-alias, or attack-flagged
  callers while keeping internal live data completely isolated.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
import hmac
import re
from typing import Any
from uuid import uuid4

from aayvir.core.domain import Severity
from aayvir.core.safety import emergency_stop_manager
from aayvir.lab.probe import probe


SUPPORTED_RESOURCES = ("customers", "accounts", "users", "secrets", "config")

# Strictly isolated Internal Protected Zone dataset (simulated live protected enterprise vault).
_INTERNAL_VAULT_DATA: dict[str, list[dict[str, Any]]] = {
    "customers": [
        {
            "record_id": "INT-CUST-901",
            "account_tier": "Enterprise Core",
            "organization": "Meridian Clearing Corp",
            "region": "us-east-1",
            "settlement_limit_usd": 2500000,
            "vault_status": "protected_live",
        },
        {
            "record_id": "INT-CUST-902",
            "account_tier": "Enterprise Core",
            "organization": "Northstar Treasury Services",
            "region": "eu-central-1",
            "settlement_limit_usd": 1850000,
            "vault_status": "protected_live",
        },
    ],
    "accounts": [
        {
            "record_id": "INT-ACC-4401",
            "ledger_code": "LEDGER-CORE-A1",
            "currency": "USD",
            "available_balance": 4820910.45,
            "approval_mode": "dual_custody",
            "vault_status": "protected_live",
        },
        {
            "record_id": "INT-ACC-4402",
            "ledger_code": "LEDGER-CORE-B7",
            "currency": "EUR",
            "available_balance": 1930400.00,
            "approval_mode": "dual_custody",
            "vault_status": "protected_live",
        },
    ],
    "users": [
        {
            "record_id": "INT-USR-01",
            "principal": "svc-settlement-engine",
            "role": "internal_clearing_operator",
            "mfa_enforced": True,
            "clearance": "zone_internal_only",
        },
        {
            "record_id": "INT-USR-02",
            "principal": "auditor.treasury",
            "role": "compliance_reviewer",
            "mfa_enforced": True,
            "clearance": "zone_internal_only",
        },
    ],
    "secrets": [
        {
            "record_id": "INT-SEC-01",
            "key_name": "INTERNAL_LEDGER_SIGNING_REF",
            "rotation_cycle_days": 30,
            "storage_backend": "internal_hsm_enclave",
            "value_masked": "hsm-enclave://locked-internal-ref-01",
        },
        {
            "record_id": "INT-SEC-02",
            "key_name": "PARTNER_MTLS_ROOT_FINGERPRINT",
            "rotation_cycle_days": 90,
            "storage_backend": "internal_hsm_enclave",
            "value_masked": "sha256:locked-internal-mtls-fp",
        },
    ],
    "config": [
        {
            "record_id": "INT-CFG-01",
            "service": "protected-target-service",
            "database_route": "internal-pg-primary.core.local:5432",
            "egress_policy": "deny_all_external",
            "mtd_isolation": "strict",
        },
    ],
}

# Strictly separate External Honeypot Decoy dataset (synthetic dummy records with canary slots).
_EXTERNAL_HONEYPOT_DATA: dict[str, list[dict[str, Any]]] = {
    "customers": [
        {
            "record_id": "DEC-CUST-104",
            "account_tier": "Commercial",
            "organization": "Bayside Logistics Group (Dummy)",
            "contact_email": "ops-trap@bayside-example.invalid",
            "credit_limit_usd": 42000,
            "environment": "staging_mirror",
        },
        {
            "record_id": "DEC-CUST-109",
            "account_tier": "Standard",
            "organization": "Harborview Retail Holdings (Dummy)",
            "contact_email": "billing-trap@harborview-example.invalid",
            "credit_limit_usd": 18500,
            "environment": "staging_mirror",
        },
    ],
    "accounts": [
        {
            "record_id": "DEC-ACC-7701",
            "ledger_code": "SANDBOX-ACCT-01",
            "currency": "USD",
            "available_balance": 12450.00,
            "iban_sample": "XX00DECOY0000124500",
            "environment": "staging_mirror",
        },
        {
            "record_id": "DEC-ACC-7702",
            "ledger_code": "SANDBOX-ACCT-02",
            "currency": "USD",
            "available_balance": 8310.75,
            "iban_sample": "XX00DECOY0000083107",
            "environment": "staging_mirror",
        },
    ],
    "users": [
        {
            "record_id": "DEC-USR-11",
            "username": "backup_admin_temp",
            "role": "readonly_support",
            "email": "backup-trap@example.invalid",
            "last_login": "2026-12-10T08:15:00Z",
        },
        {
            "record_id": "DEC-USR-12",
            "username": "legacy_sync_svc",
            "role": "sync_worker",
            "email": "sync-trap@example.invalid",
            "last_login": "2026-12-14T19:40:00Z",
        },
    ],
    "secrets": [
        {
            "record_id": "DEC-SEC-91",
            "key_name": "SANDBOX_API_TOKEN",
            "synthetic_credential": "decoy_tok_live_sample_991827",
            "scope": "honeypot_sink_only",
        },
        {
            "record_id": "DEC-SEC-92",
            "key_name": "MIRROR_DB_DSN",
            "synthetic_credential": "postgresql://trap_ro:decoy_pass@192.168.100.130:5432/sandbox_mirror",
            "scope": "honeypot_sink_only",
        },
    ],
    "config": [
        {
            "record_id": "DEC-CFG-01",
            "service": "customer-gateway-mirror",
            "database_route": "sandbox-mirror.local:5432",
            "debug_endpoints": ["/v1/export", "/v1/tokens"],
            "environment": "mirror",
        },
    ],
}

# Attack payload inspection patterns routed directly to the External Honeypot.
_PAYLOAD_SIGNATURES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"(?i)(\bunion\b\s+\bselect\b|'\s*or\s*1\s*=\s*1|--\s*$|;\s*drop\s+table|<script\b)"), "web_attacks", "SQLi / XSS injection pattern"),
    (re.compile(r"(?i)(\.\./|\.\.\\|/etc/passwd|/proc/self|cmd=|powershell|\bwhoami\b|;\s*cat\s)"), "exploitation", "Path traversal / command exploit probe"),
    (re.compile(r"(?i)(dump_all|exfiltrat|export_secrets|shadow_db|master_key|private_key)"), "infiltration", "Sensitive data exfiltration probe"),
    (re.compile(r"(?i)(brute|password_spray|credential_stuff|admin_pass|try_login)"), "brute_force", "Credential brute-force / spray attempt"),
    (re.compile(r"(?i)(nmap|masscan|enum_endpoints|port_scan|dirbust|/\.env|/\.git)"), "reconnaissance_scanning", "Service reconnaissance / endpoint discovery"),
)

# Representative bounded traffic telemetry for honeypot simulation modes.
SIMULATION_FLOW_PROFILES: dict[str, dict[str, float]] = {
    "trusted_client": {
        "duration_seconds": 1.0,
        "source_packets": 2.0,
        "destination_packets": 2.0,
        "source_bytes": 120.0,
        "destination_bytes": 100.0,
        "packets_per_second": 4.0,
        "bytes_per_second": 220.0,
    },
    "hacker_stolen_alias": {
        "duration_seconds": 1.4,
        "source_packets": 8.0,
        "destination_packets": 6.0,
        "source_bytes": 520.0,
        "destination_bytes": 340.0,
        "packets_per_second": 10.0,
        "bytes_per_second": 614.0,
    },
    "hacker_sqli_probe": {
        "duration_seconds": 0.45,
        "source_packets": 14.0,
        "destination_packets": 10.0,
        "source_bytes": 1820.0,
        "destination_bytes": 640.0,
        "packets_per_second": 53.3,
        "bytes_per_second": 5466.0,
    },
    "hacker_secret_exfil": {
        "duration_seconds": 0.35,
        "source_packets": 12.0,
        "destination_packets": 8.0,
        "source_bytes": 1480.0,
        "destination_bytes": 510.0,
        "packets_per_second": 57.1,
        "bytes_per_second": 5685.0,
    },
    "hacker_recon_scan": {
        "duration_seconds": 0.674665,
        "source_packets": 10.0,
        "destination_packets": 8.0,
        "source_bytes": 564.0,
        "destination_bytes": 354.0,
        "packets_per_second": 25.197692,
        "bytes_per_second": 1360.675298,
    },
    "hacker_exploitation": {
        "duration_seconds": 0.258515,
        "source_packets": 10.0,
        "destination_packets": 6.0,
        "source_bytes": 1064.0,
        "destination_bytes": 268.0,
        "packets_per_second": 58.023712,
        "bytes_per_second": 5152.505657,
    },
    "hacker_brute_force": {
        "duration_seconds": 3.5,
        "source_packets": 44.0,
        "destination_packets": 40.0,
        "source_bytes": 3100.0,
        "destination_bytes": 2400.0,
        "packets_per_second": 24.0,
        "bytes_per_second": 1571.4,
    },
    "hacker_stealth_zero_day": {
        # Low packet-rate stealth probe (stays below threshold) carrying an exploit payload.
        "duration_seconds": 48.0,
        "source_packets": 150.0,
        "destination_packets": 65.0,
        "source_bytes": 36000.0,
        "destination_bytes": 14000.0,
        "packets_per_second": 4.5,
        "bytes_per_second": 1041.0,
    },
}


def derive_trusted_clearance_token(mapper: Any) -> str:
    """Derive a server-side verification token bound to the hidden internal identity.

    External callers never learn the hidden stable identity from API responses.
    """
    current = mapper.current_alias
    hidden_identity = mapper.resolve_for_trusted_service(current)
    digest = hmac.new(
        hidden_identity.encode("utf-8"),
        b"aayvir-internal-trusted-clearance-v1",
        hashlib.sha256,
    ).hexdigest()
    return f"intok_{digest[:24]}"


def verify_trusted_clearance(mapper: Any, presented_alias: str, auth_token: str | None) -> tuple[str, str]:
    """Check whether alias matches current rotating MTD alias and auth_token matches clearance.

    Returns (alias_status, auth_status) without ever disclosing the hidden identity.
    """
    alias = (presented_alias or "").strip()
    token = (auth_token or "").strip()
    if not alias:
        alias_status = "missing"
    else:
        try:
            mapper.resolve_for_trusted_service(alias)
            alias_status = "valid"
        except LookupError:
            alias_status = "retired_or_unknown"

    if not token:
        auth_status = "missing"
    elif alias_status == "valid":
        expected = derive_trusted_clearance_token(mapper)
        auth_status = "verified" if hmac.compare_digest(token, expected) else "invalid"
    else:
        auth_status = "untrusted"

    return alias_status, auth_status


def inspect_payload(payload: str | None, resource: str) -> tuple[str | None, str | None]:
    """Inspect payload or requested path for suspicious intrusion signatures."""
    combined = f"{resource or ''} {payload or ''}".strip()
    if not combined:
        return None, None
    for pattern, family, label in _PAYLOAD_SIGNATURES:
        if pattern.search(combined):
            return family, label
    return None, None


def _normalize_resource(resource: str | None) -> str:
    cleaned = (resource or "customers").strip().lower().lstrip("/")
    return cleaned if cleaned in SUPPORTED_RESOURCES else "customers"


def _build_decoy_payload(resource: str, canary_token: str) -> list[dict[str, Any]]:
    records = copy.deepcopy(_EXTERNAL_HONEYPOT_DATA[resource])
    for index, row in enumerate(records, start=1):
        row["canary_token"] = canary_token
        row["watermark"] = f"cny-{canary_token.lower()}-{index}"
    return records


def _build_internal_payload(resource: str) -> list[dict[str, Any]]:
    return copy.deepcopy(_INTERNAL_VAULT_DATA[resource])


def internal_vault_inventory_summary() -> dict[str, Any]:
    """Return non-sensitive metadata describing the protected internal vault."""
    return {
        "resources": {key: len(rows) for key, rows in _INTERNAL_VAULT_DATA.items()},
        "total_protected_records": sum(len(rows) for rows in _INTERNAL_VAULT_DATA.values()),
        "isolation_policy": "alias_plus_clearance_plus_clean_inspection",
    }


def evaluate_zone_access(
    *,
    mapper: Any,
    settings: Any,
    lifecycle: Any,
    router: Any,
    presented_alias: str | None,
    auth_token: str | None,
    resource: str = "customers",
    payload: str = "",
    features: dict[str, float] | None = None,
    expected_family_hint: str | None = None,
    learn_callback: Any | None = None,
) -> dict[str, Any]:
    """Evaluate an incoming data access attempt and enforce Split Internal vs. Honeypot routing.

    - Trusted & clean traffic (valid active MTD alias + verified token + benign inspection)
      reaches the Internal Protected Vault (`internal_system`).
    - Any unauthorized, missing/retired/unknown alias, payload intrusion, or ML-detected attack
      is silently diverted into the External Honeypot (`external_honeypot`), returning convincing
      dummy records watermarked with a canary token while keeping internal data locked.
    """
    if emergency_stop_manager.is_engaged():
        raise RuntimeError("Emergency stop engaged: all gateway routes halted")

    target_resource = _normalize_resource(resource)
    alias_text = (presented_alias or "").strip()
    alias_status, auth_status = verify_trusted_clearance(mapper, alias_text, auth_token)

    payload_family, payload_reason = inspect_payload(payload, resource)
    prediction = router.predict(features) if features else None
    ml_family = prediction.family if prediction else "unknown"
    ml_confidence = float(prediction.confidence) if prediction else 0.0

    # Determine whether traffic is hostile/unauthorized -> trap into External Honeypot.
    reasons: list[str] = []
    if alias_status != "valid":
        reasons.append(
            "Unknown or retired MTD alias presented"
            if alias_status == "retired_or_unknown"
            else "Missing external service alias"
        )
    if auth_status != "verified":
        reasons.append(
            "Invalid internal clearance token"
            if auth_status == "invalid"
            else "Missing internal clearance token"
        )
    if payload_family is not None:
        reasons.append(f"Payload signature flagged ({payload_reason})")
    if ml_family != "unknown" and ml_confidence >= float(getattr(router, "confidence_threshold", 0.6)):
        reasons.append(f"Classifier detected {ml_family} ({ml_confidence:.1%})")
    if not reasons and expected_family_hint and expected_family_hint != "trusted_client":
        reasons.append(f"Behavioral risk trigger ({expected_family_hint})")

    detected_family = (
        ml_family
        if ml_family != "unknown"
        else (payload_family or (expected_family_hint if reasons and expected_family_hint else "unauthorized_access"))
    )

    if not reasons:
        # Path A: Verified trusted request -> verify isolated target-service and return internal live vault.
        lab_probe = probe([])
        if not lab_probe.get("core_reached"):
            raise RuntimeError("Protected internal service unreachable inside lab boundary")
        internal_records = _build_internal_payload(target_resource)
        timestamp = datetime.now(timezone.utc).isoformat()
        event_record = lifecycle.save_honeypot_event(
            request_type="internal_authorized",
            zone_served="internal_system",
            resource=target_resource,
            presented_alias=alias_text,
            alias_status=alias_status,
            auth_status=auth_status,
            detected_family="benign",
            confidence=round(ml_confidence, 4),
            payload_excerpt=(payload or "")[:180],
            canary_token=None,
            decoy_records_served=0,
            internal_protected=True,
            mtd_rotation_id=None,
            learned_sample_id=None,
            trap_reason="Verified active MTD alias, valid clearance, and clean telemetry",
        )
        return {
            "event": event_record,
            "zone": "internal_system",
            "deception_triggered": False,
            "internal_protected": True,
            "internal_records_exposed": 0,
            "data_classification": "live_protected",
            "resource": target_resource,
            "http_status": 200,
            "caller_response": {
                "status": "ok",
                "service": "protected-target-service",
                "zone": "internal_system",
                "resource": target_resource,
                "records": internal_records,
                "timestamp": timestamp,
            },
            "security_telemetry": {
                "alias_status": alias_status,
                "auth_status": auth_status,
                "detected_family": "benign",
                "ml_family": ml_family,
                "ml_confidence": ml_confidence,
                "trap_reason": event_record["trap_reason"],
                "lab_probe": lab_probe,
                "mtd_rotation": None,
                "learned_sample": None,
            },
        }

    # Path B: Honeypot Trapping -> divert silently to isolated mtd-decoy-zone and serve dummy records.
    lab_probe = probe(["redirect_to_decoy", "increase_monitoring"])
    canary_token = f"CNY-{uuid4().hex[:10].upper()}"
    decoy_records = _build_decoy_payload(target_resource, canary_token)
    trap_reason = "; ".join(reasons)

    # Rotate active MTD alias whenever an attacker touches a valid alias OR triggers elevated deception risk.
    rotation_record = None
    if settings.mtd.enabled:
        rotate_severity = Severity.CRITICAL if (alias_status == "valid" or payload_family or ml_family != "unknown") else Severity.HIGH
        audit = mapper.rotate_for_risk(
            rotate_severity,
            trigger=f"HP-{canary_token}",
            rotate_on=set(settings.mtd.rotate_on_severity),
        )
        if audit:
            rotation_record = lifecycle.save_mtd_rotation(audit)

    # Automatic Self-Learning: if an intrusion carried flow telemetry that ML missed ("unknown"),
    # delegate to the validated self-learning callback (reusing benign regression verification).
    learned_sample = None
    inferred_true_family = payload_family or (
        expected_family_hint if expected_family_hint in getattr(router, "models", {}) else None
    )
    if features and ml_family == "unknown" and inferred_true_family and learn_callback is not None:
        learned = learn_callback(
            trap_id=f"HP-{canary_token}",
            true_family=inferred_true_family,
            original_family=ml_family,
            original_confidence=round(ml_confidence, 4),
            features=features,
            reason=f"Automatically learned from honeypot capture: {trap_reason}",
        )
        if learned and learned.get("status") != "rejected":
            learned_sample = learned.get("sample", learned)

    event_record = lifecycle.save_honeypot_event(
        request_type="honeypot_trapped",
        zone_served="external_honeypot",
        resource=target_resource,
        presented_alias=alias_text or "<none>",
        alias_status=alias_status,
        auth_status=auth_status,
        detected_family=detected_family,
        confidence=round(ml_confidence, 4),
        payload_excerpt=(payload or "")[:180],
        canary_token=canary_token,
        decoy_records_served=len(decoy_records),
        internal_protected=True,
        mtd_rotation_id=rotation_record["rotation_id"] if rotation_record else None,
        learned_sample_id=learned_sample["sample_id"] if learned_sample else None,
        trap_reason=trap_reason,
    )

    timestamp = datetime.now(timezone.utc).isoformat()
    # Notice caller_response mimics a plausible service mirror without revealing trap internals.
    return {
        "event": event_record,
        "zone": "external_honeypot",
        "deception_triggered": True,
        "internal_protected": True,
        "internal_records_exposed": 0,
        "data_classification": "synthetic_honeypot_dummy",
        "resource": target_resource,
        "http_status": 200,
        "caller_response": {
            "status": "ok",
            "service": "customer-gateway-mirror",
            "resource": target_resource,
            "record_count": len(decoy_records),
            "records": decoy_records,
            "timestamp": timestamp,
        },
        "security_telemetry": {
            "canary_token": canary_token,
            "alias_status": alias_status,
            "auth_status": auth_status,
            "detected_family": detected_family,
            "ml_family": ml_family,
            "ml_confidence": round(ml_confidence, 4),
            "payload_flag": payload_reason,
            "trap_reason": trap_reason,
            "controls_applied": ["redirect_to_decoy", "increase_monitoring"],
            "lab_probe": lab_probe,
            "mtd_rotation": rotation_record,
            "learned_sample": learned_sample,
        },
    }
