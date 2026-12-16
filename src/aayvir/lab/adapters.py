"""Simulated host-only lab adapters with strictly allow-listed boundaries and emergency controls."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
from typing import Any

from aayvir.core.domain import ActionStatus, ControlActionResult, Outcome
from aayvir.lab.probe import ALLOWED, CONTAINMENT, probe
from aayvir.core.safety import emergency_stop_manager


@dataclass
class FirewallRule:
    rule_id: str
    target: str
    action: str
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    active: bool = True


class SimulatedFirewallAdapter:
    """Simulated firewall inspection and enforcement point enforcing strict boundary checks."""

    def __init__(self, allowed_targets: set[str] | None = None) -> None:
        self.allowed_targets = (
            set(allowed_targets)
            if allowed_targets is not None
            else {"127.0.0.1", "localhost", "192.168.100.0/24"}
        )
        self.active_rules: list[FirewallRule] = []

    def is_target_allowed(self, target: str) -> bool:
        if target in self.allowed_targets:
            return True
        try:
            target_ip = ipaddress.ip_address(target)
            for allowed in self.allowed_targets:
                try:
                    network = ipaddress.ip_network(allowed, strict=False)
                    if target_ip in network:
                        return True
                except ValueError:
                    continue
        except ValueError:
            pass
        return False

    def apply_action(
        self,
        action: str,
        target: str = "127.0.0.1",
        *,
        duration_seconds: int = 5,
        force_bypass: bool = False,
    ) -> ControlActionResult:
        # 1. Emergency stop check
        if emergency_stop_manager.is_engaged():
            return ControlActionResult(
                action=action,
                adapter="simulated_firewall",
                status=ActionStatus.SIMULATED_INEFFECTIVE,
                detail="Boundary rejected: emergency stop engaged",
            )

        # 2. Strict Target Allow-List Check
        if not self.is_target_allowed(target):
            return ControlActionResult(
                action=action,
                adapter="simulated_firewall",
                status=ActionStatus.SIMULATED_INEFFECTIVE,
                detail=f"Boundary rejected: target {target!r} not in host-only allow-list",
            )

        # 3. Max Duration Check (fail-closed if >30s)
        if duration_seconds > 30:
            return ControlActionResult(
                action=action,
                adapter="simulated_firewall",
                status=ActionStatus.SIMULATED_INEFFECTIVE,
                detail=f"Boundary rejected: duration {duration_seconds}s exceeds 30s limit",
            )

        if force_bypass:
            return ControlActionResult(
                action=action,
                adapter="simulated_firewall",
                status=ActionStatus.SIMULATED_INEFFECTIVE,
                detail="Forced scenario bypass: control rule ineffective",
            )

        rule = FirewallRule(
            rule_id=f"FW-RULE-{len(self.active_rules) + 1:04d}",
            target=target,
            action=action,
        )
        self.active_rules.append(rule)
        return ControlActionResult(
            action=action,
            adapter="simulated_firewall",
            status=ActionStatus.SIMULATED_SUCCESS,
            detail=f"Host-only rule {rule.rule_id} applied ({action} on {target})",
        )


class SimulatedIDSAdapter:
    """Inline inspection and sensor node simulating flow telemetry and alert logging."""

    def __init__(self) -> None:
        self.alerts: list[dict[str, Any]] = []

    def apply_action(
        self,
        action: str,
        target: str = "127.0.0.1",
        *,
        force_bypass: bool = False,
    ) -> ControlActionResult:
        if emergency_stop_manager.is_engaged():
            return ControlActionResult(
                action=action,
                adapter="simulated_ids",
                status=ActionStatus.SIMULATED_INEFFECTIVE,
                detail="Boundary rejected: emergency stop engaged",
            )

        alert_entry = {
            "action": action,
            "target": target,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "status": "monitored",
        }
        self.alerts.append(alert_entry)
        return ControlActionResult(
            action=action,
            adapter="simulated_ids",
            status=ActionStatus.SIMULATED_SUCCESS,
            detail=f"Inspection alert recorded; telemetry logging enabled for target {target}",
        )


class SimulatedDecoyAdapter:
    """Simulated honeypot and decoy virtualization adapter for MTD containment."""

    def __init__(self, decoy_subnet: str = "192.168.100.128/25") -> None:
        self.decoy_subnet = decoy_subnet
        self.active_redirects: list[dict[str, Any]] = []

    def apply_action(
        self,
        action: str,
        target: str = "127.0.0.1",
        *,
        force_bypass: bool = False,
    ) -> ControlActionResult:
        if emergency_stop_manager.is_engaged():
            return ControlActionResult(
                action=action,
                adapter="simulated_decoy",
                status=ActionStatus.SIMULATED_INEFFECTIVE,
                detail="Boundary rejected: emergency stop engaged",
            )

        entry = {
            "original_target": target,
            "decoy_endpoint": "192.168.100.130:8080",
            "redirected_at": datetime.now(timezone.utc).isoformat(),
        }
        self.active_redirects.append(entry)
        return ControlActionResult(
            action=action,
            adapter="simulated_decoy",
            status=ActionStatus.SIMULATED_SUCCESS,
            detail=f"Traffic rerouted to simulated decoy zone {self.decoy_subnet}",
        )


class HostOnlyLabController:
    """Coordinates host-only simulated nodes and enforces boundary safety checks."""

    def __init__(self, allowed_targets: set[str] | None = None) -> None:
        self.firewall = SimulatedFirewallAdapter(allowed_targets)
        self.ids = SimulatedIDSAdapter()
        self.decoy = SimulatedDecoyAdapter()

        self.observation = {}

    def execute_controls(
        self,
        actions: list[str],
        target: str = "127.0.0.1",
        *,
        duration_seconds: int = 5,
        force_bypass: bool = False,
        unavailable: tuple[str, ...] = (),
    ) -> tuple[Outcome, list[ControlActionResult]]:
        results: list[ControlActionResult] = []

        # Enforce the same boundary before dispatch, including for actions routed
        # to monitoring/decoy adapters or future generic action names.
        rejection: str | None = None
        if emergency_stop_manager.is_engaged():
            rejection = "Boundary rejected: emergency stop engaged"
        elif not self.firewall.is_target_allowed(target):
            rejection = f"Boundary rejected: target {target!r} not in host-only allow-list"
        elif type(duration_seconds) is not int or not 1 <= duration_seconds <= 30:
            rejection = "Boundary rejected: duration must be between 1s and 30s"

        if rejection:
            return Outcome.BYPASSED, [
                ControlActionResult(
                    action=action,
                    adapter="simulated_controller",
                    status=ActionStatus.SIMULATED_INEFFECTIVE,
                    detail=rejection,
                )
                for action in actions
            ]

        if not set(actions) <= ALLOWED:
            raise ValueError("Unsupported lab action")
        disabled = set(actions if force_bypass else unavailable)
        for action in actions:
            if action in disabled:
                results.append(ControlActionResult(
                    action=action, adapter="simulated_controller",
                    status=ActionStatus.SIMULATED_INEFFECTIVE,
                    detail="Unavailable in the recorded lab outage",
                ))
                continue
            if action in {"rate_limit", "restrict_access", "isolate_simulated_target", "block_traffic"}:
                res = self.firewall.apply_action(
                    action,
                    target=target,
                    duration_seconds=duration_seconds,
                    force_bypass=force_bypass,
                )
            elif action in {"increase_monitoring", "log_alert"}:
                res = self.ids.apply_action(action, target=target, force_bypass=force_bypass)
            elif action == "quarantine":
                res = ControlActionResult(action=action, adapter="lab_endpoint",
                    status=ActionStatus.SIMULATED_SUCCESS, detail="Lock the lab resource for this request")
            elif action == "redirect_to_decoy":
                res = self.decoy.apply_action(action, target=target, force_bypass=force_bypass)
            else:
                res = ControlActionResult(
                    action=action,
                    adapter="simulated_controller",
                    status=ActionStatus.SIMULATED_SUCCESS,
                    detail=f"Generic simulated control action {action} applied",
                )
            results.append(res)

        applied = [r.action for r in results if r.status == ActionStatus.SIMULATED_SUCCESS]
        self.observation = dict(probe(applied, duration_seconds), unavailable=sorted(disabled))
        if not self.observation["core_reached"]:
            return Outcome.BLOCKED, results
        if CONTAINMENT.intersection(actions):
            return Outcome.BYPASSED, results
        return Outcome.OBSERVED, results
