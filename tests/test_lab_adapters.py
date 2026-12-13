"""Tests for strictly allow-listed host-only lab adapters and boundary controls."""

import pytest

from aayvir.core.domain import ActionStatus, Outcome
from aayvir.core.safety import emergency_stop_manager
from aayvir.lab.adapters import (
    HostOnlyLabController,
    SimulatedDecoyAdapter,
    SimulatedFirewallAdapter,
    SimulatedIDSAdapter,
)


def test_firewall_allows_loopback_and_internal_lab_subnets():
    adapter = SimulatedFirewallAdapter(allowed_targets={"127.0.0.1", "localhost", "192.168.100.0/24"})
    assert adapter.is_target_allowed("127.0.0.1") is True
    assert adapter.is_target_allowed("localhost") is True
    assert adapter.is_target_allowed("192.168.100.30") is True
    # External or corporate ranges blocked
    assert adapter.is_target_allowed("8.8.8.8") is False
    assert adapter.is_target_allowed("10.10.10.1") is False


def test_firewall_rejects_disallowed_target_and_excessive_duration():
    adapter = SimulatedFirewallAdapter(allowed_targets={"127.0.0.1"})
    # Non-allowed target
    res_target = adapter.apply_action("rate_limit", target="192.168.1.100")
    assert res_target.status == ActionStatus.SIMULATED_INEFFECTIVE
    assert "not in host-only allow-list" in res_target.detail

    # Excessive duration (>30s)
    res_dur = adapter.apply_action("rate_limit", target="127.0.0.1", duration_seconds=45)
    assert res_dur.status == ActionStatus.SIMULATED_INEFFECTIVE
    assert "exceeds 30s limit" in res_dur.detail


def test_emergency_stop_halts_all_adapters_fail_closed():
    controller = HostOnlyLabController(allowed_targets={"127.0.0.1"})
    try:
        emergency_stop_manager.engage("Safety isolation test")
        outcome, results = controller.execute_controls(["rate_limit", "increase_monitoring"], target="127.0.0.1")
        assert outcome == Outcome.BYPASSED
        for r in results:
            assert r.status == ActionStatus.SIMULATED_INEFFECTIVE
            assert "emergency stop engaged" in r.detail
    finally:
        if emergency_stop_manager.is_engaged():
            emergency_stop_manager.disengage("Safety isolation test complete")


@pytest.mark.parametrize(
    ("target", "duration_seconds", "expected_detail"),
    [
        ("8.8.8.8", 5, "not in host-only allow-list"),
        ("127.0.0.1", 31, "duration must be between 1s and 30s"),
        ("127.0.0.1", 0, "duration must be between 1s and 30s"),
    ],
)
def test_controller_boundary_blocks_every_adapter_before_dispatch(target, duration_seconds, expected_detail):
    controller = HostOnlyLabController(allowed_targets={"127.0.0.1"})
    outcome, results = controller.execute_controls(
        ["increase_monitoring", "redirect_to_decoy", "unknown_future_action"],
        target=target,
        duration_seconds=duration_seconds,
    )
    assert outcome == Outcome.BYPASSED
    assert all(result.status == ActionStatus.SIMULATED_INEFFECTIVE for result in results)
    assert all(expected_detail in result.detail for result in results)
    assert controller.ids.alerts == []
    assert controller.decoy.active_redirects == []


def test_empty_allow_list_does_not_fall_back_to_default_targets():
    adapter = SimulatedFirewallAdapter(allowed_targets=set())
    assert adapter.is_target_allowed("127.0.0.1") is False


def test_host_only_lab_controller_executes_firewall_ids_and_decoy():
    controller = HostOnlyLabController(allowed_targets={"127.0.0.1", "192.168.100.0/24"})
    outcome, results = controller.execute_controls(
        ["restrict_access", "increase_monitoring", "redirect_to_decoy"],
        target="192.168.100.30",
        duration_seconds=10,
    )
    assert outcome == Outcome.BLOCKED
    assert len(results) == 3
    adapters = {r.adapter for r in results}
    assert "simulated_firewall" in adapters
    assert "simulated_ids" in adapters
    assert "simulated_decoy" in adapters
    assert all(r.status == ActionStatus.SIMULATED_SUCCESS for r in results)
