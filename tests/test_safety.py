"""Tests for global emergency stop, visible status, scenario blocking, and audit entries."""

import pytest
from aayvir.adaptive.scenarios import Scenario, validate_scenario
from aayvir.core.safety import EmergencyStopManager


def test_emergency_stop_lifecycle():
    manager = EmergencyStopManager(initial_engaged=False)
    assert manager.is_engaged() is False
    status = manager.get_status()
    assert status["engaged"] is False
    assert status["status_label"] == "OPERATIONAL"

    # Engage
    entry_stop = manager.engage(reason="Test attack drill triggered stop", operator="tester")
    assert manager.is_engaged() is True
    assert entry_stop.action == "ENGAGED"
    assert entry_stop.reason == "Test attack drill triggered stop"
    assert entry_stop.operator == "tester"
    assert manager.get_status()["status_label"] == "HALTED"

    # Disengage
    entry_resume = manager.disengage(reason="Drill completed safely", operator="lead_eng")
    assert manager.is_engaged() is False
    assert entry_resume.action == "DISENGAGED"
    assert entry_resume.operator == "lead_eng"
    assert manager.get_status()["status_label"] == "OPERATIONAL"

    # Check audit log
    audit_log = manager.get_audit_log()
    assert len(audit_log) == 2
    assert audit_log[0].action == "DISENGAGED"  # reverse chronological
    assert audit_log[1].action == "ENGAGED"


def test_scenario_validation_blocked_by_emergency_stop():
    scenario = Scenario(
        family="dos",
        target="127.0.0.1",
        duration_seconds=5,
        simulated_features={"packets_per_sec": 1000},
    )

    # Allowed when stop is false
    validate_scenario(scenario, allowed_targets={"127.0.0.1"}, emergency_stop=False)

    # Blocked when stop is true
    with pytest.raises(RuntimeError, match="Scenario execution disabled by emergency stop"):
        validate_scenario(scenario, allowed_targets={"127.0.0.1"}, emergency_stop=True)


def test_scenario_validation_rejects_unauthorized_target():
    scenario = Scenario(
        family="dos",
        target="192.168.1.50",
        duration_seconds=5,
        simulated_features={"packets_per_sec": 1000},
    )
    with pytest.raises(ValueError, match="outside the configured lab allow-list"):
        validate_scenario(scenario, allowed_targets={"127.0.0.1"}, emergency_stop=False)
