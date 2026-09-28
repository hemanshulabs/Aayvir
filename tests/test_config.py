"""Tests for configuration validation, overrides, and fail-closed safety enforcement."""

from pathlib import Path
import pytest
import yaml

from aayvir.core.config import SafetyConfigurationError, load_settings


def test_load_default_settings():
    settings = load_settings("config/settings.yaml")
    assert settings.app.name == "AAYVIR"
    assert settings.app.demo_mode is True
    assert "127.0.0.1" in settings.safety.allowed_targets
    assert settings.safety.emergency_stop is False
    assert settings.safety.max_scenario_duration_seconds == 30


def test_env_override_emergency_stop(monkeypatch):
    monkeypatch.setenv("AAYVIR_SAFETY_EMERGENCY_STOP", "true")
    settings = load_settings("config/settings.yaml")
    assert settings.safety.emergency_stop is True


def test_env_override_storage_url(monkeypatch):
    monkeypatch.setenv("AAYVIR_STORAGE_DATABASE_URL", "sqlite:///./override.db")
    settings = load_settings("config/settings.yaml")
    assert settings.storage.database_url == "sqlite:///./override.db"


def test_fail_closed_on_missing_file():
    with pytest.raises(SafetyConfigurationError, match="Configuration file not found"):
        load_settings("nonexistent/settings.yaml")


def test_fail_closed_on_missing_safety_block(tmp_path: Path):
    bad_config = tmp_path / "bad.yaml"
    bad_config.write_text(yaml.safe_dump({"app": {"name": "Test"}}), encoding="utf-8")
    
    with pytest.raises(SafetyConfigurationError, match="Mandatory 'safety' configuration block is missing"):
        load_settings(bad_config)


def test_fail_closed_on_empty_targets(tmp_path: Path):
    bad_config = tmp_path / "bad.yaml"
    bad_config.write_text(
        yaml.safe_dump({"safety": {"allowed_targets": [], "max_scenario_duration_seconds": 10}}),
        encoding="utf-8",
    )
    with pytest.raises(SafetyConfigurationError, match="allowed_targets must contain at least one approved target"):
        load_settings(bad_config)


def test_fail_closed_on_non_loopback_in_demo_mode(tmp_path: Path):
    bad_config = tmp_path / "bad.yaml"
    bad_config.write_text(
        yaml.safe_dump({
            "app": {"demo_mode": True},
            "safety": {"allowed_targets": ["192.168.1.100"], "max_scenario_duration_seconds": 10}
        }),
        encoding="utf-8",
    )
    with pytest.raises(SafetyConfigurationError, match="not an approved loopback address"):
        load_settings(bad_config)


def test_fail_closed_on_invalid_duration(tmp_path: Path):
    bad_config = tmp_path / "bad.yaml"
    bad_config.write_text(
        yaml.safe_dump({
            "safety": {"allowed_targets": ["127.0.0.1"], "max_scenario_duration_seconds": 500}
        }),
        encoding="utf-8",
    )
    with pytest.raises(SafetyConfigurationError, match="less than or equal to 300"):
        load_settings(bad_config)
