"""Configuration validation, environment overrides, and fail-closed safety enforcement."""

from collections.abc import Sequence
import os
from pathlib import Path
from typing import Any

from dotenv import dotenv_values
from pydantic import BaseModel, Field, field_validator, model_validator
import yaml


class SafetyConfigurationError(ValueError):
    """Raised when safety configuration is missing, invalid, or breached."""
    pass


class AppConfig(BaseModel):
    name: str = "AAYVIR"
    environment: str = "development"
    demo_mode: bool = True
    timezone: str = "UTC"


class StorageConfig(BaseModel):
    database_url: str = "sqlite:///./aayvir.db"

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, value: str) -> str:
        value = value.strip()
        if not value.startswith(("sqlite://", "postgresql://", "postgresql+psycopg://")):
            raise ValueError("database_url must use sqlite or postgresql")
        return value


class PathsConfig(BaseModel):
    raw_data: str = "data/raw"
    interim_data: str = "data/interim"
    processed_data: str = "data/processed"
    model_registry: str = "models/registry"
    logs: str = "logs"
    reports: str = "reports"

    @field_validator(
        "raw_data", "interim_data", "processed_data", "model_registry", "logs", "reports"
    )
    @classmethod
    def validate_nonempty_path(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Configured paths cannot be empty")
        return value


class SafetyConfig(BaseModel):
    allowed_targets: list[str] = Field(default_factory=lambda: ["127.0.0.1", "localhost"])
    max_scenario_duration_seconds: int = Field(default=30, ge=1, le=300)
    max_scenarios_per_minute: int = Field(default=60, ge=1, le=120)
    max_scenarios_per_batch: int = Field(default=5, ge=1, le=100)
    emergency_stop: bool = False

    @field_validator("allowed_targets")
    @classmethod
    def validate_allowed_targets(cls, targets: Sequence[str]) -> list[str]:
        if not targets:
            raise SafetyConfigurationError(
                "allowed_targets must contain at least one approved target."
            )
        clean_targets = [str(t).strip().lower() for t in targets if str(t).strip()]
        if not clean_targets:
            raise SafetyConfigurationError(
                "allowed_targets cannot consist solely of empty strings."
            )
        return clean_targets

    @field_validator("max_scenario_duration_seconds")
    @classmethod
    def validate_duration(cls, v: int) -> int:
        if v < 1 or v > 300:
            raise SafetyConfigurationError(
                f"max_scenario_duration_seconds must be between 1 and 300 seconds; got {v}."
            )
        return v

    @field_validator("max_scenarios_per_batch")
    @classmethod
    def validate_batch(cls, v: int) -> int:
        if v < 1 or v > 100:
            raise SafetyConfigurationError(
                f"max_scenarios_per_batch must be between 1 and 100; got {v}."
            )
        return v


class ModelConfig(BaseModel):
    random_seed: int = 42
    test_size: float = Field(default=0.2, gt=0.0, lt=1.0)
    validation_size: float = Field(default=0.2, gt=0.0, lt=1.0)
    confidence_threshold: float = Field(default=0.6, ge=0.0, le=1.0)
    families: list[str] = Field(
        default_factory=lambda: [
            "reconnaissance_scanning",
            "brute_force",
            "dos",
            "ddos",
            "web_attacks",
            "botnet",
            "infiltration",
            "exploitation",
        ]
    )

    @field_validator("families")
    @classmethod
    def validate_families(cls, families: list[str]) -> list[str]:
        if not families or len(families) != len(set(families)):
            raise ValueError("models.families must be non-empty and unique")
        return families


class SeverityConfig(BaseModel):
    version: str = "1.0.0"
    thresholds: dict[str, int] = Field(
        default_factory=lambda: {"medium": 25, "high": 50, "critical": 75}
    )

    @field_validator("thresholds")
    @classmethod
    def validate_thresholds(cls, thresholds: dict[str, int]) -> dict[str, int]:
        if set(thresholds) != {"medium", "high", "critical"}:
            raise ValueError("severity thresholds must define medium, high and critical")
        medium, high, critical = (
            thresholds["medium"],
            thresholds["high"],
            thresholds["critical"],
        )
        if not 0 <= medium < high < critical <= 100:
            raise ValueError(
                "severity thresholds must satisfy 0 <= medium < high < critical <= 100"
            )
        return thresholds


class MTDConfig(BaseModel):
    version: str = "1.0.0"
    enabled: bool = True
    rotate_on_severity: list[str] = Field(default_factory=lambda: ["high", "critical"])
    alias_prefix: str = "ext-"

    @field_validator("rotate_on_severity")
    @classmethod
    def validate_rotation_severities(cls, values: list[str]) -> list[str]:
        allowed = {"low", "medium", "high", "critical"}
        if not values or len(values) != len(set(values)) or not set(values) <= allowed:
            raise ValueError("mtd.rotate_on_severity must contain unique valid severity values")
        return values

    @field_validator("alias_prefix")
    @classmethod
    def validate_alias_prefix(cls, value: str) -> str:
        value = value.strip()
        if not value or len(value) > 16 or not value.replace("-", "").isalnum():
            raise ValueError("mtd.alias_prefix must be 1-16 alphanumeric/hyphen characters")
        return value


class Settings(BaseModel):
    app: AppConfig = Field(default_factory=AppConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    paths: PathsConfig = Field(default_factory=PathsConfig)
    safety: SafetyConfig
    models: ModelConfig = Field(default_factory=ModelConfig)
    severity: SeverityConfig = Field(default_factory=SeverityConfig)
    mtd: MTDConfig = Field(default_factory=MTDConfig)

    @model_validator(mode="after")
    def enforce_demo_mode_safety(self) -> "Settings":
        """In demo mode, targets MUST only be loopback addresses to fail closed."""
        if self.app.demo_mode:
            loopback_set = {"127.0.0.1", "localhost", "::1"}
            for target in self.safety.allowed_targets:
                if target not in loopback_set:
                    raise SafetyConfigurationError(
                        f"Demo mode is active: target '{target}' is not an approved "
                        "loopback address. "
                        "Failing closed to prevent external network transmission."
                    )
        return self


def _apply_env_overrides(raw_config: dict[str, Any]) -> dict[str, Any]:
    """Apply environment variable overrides (from .env or os.environ) to configuration dict."""
    # Merge .env file if it exists, prioritizing actual os.environ
    env_vars: dict[str, str | None] = {}
    if Path(".env").exists():
        env_vars.update(dotenv_values(".env"))
    env_vars.update(os.environ)

    # Safety overrides
    if "AAYVIR_SAFETY_EMERGENCY_STOP" in env_vars:
        val = env_vars["AAYVIR_SAFETY_EMERGENCY_STOP"]
        if val is not None:
            raw_config.setdefault("safety", {})["emergency_stop"] = val.lower() in (
                "true",
                "1",
                "yes",
            )

    if "AAYVIR_SAFETY_ALLOWED_TARGETS" in env_vars:
        val = env_vars["AAYVIR_SAFETY_ALLOWED_TARGETS"]
        if val is not None:
            raw_config.setdefault("safety", {})["allowed_targets"] = [
                t.strip() for t in val.split(",") if t.strip()
            ]

    if "AAYVIR_SAFETY_MAX_DURATION" in env_vars:
        val = env_vars["AAYVIR_SAFETY_MAX_DURATION"]
        if val is not None and val.isdigit():
            raw_config.setdefault("safety", {})["max_scenario_duration_seconds"] = int(val)

    # Storage override
    if "AAYVIR_STORAGE_DATABASE_URL" in env_vars:
        val = env_vars["AAYVIR_STORAGE_DATABASE_URL"]
        if val is not None:
            raw_config.setdefault("storage", {})["database_url"] = val

    # App overrides
    if "AAYVIR_APP_DEMO_MODE" in env_vars:
        val = env_vars["AAYVIR_APP_DEMO_MODE"]
        if val is not None:
            raw_config.setdefault("app", {})["demo_mode"] = val.lower() in ("true", "1", "yes")

    if "AAYVIR_APP_ENVIRONMENT" in env_vars:
        val = env_vars["AAYVIR_APP_ENVIRONMENT"]
        if val is not None:
            raw_config.setdefault("app", {})["environment"] = val

    return raw_config


def load_settings(path: str | Path = "config/settings.yaml") -> Settings:
    """Load, validate, and apply environment overrides to configuration.
    
    Fails closed by raising SafetyConfigurationError if safety configurations
    are missing, empty, or invalid.
    """
    config_path = Path(path)
    if not config_path.exists():
        raise SafetyConfigurationError(
            f"Configuration file not found: {config_path}. Failing closed."
        )

    with config_path.open(encoding="utf-8") as stream:
        raw_config = yaml.safe_load(stream) or {}

    # Strict check: safety section is mandatory
    if "safety" not in raw_config or not raw_config["safety"]:
        raise SafetyConfigurationError(
            "CRITICAL: Mandatory 'safety' configuration block is missing or empty. "
            "System fails closed."
        )

    # Apply overrides
    raw_config = _apply_env_overrides(raw_config)

    try:
        return Settings(**raw_config)
    except Exception as exc:
        raise SafetyConfigurationError(f"Safety configuration validation failed: {exc}") from exc


def load_config(path: str | Path = "config/settings.yaml") -> dict:
    """Backward-compatible helper returning a validated settings dictionary."""
    return load_settings(path).model_dump()
