"""Tests for structured application logging."""

import json
from pathlib import Path
from aayvir.core.logging import JSONFormatter, TextFormatter, get_logger, setup_logging


def test_json_formatter_outputs_valid_json():
    logger = setup_logging(level="DEBUG", log_file=None, json_format=True)
    formatter = JSONFormatter()
    
    # Create test record
    record = logger.makeRecord(
        name="aayvir.test",
        level=20,
        fn="test_fn",
        lno=42,
        msg="Security event observed",
        args=(),
        exc_info=None,
        extra={"event_id": "EVT-12345", "severity": "high"}
    )
    formatted = formatter.format(record)
    data = json.loads(formatted)
    
    assert data["level"] == "INFO"
    assert data["message"] == "Security event observed"
    assert data["context"]["event_id"] == "EVT-12345"
    assert data["context"]["severity"] == "high"
    assert "timestamp" in data


def test_text_formatter_contains_metadata():
    formatter = TextFormatter()
    logger = get_logger("test")
    record = logger.makeRecord(
        name="aayvir.test",
        level=30,
        fn="test_fn",
        lno=10,
        msg="Warning occurred",
        args=(),
        exc_info=None,
        extra={"operator": "admin"}
    )
    formatted = formatter.format(record)
    assert "[WARNING ]" in formatted
    assert "Warning occurred" in formatted
    assert "operator" in formatted


def test_setup_logging_creates_file(tmp_path: Path):
    log_path = tmp_path / "logs" / "test.log"
    logger = setup_logging(level="INFO", log_file=log_path)
    logger.info("Test file logging", extra={"run_id": "RUN-01"})
    
    assert log_path.exists()
    content = log_path.read_text(encoding="utf-8")
    assert "Test file logging" in content
    assert "RUN-01" in content
