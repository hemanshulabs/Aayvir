"""Candidate policy validation lifecycle state values."""

from enum import StrEnum


class ValidationStatus(StrEnum):
    PENDING = "pending"
    PASSED = "passed"
    FAILED = "failed"
    REJECTED = "rejected"
