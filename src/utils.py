from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


_SPID_LABELS = {
    "0000020500000001": "AdminSP",
    "0000020500000002": "LockingSP",
}


def normalize_uid(value: Any) -> str | None:
    """Normalize UID-like values for deterministic table lookup."""
    if value is None:
        return None
    return str(value).replace(" ", "").upper()


def normalize_status(value: Any) -> str:
    """Normalize method names and status codes to uppercase strings."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        for item in value:
            normalized = normalize_status(item)
            if normalized:
                return normalized
        return ""
    if isinstance(value, dict):
        for key in ("status_codes", "status", "code", "error", "name", "result"):
            if key in value:
                normalized = normalize_status(value[key])
                if normalized:
                    return normalized
        for item in value.values():
            normalized = normalize_status(item)
            if normalized:
                return normalized
        return ""
    return str(value).strip().upper()


_STATUS_CLASSES = {
    "SUCCESS": "success",
    "COMMIT": "success",
    "NOT_AUTHORIZED": "auth",
    "AUTHORITY_LOCKED_OUT": "auth",
    "SESSION_AUTHORITY_INVALID": "auth",
    "INVALID_PARAMETER": "invalid",
    "INVALID_FIELD": "invalid",
    "INVALID FIELD": "invalid",
    "ILLEGAL_REQUEST": "invalid",
    "ILLEGAL REQUEST": "invalid",
    "INVALID_COMMAND": "invalid",
    "INVALID COMMAND": "invalid",
    "METHOD_NOT_FOUND": "invalid",
    "UID_NOT_FOUND": "invalid",
    "SP_BUSY": "resource",
    "NO_SESSIONS_AVAILABLE": "resource",
    "INSUFFICIENT_ROWS": "resource",
    "INSUFFICIENT_SPACE": "resource",
    "RESPONSE_OVERFLOW": "resource",
    "TPER_MALFUNCTION": "resource",
    "FAIL": "failure",
    "FAILED": "failure",
    "ERROR": "failure",
    "CHECK_CONDITION": "failure",
    "CHECK CONDITION": "failure",
    "ABORT": "failure",
    "TRANSACTION_FAILURE": "failure",
    "IN_PROGRESS": "busy",
    "PROCESSING": "busy",
}


def status_class(value: Any) -> str | None:
    """Return a coarse status family for vendor/status-code aliases."""
    normalized = normalize_status(value)
    return _STATUS_CLASSES.get(normalized)


def status_matches_any(actual: Any, expected_statuses: tuple[str, ...] | list[str] | set[str]) -> bool:
    """Match exact status first, then class aliases for explicitly ambiguous expectations."""
    actual_status = normalize_status(actual)
    expected = tuple(normalize_status(status) for status in expected_statuses)
    if actual_status in expected:
        return True
    actual_family = status_class(actual_status)
    if actual_family is None:
        return False
    return any(status_class(status) == actual_family for status in expected)


def get_path(data: Any, *path: Any, default: Any = None) -> Any:
    """Read a nested dict/list path without raising on missing keys."""
    cur = data
    for part in path:
        if isinstance(cur, dict):
            if part not in cur:
                return default
            cur = cur[part]
            continue
        if isinstance(cur, list) and isinstance(part, int):
            if part < 0 or part >= len(cur):
                return default
            cur = cur[part]
            continue
        return default
    return cur


def flatten_nested_dicts(values: Any) -> list[dict[str, Any]]:
    """Collect every nested dict from mixed list/dict return values."""
    flat: list[dict[str, Any]] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            flat.append(node)
            for child in node.values():
                walk(child)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(values)
    return flat


def format_session_id(value: Any) -> str | None:
    if value is None:
        return None
    return f"ID::{value}::END"


def canonical_session_id(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if text.startswith("ID::") and text.endswith("::END"):
        text = text[4:-5]
    text = text.replace(" ", "")
    if not text:
        return None
    try:
        if isinstance(value, int):
            return f"{value:08X}"
        return f"{int(text, 16):08X}"
    except ValueError:
        return text.upper()


def format_spid(value: Any) -> str | None:
    if value is None:
        return None
    normalized = str(value).replace(" ", "").upper()
    label = _SPID_LABELS.get(normalized, "UnknownSP")
    return f"SPID::{label}::{normalized}::END"


@dataclass
class ExpectedOutcome:
    status: str | None = None
    acceptable_statuses: tuple[str, ...] = ()
    read_result_equals_previous: bool | None = None
    read_result_differs_previous: bool | None = None
    reference_read_result: str | None = None
    media_result_should_succeed: bool | None = None
    media_result_should_fail: bool | None = None
    required_values: dict[str, Any] = field(default_factory=dict)
    requires_nonempty_values: bool = False


@dataclass(frozen=True)
class ExpectedOutcomeCandidate:
    label: str
    reason: str
    outcome: ExpectedOutcome


@dataclass(frozen=True)
class RuleDecision:
    verdict: str | None = None
    confidence: str = "low"
    expected: ExpectedOutcome | None = None
    expected_alternatives: tuple[ExpectedOutcome, ...] = ()
    expected_candidates: tuple[ExpectedOutcomeCandidate, ...] = ()
    reason: str = ""
    applies: bool = False
    direct_return_allowed: bool = False

    @property
    def is_high_confidence(self) -> bool:
        return self.confidence == "high" and self.verdict in {"pass", "fail"}

    @property
    def can_return_directly(self) -> bool:
        return self.is_high_confidence and self.direct_return_allowed
