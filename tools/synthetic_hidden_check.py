#!/usr/bin/env python3
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.expected_outcome_engine import ExpectedOutcomeEngine  # noqa: E402
from src.debug.prediction_coverage import PredictionCoverage  # noqa: E402
from src.protocol_facts import ProtocolFacts  # noqa: E402
from src.solver import Solver  # noqa: E402
from src.spec_tables import ADMIN_SP, LOCKING_ADMIN_AUTHORITY, LOCKING_SP, SID_AUTHORITY  # noqa: E402
from src.state import ProtocolState, SessionState  # noqa: E402


def method_step(
    method: str,
    object_name: str | None = None,
    uid: str | None = None,
    *,
    required: dict[str, Any] | None = None,
    optional: dict[str, Any] | None = None,
    status: str = "SUCCESS",
    return_values: Any = None,
    extra_input: dict[str, Any] | None = None,
) -> dict[str, Any]:
    input_value: dict[str, Any] = {
        "method": {
            "name": method,
            "args": {
                "required": required or {},
                "optional": optional or {},
            },
        },
        "invoking_id": {
            "uid": uid,
            "name": object_name,
            "type": None,
        },
    }
    if extra_input:
        input_value.update(extra_input)
    return {
        "input": input_value,
        "output": {
            "return_values": [] if return_values is None else return_values,
            "status_codes": status,
        },
    }


def expected_engine_for(state: ProtocolState) -> tuple[ProtocolFacts, ExpectedOutcomeEngine]:
    evidence = ProtocolFacts(state)
    return evidence, ExpectedOutcomeEngine(state, evidence)


def activated_locking_admin_state() -> ProtocolState:
    state = ProtocolState()
    state.activated_sps.add(LOCKING_SP)
    state.session = SessionState(
        spid=LOCKING_SP,
        authority=LOCKING_ADMIN_AUTHORITY,
        authenticated=True,
        host_session_id="1",
        sp_session_id="2",
    )
    return state


def assert_status(name: str, actual: str | None, expected: str) -> None:
    if actual != expected:
        raise AssertionError(f"{name}: expected {expected}, got {actual}")


def test_inactive_locking_sp_start_session() -> None:
    state = ProtocolState()
    _evidence, engine = expected_engine_for(state)
    step = method_step(
        "StartSession",
        required={"SPID": LOCKING_SP, "HostSessionID": 1},
        status="INVALID_PARAMETER",
    )
    assert_status("inactive LockingSP StartSession", engine.expected_start_session(step).status, "INVALID_PARAMETER")


def test_max_sessions_accepts_both_statuses() -> None:
    state = ProtocolState(max_sessions=1)
    state.session_registry.remember(SessionState(spid=ADMIN_SP, host_session_id="1", sp_session_id="2"))
    _evidence, engine = expected_engine_for(state)
    expected = engine.expected_start_session(
        method_step("StartSession", required={"SPID": ADMIN_SP, "HostSessionID": 3})
    )
    if expected.acceptable_statuses != ("SP_BUSY", "NO_SESSIONS_AVAILABLE"):
        raise AssertionError(f"MaxSessions acceptable statuses wrong: {expected.acceptable_statuses}")
    for status in expected.acceptable_statuses:
        step = method_step("StartSession", required={"SPID": ADMIN_SP, "HostSessionID": 3}, status=status)
        if not engine.compare_with_actual(step, expected):
            raise AssertionError(f"MaxSessions did not accept {status}")


def test_row_existence_and_read_only_priority() -> None:
    state = activated_locking_admin_state()
    _evidence, engine = expected_engine_for(state)
    invalid_get = method_step("Get", "LockingInfo", "00 00 08 01 00 00 00 02", status="NOT_AUTHORIZED")
    assert_status("invalid LockingInfo row Get", engine.expected_get(invalid_get).status, "NOT_AUTHORIZED")

    invalid_set = method_step(
        "Set",
        "LockingInfo",
        "00 00 08 01 00 00 00 02",
        optional={"Values": [{"7": 1}]},
        status="NOT_AUTHORIZED",
    )
    assert_status("invalid LockingInfo row Set", engine.expected_set(invalid_set).status, "NOT_AUTHORIZED")

    read_only_set = method_step(
        "Set",
        "LockingInfo",
        "00 00 08 01 00 00 00 01",
        optional={"Values": [{"7": 1}]},
        status="INVALID_PARAMETER",
    )
    assert_status("valid read-only LockingInfo Set", engine.expected_set(read_only_set).status, "INVALID_PARAMETER")

    unauth_state = ProtocolState()
    unauth_state.activated_sps.add(LOCKING_SP)
    unauth_state.session = SessionState(spid=LOCKING_SP, authenticated=False, host_session_id="1", sp_session_id="2")
    _evidence, unauth_engine = expected_engine_for(unauth_state)
    assert_status("read-only Set auth priority", unauth_engine.expected_set(read_only_set).status, "NOT_AUTHORIZED")


def test_key_uid_patterns() -> None:
    state = activated_locking_admin_state()
    _evidence, engine = expected_engine_for(state)
    valid_range_key = method_step("GenKey", "K_AES_256", "00 00 08 06 00 03 12 34", status="SUCCESS")
    assert_status("valid optional range key", engine.expected_genkey(valid_range_key).status, "SUCCESS")

    invalid_key = method_step("GenKey", "K_AES_256", "00 00 08 07 00 03 00 01", status="NOT_AUTHORIZED")
    assert_status("invalid key table UID", engine.expected_genkey(invalid_key).status, "NOT_AUTHORIZED")


def test_field_sensitive_numeric_parsing() -> None:
    evidence = ProtocolFacts(ProtocolState())
    checks = {
        "table padded atom": (evidence.parse_int("00000010"), 16),
        "table short padded atom": (evidence.parse_int("010"), 16),
        "lba padded decimal": (evidence.parse_lba_int("00000010"), 10),
        "lba short padded decimal": (evidence.parse_lba_int("010"), 10),
        "lba explicit hex": (evidence.parse_lba_int("0x10"), 16),
    }
    for name, (actual, expected) in checks.items():
        if actual != expected:
            raise AssertionError(f"{name}: expected {expected}, got {actual}")
    span = evidence.media_lba_span({"input": {"args": {"LBA": "010-012"}}})
    if span != (10, 12):
        raise AssertionError(f"LBA span should be decimal-sensitive, got {span}")


def test_vendor_evidence_is_not_status_semantics() -> None:
    state = ProtocolState()
    state.session = SessionState(spid=ADMIN_SP, authority=SID_AUTHORITY, authenticated=True, host_session_id="1", sp_session_id="2")
    _evidence, engine = expected_engine_for(state)
    vendor_only = method_step(
        "Activate",
        "SP",
        LOCKING_SP,
        extra_input={"vendor": {"WD ATA Security Supported": True}},
        status="SUCCESS",
    )
    assert_status("vendor support does not block Activate", engine.expected_activate(vendor_only).status, "SUCCESS")

    explicit_ata = method_step(
        "Activate",
        "SP",
        LOCKING_SP,
        extra_input={"ata_security": {"ATA Security Enabled": True, "ATA Security Locked": False}},
        status="FAIL",
    )
    assert_status("explicit ATA Security blocks Activate", engine.expected_activate(explicit_ata).status, "FAIL")


def test_source_policy_context_without_model_load() -> None:
    solver = object.__new__(Solver)
    policy = Solver._source_policy_snapshot(solver)
    if policy["vendor_documentation_role"] != "feature-support evidence only":
        raise AssertionError(f"unexpected source policy: {policy}")


class FakeJudgement:
    def __init__(self, name: str, verdict: str, reason: str = ""):
        self.name = name
        self.verdict = verdict
        self.reason = reason


def test_prediction_coverage_sources() -> None:
    coverage = PredictionCoverage()
    coverage.record_qualifier_decision(
        case_id="unknown.json",
        method="VendorMethod",
        object_name="VendorObject",
        status="SUCCESS",
        final_verdict="pass",
        judgements=[FakeJudgement("negative_fallback", "pass")],
        deterministic_confidence="low",
        deterministic_expected_status=None,
        deterministic_expected_empty=True,
    )
    coverage.record_qualifier_decision(
        case_id="session.json",
        method="Get",
        object_name="Locking",
        status="SUCCESS",
        final_verdict="fail",
        judgements=[FakeJudgement("session_route", "fail", "bad session")],
        deterministic_confidence="medium",
        deterministic_expected_status="SUCCESS",
        deterministic_expected_empty=False,
    )
    summary = coverage.summary()
    if summary["sources"].get("negative_fallback_only_pass") != 1:
        raise AssertionError(f"missing fallback-only source: {summary}")
    if summary["warnings"].get("pass_with_empty_expected_outcome") != 1:
        raise AssertionError(f"missing empty-expected warning: {summary}")
    if summary["sources"].get("session_route") != 1:
        raise AssertionError(f"missing failing qualifier source: {summary}")


def main() -> None:
    tests = [
        test_inactive_locking_sp_start_session,
        test_max_sessions_accepts_both_statuses,
        test_row_existence_and_read_only_priority,
        test_key_uid_patterns,
        test_field_sensitive_numeric_parsing,
        test_vendor_evidence_is_not_status_semantics,
        test_source_policy_context_without_model_load,
        test_prediction_coverage_sources,
    ]
    for test in tests:
        test()
    print(f"synthetic hidden checks passed: {len(tests)}")


if __name__ == "__main__":
    main()
