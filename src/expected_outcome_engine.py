from __future__ import annotations

from typing import Any

from .utils import ExpectedOutcome, ExpectedOutcomeCandidate, RuleDecision, get_path, normalize_uid, status_matches_any
from .protocol_facts import ProtocolFacts
from .spec_tables import ANYBODY_AUTHORITY, AUTHORITY_SPIDS, LOCKING_SP, OBJECT_SEMANTICS, POLICIES
from .expected_status_resolver import ExpectedStatusResolver


MODELED_METHODS = {
    "PROPERTIES",
    "GET",
    "STARTSESSION",
    "ACTIVATE",
    "SET",
    "GENKEY",
    "DELETE",
    "DELETEROW",
    "READ",
    "WRITE",
    "ENDSESSION",
    "STARTTRANSACTION",
    "ENDTRANSACTION",
    "SYNCSESSION",
    "ACK",
    "NACK",
    "ADDACE",
    "REMOVEACE",
    "GETACL",
    "DELETEMETHOD",
    "NEXT",
    "CREATETABLE",
    "CREATEOBJECT",
    "CREATEROW",
    "ADDLOG",
    "CREATELOG",
    "CLEARLOG",
    "FLUSHLOG",
    "GETFREEROWS",
    "GETFREESPACE",
    "AUTHENTICATE",
    "RANDOM",
    "GETPACKAGE",
    "SETPACKAGE",
    "ISSUESP",
    "DELETESP",
    "REVERT",
    "REVERTSP",
    "REVERTTSP",
    "REVERTTPER",
    "PSIDREVERT",
    "RESET",
    "ASSIGN",
    "DEASSIGN",
}


class ExpectedOutcomeEngine:
    """Compute deterministic expected outcomes and compare them with actual output."""

    def __init__(self, state: Any, evidence: ProtocolFacts):
        self.state = state
        self.evidence = evidence
        self.priority = ExpectedStatusResolver(state, evidence)

    def verdict(self, step: dict[str, Any]) -> str | None:
        """Return a direct verdict only when the expected outcome is high-confidence."""
        decision = self.decision(step)
        if not decision.is_high_confidence:
            return None
        return decision.verdict

    def decision(self, step: dict[str, Any]) -> RuleDecision:
        """Return the deterministic decision with confidence and reason."""
        expected = self.expected_outcome(step)
        candidates = self.expected_candidates(step, expected)
        alternatives = tuple(candidate.outcome for candidate in candidates)
        if not self.rule_applies(step, expected):
            return RuleDecision(
                confidence="low",
                expected=expected,
                expected_alternatives=alternatives,
                expected_candidates=candidates,
                reason="No explicit deterministic rule applies.",
                applies=False,
            )
        confidence, reason = self.rule_confidence(step, expected)
        matched = self.compare_with_any_actual(step, alternatives) if confidence == "low" else self.compare_with_actual(step, expected)
        verdict = "pass" if matched else "fail"
        return RuleDecision(
            verdict=verdict,
            confidence=confidence,
            expected=expected,
            expected_alternatives=alternatives,
            expected_candidates=candidates,
            reason=reason,
            applies=True,
            direct_return_allowed=self.direct_return_allowed(step, expected, confidence),
        )

    def expected_alternatives(self, step: dict[str, Any], primary: ExpectedOutcome) -> tuple[ExpectedOutcome, ...]:
        return tuple(candidate.outcome for candidate in self.expected_candidates(step, primary))

    def expected_candidates(self, step: dict[str, Any], primary: ExpectedOutcome) -> tuple[ExpectedOutcomeCandidate, ...]:
        """Return plausible expected outcomes when exact status priority is uncertain."""
        candidates: list[ExpectedOutcomeCandidate] = []

        def add(label: str, reason: str, outcome: ExpectedOutcome) -> None:
            if not self._is_specific_expected(outcome):
                return
            signature = self._expected_signature(outcome)
            if signature not in {self._expected_signature(item.outcome) for item in candidates}:
                candidates.append(ExpectedOutcomeCandidate(label=label, reason=reason, outcome=outcome))

        add("primary", "Best deterministic expected outcome from modeled protocol state.", primary)
        method = self.evidence.method_name(step)
        object_name = self.evidence.object_name(step)

        if method in {"AUTHENTICATE", "RANDOM"} and not self.state.session.spid:
            return tuple(candidates)

        if method == "STARTSESSION":
            for status in ("SUCCESS", "NOT_AUTHORIZED", "INVALID_PARAMETER"):
                add(f"start_session_{status.lower()}", "Plausible StartSession status under ambiguous auth/parameter priority.", ExpectedOutcome(status=status))
            add(
                "start_session_capacity",
                "Plausible session-capacity failure status set.",
                ExpectedOutcome(acceptable_statuses=("SP_BUSY", "NO_SESSIONS_AVAILABLE")),
            )
        elif method == "GET":
            for status in ("SUCCESS", "NOT_AUTHORIZED", "INVALID_PARAMETER"):
                add(f"get_{status.lower()}", "Plausible Get status under ambiguous policy, row, or Cellblock semantics.", ExpectedOutcome(status=status))
            if object_name == "DATASTORE":
                add("datastore_readback", "Plausible DataStore Get should return the previously written bytes.", self.expected_datastore_get(step))
        elif method == "SET":
            statuses = ["SUCCESS", "NOT_AUTHORIZED", "INVALID_PARAMETER"]
            if object_name in {"LOCKING", "DATASTORE"}:
                statuses.append("FAIL")
            for status in statuses:
                add(f"set_{status.lower()}", "Plausible Set status under ambiguous policy, row, read-only, or value semantics.", ExpectedOutcome(status=status))
        elif method == "ACTIVATE":
            for status in ("SUCCESS", "NOT_AUTHORIZED", "FAIL", "INVALID_PARAMETER"):
                add(f"activate_{status.lower()}", "Plausible Activate status under ambiguous SP/ATA/security semantics.", ExpectedOutcome(status=status))
        elif method in {"GENKEY", "DELETE", "DELETEROW"}:
            for status in ("SUCCESS", "NOT_AUTHORIZED", "FAIL", "INVALID_PARAMETER"):
                add(f"{method.lower()}_{status.lower()}", "Plausible key/object mutation status under ambiguous policy or re-encryption semantics.", ExpectedOutcome(status=status))
        elif method == "READ":
            add("read_success", "Plausible media read success when no tracked lock blocks the span.", ExpectedOutcome(media_result_should_succeed=True))
            add("read_fail", "Plausible media read failure when a tracked lock blocks the span.", ExpectedOutcome(media_result_should_fail=True))
        elif method == "WRITE":
            add("write_success", "Plausible media write success when no tracked lock blocks the span.", ExpectedOutcome(media_result_should_succeed=True))
            add("write_fail", "Plausible media write failure when a tracked lock blocks the span.", ExpectedOutcome(media_result_should_fail=True))
        elif method == "PROPERTIES":
            add("properties_success", "Properties is modeled as mandatory success.", ExpectedOutcome(status="SUCCESS"))
        elif method in {"REVERT", "REVERTSP", "REVERTTSP", "REVERTTPER", "PSIDREVERT"}:
            for status in ("SUCCESS", "NOT_AUTHORIZED", "FAIL", "INVALID_PARAMETER"):
                add(f"{method.lower()}_{status.lower()}", "Plausible Revert/RevertSP lifecycle status.", ExpectedOutcome(status=status))
        elif method in {"ASSIGN", "DEASSIGN"}:
            for status in ("SUCCESS", "NOT_AUTHORIZED", "INVALID_PARAMETER", "INSUFFICIENT_ROWS", "FAIL"):
                add(f"{method.lower()}_{status.lower()}", "Plausible namespace Assign/Deassign status.", ExpectedOutcome(status=status))
        elif method in {"SYNCSESSION", "ACK", "NACK"}:
            for status in ("SUCCESS", "FAIL", "INVALID_PARAMETER", "NOT_AUTHORIZED"):
                add(f"{method.lower()}_{status.lower()}", "Plausible session-control method status under dataset-specific tokenization.", ExpectedOutcome(status=status))
        elif method in {"ADDACE", "REMOVEACE", "GETACL", "DELETEMETHOD"}:
            for status in ("SUCCESS", "NOT_AUTHORIZED", "INVALID_PARAMETER", "FAIL"):
                add(f"{method.lower()}_{status.lower()}", "Plausible access-control meta-method status.", ExpectedOutcome(status=status))
        elif method in {"NEXT", "CREATETABLE", "CREATEOBJECT", "CREATEROW", "ADDLOG", "CREATELOG", "CLEARLOG", "FLUSHLOG"}:
            for status in ("SUCCESS", "NOT_AUTHORIZED", "INVALID_PARAMETER", "FAIL", "INSUFFICIENT_ROWS", "INSUFFICIENT_SPACE"):
                add(f"{method.lower()}_{status.lower()}", "Plausible Core table/method status under table-specific ACL and capacity semantics.", ExpectedOutcome(status=status))
        elif method in {"GETFREEROWS", "GETFREESPACE", "AUTHENTICATE", "RANDOM", "GETPACKAGE", "SETPACKAGE", "ISSUESP", "DELETESP"}:
            for status in ("SUCCESS", "NOT_AUTHORIZED", "INVALID_PARAMETER", "FAIL"):
                add(f"{method.lower()}_{status.lower()}", "Plausible less-common Core method status.", ExpectedOutcome(status=status))
        elif method == "STARTTRANSACTION":
            add("start_transaction_commit_ack", "Start Transaction response should acknowledge with commit/success status.", ExpectedOutcome(acceptable_statuses=("SUCCESS", "COMMIT")))
            add("start_transaction_abort_ack", "If a transaction cannot start, the control response may abort the transaction/session.", ExpectedOutcome(acceptable_statuses=("FAIL", "ABORT", "TRANSACTION_FAILURE")))
        elif method == "ENDTRANSACTION":
            add("end_transaction_commit", "Host End Transaction commit request should receive commit/success when commit succeeds.", ExpectedOutcome(acceptable_statuses=("SUCCESS", "COMMIT")))
            add("end_transaction_abort", "Host abort or failed commit should receive abort/failure.", ExpectedOutcome(acceptable_statuses=("FAIL", "ABORT", "TRANSACTION_FAILURE")))
        return tuple(candidates)

    def rule_confidence(self, step: dict[str, Any], expected: ExpectedOutcome) -> tuple[str, str]:
        """Classify whether a deterministic rule is safe enough for direct verdict."""
        method = self.evidence.method_name(step)
        object_name = self.evidence.object_name(step)

        if method == "ENDSESSION":
            return "low", "EndSession status semantics are not explicitly modeled."
        if method == "RESET":
            return "high", "Reset event is an out-of-band lifecycle event without method status."
        if method in {"REVERT", "REVERTSP", "REVERTTSP", "REVERTTPER", "PSIDREVERT"}:
            if expected.status is not None and expected.status != "SUCCESS":
                return self._error_confidence(step, expected)
            if expected.acceptable_statuses:
                return "medium", "Revert operation may be synchronous or in-progress depending on implementation."
            return "medium", "Revert status depends on credential/path, but state effects are modeled on SUCCESS."
        if method in {"ASSIGN", "DEASSIGN"}:
            if expected.status is not None and expected.status != "SUCCESS":
                return self._error_confidence(step, expected)
            if expected.acceptable_statuses:
                return "medium", "Namespace/LUN Assign/Deassign has a modeled feature-set capacity failure."
            if expected.status == "SUCCESS":
                return "medium", "Namespace/LUN Assign/Deassign success is backed by modeled feature-set constraints."
            return "low", "Assign/Deassign status depends on namespace object availability and profile-specific rows."
        if method in {"SYNCSESSION", "ACK", "NACK"}:
            return "low", "Session-control method status is recognized but not deterministically resolved."
        if method == "GETACL" and expected.required_values:
            return "high", "GetACL return ACL is backed by an observed AccessControl row and authorized meta ACL."
        if method in {"ADDACE", "REMOVEACE", "GETACL", "DELETEMETHOD"}:
            return "low", "Access-control meta-method status depends on AccessControl table rows and meta-ACLs."
        if method in {"NEXT", "CREATETABLE", "CREATEOBJECT", "CREATEROW", "ADDLOG", "CREATELOG", "CLEARLOG", "FLUSHLOG"}:
            if expected.required_values:
                return "high", "Core method response has exact required values from modeled table/log state."
            if expected.acceptable_statuses:
                return "medium", "Core method has a modeled failure with a small status synonym set."
            if expected.status is not None and expected.status != "SUCCESS":
                return self._error_confidence(step, expected)
            return "low", "Core table/method status depends on table-specific ACL, row capacity, and profile rows."
        if method in {"GETFREEROWS", "GETFREESPACE", "AUTHENTICATE", "RANDOM", "GETPACKAGE", "SETPACKAGE", "ISSUESP", "DELETESP"}:
            if expected.required_values:
                return "high", "Less-common Core method response has exact required values from modeled state."
            if expected.requires_nonempty_values:
                return "medium", "Less-common Core method must return a nonempty response."
            if expected.status is not None and expected.status != "SUCCESS":
                return self._error_confidence(step, expected)
            return "low", "Less-common Core method semantics are recognized but not fully deterministic."
        if method in {"STARTTRANSACTION", "ENDTRANSACTION"}:
            if self.evidence.transaction_response_matches_request(step) is not None:
                return "high", "Transaction control response explicitly matches commit/abort token semantics."
            return "medium", "Transaction control response is modeled but encoded status may be dataset-specific."
        if expected.acceptable_statuses:
            return "medium", "Multiple acceptable statuses indicate priority or lifecycle ambiguity."
        if expected.status is not None and expected.status != "SUCCESS":
            return self._error_confidence(step, expected)
        if expected.media_result_should_fail:
            return "high", "Media operation is explicitly blocked by tracked lock state."
        if expected.read_result_differs_previous or expected.read_result_equals_previous:
            return "high", "Media read has a concrete tracked reference result."
        if expected.required_values:
            return "high", "GET response has explicit required return columns."
        if expected.status == "SUCCESS":
            if method == "PROPERTIES":
                return "high", "Properties is modeled as mandatory success."
            if method == "STARTSESSION":
                authority = normalize_uid(self.evidence.method_arg(step, "optional", "HostSigningAuthority"))
                if authority is None or authority == ANYBODY_AUTHORITY:
                    return "high", "Unauthenticated or Anybody StartSession success is explicit."
                if self.evidence.resolved_credential_for_target(step) is not None:
                    return "high", "Authenticated StartSession success is backed by a resolved credential."
                return "medium", "Authenticated StartSession success lacks a resolved credential."
            if method == "ACTIVATE" and object_name == "SP":
                return "medium", "Activate SUCCESS depends on SP lifecycle and ATA/security interaction details."
            if method in {"SET", "GENKEY", "DELETE", "DELETEROW"}:
                return "medium", "SUCCESS depends on incomplete method-specific status priority coverage."
            if method == "GET" and expected.requires_nonempty_values:
                return "medium", "GET only requires nonempty values, not exact columns."
        if expected.media_result_should_succeed:
            return "medium", "Media success is inferred from span parseability and absence of tracked locks."
        return "low", "Expected outcome is underspecified."

    def direct_return_allowed(self, step: dict[str, Any], expected: ExpectedOutcome, confidence: str) -> bool:
        """Allow short-circuiting only for high-confidence rules with explicit evidence."""
        if confidence != "high":
            return False
        method = self.evidence.method_name(step)
        if method in {"STARTTRANSACTION", "ENDTRANSACTION"}:
            return self.evidence.transaction_response_matches_request(step) is not None
        if method == "PROPERTIES" and expected.status == "SUCCESS":
            return True
        if method == "STARTSESSION" and expected.status == "SUCCESS":
            authority = normalize_uid(self.evidence.method_arg(step, "optional", "HostSigningAuthority"))
            return authority is None or authority == ANYBODY_AUTHORITY or self.evidence.resolved_credential_for_target(step) is not None
        if expected.media_result_should_fail:
            return self.evidence.media_lock_failure(step) is not None
        if expected.read_result_differs_previous or expected.read_result_equals_previous:
            return expected.reference_read_result is not None
        if expected.required_values:
            return True
        if expected.status is not None and expected.status != "SUCCESS":
            error_confidence, _ = self._error_confidence(step, expected)
            return error_confidence == "high"
        return False

    def _error_confidence(self, step: dict[str, Any], expected: ExpectedOutcome) -> tuple[str, str]:
        """High only for errors backed by explicit protocol-visible evidence."""
        method = self.evidence.method_name(step)
        object_name = self.evidence.object_name(step)
        status = expected.status

        if method == "STARTSESSION":
            parameter_failure = self.evidence.start_session_parameter_failure(step)
            if parameter_failure == status:
                return "high", "StartSession parameter validation gives an explicit error."
            authority = normalize_uid(self.evidence.method_arg(step, "optional", "HostSigningAuthority"))
            target_spid = normalize_uid(self.evidence.method_arg(step, "required", "SPID"))
            authority_spid = AUTHORITY_SPIDS.get(authority)
            if authority_spid is not None and authority_spid != target_spid:
                return "high", "Signing authority is scoped to a different SP."
            credential = self.evidence.resolved_credential_for_target(step)
            challenge = self.evidence.method_arg(step, "optional", "HostChallenge")
            if status == "NOT_AUTHORIZED" and credential is not None and challenge is not None and str(challenge) != str(credential):
                return "high", "Resolved credential explicitly does not match HostChallenge."
            return "medium", "StartSession error depends on unresolved credential, lifecycle, or capacity priority."

        policy_failure = self.evidence.policy_failure(method, object_name, step)
        if policy_failure == status:
            return "high", "Session or authorization policy gives an explicit error."

        uid_failure = self.evidence.invoking_uid_failure(object_name, step)
        if uid_failure == status:
            return "medium", "Invoking UID or row existence semantics can vary by object/table."

        if method == "ACTIVATE" and object_name == "SP" and status == "FAIL":
            target_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
            if target_uid != LOCKING_SP:
                return "high", "Activate target is explicitly not the LockingSP."
            if self.evidence.ata_security_blocks_activate(step):
                return "medium", "ATA/security interaction is modeled but vendor behavior can vary."

        if method == "SET":
            values = self.evidence.extract_set_values(step)
            semantic_failure = self.priority.writable_semantic_failure(object_name, values)
            if semantic_failure is not None and semantic_failure.status == status:
                return "medium", "Set value semantics are modeled but column priority can vary."

        if method == "ASSIGN":
            failure = self.evidence.namespace_assign_failure(step)
            if failure is not None and failure.status == status:
                return "medium", "Namespace/LUN Assign violates a modeled feature-set constraint."
        if method == "DEASSIGN":
            failure = self.evidence.namespace_deassign_failure(step)
            if failure is not None and failure.status == status:
                return "medium", "Namespace/LUN Deassign violates a modeled feature-set constraint."

        return "medium", "Protocol error is modeled, but status priority may need qualifier/LLM review."

    def rule_applies(self, step: dict[str, Any], expected: ExpectedOutcome) -> bool:
        """Check whether expected outcome is specific enough to skip LLM judging."""
        method = self.evidence.method_name(step)
        object_name = self.evidence.object_name(step)

        if method not in MODELED_METHODS:
            return False
        if method in {"PROPERTIES", "STARTSESSION", "READ", "WRITE", "RESET"}:
            return True
        if method in {"STARTTRANSACTION", "ENDTRANSACTION"}:
            return True

        if expected.status is None and not expected.acceptable_statuses and not (
            expected.read_result_equals_previous
            or expected.read_result_differs_previous
            or expected.required_values
            or expected.requires_nonempty_values
        ):
            return False

        if (
            expected.status is not None
            or expected.acceptable_statuses
            or expected.required_values
            or expected.requires_nonempty_values
            or expected.media_result_should_succeed
            or expected.media_result_should_fail
            or expected.read_result_equals_previous
            or expected.read_result_differs_previous
        ):
            return True

        if (method, object_name) in POLICIES:
            return True
        if object_name in OBJECT_SEMANTICS:
            return True
        return False

    def expected_outcome(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute the expected response for the target command."""
        method = self.evidence.method_name(step)
        object_name = self.evidence.object_name(step)
        if self.evidence.host_interface_parameter_failure(step) is not None:
            return ExpectedOutcome(
                acceptable_statuses=(
                    "INVALID_PARAMETER",
                    "FAIL",
                    "ERROR",
                    "CHECK_CONDITION",
                    "CHECK CONDITION",
                    "ILLEGAL_REQUEST",
                    "ILLEGAL REQUEST",
                    "INVALID_FIELD",
                    "INVALID FIELD",
                    "INVALID_COMMAND",
                    "INVALID COMMAND",
                    "NOT_AUTHORIZED",
                )
            )
        if method == "PROPERTIES":
            return ExpectedOutcome(status="SUCCESS")
        if method == "GET":
            return self.expected_get(step)
        if method == "STARTSESSION":
            return self.expected_start_session(step)
        if method == "ACTIVATE":
            return self.expected_activate(step)
        if method == "SET":
            return self.expected_set(step)
        if method == "GENKEY":
            return self.expected_genkey(step)
        if method in {"DELETE", "DELETEROW"}:
            return self.expected_delete_key(step)
        if method == "READ":
            return self.expected_read(step)
        if method == "WRITE":
            return self.expected_write(step)
        if method == "STARTTRANSACTION":
            return self.expected_start_transaction(step)
        if method == "ENDTRANSACTION":
            return self.expected_end_transaction(step)
        if method in {"REVERT", "REVERTSP", "REVERTTSP", "REVERTTPER", "PSIDREVERT"}:
            return self.expected_revert(step)
        if method in {"ASSIGN", "DEASSIGN"}:
            return self.expected_namespace_assignment(step)
        if method in {"SYNCSESSION", "ACK", "NACK"}:
            return ExpectedOutcome(status=None)
        if method in {"ADDACE", "REMOVEACE", "GETACL", "DELETEMETHOD"}:
            allowed = self.evidence.access_control_meta_allowed(step)
            if allowed is True:
                expected = ExpectedOutcome(status="SUCCESS")
                if method == "GETACL":
                    expected.required_values.update(self.evidence.expected_getacl_values(step))
                return expected
            if allowed is False:
                return ExpectedOutcome(status="NOT_AUTHORIZED")
            return ExpectedOutcome(status=None)
        if method == "NEXT":
            return self.expected_next(step)
        if method in {"CREATETABLE", "CREATEOBJECT", "CREATEROW"}:
            return self.expected_create(step)
        if method in {"ADDLOG", "CREATELOG", "CLEARLOG", "FLUSHLOG"}:
            return self.expected_log_method(step)
        if method in {"GETFREEROWS", "GETFREESPACE"}:
            return self.expected_free_space_method(step)
        if method == "AUTHENTICATE":
            return self.expected_authenticate(step)
        if method == "RANDOM":
            return self.expected_random(step)
        if method in {"GETPACKAGE", "SETPACKAGE", "ISSUESP", "DELETESP"}:
            return self.expected_core_low_confidence_method(step)
        if method == "RESET":
            return ExpectedOutcome(status=None)
        unsupported = self.evidence.unsupported_method_failure(method, object_name)
        if unsupported is not None:
            return ExpectedOutcome(status=unsupported)
        return ExpectedOutcome(status=None)

    def expected_next(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for Core Next table iteration."""
        target_failure = self.priority.core_method(step)
        if target_failure is not None:
            return target_failure
        expected = ExpectedOutcome(status="SUCCESS")
        if not self.evidence.extract_return_values(step) and self.evidence.next_allows_empty_result(step):
            return expected
        next_values = self.evidence.next_return_values(step)
        if next_values:
            expected.required_values.update(next_values)
        else:
            expected.requires_nonempty_values = True
        return expected

    def expected_create(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for CreateTable/CreateObject/CreateRow."""
        target_failure = self.priority.core_method(step)
        if target_failure is not None:
            return target_failure
        return ExpectedOutcome(status="SUCCESS")

    def expected_free_space_method(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for GetFreeRows/GetFreeSpace-style Core queries."""
        target_failure = self.priority.core_method(step)
        if target_failure is not None:
            return target_failure
        expected = ExpectedOutcome(status="SUCCESS")
        if self.evidence.method_name(step) == "GETFREEROWS":
            table_uid = self.evidence.next_table_uid(step)
            if table_uid is not None:
                limits = getattr(self.state, "table_limits", {}).get(table_uid, {})
                max_rows = self.evidence.parse_int(limits.get("max_rows") if isinstance(limits, dict) else None)
                if max_rows is not None:
                    used_rows = len(getattr(self.state, "table_rows", {}).get(table_uid, []))
                    expected.required_values["FreeRows"] = max(0, max_rows - used_rows)
                    return expected
        values = self.evidence.extract_return_values(step)
        if values:
            expected.required_values.update({next(iter(values)): None})
        else:
            expected.requires_nonempty_values = True
        return expected

    def expected_core_low_confidence_method(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Recognize less-common Core methods without inventing strict profile behavior."""
        target_failure = self.priority.core_method(step)
        if target_failure is not None:
            return target_failure
        method = self.evidence.method_name(step)
        if method == "SETPACKAGE":
            if self.evidence.package_payload(step) is None:
                return ExpectedOutcome(status="INVALID_PARAMETER")
            return ExpectedOutcome(status="SUCCESS")
        if method == "GETPACKAGE":
            expected = ExpectedOutcome(status="SUCCESS")
            payload = self.evidence.package_readback(step)
            if payload is not None:
                expected.required_values["Package"] = payload
            else:
                expected.requires_nonempty_values = True
            return expected
        return ExpectedOutcome(status=None)

    def expected_authenticate(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for Authenticate without overfitting result encodings."""
        target_failure = self.priority.core_method(step)
        if target_failure is not None:
            return target_failure
        authority = self.evidence.authentication_authority(step)
        if not self.state.session.spid:
            return ExpectedOutcome(acceptable_statuses=("NOT_AUTHORIZED", "FAIL"))
        if authority is None:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        if authority in getattr(self.state, "authority_is_class", set()):
            return ExpectedOutcome(status="INVALID_PARAMETER")
        if self.evidence.authority_disabled(authority):
            expected = ExpectedOutcome(status="SUCCESS")
            expected.required_values["Success"] = False
            return expected
        if self.evidence.authority_locked_out(authority):
            return ExpectedOutcome(acceptable_statuses=("NOT_AUTHORIZED", "AUTHORITY_LOCKED_OUT"))

        proof = self.evidence.authentication_proof(step)
        credential = self.state.credential_store.resolve(
            authority_uid=authority,
            credential_uid=None,
            spid=self.state.session.spid,
            candidate_keys=[authority],
        )
        explicit_result = self.evidence.authenticate_result_success(step)
        if credential is not None and proof is not None:
            if str(proof) == str(credential):
                return ExpectedOutcome(status="SUCCESS")
            if explicit_result is False:
                expected = ExpectedOutcome(status="SUCCESS")
                expected.required_values["Success"] = False
                return expected
            return ExpectedOutcome(acceptable_statuses=("SUCCESS", "NOT_AUTHORIZED"))
        return ExpectedOutcome(acceptable_statuses=("SUCCESS", "NOT_AUTHORIZED"))

    def expected_random(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for Random."""
        target_failure = self.priority.core_method(step)
        if target_failure is not None:
            return target_failure
        count = self.evidence.method_arg(step, "required", "Count")
        if count is None:
            count = self.evidence.method_arg(step, "optional", "Count")
        parsed_count = self.evidence.parse_int(count)
        if count is not None and parsed_count is None:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        if parsed_count is not None and parsed_count < 0:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        if not self.state.session.spid:
            return ExpectedOutcome(acceptable_statuses=("NOT_AUTHORIZED", "FAIL"))
        expected = ExpectedOutcome(status="SUCCESS")
        expected.requires_nonempty_values = True
        return expected

    def expected_log_method(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for Core Log mutation methods."""
        target_failure = self.priority.core_method(step)
        if target_failure is not None:
            return target_failure
        return ExpectedOutcome(status="SUCCESS")

    def expected_start_transaction(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for Start Transaction control tokens."""
        limit = getattr(self.state, "max_transaction_limit", None)
        if limit is not None and limit >= 0 and getattr(self.state, "transaction_depth", 0) >= limit:
            return ExpectedOutcome(acceptable_statuses=("FAIL", "ABORT", "TRANSACTION_FAILURE"))
        return ExpectedOutcome(acceptable_statuses=("SUCCESS", "COMMIT"))

    def expected_end_transaction(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for End Transaction control tokens."""
        if getattr(self.state, "transaction_depth", 0) <= 0:
            return ExpectedOutcome(acceptable_statuses=("FAIL", "ABORT", "TRANSACTION_FAILURE"))
        requested = self.evidence.transaction_host_status(step) or "COMMIT"
        if requested == "COMMIT":
            return ExpectedOutcome(acceptable_statuses=("SUCCESS", "COMMIT"))
        return ExpectedOutcome(acceptable_statuses=("FAIL", "ABORT"))

    def expected_revert(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute definite Revert/RevertSP failures without overfitting ambiguous auth paths."""
        failure = self.evidence.revert_method_failure(step)
        if failure is not None:
            return ExpectedOutcome(status=failure)
        if self.evidence.revert_in_progress(step):
            return ExpectedOutcome(acceptable_statuses=("SUCCESS", "SP_BUSY", "IN_PROGRESS", "FAIL"))
        return ExpectedOutcome(status=None)

    def expected_namespace_assignment(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for Configurable Namespace/LUN Assign and Deassign."""
        method = self.evidence.method_name(step)
        priority_failure = self.priority.assign(step) if method == "ASSIGN" else self.priority.deassign(step)
        if priority_failure is not None:
            return priority_failure
        return ExpectedOutcome(status="SUCCESS")

    def expected_get(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for Get commands."""
        object_name = self.evidence.object_name(step)
        priority_failure = self.priority.get(step)
        if priority_failure is not None:
            return priority_failure

        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        semantic = OBJECT_SEMANTICS.get(object_name)

        if object_name == "C_PIN":
            expected = ExpectedOutcome(status="SUCCESS")
            start_col, end_col = self.evidence.cellblock_range(step)
            expected_columns = OBJECT_SEMANTICS["C_PIN"].readable_column_sets.get((start_col, end_col), ())
            if expected_columns:
                expected.required_values.update({key: None for key in expected_columns})
                expected.requires_nonempty_values = True
                return expected
            if start_col is not None and end_col is not None:
                return ExpectedOutcome(status="INVALID_PARAMETER")
            expected.required_values["3"] = None
            expected.requires_nonempty_values = True
            return expected
        if object_name == "SP":
            return ExpectedOutcome(status="SUCCESS")
        if object_name == "LOCKING":
            return self.expected_locking_get(step)
        if object_name == "DATASTORE":
            return self.expected_datastore_get(step)
        if object_name == "MBR":
            return self.expected_byte_table_get(step)
        if object_name == "LOG":
            expected = ExpectedOutcome(status="SUCCESS")
            object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
            entries = getattr(self.state, "log_entries", {}).get(object_uid)
            if entries:
                expected.required_values["entries"] = entries
            else:
                expected.requires_nonempty_values = True
            return expected
        if object_name == "MBRCONTROL":
            expected = ExpectedOutcome(status="SUCCESS")
            start_col, end_col = self.evidence.cellblock_range(step)
            if start_col is not None and end_col is not None and semantic is not None:
                expected_columns = semantic.readable_column_sets.get((start_col, end_col), ())
                if expected_columns:
                    expected.required_values.update({key: None for key in expected_columns})
                    return expected
                return ExpectedOutcome(status="INVALID_PARAMETER")
            if object_uid:
                expected.required_values.update(self.state.object_values.get(object_uid, {}))
            if not expected.required_values and semantic is not None:
                expected_columns = semantic.readable_column_sets.get((start_col, end_col), ())
                if expected_columns:
                    expected.required_values.update({key: None for key in expected_columns})
            if not expected.required_values:
                expected.requires_nonempty_values = True
            return expected

        if semantic is not None and semantic.readable_column_sets:
            expected = ExpectedOutcome(status="SUCCESS")
            start_col, end_col = self.evidence.cellblock_range(step)
            expected_columns = semantic.readable_column_sets.get((start_col, end_col), ())
            if expected_columns:
                expected.required_values.update({key: None for key in expected_columns})
            elif start_col is not None and end_col is not None:
                return ExpectedOutcome(status="INVALID_PARAMETER")
            else:
                expected.requires_nonempty_values = True
            return expected

        return ExpectedOutcome(status="SUCCESS")

    def expected_start_session(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for StartSession."""
        priority_failure = self.priority.start_session(step)
        if priority_failure is not None:
            return priority_failure
        authority = normalize_uid(self.evidence.method_arg(step, "optional", "HostSigningAuthority"))
        if authority is None or authority == ANYBODY_AUTHORITY:
            return ExpectedOutcome(status="SUCCESS")
        return ExpectedOutcome(status="SUCCESS")

    def expected_activate(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for Activate."""
        priority_failure = self.priority.activate(step)
        if priority_failure is not None:
            return priority_failure
        return ExpectedOutcome(status="SUCCESS")

    def expected_set(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for Set commands."""
        object_name = self.evidence.object_name(step)
        priority_failure = self.priority.set(step)
        if priority_failure is not None:
            return priority_failure

        if object_name == "LOCKING":
            return self.expected_locking_set(step)
        if object_name == "AUTHORITY":
            return self.expected_authority_set(step)
        if object_name == "DATASTORE":
            return self.expected_datastore_set(step)
        if object_name == "MBR":
            return self.expected_byte_table_set(step)

        semantic = OBJECT_SEMANTICS.get(object_name)
        if semantic is not None and semantic.writable_columns:
            values = self.evidence.extract_set_values(step)
            semantic_failure = self.priority.writable_semantic_failure(object_name, values)
            if semantic_failure is not None:
                return semantic_failure
            return ExpectedOutcome(status="SUCCESS")

        if semantic is not None and semantic.spid is not None:
            return ExpectedOutcome(status=None)
        return ExpectedOutcome(status="SUCCESS")

    def expected_genkey(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for GenKey."""
        priority_failure = self.priority.genkey(step)
        if priority_failure is not None:
            return priority_failure
        return ExpectedOutcome(status="SUCCESS")

    def expected_delete_key(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for Delete/DeleteRow."""
        priority_failure = self.priority.delete(step)
        if priority_failure is not None:
            return priority_failure
        return ExpectedOutcome(status="SUCCESS")

    def expected_read(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for media Read."""
        priority_failure = self.priority.read(step)
        if priority_failure is not None:
            return priority_failure
        must_differ, previous = self.evidence.read_must_differ_previous(step)
        if must_differ and previous is not None:
            return ExpectedOutcome(
                status=None,
                read_result_differs_previous=True,
                reference_read_result=previous,
            )
        span_uncertain = self.evidence.media_span_uncertain_reason(step)
        if span_uncertain is None:
            previous_write = self.evidence.previous_write_for_read(step)
            if previous_write is not None:
                return ExpectedOutcome(
                    status=None,
                    media_result_should_succeed=True,
                    read_result_equals_previous=True,
                    reference_read_result=previous_write.pattern,
                )
        return ExpectedOutcome(status=None)

    def expected_write(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for media Write."""
        priority_failure = self.priority.write(step)
        if priority_failure is not None:
            return priority_failure
        if self.evidence.media_lba_span(step) is not None and self.evidence.media_span_uncertain_reason(step) is None:
            return ExpectedOutcome(media_result_should_succeed=True)
        return ExpectedOutcome(status=None)

    def compare_with_actual(self, step: dict[str, Any], expected: ExpectedOutcome) -> bool:
        """Compare the expected response with the actual target output."""
        actual_status = self.evidence.output_status(step)
        if self.evidence.method_name(step) in {"STARTTRANSACTION", "ENDTRANSACTION"}:
            actual_status = self.evidence.transaction_response_status(step) or actual_status
        if expected.status is not None:
            if actual_status != expected.status:
                return False
        elif expected.acceptable_statuses:
            if not status_matches_any(actual_status, expected.acceptable_statuses):
                return False

        if self.evidence.method_name(step) == "READ":
            if expected.media_result_should_fail:
                return self.evidence.media_result_failed(step)
            if expected.media_result_should_succeed and not self.evidence.media_result_succeeded(step):
                return False
            if not expected.read_result_differs_previous and not expected.read_result_equals_previous:
                return True
            result = get_path(step, "output", "args", "result")
            if result is None:
                result = get_path(step, "output", "result")
            if result is None:
                return False
            normalized = self.evidence.normalize_read_result(result)
            reference = expected.reference_read_result or self.state.pre_genkey_read_result
            if expected.read_result_differs_previous:
                return normalized != reference
            if expected.read_result_equals_previous:
                return normalized == reference
            return True

        if self.evidence.method_name(step) == "WRITE":
            if expected.media_result_should_fail:
                return self.evidence.media_result_failed(step)
            if expected.media_result_should_succeed:
                return self.evidence.media_result_succeeded(step)
            return True

        if expected.required_values:
            values = self.evidence.extract_return_values(step)
            for key, expected_value in expected.required_values.items():
                if key == "UID" and key not in values:
                    uid_value = values.get("NextUID") or values.get("Row") or values.get("Result") or values.get("Object")
                    if uid_value is not None:
                        values = {**values, "UID": uid_value}
                if key == "FreeRows" and key not in values:
                    free_rows = next((values[alias] for alias in ("Count", "Rows", "Result", "Free") if alias in values), None)
                    if free_rows is not None:
                        values = {**values, "FreeRows": free_rows}
                if key == "Package" and key not in values:
                    package = next((values[alias] for alias in ("Data", "Payload", "Buffer", "Result") if alias in values), None)
                    if package is not None:
                        values = {**values, "Package": package}
                if key == "Success" and key not in values:
                    success = next((values[alias] for alias in ("Result", "Authenticated", "AuthResult") if alias in values), None)
                    if success is not None:
                        values = {**values, "Success": success}
                if key not in values:
                    return False
                if expected_value is not None and self._normalize_expected_value(values[key]) != self._normalize_expected_value(expected_value):
                    return False
        if expected.requires_nonempty_values and not self.evidence.extract_return_values(step):
            return False

        return True

    def _normalize_expected_value(self, value: Any) -> Any:
        uid = normalize_uid(value)
        if uid is not None and len(uid) == 16:
            return uid
        parsed_int = self.evidence.parse_int(value)
        if parsed_int is not None:
            return parsed_int
        if isinstance(value, dict):
            return {key: self._normalize_expected_value(item) for key, item in value.items()}
        if isinstance(value, (list, tuple, set)):
            return sorted((self._normalize_expected_value(item) for item in value), key=repr)
        return value

    def compare_with_any_actual(self, step: dict[str, Any], alternatives: tuple[ExpectedOutcome, ...]) -> bool:
        """Return whether the target output matches any specific plausible outcome."""
        if not alternatives:
            return False
        return any(self.compare_with_actual(step, expected) for expected in alternatives)

    def _is_specific_expected(self, expected: ExpectedOutcome) -> bool:
        return bool(
            expected.status is not None
            or expected.acceptable_statuses
            or expected.read_result_equals_previous
            or expected.read_result_differs_previous
            or expected.media_result_should_succeed
            or expected.media_result_should_fail
            or expected.required_values
            or expected.requires_nonempty_values
        )

    def _expected_signature(self, expected: ExpectedOutcome) -> tuple[Any, ...]:
        def freeze(value: Any) -> Any:
            if isinstance(value, dict):
                return tuple(sorted((key, freeze(item)) for key, item in value.items()))
            if isinstance(value, (list, tuple, set)):
                return tuple(freeze(item) for item in value)
            return value

        return (
            expected.status,
            expected.acceptable_statuses,
            expected.read_result_equals_previous,
            expected.read_result_differs_previous,
            expected.reference_read_result,
            expected.media_result_should_succeed,
            expected.media_result_should_fail,
            freeze(expected.required_values),
            expected.requires_nonempty_values,
        )

    def expected_locking_get(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for Locking range reads."""
        expected = ExpectedOutcome(status="SUCCESS")
        start_col, end_col = self.evidence.cellblock_range(step)
        semantic = OBJECT_SEMANTICS["LOCKING"]
        expected_columns = semantic.readable_column_sets.get((start_col, end_col), ())
        if expected_columns:
            expected.required_values.update({key: None for key in expected_columns})
        elif start_col is not None and end_col is not None:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        else:
            expected.requires_nonempty_values = True
        return expected

    def expected_locking_set(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for Locking range writes."""
        values = self.evidence.extract_set_values(step)
        allowed = set(OBJECT_SEMANTICS["LOCKING"].writable_columns)
        if not values:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        if not set(values).issubset(allowed):
            return ExpectedOutcome(status="INVALID_PARAMETER")
        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        reencrypt_violation = self.evidence.locking_range_reencrypt_modification_violation(object_uid, values)
        if reencrypt_violation is not None:
            return ExpectedOutcome(status="FAIL")
        geometry_violation = self.evidence.locking_range_geometry_violation(object_uid, values)
        if geometry_violation is not None:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        return ExpectedOutcome(status="SUCCESS")

    def expected_authority_set(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for Authority writes."""
        values = self.evidence.extract_set_values(step)
        allowed = set(OBJECT_SEMANTICS["AUTHORITY"].authority_update_columns)
        if set(values) == allowed:
            return ExpectedOutcome(status="SUCCESS")
        return ExpectedOutcome(status="INVALID_PARAMETER")

    def expected_datastore_get(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for DataStore byte-table reads."""
        expected = ExpectedOutcome(status="SUCCESS")
        stored = getattr(self.state, "datastore", {}).get(self.evidence.datastore_key(step))
        if stored is not None and "payload" in stored:
            expected.required_values["Data"] = stored["payload"]
        else:
            payload = self.evidence.byte_payload_readback(getattr(self.state, "datastore", {}), step)
            if payload is not None:
                expected.required_values["Data"] = payload
        return expected

    def expected_datastore_set(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for DataStore byte-table writes."""
        datastore_range = self.evidence.datastore_range(step)
        if datastore_range is not None and datastore_range[1] < datastore_range[0]:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        if self.evidence.datastore_payload(step) is None:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        return ExpectedOutcome(status="SUCCESS")

    def expected_byte_table_get(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for MBR byte-table reads."""
        expected = ExpectedOutcome(status="SUCCESS")
        stored = getattr(self.state, "byte_tables", {}).get(self.evidence.datastore_key(step))
        if stored is not None and "payload" in stored:
            expected.required_values["Data"] = stored["payload"]
        else:
            payload = self.evidence.byte_payload_readback(getattr(self.state, "byte_tables", {}), step)
            if payload is not None:
                expected.required_values["Data"] = payload
        return expected

    def expected_byte_table_set(self, step: dict[str, Any]) -> ExpectedOutcome:
        """Compute expected output for MBR byte-table writes."""
        byte_range = self.evidence.datastore_range(step)
        if byte_range is not None and byte_range[1] < byte_range[0]:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        if self.evidence.datastore_payload(step) is None:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        return ExpectedOutcome(status="SUCCESS")
