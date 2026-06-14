from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable

from .utils import ExpectedOutcome, RuleDecision, canonical_session_id, format_spid, get_path, normalize_uid, status_matches_any
from .protocol_facts import ProtocolFacts
from .spec_tables import ADMIN_SP, ANYBODY_AUTHORITY, AUTHORITY_CREDENTIAL_UIDS, AUTHORITY_NAMES, AUTHORITY_SPIDS, CREDENTIAL_NAMES, LOCKING_SP, OBJECT_SEMANTICS, SP_NAMES


@dataclass(frozen=True)
class QualifierTask:
    """A focused question that must be answered for the target transaction."""

    name: str
    question: str
    required_information: dict[str, Any]
    identifiers: tuple[str, ...] = ()
    expected_verdict: str | None = None
    expected_status: str | None = None
    reason: str = ""


@dataclass(frozen=True)
class SearchHit:
    """A protocol occurrence and its nearby context."""

    index: int | None
    role: str
    step: dict[str, Any]
    before: tuple[dict[str, Any], ...] = ()
    after: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class SearchResult:
    """Context collected for one qualifier task."""

    task: QualifierTask
    hits: tuple[SearchHit, ...] = ()
    state: dict[str, Any] = field(default_factory=dict)
    target: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Judgement:
    """Judger output for one qualifier task."""

    name: str
    verdict: str
    reason: str


@dataclass(frozen=True)
class HardJudgement:
    """Structured judge output before optional LLM fallback."""

    name: str
    verdict: str
    reason: str

    @property
    def is_high_confidence(self) -> bool:
        return self.verdict in {"pass", "fail"}


class QualifierDreamer:
    """Create validation questions from the target and simulated state."""

    def __init__(
        self,
        state: Any,
        evidence: ProtocolFacts,
        include_expected_response: bool = True,
    ):
        self.state = state
        self.evidence = evidence
        self.include_expected_response = include_expected_response

    def dream(
        self,
        steps: list[dict[str, Any]],
        target_step: dict[str, Any],
        decision: RuleDecision,
    ) -> list[QualifierTask]:
        """Return the target-specific questions that should be judged."""
        method = self.evidence.method_name(target_step)
        object_name = self.evidence.object_name(target_step)
        policy = self.evidence.command_policy(method, object_name)
        expected = self._relaxed_expected(decision)
        target_status = self.evidence.output_status(target_step)
        tasks = []
        if self.include_expected_response and self._should_add_expected_response(target_step, expected, decision):
            tasks.append(self._expected_response_task(target_step, expected, decision))

        if method == "STARTSESSION" and self.evidence.method_arg(target_step, "optional", "HostSigningAuthority") is not None:
            tasks.append(self._pin_start_session_task(target_step, expected, decision))

        if object_name == "C_PIN" and method in {"GET", "SET"}:
            tasks.append(self._pin_object_task(target_step, expected, decision))

        if method == "ENDSESSION" or (policy is not None and policy.session_spid is not None):
            tasks.append(self._session_route_task(target_step, policy))

        if policy is not None and (policy.require_authenticated or policy.allowed_authorities or policy.require_activated_sp):
            tasks.append(self._authorization_task(target_step, policy))

        if method == "PROPERTIES" or (method == "ACTIVATE" and object_name == "SP"):
            tasks.append(self._basic_method_task(target_step, expected))

        if object_name == "LOCKING" and method in {"GET", "SET"}:
            tasks.append(self._locking_parameter_task(target_step, expected))

        if object_name == "MBRCONTROL" and method in {"GET", "SET"}:
            tasks.append(self._mbr_control_task(target_step, expected))

        if object_name == "AUTHORITY" and method == "SET":
            tasks.append(self._authority_update_task(target_step, expected))

        if method == "READ":
            tasks.append(self._media_read_task(target_step, expected))

        if method in {"STARTTRANSACTION", "ENDTRANSACTION"} or getattr(self.state, "transaction_depth", 0) > 0:
            tasks.append(self._transaction_context_task(target_step, expected, decision))

        if target_status == "":
            tasks.append(
                QualifierTask(
                    name="response_shape",
                    question="Does the target response have the expected media-command shape rather than a method status code?",
                    required_information={"method": method, "media_result": self.evidence.media_result_text(target_step)},
                    identifiers=self._target_identifiers(target_step),
                    expected_verdict="pass" if method in {"READ", "WRITE"} else "fail",
                    reason="Only media READ/WRITE targets may omit a normal status code in this dataset format.",
                )
            )

        tasks.append(self._negative_fallback_task(target_step, policy))
        return tasks

    def _relaxed_expected(self, decision: RuleDecision) -> ExpectedOutcome:
        """Use candidate statuses instead of forcing one status in uncertain cases."""
        primary = decision.expected or ExpectedOutcome(status=None)
        if decision.confidence != "low":
            return primary
        statuses: list[str] = []
        for candidate in decision.expected_alternatives:
            if candidate.status is not None and candidate.status not in statuses:
                statuses.append(candidate.status)
            for status in candidate.acceptable_statuses:
                if status not in statuses:
                    statuses.append(status)
        if not statuses:
            return primary
        relaxed = ExpectedOutcome(
            status=None,
            acceptable_statuses=tuple(statuses),
            read_result_equals_previous=primary.read_result_equals_previous,
            read_result_differs_previous=primary.read_result_differs_previous,
            reference_read_result=primary.reference_read_result,
            media_result_should_succeed=primary.media_result_should_succeed,
            media_result_should_fail=primary.media_result_should_fail,
            required_values=dict(primary.required_values),
            requires_nonempty_values=primary.requires_nonempty_values,
        )
        return relaxed

    def _should_add_expected_response(
        self,
        step: dict[str, Any],
        expected: ExpectedOutcome,
        decision: RuleDecision,
    ) -> bool:
        """Use broad expected-response checks only when rule coverage is explicit."""
        method = self.evidence.method_name(step)
        object_name = self.evidence.object_name(step)
        if decision.confidence in {"medium", "low"}:
            return True
        if not decision.applies and not decision.expected_alternatives:
            return False
        if expected.status not in {None, "SUCCESS"}:
            return True
        if expected.acceptable_statuses:
            return True
        if expected.media_result_should_succeed or expected.media_result_should_fail:
            return True
        if expected.read_result_equals_previous or expected.read_result_differs_previous:
            return True
        if expected.required_values or expected.requires_nonempty_values:
            return True
        if method in {"PROPERTIES", "ENDSESSION"}:
            return True
        if method == "STARTSESSION" and self.evidence.method_arg(step, "optional", "HostSigningAuthority") is None:
            return True
        if (method, object_name) in {
            ("ACTIVATE", "SP"),
            ("GENKEY", "K_AES_128"),
            ("GENKEY", "K_AES_256"),
        }:
            return True
        return False

    def _expected_response_task(
        self,
        step: dict[str, Any],
        expected: ExpectedOutcome,
        decision: RuleDecision,
    ) -> QualifierTask:
        candidate_matches = self._candidate_match_summaries(step, decision)
        if decision.confidence == "low" and candidate_matches:
            verdict = "pass" if any(match["matches"] for match in candidate_matches) else "fail"
        else:
            verdict = decision.verdict or "pass"
        return QualifierTask(
            name="expected_response",
            question="Does the final SSD response match the expected protocol outcome for this command?",
            required_information={
                "expected_status": expected.status,
                "acceptable_statuses": list(expected.acceptable_statuses),
                "candidate_outcomes": self._candidate_outcome_summaries(decision),
                "matching_candidate_labels": [
                    match["label"] for match in candidate_matches if match["matches"]
                ],
                "candidate_match_results": candidate_matches,
                "read_result_equals_previous": expected.read_result_equals_previous,
                "read_result_differs_previous": expected.read_result_differs_previous,
                "media_result_should_succeed": expected.media_result_should_succeed,
                "media_result_should_fail": expected.media_result_should_fail,
                "required_values": expected.required_values,
                "requires_nonempty_values": expected.requires_nonempty_values,
                "actual_status": self.evidence.output_status(step),
                "actual_return_values": self.evidence.extract_return_values(step),
                "actual_media_result": self.evidence.media_result_text(step),
                "host_interface": self.evidence.host_interface_summary(step),
            },
            identifiers=self._target_identifiers(step),
            expected_verdict=verdict,
            expected_status=expected.status,
            reason="Expected outcome was computed from the simulated state and command semantics.",
        )

    def _transaction_context_task(
        self,
        step: dict[str, Any],
        expected: ExpectedOutcome,
        decision: RuleDecision,
    ) -> QualifierTask:
        match = self.evidence.transaction_response_matches_request(step)
        method = self.evidence.method_name(step)
        if match is None:
            expected_verdict = decision.verdict
        else:
            expected_verdict = "pass" if match else "fail"
        return QualifierTask(
            name="transaction_context",
            question="Does the target obey TCG transaction control or transaction-context failure semantics?",
            required_information={
                "method": method,
                "transaction_signal": self.evidence.transaction_signal_summary(step),
                "transaction_control": self.evidence.transaction_control(step),
                "host_transaction_status": self.evidence.transaction_host_status(step),
                "response_transaction_status": self.evidence.transaction_response_status(step),
                "response_matches_request": match,
                "transaction_depth_before_target": getattr(self.state, "transaction_depth", 0),
                "max_transaction_limit": getattr(self.state, "max_transaction_limit", None),
                "transaction_session_aborted": getattr(self.state, "transaction_session_aborted", False),
                "transaction_abort_count": getattr(self.state, "transaction_abort_count", 0),
                "expected_status": expected.status,
                "acceptable_statuses": list(expected.acceptable_statuses),
                "actual_status": self.evidence.output_status(step),
            },
            identifiers=self._target_identifiers(step, extra=("TRANSACTION", method)),
            expected_verdict=expected_verdict,
            expected_status=expected.status,
            reason="TCG transaction controls require matched start/end semantics and rollback on abort.",
        )

    def _candidate_outcome_summaries(self, decision: RuleDecision) -> list[dict[str, Any]]:
        candidates = decision.expected_candidates
        if not candidates and decision.expected_alternatives:
            return [
                {
                    "label": f"candidate_{index}",
                    "reason": "Legacy expected alternative.",
                    "outcome": self._outcome_summary(outcome),
                }
                for index, outcome in enumerate(decision.expected_alternatives)
            ]
        if not candidates:
            return [
                {
                    "label": "actual_response_is_valid",
                    "reason": "No deterministic candidate is available; the observed response is protocol-plausible from the provided facts.",
                    "outcome": {"status": "target_status", "acceptable_statuses": [], "media_result": "target_media_result"},
                },
                {
                    "label": "actual_response_contradicts_protocol",
                    "reason": "No deterministic candidate is available, but the observed response clearly contradicts session, auth, object, parameter, or media facts.",
                    "outcome": {"status": "contradiction", "acceptable_statuses": [], "media_result": "contradiction"},
                },
            ]
        return [
            {
                "label": candidate.label,
                "reason": candidate.reason,
                "outcome": self._outcome_summary(candidate.outcome),
            }
            for candidate in candidates
        ]

    def _candidate_match_summaries(self, step: dict[str, Any], decision: RuleDecision) -> list[dict[str, Any]]:
        if decision.expected_candidates:
            return [
                {
                    "label": candidate.label,
                    "matches": self._expected_matches_actual(step, candidate.outcome),
                    "reason": candidate.reason,
                }
                for candidate in decision.expected_candidates
            ]
        if decision.expected_alternatives:
            return [
                {
                    "label": f"candidate_{index}",
                    "matches": self._expected_matches_actual(step, outcome),
                    "reason": "Legacy expected alternative.",
                }
                for index, outcome in enumerate(decision.expected_alternatives)
            ]
        if decision.confidence in {"medium", "low"}:
            return [
                {
                    "label": "actual_response_is_valid",
                    "matches": True,
                    "reason": "Fallback candidate when deterministic expected outcome is unavailable.",
                },
                {
                    "label": "actual_response_contradicts_protocol",
                    "matches": False,
                    "reason": "Use only when the provided facts expose a clear contradiction.",
                },
            ]
        return []

    def _outcome_summary(self, outcome: ExpectedOutcome) -> dict[str, Any]:
        return {
            "status": outcome.status,
            "acceptable_statuses": list(outcome.acceptable_statuses),
            "read_result_equals_previous": outcome.read_result_equals_previous,
            "read_result_differs_previous": outcome.read_result_differs_previous,
            "reference_read_result": outcome.reference_read_result,
            "media_result_should_succeed": outcome.media_result_should_succeed,
            "media_result_should_fail": outcome.media_result_should_fail,
            "required_values": outcome.required_values,
            "requires_nonempty_values": outcome.requires_nonempty_values,
        }

    def _negative_fallback_task(self, step: dict[str, Any], policy: Any) -> QualifierTask:
        """Create a broad guard for obvious negative cases not covered elsewhere."""
        method = self.evidence.method_name(step)
        object_name = self.evidence.object_name(step)
        status = self.evidence.output_status(step)
        semantic = OBJECT_SEMANTICS.get(object_name)
        required_args = get_path(step, "input", "method", "args", "required", default={})
        optional_args = get_path(step, "input", "method", "args", "optional", default={})
        return QualifierTask(
            name="negative_fallback",
            question="Are there obvious success-response anomalies not covered by specialized qualifiers?",
            required_information={
                "method": method,
                "object_name": object_name,
                "object_uid": normalize_uid(get_path(step, "input", "invoking_id", "uid")),
                "actual_status": status,
                "has_policy": policy is not None,
                "has_semantic": semantic is not None,
                "required_args": required_args,
                "optional_args": optional_args,
                "return_values": self.evidence.extract_return_values(step),
                "set_values": self.evidence.extract_set_values(step),
                "invoking_uid_failure": self.evidence.invoking_uid_failure(object_name, step),
                "unsupported_method_failure": self.evidence.unsupported_method_failure(method, object_name),
                "object_registry_category": self.evidence.object_registry_category(step),
                "host_interface": self.evidence.host_interface_summary(step),
                "current_session": {
                    "spid": format_spid(self.state.session.spid),
                    "host_session_id": self.state.session.host_session_id,
                    "sp_session_id": self.state.session.sp_session_id,
                },
            },
            identifiers=self._target_identifiers(step),
            expected_verdict="pass",
            reason="Fallback only fails clear anomalies in successful target responses.",
        )

    def _pin_start_session_task(
        self,
        step: dict[str, Any],
        expected: ExpectedOutcome,
        decision: RuleDecision,
    ) -> QualifierTask:
        authority = normalize_uid(self.evidence.method_arg(step, "optional", "HostSigningAuthority"))
        target_spid = normalize_uid(self.evidence.method_arg(step, "required", "SPID"))
        authority_spid = AUTHORITY_SPIDS.get(authority)
        challenge = self.evidence.method_arg(step, "optional", "HostChallenge")
        credential = self.evidence.resolved_credential_for_target(step)
        spid_compatible = authority_spid is None or authority_spid == target_spid
        anybody_session = authority == ANYBODY_AUTHORITY
        parameter_failure = self.evidence.start_session_parameter_failure(step)
        expected_status = expected.status
        actual_status = self.evidence.output_status(step)
        ok = decision.verdict != "fail"
        return QualifierTask(
            name="pin_start_session",
            question="Does authenticated StartSession use the correct PIN credential for HostChallenge?",
            required_information={
                "authority": authority,
                "authority_name": AUTHORITY_NAMES.get(authority, authority),
                "authority_spid": format_spid(authority_spid),
                "target_spid": format_spid(target_spid),
                "spid_compatible": spid_compatible,
                "anybody_session": anybody_session,
                "mapped_credential_uid": AUTHORITY_CREDENTIAL_UIDS.get(authority),
                "mapped_credential_name": CREDENTIAL_NAMES.get(AUTHORITY_CREDENTIAL_UIDS.get(authority), AUTHORITY_CREDENTIAL_UIDS.get(authority)),
                "host_challenge": challenge,
                "resolved_credential": credential,
                "parameter_failure_status": parameter_failure,
                "actual_status": actual_status,
                "expected_status": expected_status,
                "acceptable_statuses": list(expected.acceptable_statuses),
            },
            identifiers=self._target_identifiers(step, extra=(authority, challenge, credential)),
            expected_verdict="pass" if ok else "fail",
            expected_status=expected_status,
            reason="HostChallenge must exactly match the credential resolved for the signing authority.",
        )

    def _pin_object_task(
        self,
        step: dict[str, Any],
        expected: ExpectedOutcome,
        decision: RuleDecision,
    ) -> QualifierTask:
        method = self.evidence.method_name(step)
        status = self.evidence.output_status(step)
        values = self.evidence.extract_return_values(step) if method == "GET" else self.evidence.extract_set_values(step)
        expected_status = expected.status
        ok = decision.verdict != "fail"
        return QualifierTask(
            name="pin_object",
            question="Is C_PIN Get/Set consistent with the Admin SP session and PIN column rules?",
            required_information={
                "method": method,
                "session_spid": format_spid(self.state.session.spid),
                "session_authenticated": self.state.session.authenticated,
                "cellblock_range": self.evidence.cellblock_range(step),
                "values": values,
                "required_values": expected.required_values,
                "actual_status": status,
                "expected_status": expected_status,
                "acceptable_statuses": list(expected.acceptable_statuses),
                "host_interface": self.evidence.host_interface_summary(step),
            },
            identifiers=self._target_identifiers(step, extra=tuple(str(value) for value in values.values())),
            expected_verdict="pass" if ok else "fail",
            expected_status=expected_status,
            reason="C_PIN uses column 3 and is scoped to a valid Admin SP session.",
        )

    def _session_route_task(self, step: dict[str, Any], policy: Any) -> QualifierTask:
        method = self.evidence.method_name(step)
        required_spid = policy.session_spid if policy is not None else None
        requires_existing_session = method == "ENDSESSION" or required_spid is not None
        session_open = bool(self.state.session.spid and self.state.session.host_session_id and self.state.session.sp_session_id)
        route_valid = not requires_existing_session or (session_open and (required_spid is None or self.state.session.spid == required_spid))
        status = self.evidence.output_status(step)
        ok = not (requires_existing_session and not route_valid and status == "SUCCESS")
        return QualifierTask(
            name="session_route",
            question="Is the target command routed through a valid existing session on the required SP?",
            required_information={
                "method": method,
                "required_spid": format_spid(required_spid),
                "required_sp_name": SP_NAMES.get(required_spid, required_spid),
                "current_spid": format_spid(self.state.session.spid),
                "current_sp_name": SP_NAMES.get(self.state.session.spid, self.state.session.spid),
                "session_open": session_open,
                "route_valid": route_valid,
                "actual_status": status,
            },
            identifiers=self._target_identifiers(step, extra=(required_spid, self.state.session.spid)),
            expected_verdict="pass" if ok else "fail",
            reason="A command may not return SUCCESS when the required SP session is absent or mismatched.",
        )

    def _authorization_task(self, step: dict[str, Any], policy: Any) -> QualifierTask:
        failure = self.evidence.policy_failure(self.evidence.method_name(step), self.evidence.object_name(step), step)
        status = self.evidence.output_status(step)
        expected_status = failure if failure is not None else None
        ok = status == expected_status if expected_status is not None else True
        return QualifierTask(
            name="authorization_policy",
            question="Is the response consistent with authenticated authority and activation requirements?",
            required_information={
                "session_authenticated": self.state.session.authenticated,
                "session_authority": self.state.session.authority,
                "session_authority_name": AUTHORITY_NAMES.get(self.state.session.authority, self.state.session.authority),
                "allowed_authorities": list(policy.allowed_authorities),
                "allowed_authority_names": [AUTHORITY_NAMES.get(authority, authority) for authority in policy.allowed_authorities],
                "require_activated_sp": format_spid(policy.require_activated_sp),
                "activated_sps": [format_spid(spid) for spid in sorted(self.state.activated_sps)],
                "actual_status": status,
                "expected_failure_status": expected_status,
            },
            identifiers=self._target_identifiers(step, extra=(self.state.session.authority, policy.require_activated_sp)),
            expected_verdict="pass" if ok else "fail",
            expected_status=expected_status,
            reason="When an authorization requirement fails, the target must return the policy failure status.",
        )

    def _basic_method_task(self, step: dict[str, Any], expected: ExpectedOutcome) -> QualifierTask:
        method = self.evidence.method_name(step)
        target_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        if method == "PROPERTIES":
            expected_status = "SUCCESS"
        else:
            expected_status = expected.status
        status = self.evidence.output_status(step)
        return QualifierTask(
            name="basic_method_rule",
            question="Does the method-specific rule hold for Properties or SP Activate?",
            required_information={
                "method": method,
                "target_uid": target_uid,
                "last_sp_uid_read": self.state.last_sp_uid_read,
                "known_activatable_sp_uid": LOCKING_SP,
                "actual_status": status,
                "expected_status": expected_status,
            },
            identifiers=self._target_identifiers(step, extra=(target_uid, self.state.last_sp_uid_read)),
            expected_verdict="pass" if status == expected_status else "fail",
            expected_status=expected_status,
            reason="Properties should succeed; SP Activate must target a known activatable SP object.",
        )

    def _locking_parameter_task(self, step: dict[str, Any], expected: ExpectedOutcome) -> QualifierTask:
        return self._status_values_task("locking_parameters", "Are Locking Get/Set parameters valid?", step, expected)

    def _mbr_control_task(self, step: dict[str, Any], expected: ExpectedOutcome) -> QualifierTask:
        return self._status_values_task("mbr_control_state", "Does MBRControl Get/Set match allowed columns and tracked values?", step, expected)

    def _authority_update_task(self, step: dict[str, Any], expected: ExpectedOutcome) -> QualifierTask:
        return self._status_values_task("authority_update", "Does Authority Set update exactly the allowed control column?", step, expected)

    def _media_read_task(self, step: dict[str, Any], expected: ExpectedOutcome) -> QualifierTask:
        result = get_path(step, "output", "args", "result")
        ok = self._expected_matches_actual(step, expected)
        return QualifierTask(
            name="media_key_effect",
            question="Does media READ reflect whether GenKey changed the media key?",
            required_information={
                "genkey_effective": self.state.genkey_effective,
                "previous_read_result": expected.reference_read_result or self.state.pre_genkey_read_result,
                "current_read_result": result,
                "must_differ_previous": expected.read_result_differs_previous,
            },
            identifiers=self._target_identifiers(step, extra=(result, expected.reference_read_result or self.state.pre_genkey_read_result)),
            expected_verdict="pass" if ok else "fail",
            reason="After a successful range key GenKey, a later media read in that range should differ from the remembered pre-GenKey result.",
        )

    def _status_values_task(self, name: str, question: str, step: dict[str, Any], expected: ExpectedOutcome) -> QualifierTask:
        ok = self._expected_matches_actual(step, expected)
        return QualifierTask(
            name=name,
            question=question,
            required_information={
                "cellblock_range": self.evidence.cellblock_range(step),
                "set_values": self.evidence.extract_set_values(step),
                "return_values": self.evidence.extract_return_values(step),
                "expected_status": expected.status,
                "acceptable_statuses": list(expected.acceptable_statuses),
                "required_values": expected.required_values,
                "requires_nonempty_values": expected.requires_nonempty_values,
                "actual_status": self.evidence.output_status(step),
            },
            identifiers=self._target_identifiers(step),
            expected_verdict="pass" if ok else "fail",
            expected_status=expected.status,
            reason="Column parameters and returned/stored values must match command semantics.",
        )

    def _expected_matches_actual(self, step: dict[str, Any], expected: ExpectedOutcome) -> bool:
        actual_status = self.evidence.output_status(step)
        if self.evidence.method_name(step) in {"STARTTRANSACTION", "ENDTRANSACTION"}:
            actual_status = self.evidence.transaction_response_status(step) or actual_status
        if expected.status is not None and actual_status != expected.status:
            return False
        if expected.acceptable_statuses and not status_matches_any(actual_status, expected.acceptable_statuses):
            return False

        method = self.evidence.method_name(step)
        if method == "READ":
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

        if method == "WRITE":
            if expected.media_result_should_fail:
                return self.evidence.media_result_failed(step)
            if expected.media_result_should_succeed:
                return self.evidence.media_result_succeeded(step)
            return True

        return_values = self.evidence.extract_return_values(step)
        for key, value in expected.required_values.items():
            if key not in return_values:
                return False
            if value is not None and return_values.get(key) != value:
                return False
        if expected.requires_nonempty_values and not return_values:
            return False
        return True

    def _target_identifiers(self, step: dict[str, Any], extra: tuple[Any, ...] = ()) -> tuple[str, ...]:
        candidates = [
            normalize_uid(get_path(step, "input", "invoking_id", "uid")),
            self.evidence.object_name(step),
            normalize_uid(self.evidence.method_arg(step, "required", "SPID")),
            normalize_uid(self.evidence.method_arg(step, "optional", "HostSigningAuthority")),
            *extra,
        ]
        result: list[str] = []
        for candidate in candidates:
            if candidate is None:
                continue
            text = str(candidate)
            if text and text not in result:
                result.append(text)
        return tuple(result)


class ProtocolSearcher:
    """Find protocol snippets relevant to a qualifier task."""

    def __init__(self, state: Any, evidence: ProtocolFacts, window: int = 2):
        self.state = state
        self.evidence = evidence
        self.window = window

    def search(self, task: QualifierTask, steps: list[dict[str, Any]], target_step: dict[str, Any]) -> SearchResult:
        """Search all protocol steps for task identifiers and return local context windows."""
        hits: list[SearchHit] = []
        seen: set[int] = set()
        for position, step in enumerate(steps):
            if step is target_step:
                continue
            haystack = json.dumps(step, ensure_ascii=False).replace(" ", "").upper()
            if self._matches(task.identifiers, haystack):
                seen.add(position)
                hits.append(
                    SearchHit(
                        index=step.get("index"),
                        role="match",
                        step=self._summarize_step(step),
                        before=tuple(self._summarize_step(item) for item in steps[max(0, position - self.window):position]),
                        after=tuple(self._summarize_step(item) for item in steps[position + 1:position + 1 + self.window]),
                    )
                )
        target_position = len(steps) - 1
        if target_position not in seen:
            hits.append(
                SearchHit(
                    index=target_step.get("index"),
                    role="target",
                    step=self._summarize_step(target_step),
                    before=tuple(self._summarize_step(item) for item in steps[max(0, target_position - self.window):target_position]),
                    after=(),
                )
            )
        return SearchResult(
            task=task,
            hits=tuple(hits[:8]),
            state=self._state_summary(),
            target=self._summarize_step(target_step),
        )

    def _matches(self, identifiers: tuple[str, ...], haystack: str) -> bool:
        if not identifiers:
            return False
        for identifier in identifiers:
            normalized = str(identifier).replace(" ", "").upper()
            if normalized and normalized in haystack:
                return True
        return False

    def _summarize_step(self, step: dict[str, Any]) -> dict[str, Any]:
        return {
            "index": step.get("index"),
            "method": self.evidence.method_name(step),
            "object": self.evidence.object_name(step),
            "object_uid": normalize_uid(get_path(step, "input", "invoking_id", "uid")),
            "status": self.evidence.output_status(step),
            "transaction_control": self.evidence.transaction_control(step),
            "transaction_signal": self.evidence.transaction_signal_summary(step),
            "transaction_host_status": self.evidence.transaction_host_status(step),
            "transaction_response_status": self.evidence.transaction_response_status(step),
            "host_interface": self.evidence.host_interface_summary(step),
            "required": get_path(step, "input", "method", "args", "required", default={}),
            "optional": get_path(step, "input", "method", "args", "optional", default={}),
            "return_values": self.evidence.extract_return_values(step),
            "read_result": get_path(step, "output", "args", "result"),
        }

    def _state_summary(self) -> dict[str, Any]:
        return {
            "session": {
                "spid": format_spid(self.state.session.spid),
                "sp_name": SP_NAMES.get(self.state.session.spid, self.state.session.spid),
                "authority": self.state.session.authority,
                "authority_name": AUTHORITY_NAMES.get(self.state.session.authority, self.state.session.authority),
                "authenticated": self.state.session.authenticated,
                "host_session_id": self.state.session.host_session_id,
                "sp_session_id": self.state.session.sp_session_id,
            },
            "latest_credential": self.state.latest_credential,
            "activated_sps": [format_spid(spid) for spid in sorted(self.state.activated_sps)],
            "last_sp_uid_read": self.state.last_sp_uid_read,
            "pre_genkey_read_result": self.state.pre_genkey_read_result,
            "genkey_effective": self.state.genkey_effective,
            "last_genkey_attempt_status": self.state.last_genkey_attempt_status,
            "transaction_depth": getattr(self.state, "transaction_depth", 0),
            "max_transaction_limit": getattr(self.state, "max_transaction_limit", None),
            "transaction_session_aborted": getattr(self.state, "transaction_session_aborted", False),
            "transaction_abort_count": getattr(self.state, "transaction_abort_count", 0),
        }


class QualifierJudger:
    """Judge qualifier tasks from searched protocol context."""

    def __init__(
        self,
        generate_text: Callable[[str], str] | None = None,
        parse_verdict: Callable[[str], str | None] | None = None,
        use_hard: bool = True,
        use_llm: bool = False,
    ):
        self.generate_text = generate_text
        self.parse_verdict = parse_verdict
        self.use_hard = use_hard
        self.use_llm = use_llm

    def judge(self, result: SearchResult) -> Judgement:
        """Return pass/fail for one qualifier task."""
        hard = None
        if self.use_hard:
            hard = self._hard_judgement(result)
            if hard.is_high_confidence:
                return Judgement(hard.name, hard.verdict, hard.reason)

        if self.use_llm:
            llm = self._llm_judgement(result)
            if llm is not None:
                if hard is None:
                    return llm
                reason = f"{hard.reason}\nLLM fallback reason={llm.reason}"
                return Judgement(llm.name, llm.verdict, reason)

        if hard is not None:
            return Judgement(hard.name, "pass", hard.reason)
        return Judgement(result.task.name, "pass", result.task.reason)

    def _hard_judgement(self, result: SearchResult) -> HardJudgement:
        searched = self._judge_from_search(result)
        if searched is not None:
            return HardJudgement(searched.name, searched.verdict, searched.reason)

        task = result.task
        if task.expected_verdict is not None:
            return HardJudgement(task.name, task.expected_verdict, task.reason)

        return HardJudgement(
            task.name,
            "low-confidence",
            task.reason or "Hard judger has no deterministic rule for this qualifier.",
        )

    def _llm_judgement(self, result: SearchResult) -> Judgement | None:
        if not self.use_llm or self.generate_text is None or self.parse_verdict is None:
            return None
        prompt = self._build_prompt(result)
        response = self.generate_text(prompt)
        verdict = self.parse_verdict(response)
        if verdict is None:
            verdict = self._safe_fallback_verdict(result)
        elif verdict == "fail" and not self._fail_is_supported(result, response):
            verdict = "pass"
        return Judgement(result.task.name, verdict, response)

    def _safe_fallback_verdict(self, result: SearchResult) -> str:
        return result.task.expected_verdict or self._verdict_from_expected_response(result) or "pass"

    def _verdict_from_expected_response(self, result: SearchResult) -> str | None:
        if result.task.name != "expected_response":
            return None
        info = result.task.required_information
        actual_status = result.target.get("status")
        if result.target.get("method") in {"STARTTRANSACTION", "ENDTRANSACTION"}:
            actual_status = result.target.get("transaction_response_status") or actual_status
        expected_status = info.get("expected_status")
        acceptable_statuses = set(info.get("acceptable_statuses") or [])
        if expected_status is not None:
            acceptable_statuses.add(expected_status)
        if acceptable_statuses:
            return "pass" if status_matches_any(actual_status, acceptable_statuses) else "fail"
        matches = info.get("candidate_match_results") or []
        if matches:
            return "pass" if any(match.get("matches") for match in matches) else "fail"
        return None

    def _fail_is_supported(self, result: SearchResult, response: str) -> bool:
        """Accept LLM fail only when facts or provided candidates support a contradiction."""
        normalized = response.strip().lower()
        normalized = normalized.replace("<think>\n\n</think>", "").strip()
        if normalized in {"fail", "final verdict: fail"}:
            return True
        if result.task.expected_verdict == "fail":
            return True
        expected_response_verdict = self._verdict_from_expected_response(result)
        if expected_response_verdict == "fail":
            return True
        info = result.task.required_information
        actual_status = info.get("actual_status", result.target.get("status"))
        expected_status = info.get("expected_status")
        if expected_status is not None and actual_status is not None and actual_status != expected_status:
            return True
        if info.get("expected_failure_status") is not None and actual_status != info.get("expected_failure_status"):
            return True
        lowered = normalized
        contradiction_terms = (
            "contradiction",
            "mismatch",
            "does not match",
            "missing",
            "invalid",
            "not authorized",
            "wrong",
            "empty",
            "blocked",
            "session",
            "credential",
            "cellblock",
            "locking",
            "media",
            "interface",
            "security protocol",
            "transfer length",
            "comid",
            "nsid",
        )
        return any(term in lowered for term in contradiction_terms)

    def _judge_from_search(self, result: SearchResult) -> Judgement | None:
        """Use searched protocol context to override fragile precomputed answers."""
        task = result.task
        if task.name == "pin_start_session":
            return self._judge_pin_start_session(result)
        if task.name == "pin_object":
            return self._judge_pin_object(result)
        if task.name == "basic_method_rule":
            return self._judge_basic_method(result)
        if task.name == "media_key_effect":
            return self._judge_media_key_effect(result)
        if task.name == "negative_fallback":
            return self._judge_negative_fallback(result)
        return None

    def _judge_pin_start_session(self, result: SearchResult) -> Judgement:
        info = result.task.required_information
        authority = info.get("authority")
        mapped_uid = info.get("mapped_credential_uid")
        host_challenge = info.get("host_challenge")
        actual_status = info.get("actual_status")
        parameter_failure = info.get("parameter_failure_status")
        if parameter_failure is not None:
            verdict = "pass" if actual_status == parameter_failure else "fail"
            return Judgement(
                result.task.name,
                verdict,
                f"StartSession parameter validation expected_status={parameter_failure}; actual_status={actual_status}",
            )
        searched_credential = self._latest_pin_value(result, mapped_uid)
        if result.state.get("transaction_abort_count", 0) and info.get("resolved_credential") is None:
            searched_credential = None
        credential = searched_credential if searched_credential is not None else info.get("resolved_credential")
        spid_compatible = bool(info.get("spid_compatible", True))
        anybody_session = bool(info.get("anybody_session", False))
        expected_status = (
            "SUCCESS"
            if anybody_session or (spid_compatible and credential is not None and host_challenge is not None and str(host_challenge) == str(credential))
            else "NOT_AUTHORIZED"
        )
        verdict = "pass" if actual_status == expected_status else "fail"
        source = "searcher" if searched_credential is not None else "state"
        return Judgement(
            result.task.name,
            verdict,
            f"{source} credential for authority {authority} with spid_compatible={spid_compatible} anybody_session={anybody_session} gives expected_status={expected_status}; actual_status={actual_status}",
        )

    def _judge_pin_object(self, result: SearchResult) -> Judgement:
        info = result.task.required_information
        method = info.get("method")
        values = info.get("values", {})
        actual_status = info.get("actual_status")
        expected_status = info.get("expected_status")
        acceptable_statuses = set(info.get("acceptable_statuses") or [])
        if acceptable_statuses:
            return Judgement(
                result.task.name,
                "pass" if status_matches_any(actual_status, acceptable_statuses) else "fail",
                f"C_PIN {method} acceptable_statuses={sorted(acceptable_statuses)}; actual_status={actual_status}",
            )
        if method == "GET" and actual_status == "SUCCESS":
            required_values = info.get("required_values", {})
            ok = all(values.get(key) not in {None, ""} for key in required_values)
            return Judgement(result.task.name, "pass" if ok else "fail", f"C_PIN GET SUCCESS must return required columns {list(required_values)}.")
        return Judgement(
            result.task.name,
            "pass" if actual_status == expected_status else "fail",
            f"C_PIN {method} expected_status={expected_status}; actual_status={actual_status}",
        )

    def _judge_basic_method(self, result: SearchResult) -> Judgement:
        info = result.task.required_information
        method = info.get("method")
        actual_status = info.get("actual_status")
        if method == "PROPERTIES":
            return Judgement(result.task.name, "pass" if actual_status == "SUCCESS" else "fail", "Properties should return SUCCESS.")
        target_uid = info.get("target_uid")
        expected_status = info.get("expected_status")
        return Judgement(
            result.task.name,
            "pass" if actual_status == expected_status else "fail",
            f"SP Activate target={target_uid}; known_activatable_sp_uid={info.get('known_activatable_sp_uid')}; expected_status={expected_status}; actual_status={actual_status}",
        )

    def _judge_media_key_effect(self, result: SearchResult) -> Judgement:
        info = result.task.required_information
        current = self._normalize_read(info.get("current_read_result"))
        previous = self._latest_previous_read(result)
        if previous is None:
            previous = self._normalize_read(info.get("previous_read_result"))
        must_differ = bool(info.get("must_differ_previous"))
        if not must_differ or previous is None:
            return Judgement(result.task.name, "pass", "No searched pre-GenKey read requires a difference.")
        verdict = "pass" if current != previous else "fail"
        return Judgement(
            result.task.name,
            verdict,
            f"searched_previous_read={previous}; current_read={current}; must_differ={must_differ}",
        )

    def _judge_negative_fallback(self, result: SearchResult) -> Judgement:
        info = result.task.required_information
        method = info.get("method")
        object_name = info.get("object_name")
        status = info.get("actual_status")
        if status != "SUCCESS":
            return Judgement(result.task.name, "pass", "Fallback ignores non-SUCCESS target responses.")

        required_args = info.get("required_args", {})
        optional_args = info.get("optional_args", {})
        session = info.get("current_session", {})
        session_mismatch = self._session_id_mismatch(method, required_args, optional_args, session)
        if session_mismatch is not None:
            return Judgement(result.task.name, "fail", session_mismatch)

        if method == "GET" and object_name and not info.get("return_values") and object_name not in {"SESSION MANAGER UID"}:
            return Judgement(result.task.name, "fail", f"GET {object_name} returned SUCCESS with empty return values.")

        if method == "SET" and info.get("has_semantic") and not info.get("set_values"):
            return Judgement(result.task.name, "fail", f"SET {object_name} returned SUCCESS without Values.")

        return Judgement(result.task.name, "pass", "No fallback anomaly found.")

    def _session_id_mismatch(
        self,
        method: str,
        required_args: dict[str, Any],
        optional_args: dict[str, Any],
        session: dict[str, Any],
    ) -> str | None:
        if method in {"STARTSESSION", "ENDSESSION"}:
            return None
        host_id = required_args.get("HostSessionID", optional_args.get("HostSessionID"))
        sp_id = required_args.get("SPSessionID", optional_args.get("SPSessionID"))
        if host_id is not None and canonical_session_id(host_id) != canonical_session_id(session.get("host_session_id")):
            return f"Target HostSessionID {host_id} does not match current session {session.get('host_session_id')}."
        if sp_id is not None and canonical_session_id(sp_id) != canonical_session_id(session.get("sp_session_id")):
            return f"Target SPSessionID {sp_id} does not match current session {session.get('sp_session_id')}."
        return None

    def _latest_pin_value(self, result: SearchResult, mapped_uid: Any) -> Any:
        if mapped_uid is None:
            return None
        mapped_uid_text = str(mapped_uid).upper()
        for step in reversed(self._context_steps(result)):
            if step.get("object_uid") != mapped_uid_text:
                continue
            if step.get("status") != "SUCCESS":
                continue
            if "3" in step.get("return_values", {}):
                return step["return_values"]["3"]
            values = get_path(step, "optional", "Values", default=[])
            if isinstance(values, list):
                for item in reversed(values):
                    if isinstance(item, dict) and "3" in item:
                        return item["3"]
        return None

    def _latest_sp_read_uid(self, result: SearchResult) -> str | None:
        for step in reversed(self._context_steps(result)):
            if step.get("object") == "SP" and step.get("method") == "GET" and step.get("status") == "SUCCESS":
                return step.get("object_uid")
        return None

    def _latest_previous_read(self, result: SearchResult) -> str | None:
        target_index = result.target.get("index")
        for step in reversed(self._context_steps(result)):
            if step.get("method") != "READ":
                continue
            if target_index is not None and step.get("index") == target_index:
                continue
            value = self._normalize_read(step.get("read_result"))
            if value is not None:
                return value
        return None

    def _context_steps(self, result: SearchResult) -> list[dict[str, Any]]:
        steps: list[dict[str, Any]] = []
        for hit in result.hits:
            steps.extend(hit.before)
            steps.append(hit.step)
            steps.extend(hit.after)
        deduped: dict[Any, dict[str, Any]] = {}
        for step in steps:
            key = step.get("index")
            if key is not None:
                deduped[key] = step
        return [deduped[key] for key in sorted(deduped)]

    def _normalize_read(self, value: Any) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        upper = text.upper()
        if upper.startswith("PATTERN "):
            return text.split(None, 1)[1].strip().upper()
        return upper

    def _build_prompt(self, result: SearchResult) -> str:
        task_candidates = self._task_candidate_rubric(result)
        payload = {
            "task_name": result.task.name,
            "question": result.task.question,
            "expected_verdict_hint": result.task.expected_verdict,
            "expected_status_hint": result.task.expected_status,
            "task_reason": result.task.reason,
            "task_candidates": task_candidates,
            "required_information": result.task.required_information,
            "protocol_facts": self._protocol_fact_summary(result),
            "state": result.state,
            "target": result.target,
            "search_hits": [
                {
                    "index": hit.index,
                    "role": hit.role,
                    "step": hit.step,
                    "before": list(hit.before),
                    "after": list(hit.after),
                }
                for hit in result.hits
            ],
        }
        return (
            "You are a strict TCG Opal transaction verifier.\n"
            "Your job is to select the candidate outcome that is most consistent with the provided facts, then output pass or fail.\n"
            "Use only the searched protocol context, simulated state, target response, and required information.\n"
            "Do not invent missing sessions, credentials, object rows, locking ranges, media contents, vendor behavior, or unsupported spec rules.\n"
            "Return fail only when the provided facts clearly contradict every pass candidate or support a fail candidate.\n"
            "Return pass when a pass candidate is plausible, the rule is satisfied, or the facts are insufficient to prove a violation.\n"
            "Prefer explicit protocol-visible evidence over assumptions.\n"
            "Use expected_verdict_hint only as a rubric hint, not as hidden truth. Candidate evidence and protocol facts take priority.\n"
            "A correct final transaction is pass; an incorrect final transaction is fail.\n\n"
            f"{json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True)}\n\n"
            "Choose one candidate mentally. Output exactly one word, pass or fail. Do not explain. Do not output hidden reasoning.\n"
            "Final verdict:"
        )

    def _task_candidate_rubric(self, result: SearchResult) -> list[dict[str, Any]]:
        info = result.task.required_information
        if result.task.name == "expected_response":
            candidates = info.get("candidate_outcomes") or []
            matches = {item.get("label"): item for item in info.get("candidate_match_results") or []}
            rubric = []
            for candidate in candidates:
                label = candidate.get("label")
                match = matches.get(label, {})
                rubric.append(
                    {
                        "label": label,
                        "verdict_if_selected": "pass" if match.get("matches") else "fail",
                        "reason": candidate.get("reason"),
                        "outcome": candidate.get("outcome"),
                        "actual_match": match.get("matches"),
                        "match_reason": match.get("reason"),
                    }
                )
            if rubric:
                return rubric
        return [
            {
                "label": "qualifier_rule_satisfied_or_not_disproven",
                "verdict_if_selected": "pass",
                "reason": "The target response is consistent with the qualifier rule, or the provided facts are insufficient to prove a violation.",
            },
            {
                "label": "qualifier_rule_clearly_contradicted",
                "verdict_if_selected": "fail",
                "reason": "The target response clearly contradicts the qualifier rule using only provided facts.",
            },
        ]

    def _protocol_fact_summary(self, result: SearchResult) -> dict[str, Any]:
        target = result.target
        info = result.task.required_information
        return {
            "target_method": target.get("method"),
            "target_object": target.get("object"),
            "target_object_uid": target.get("object_uid"),
            "target_status": target.get("status"),
            "target_required_args": target.get("required"),
            "target_optional_args": target.get("optional"),
            "target_return_values": target.get("return_values"),
            "target_read_result": target.get("read_result"),
            "current_session": result.state.get("session"),
            "latest_credential": result.state.get("latest_credential"),
            "activated_sps": result.state.get("activated_sps"),
            "actual_status": info.get("actual_status"),
            "expected_status": info.get("expected_status"),
            "acceptable_statuses": info.get("acceptable_statuses"),
            "candidate_match_results": info.get("candidate_match_results"),
            "object_registry_category": info.get("object_registry_category"),
            "unsupported_method_failure": info.get("unsupported_method_failure"),
            "invoking_uid_failure": info.get("invoking_uid_failure"),
        }


class QualifierPipeline:
    """Run Dreamer, Searcher, and Judger for a target transaction."""

    def __init__(
        self,
        state: Any,
        evidence: ProtocolFacts,
        generate_text: Callable[[str], str] | None = None,
        parse_verdict: Callable[[str], str | None] | None = None,
        use_llm_judger: bool = False,
        use_hard_judger: bool = True,
        include_expected_response: bool = True,
    ):
        self.dreamer = QualifierDreamer(state, evidence, include_expected_response)
        self.searcher = ProtocolSearcher(state, evidence)
        self.judger = QualifierJudger(generate_text, parse_verdict, use_hard_judger, use_llm_judger)

    def run(
        self,
        steps: list[dict[str, Any]],
        target_step: dict[str, Any],
        decision: RuleDecision,
    ) -> tuple[str, list[Judgement], list[SearchResult]]:
        """Run all qualifiers and aggregate by requiring every judgement to pass."""
        tasks = self.dreamer.dream(steps, target_step, decision)
        search_results = [self.searcher.search(task, steps, target_step) for task in tasks]
        judgements = [self.judger.judge(result) for result in search_results]
        verdict = "fail" if any(judgement.verdict == "fail" for judgement in judgements) else "pass"
        return verdict, judgements, search_results
