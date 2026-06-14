from __future__ import annotations

from typing import Any

from .utils import ExpectedOutcome, get_path, normalize_uid
from .protocol_facts import ProtocolFacts
from .spec_tables import ANYBODY_AUTHORITY, AUTHORITY_SPIDS, LOCKING_SP, OBJECT_SEMANTICS


READ_ONLY_SET_OBJECTS = {"SP", "LOCKINGINFO", "K_AES_128", "K_AES_256"}
CORE_SESSION_REQUIRED_METHODS = {"AUTHENTICATE", "RANDOM"}


class ExpectedStatusResolver:
    """Resolve the highest-priority expected status before method-specific success checks."""

    def __init__(self, state: Any, evidence: ProtocolFacts):
        self.state = state
        self.evidence = evidence

    def start_session(self, step: dict[str, Any]) -> ExpectedOutcome | None:
        """StartSession: malformed args -> lifecycle/capacity -> auth scope -> credential."""
        capability = self.evidence.capability_failure("STARTSESSION", self.evidence.object_name(step))
        if capability is not None:
            return ExpectedOutcome(status=capability)
        parameter_failure = self.evidence.start_session_parameter_failure(step)
        if parameter_failure is not None:
            return ExpectedOutcome(status=parameter_failure)

        state_failure = self.evidence.start_session_state_failure(step)
        if state_failure == "SESSION_LIMIT":
            return ExpectedOutcome(acceptable_statuses=("SP_BUSY", "NO_SESSIONS_AVAILABLE"))
        if state_failure is not None:
            return ExpectedOutcome(status=state_failure)

        authority = self.evidence.authentication_authority(step)
        if authority is None or authority == ANYBODY_AUTHORITY:
            return None
        if self.evidence.authority_disabled(authority):
            return ExpectedOutcome(status="NOT_AUTHORIZED")
        if self.evidence.authority_locked_out(authority):
            return ExpectedOutcome(acceptable_statuses=("NOT_AUTHORIZED", "AUTHORITY_LOCKED_OUT"))

        target_spid = normalize_uid(self.evidence.method_arg(step, "required", "SPID"))
        authority_spid = AUTHORITY_SPIDS.get(authority)
        if authority_spid is not None and authority_spid != target_spid:
            return ExpectedOutcome(status="NOT_AUTHORIZED")

        challenge = self.evidence.method_arg(step, "optional", "HostChallenge")
        if challenge is None:
            challenge = self.evidence.method_arg(step, "optional", "Challenge")
        credential = self.evidence.resolved_credential_for_target(step)
        if credential is None or challenge is None or str(challenge) != credential:
            return ExpectedOutcome(status="NOT_AUTHORIZED")
        return None

    def get(self, step: dict[str, Any]) -> ExpectedOutcome | None:
        """Get: session/auth policy -> row existence."""
        target_failure = self.target_transaction_control_failure(step)
        if target_failure is not None:
            return target_failure
        transaction_failure = self.transaction_context_failure()
        if transaction_failure is not None:
            return transaction_failure
        object_name = self.evidence.object_name(step)
        return self._policy_or_uid_failure("GET", object_name, step)

    def activate(self, step: dict[str, Any]) -> ExpectedOutcome | None:
        """Activate: AdminSP policy -> explicit ATA block -> activatable target."""
        target_failure = self.target_transaction_control_failure(step)
        if target_failure is not None:
            return target_failure
        transaction_failure = self.transaction_context_failure()
        if transaction_failure is not None:
            return transaction_failure
        object_name = self.evidence.object_name(step)
        policy_or_uid = self._policy_or_uid_failure("ACTIVATE", object_name, step, check_uid=False)
        if policy_or_uid is not None:
            return policy_or_uid

        target_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        if target_uid == LOCKING_SP and self.evidence.ata_security_blocks_activate(step):
            return ExpectedOutcome(status="FAIL")
        if target_uid != LOCKING_SP:
            return ExpectedOutcome(status="FAIL")
        return None

    def set(self, step: dict[str, Any]) -> ExpectedOutcome | None:
        """Set: session/auth policy -> row existence -> read-only table guard."""
        target_failure = self.target_transaction_control_failure(step)
        if target_failure is not None:
            return target_failure
        transaction_failure = self.transaction_context_failure()
        if transaction_failure is not None:
            return transaction_failure
        object_name = self.evidence.object_name(step)
        policy_or_uid = self._policy_or_uid_failure("SET", object_name, step)
        if policy_or_uid is not None:
            return policy_or_uid
        if object_name == "ACCESSCONTROL" and self.evidence.access_control_set_forbidden_columns(step):
            return ExpectedOutcome(status="INVALID_PARAMETER")
        if object_name in READ_ONLY_SET_OBJECTS:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        return None

    def genkey(self, step: dict[str, Any]) -> ExpectedOutcome | None:
        """GenKey: session/auth policy -> row existence -> re-encryption guard."""
        target_failure = self.target_transaction_control_failure(step)
        if target_failure is not None:
            return target_failure
        transaction_failure = self.transaction_context_failure()
        if transaction_failure is not None:
            return transaction_failure
        object_name = self.evidence.object_name(step)
        policy_or_uid = self._policy_or_uid_failure("GENKEY", object_name, step)
        if policy_or_uid is not None:
            return policy_or_uid
        key_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        if self.evidence.genkey_reencrypt_violation(key_uid) is not None:
            return ExpectedOutcome(status="FAIL")
        return None

    def delete(self, step: dict[str, Any]) -> ExpectedOutcome | None:
        """Delete/DeleteRow: session/auth policy -> row existence -> re-encryption guard."""
        target_failure = self.target_transaction_control_failure(step)
        if target_failure is not None:
            return target_failure
        transaction_failure = self.transaction_context_failure()
        if transaction_failure is not None:
            return transaction_failure
        method = self.evidence.method_name(step)
        if method in CORE_SESSION_REQUIRED_METHODS and not self.state.session.spid:
            return ExpectedOutcome(acceptable_statuses=("NOT_AUTHORIZED", "FAIL"))
        object_name = self.evidence.object_name(step)
        policy_or_uid = self._policy_or_uid_failure(method, object_name, step)
        if policy_or_uid is not None:
            return policy_or_uid

        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        core_delete_failure = self.evidence.core_delete_failure(step)
        if core_delete_failure is not None:
            return ExpectedOutcome(status=core_delete_failure)
        if object_name == "LOCKING" and self.evidence.locking_delete_reencrypt_violation(object_uid) is not None:
            return ExpectedOutcome(status="FAIL")
        if self.evidence.genkey_reencrypt_violation(object_uid) is not None:
            return ExpectedOutcome(status="FAIL")
        return None

    def assign(self, step: dict[str, Any]) -> ExpectedOutcome | None:
        """Assign: session/auth policy -> namespace feature-set constraints."""
        target_failure = self.target_transaction_control_failure(step)
        if target_failure is not None:
            return target_failure
        transaction_failure = self.transaction_context_failure()
        if transaction_failure is not None:
            return transaction_failure
        object_name = self.evidence.object_name(step)
        policy_failure = self.evidence.policy_failure("ASSIGN", object_name, step)
        capability = self.evidence.capability_failure("ASSIGN", object_name)
        if capability is not None:
            return ExpectedOutcome(status=capability)
        if policy_failure is not None:
            return ExpectedOutcome(status=policy_failure)
        return self.evidence.namespace_assign_failure(step)

    def deassign(self, step: dict[str, Any]) -> ExpectedOutcome | None:
        """Deassign: session/auth policy -> namespace association constraints."""
        target_failure = self.target_transaction_control_failure(step)
        if target_failure is not None:
            return target_failure
        transaction_failure = self.transaction_context_failure()
        if transaction_failure is not None:
            return transaction_failure
        object_name = self.evidence.object_name(step)
        policy_failure = self.evidence.policy_failure("DEASSIGN", object_name, step)
        capability = self.evidence.capability_failure("DEASSIGN", object_name)
        if capability is not None:
            return ExpectedOutcome(status=capability)
        if policy_failure is not None:
            return ExpectedOutcome(status=policy_failure)
        return self.evidence.namespace_deassign_failure(step)

    def core_method(self, step: dict[str, Any]) -> ExpectedOutcome | None:
        """Shared priority checks for Core table/navigation/log methods."""
        target_failure = self.target_transaction_control_failure(step)
        if target_failure is not None:
            return target_failure
        transaction_failure = self.transaction_context_failure()
        if transaction_failure is not None:
            return transaction_failure
        method = self.evidence.method_name(step)
        if method in CORE_SESSION_REQUIRED_METHODS and not self.state.session.spid:
            return ExpectedOutcome(acceptable_statuses=("NOT_AUTHORIZED", "FAIL"))
        object_name = self.evidence.object_name(step)
        policy_or_uid = self._policy_or_uid_failure(method, object_name, step)
        if policy_or_uid is not None:
            return policy_or_uid
        if method in {"CREATETABLE", "CREATEOBJECT", "CREATEROW"}:
            create_failure = self.evidence.core_create_failure(step)
            if create_failure is not None:
                return ExpectedOutcome(status=create_failure)
            if self.evidence.core_create_capacity_failure(step):
                return ExpectedOutcome(acceptable_statuses=("INSUFFICIENT_ROWS", "INSUFFICIENT_SPACE", "FAIL"))
        if method in {"ADDLOG", "CREATELOG", "CLEARLOG", "FLUSHLOG"}:
            log_failure = self.evidence.log_method_failure(step)
            if log_failure is not None:
                return ExpectedOutcome(status=log_failure)
        return None

    def read(self, step: dict[str, Any]) -> ExpectedOutcome | None:
        """Media Read: lock state is the first modeled failure."""
        if self._range_crossing_forbidden(step):
            return ExpectedOutcome(media_result_should_fail=True)
        if self.evidence.media_lock_failure(step) is not None:
            return ExpectedOutcome(media_result_should_fail=True)
        return None

    def write(self, step: dict[str, Any]) -> ExpectedOutcome | None:
        """Media Write: lock state is the first modeled failure."""
        if self._range_crossing_forbidden(step):
            return ExpectedOutcome(media_result_should_fail=True)
        if self.evidence.media_lock_failure(step) is not None:
            return ExpectedOutcome(media_result_should_fail=True)
        return None

    def _range_crossing_forbidden(self, step: dict[str, Any]) -> bool:
        if not self.evidence.range_crossing_forbidden():
            return False
        classification = self.evidence.media_span_classification(step)
        return bool(classification is not None and classification.crosses_multiple_ranges)

    def transaction_context_failure(self) -> ExpectedOutcome | None:
        """Regular-session methods fail when the transaction/session context is known aborted."""
        if getattr(self.state, "transaction_session_aborted", False):
            return ExpectedOutcome(status="TRANSACTION_FAILURE")
        return None

    def target_transaction_control_failure(self, step: dict[str, Any]) -> ExpectedOutcome | None:
        """Return TRANSACTION_FAILURE when the target itself contains an out-of-order control token stream."""
        if self.evidence.transaction_session_abort_reason(step, getattr(self.state, "transaction_depth", 0)) is not None:
            return ExpectedOutcome(status="TRANSACTION_FAILURE")
        return None

    def _policy_or_uid_failure(
        self,
        method: str,
        object_name: str,
        step: dict[str, Any],
        *,
        check_uid: bool = True,
    ) -> ExpectedOutcome | None:
        policy_failure = self.evidence.policy_failure(method, object_name, step)
        capability = self.evidence.capability_failure(method, object_name)
        if capability is not None:
            return ExpectedOutcome(status=capability)
        if policy_failure is not None:
            return ExpectedOutcome(status=policy_failure)
        if check_uid:
            uid_failure = self.evidence.invoking_uid_failure(object_name, step)
            if uid_failure is not None:
                return ExpectedOutcome(status=uid_failure)
        unsupported = self.evidence.unsupported_method_failure(method, object_name)
        if unsupported is not None:
            return ExpectedOutcome(status=unsupported)
        return None

    def writable_semantic_failure(self, object_name: str, values: dict[str, Any]) -> ExpectedOutcome | None:
        """Shared Set column validation for objects with simple writable-column semantics."""
        semantic = OBJECT_SEMANTICS.get(object_name)
        if semantic is None or not semantic.writable_columns:
            return None
        if not values:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        if not set(values).issubset(set(semantic.writable_columns)):
            return ExpectedOutcome(status="INVALID_PARAMETER")
        return None
