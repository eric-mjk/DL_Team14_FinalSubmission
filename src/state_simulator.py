from __future__ import annotations

import copy
import re
from typing import Any, Callable

from .utils import format_spid, get_path, normalize_uid
from .protocol_facts import ProtocolFacts
from .spec_tables import (
    AUTHORITY_CREDENTIAL_UIDS,
    AUTHORITY_NAMES,
    AUTHORITY_SPIDS,
    CORE_TABLE_LIMITS,
    CORE_TABLE_ROW_CATALOG,
    LOCKING_ADMIN_AUTHORITY,
    LOCKING_SP,
    SID_AUTHORITY,
    SP_NAMES,
)
from .state import LockingRangeState, ProtocolState, SessionState


class StateSimulator:
    """Apply pre-target successful protocol effects to ProtocolState."""

    def __init__(
        self,
        state: ProtocolState,
        facts: ProtocolFacts,
        debug: Callable[[str], None] | None = None,
    ):
        self.state = state
        self.facts = facts
        self.debug = debug or (lambda _message: None)
        self._seed_core_catalog()

    def ingest_step(self, step: dict[str, Any]) -> None:
        abort_reason = self.facts.transaction_session_abort_reason(step, self.state.transaction_depth)
        if abort_reason is not None:
            self._abort_session_from_control_error(step, abort_reason)
            return
        method = self.facts.method_name(step)
        if method == "RESET":
            self._ingest_reset(step)
            return
        if method == "STARTTRANSACTION":
            self._ingest_start_transaction(step)
            return
        if method == "ENDTRANSACTION":
            self._ingest_end_transaction(step)
            return
        if method != "STARTSESSION":
            self.select_session_for_step(step)
        self._ingest_ata_security_facts(step)
        if self.state.transaction_session_aborted and method not in {"ENDSESSION", "STARTSESSION"}:
            self.debug(f"step {step.get('index')}: session is transaction-aborted; state mutation skipped")
            return

        failed_step_fingerprint = None
        step_status = self.facts.output_status(step)
        stateful_revert_progress = method in {"REVERT", "REVERTSP", "REVERTTSP", "REVERTTPER", "PSIDREVERT"} and self.facts.revert_in_progress(step)
        if step_status and step_status != "SUCCESS" and not stateful_revert_progress:
            failed_step_fingerprint = self._state_fingerprint()

        if method == "STARTSESSION":
            self._ingest_start_session(step)
        elif method == "ENDSESSION":
            self._ingest_end_session(step)
        elif method == "GET":
            self._ingest_get(step)
        elif method == "PROPERTIES":
            self._ingest_properties(step)
        elif method == "SET":
            self._ingest_set(step)
        elif method == "ACTIVATE":
            self._ingest_activate(step)
        elif method == "GENKEY":
            self._ingest_genkey(step)
        elif method == "AUTHENTICATE":
            self._ingest_authenticate(step)
        elif method == "READ":
            self._ingest_read(step)
        elif method == "WRITE":
            self._ingest_write(step)
        elif method in {"REVERT", "REVERTSP", "REVERTTSP", "REVERTTPER", "PSIDREVERT"}:
            self._ingest_revert(step, method)
        elif method == "ASSIGN":
            self._ingest_assign(step)
        elif method == "DEASSIGN":
            self._ingest_deassign(step)
        elif method in {"ADDACE", "REMOVEACE", "DELETEMETHOD"}:
            self._ingest_acl_method(step, method)
        elif method in {"CREATETABLE", "CREATEOBJECT", "CREATEROW"}:
            self._ingest_create_method(step, method)
            self._ingest_acl_create_side_effects(step, method)
        elif method == "NEXT":
            self._ingest_next(step)
        elif method in {"DELETE", "DELETEROW"}:
            self._ingest_acl_delete_side_effects(step, method)
        elif method in {"ADDLOG", "CREATELOG", "CLEARLOG", "FLUSHLOG"}:
            self._ingest_log_method(step, method)
        elif method == "SETPACKAGE":
            self._ingest_set_package(step)
        elif method == "GETPACKAGE":
            self._ingest_get_package(step)
        self._ingest_automatic_log_entries(step, method)

        if failed_step_fingerprint is not None:
            self._verify_failed_step_preserves_state(step, failed_step_fingerprint)

    def select_session_for_step(self, step: dict[str, Any]) -> None:
        self.state.session_registry.select_for_step(step)

    def session_for_step(self, step: dict[str, Any]) -> SessionState | None:
        return self.state.session_registry.resolve_step(step)

    def _ingest_start_session(self, step: dict[str, Any]) -> None:
        if self.facts.output_status(step) != "SUCCESS":
            authority = self.facts.authentication_authority(step)
            if authority is not None:
                self.state.authority_failed_attempts[authority] = self.state.authority_failed_attempts.get(authority, 0) + 1
            self.debug(
                f"step {step.get('index')}: StartSession failed with status={self.facts.output_status(step)}; state unchanged"
            )
            return
        return_values = self.facts.extract_return_values(step)
        self.state.session = SessionState(
            spid=normalize_uid(self.facts.method_arg(step, "required", "SPID")),
            authority=self.facts.authentication_authority(step),
            authenticated=self.facts.authentication_authority(step) is not None,
            host_session_id=return_values.get("HostSessionID"),
            sp_session_id=return_values.get("SPSessionID"),
        )
        if self.state.session.authenticated and self.state.session.authority is not None:
            self.state.session.authenticated_authorities.add(self.state.session.authority)
            self.state.authority_failed_attempts.pop(self.state.session.authority, None)
            challenge = self.facts.method_arg(step, "optional", "HostChallenge")
            if challenge is None:
                challenge = self.facts.method_arg(step, "optional", "Challenge")
            if challenge is not None:
                credential_uid = AUTHORITY_CREDENTIAL_UIDS.get(self.state.session.authority)
                self.state.credential_store.learn(
                    self.state.session.authority,
                    challenge,
                    authority_uid=self.state.session.authority,
                    credential_uid=credential_uid,
                    spid=self.state.session.spid,
                )
        self.state.transaction_depth = 0
        self.state.transaction_snapshots.clear()
        self.state.transaction_session_aborted = False
        self.state.transaction_abort_count = 0
        if self.state.revert_operation and self.state.revert_operation.get("status") in {"IN_PROGRESS", "PROCESSING", "SP_BUSY"}:
            self.state.revert_operation = None
        self._remember_session(self.state.session)
        self.debug(
            f"step {step.get('index')}: session opened spid={format_spid(self.state.session.spid)} "
            f"sp_name={SP_NAMES.get(self.state.session.spid, self.state.session.spid)} "
            f"authority={AUTHORITY_NAMES.get(self.state.session.authority, self.state.session.authority)} "
            f"authenticated={self.state.session.authenticated} "
            f"host_session_id={self.state.session.host_session_id} "
            f"sp_session_id={self.state.session.sp_session_id}"
        )

    def _ingest_end_session(self, step: dict[str, Any]) -> None:
        if self.facts.output_status(step) == "SUCCESS":
            self._forget_session_for_step(step)
            self.state.transaction_depth = 0
            self.state.transaction_snapshots.clear()
            self.state.transaction_session_aborted = False
            self.state.transaction_abort_count = 0
            self.debug(f"step {step.get('index')}: session closed")

    def _ingest_get(self, step: dict[str, Any]) -> None:
        if self.facts.output_status(step) != "SUCCESS":
            self.debug(
                f"step {step.get('index')}: GET {self.facts.object_name(step)} failed with status={self.facts.output_status(step)}"
            )
            return
        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        object_name = self.facts.object_name(step)
        values = self.facts.extract_return_values(step)
        self._ingest_discovery_features(step)
        if object_uid:
            self.state.object_reads[object_uid] = values
            if self.state.transaction_depth > 0 and self.facts.is_transaction_rollback_exception_step(step):
                self.state.non_rollback_object_reads[object_uid] = dict(values)
            self._ingest_locking_info_values(object_name, values)
            self._ingest_locking_values(step, object_name, object_uid, values)
            self._ingest_datastore_read(step, object_name)
            self._ingest_byte_table_read(step, object_name)
            self._ingest_acl_values(step, object_name)
        if object_name == "C_PIN":
            credential = values.get("3")
            if credential is not None:
                self._learn_credential(step, credential)
                self.debug(f"step {step.get('index')}: learned credential for {self.facts.credential_key(step)}")
        elif object_name == "SP" and object_uid is not None:
            self.state.last_sp_uid_read = object_uid
            self.debug(f"step {step.get('index')}: read SP object uid={object_uid}")

    def _ingest_properties(self, step: dict[str, Any]) -> None:
        if self.facts.output_status(step) != "SUCCESS":
            return
        values = self.facts.extract_return_values(step)
        self._ingest_discovery_features(step)
        max_sessions = self._parse_int(values.get("MaxSessions"))
        if max_sessions is not None:
            self.state.max_sessions = max_sessions
            self.debug(f"step {step.get('index')}: learned MaxSessions={max_sessions}")
        max_transaction_limit = self._parse_int(
            values.get("MaxTransactionLimit")
            or values.get("MaxTransactions")
            or values.get("MaxTransaction")
        )
        if max_transaction_limit is not None:
            self.state.max_transaction_limit = max_transaction_limit
            self.debug(f"step {step.get('index')}: learned MaxTransactionLimit={max_transaction_limit}")

    def _ingest_discovery_features(self, step: dict[str, Any]) -> None:
        features = self.facts.discovery_features_from_step(step)
        if not features:
            return
        lifecycle = self.facts.vendor_lifecycle_from_step(step)
        if lifecycle:
            features.setdefault("vendor_lifecycle", lifecycle)
        namespace_geometry = features.pop("namespace_geometry", None)
        if namespace_geometry:
            current_geometry = self.state.discovery_features.setdefault("namespace_geometry", {})
            current_geometry.update(namespace_geometry)
        vendor_lifecycle = features.pop("vendor_lifecycle", None)
        if vendor_lifecycle:
            self.state.vendor_lifecycle.update(vendor_lifecycle)
        self.state.discovery_features.update(features)
        self.state.namespace_locking_enabled = bool(features.get("namespace_locking_supported", self.state.namespace_locking_enabled))
        if features.get("locking_supported") is False:
            self.state.unsupported_features.add("LOCKING")
        if features.get("mbr_supported") is False:
            self.state.unsupported_features.update({"MBR", "MBRCONTROL"})
        if features.get("datastore_supported") is False:
            self.state.unsupported_features.add("DATASTORE")
        self._ingest_discovery_geometry(features)
        self.debug(f"step {step.get('index')}: learned discovery features={features}")

    def _ingest_discovery_geometry(self, features: dict[str, Any]) -> None:
        if "alignment_required" in features:
            self.state.locking_info["7"] = features["alignment_required"]
        if "logical_block_size" in features:
            self.state.locking_info["8"] = features["logical_block_size"]
        if "alignment_granularity" in features:
            self.state.locking_info["9"] = features["alignment_granularity"]
        if "lowest_aligned_lba" in features:
            self.state.locking_info["a"] = features["lowest_aligned_lba"]

    def _ingest_reset(self, step: dict[str, Any]) -> None:
        self.state.session_registry = type(self.state.session_registry)()
        self.state.transaction_depth = 0
        self.state.transaction_snapshots.clear()
        self.state.transaction_session_aborted = False
        self.state.transaction_abort_count = 0
        for range_state in self.state.locking_model.ranges.values():
            if range_state.lock_on_reset is True and self._lock_on_reset_matches(range_state, step):
                if range_state.read_lock_enabled:
                    range_state.read_locked = True
                if range_state.write_lock_enabled:
                    range_state.write_locked = True
        self.debug(f"step {step.get('index')}: reset event kind={self.facts.reset_event_kind(step)} applied")

    def _lock_on_reset_matches(self, range_state: LockingRangeState, step: dict[str, Any]) -> bool:
        events = range_state.lock_on_reset_events
        if not events:
            return True
        kind = self.facts.reset_event_kind(step)
        if kind is None:
            return True
        normalized_kind = kind.replace("_", "").replace("-", "").upper()
        return normalized_kind in events or ("POWER" in events and normalized_kind == "POWERCYCLE")

    def _ingest_revert(self, step: dict[str, Any], method: str) -> None:
        status = self.facts.output_status(step)
        if self.facts.revert_in_progress(step) or status in {"SP_BUSY", "IN_PROGRESS", "PROCESSING"}:
            lifecycle = self.facts.vendor_lifecycle_from_step(step, method)
            if lifecycle:
                self.state.vendor_lifecycle.update(lifecycle)
            self.state.revert_operation = {
                "method": method,
                "status": status,
                "keep_global_range_key": self.facts.keep_global_range_key(step),
                "active_data_removal_mechanism": self.facts.active_data_removal_value(step),
                "vendor_lifecycle": dict(self.state.vendor_lifecycle),
            }
            self.debug(f"step {step.get('index')}: {method} recorded as in-progress status={status}")
            return
        if status != "SUCCESS":
            self.debug(f"step {step.get('index')}: {method} failed with status={self.facts.output_status(step)}")
            return
        if method in {"REVERT", "REVERTTSP", "REVERTTPER", "PSIDREVERT"}:
            self._revert_tper_state(step, method)
            self.debug(f"step {step.get('index')}: TPer reverted to manufacturing-like state")
            return
        self._revert_locking_sp_state(step, method)
        self.debug(f"step {step.get('index')}: LockingSP reverted")

    def _revert_tper_state(self, step: dict[str, Any] | None = None, method: str = "REVERT") -> None:
        removal = self.facts.active_data_removal_value(step or {}) if step is not None else None
        if removal is None:
            removal = self.state.active_data_removal_mechanism
        self.state.media_model.bump_all_key_epochs()
        self.state.session_registry = type(self.state.session_registry)()
        self.state.credential_store = type(self.state.credential_store)()
        self.state.locking_model = type(self.state.locking_model)()
        self.state.activated_sps.clear()
        self.state.object_values.clear()
        self.state.object_reads.clear()
        self.state.locking_info.clear()
        self.state.ata_security.clear()
        self.state.last_sp_uid_read = None
        self.state.pre_genkey_read_result = None
        self.state.genkey_effective = False
        self.state.last_genkey_attempt_status = ""
        self.state.transaction_depth = 0
        self.state.transaction_snapshots.clear()
        self.state.transaction_session_aborted = False
        self.state.revert_operation = {
            "method": method,
            "scope": "TPER",
            "keep_global_range_key": False,
            "active_data_removal_mechanism": removal,
        }
        lifecycle = self.facts.vendor_lifecycle_from_step(step or {}, method)
        lifecycle.setdefault("factory_default", True)
        lifecycle.setdefault("data_erased", True)
        if lifecycle:
            self.state.vendor_lifecycle.update(lifecycle)
            self.state.revert_operation["vendor_lifecycle"] = dict(self.state.vendor_lifecycle)
        self.state.active_data_removal_mechanism = removal
        self.state.datastore.clear()
        self.state.byte_tables.clear()
        self.state.package_blobs.clear()
        self.state.acl_permissions.clear()
        self.state.access_control = type(self.state.access_control)()
        self.state.table_rows.clear()
        self.state.table_limits.clear()
        self.state.next_cursors.clear()
        self.state.log_entries.clear()
        self.state.log_targets.clear()
        self.state.non_rollback_object_values.clear()
        self.state.non_rollback_object_reads.clear()
        self._seed_core_catalog()

    def _revert_locking_sp_state(self, step: dict[str, Any] | None = None, method: str = "REVERTSP") -> None:
        keep_global_key = self.facts.keep_global_range_key(step or {}) if step is not None else False
        removal = self.facts.active_data_removal_value(step or {}) if step is not None else None
        if removal is None:
            removal = self.state.active_data_removal_mechanism
        preserved_keys: set[str] = set()
        if keep_global_key:
            global_range = self.facts.global_locking_range_state()
            if global_range is not None and global_range.key_uid is not None:
                preserved_keys.add(global_range.key_uid)
        self.state.media_model.bump_all_key_epochs(except_keys=preserved_keys)
        self.state.activated_sps.discard(LOCKING_SP)
        self.state.locking_model = type(self.state.locking_model)()
        self.state.datastore.clear()
        self.state.byte_tables.clear()
        self.state.package_blobs.clear()
        self.state.acl_permissions.clear()
        self.state.access_control = type(self.state.access_control)()
        self.state.transaction_depth = 0
        self.state.transaction_snapshots.clear()
        self.state.transaction_session_aborted = True
        self.state.revert_operation = {
            "method": method,
            "scope": "LOCKING_SP",
            "keep_global_range_key": keep_global_key,
            "preserved_keys": sorted(preserved_keys),
            "active_data_removal_mechanism": removal,
        }
        lifecycle = self.facts.vendor_lifecycle_from_step(step or {}, method)
        lifecycle.setdefault("factory_default", True)
        lifecycle.setdefault("data_erased", not keep_global_key)
        if lifecycle:
            self.state.vendor_lifecycle.update(lifecycle)
            self.state.revert_operation["vendor_lifecycle"] = dict(self.state.vendor_lifecycle)
        self.state.active_data_removal_mechanism = removal
        self._seed_core_catalog()
        self._forget_locking_sp_credentials()

    def _forget_locking_sp_credentials(self) -> None:
        locking_prefixes = ("0000000B0001", "0000000B0003")
        locking_authorities = {LOCKING_ADMIN_AUTHORITY}
        store = self.state.credential_store
        for key in list(store.values):
            if key in locking_authorities or key.startswith(locking_prefixes):
                store.values.pop(key, None)
        for authority in list(store.authority_values):
            if authority in locking_authorities:
                store.authority_values.pop(authority, None)
        for credential_uid in list(store.credential_values):
            if credential_uid.startswith(locking_prefixes):
                store.credential_values.pop(credential_uid, None)
        store.sp_scoped_values.pop(LOCKING_SP, None)

    def _ingest_start_transaction(self, step: dict[str, Any]) -> None:
        if self.state.transaction_session_aborted:
            self.debug(f"step {step.get('index')}: StartTransaction ignored because session is transaction-aborted")
            return
        response_status = self.facts.transaction_response_status(step)
        if response_status in {"ABORT", "RESERVED"}:
            self._abort_session_from_control_error(step, f"StartTransaction unable to start response={response_status}")
            return
        limit = self.state.max_transaction_limit
        if limit is not None and limit >= 0 and self.state.transaction_depth >= limit:
            self._abort_session_from_control_error(step, "transaction nesting limit exceeded")
            return
        self.state.transaction_snapshots.append(self._transaction_snapshot())
        self.state.transaction_depth += 1
        self.debug(f"step {step.get('index')}: transaction opened depth={self.state.transaction_depth}")

    def _ingest_end_transaction(self, step: dict[str, Any]) -> None:
        if self.state.transaction_depth <= 0 or not self.state.transaction_snapshots:
            self._abort_session_from_control_error(step, "EndTransaction without matching StartTransaction")
            return
        requested = self.facts.transaction_host_status(step) or "COMMIT"
        if requested == "COMMIT" and self.facts.transaction_response_status(step) == "ABORT":
            requested = "ABORT"
        snapshot = self.state.transaction_snapshots.pop()
        self.state.transaction_depth -= 1
        if requested != "COMMIT":
            self._restore_transaction_snapshot(snapshot)
            self.state.transaction_abort_count += 1
            self.debug(f"step {step.get('index')}: transaction aborted and rolled back")
            return
        self.debug(f"step {step.get('index')}: transaction committed depth={self.state.transaction_depth}")

    def _transaction_snapshot(self) -> dict[str, Any]:
        return {
            "session_registry": copy.deepcopy(self.state.session_registry),
            "credential_store": copy.deepcopy(self.state.credential_store),
            "locking_model": copy.deepcopy(self.state.locking_model),
            "media_model": copy.deepcopy(self.state.media_model),
            "activated_sps": copy.deepcopy(self.state.activated_sps),
            "object_values": copy.deepcopy(self.state.object_values),
            "object_reads": copy.deepcopy(self.state.object_reads),
            "locking_info": copy.deepcopy(self.state.locking_info),
            "max_sessions": self.state.max_sessions,
            "ata_security": copy.deepcopy(self.state.ata_security),
            "last_sp_uid_read": self.state.last_sp_uid_read,
            "pre_genkey_read_result": self.state.pre_genkey_read_result,
            "genkey_effective": self.state.genkey_effective,
            "last_genkey_attempt_status": self.state.last_genkey_attempt_status,
            "max_transaction_limit": self.state.max_transaction_limit,
            "transaction_abort_count": self.state.transaction_abort_count,
            "revert_operation": copy.deepcopy(self.state.revert_operation),
            "active_data_removal_mechanism": copy.deepcopy(self.state.active_data_removal_mechanism),
            "vendor_lifecycle": copy.deepcopy(self.state.vendor_lifecycle),
            "non_rollback_object_values": copy.deepcopy(self.state.non_rollback_object_values),
            "non_rollback_object_reads": copy.deepcopy(self.state.non_rollback_object_reads),
            "discovery_features": copy.deepcopy(self.state.discovery_features),
            "unsupported_methods": copy.deepcopy(self.state.unsupported_methods),
            "unsupported_features": copy.deepcopy(self.state.unsupported_features),
            "namespace_locking_enabled": self.state.namespace_locking_enabled,
            "namespace_global_ranges": copy.deepcopy(self.state.namespace_global_ranges),
            "datastore": copy.deepcopy(self.state.datastore),
            "byte_tables": copy.deepcopy(self.state.byte_tables),
            "package_blobs": copy.deepcopy(self.state.package_blobs),
            "acl_permissions": copy.deepcopy(self.state.acl_permissions),
            "access_control": copy.deepcopy(self.state.access_control),
            "table_rows": copy.deepcopy(self.state.table_rows),
            "table_limits": copy.deepcopy(self.state.table_limits),
            "next_cursors": copy.deepcopy(self.state.next_cursors),
            "log_entries": copy.deepcopy(self.state.log_entries),
            "log_targets": copy.deepcopy(self.state.log_targets),
        }

    def _restore_transaction_snapshot(self, snapshot: dict[str, Any]) -> None:
        non_rollback_values = copy.deepcopy(self.state.non_rollback_object_values)
        non_rollback_reads = copy.deepcopy(self.state.non_rollback_object_reads)
        for key, value in snapshot.items():
            setattr(self.state, key, copy.deepcopy(value))
        self.state.non_rollback_object_values.update(non_rollback_values)
        self.state.non_rollback_object_reads.update(non_rollback_reads)
        for object_uid, values in non_rollback_values.items():
            self.state.object_values.setdefault(object_uid, {}).update(values)
        for object_uid, values in non_rollback_reads.items():
            self.state.object_reads.setdefault(object_uid, {}).update(values)

    def _abort_session_from_control_error(self, step: dict[str, Any], reason: str) -> None:
        self.state.transaction_session_aborted = True
        self.state.transaction_snapshots.clear()
        self.state.transaction_depth = 0
        self.debug(f"step {step.get('index')}: {reason}; session marked aborted")

    def _ingest_set(self, step: dict[str, Any]) -> None:
        if self.facts.output_status(step) != "SUCCESS":
            self.debug(
                f"step {step.get('index')}: SET {self.facts.object_name(step)} failed with status={self.facts.output_status(step)}"
            )
            return
        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        object_name = self.facts.object_name(step)
        values = self.facts.assign_namespace_values(step)
        if object_uid and values:
            current = self.state.object_values.setdefault(object_uid, {})
            current.update(values)
            if self.state.transaction_depth > 0 and self.facts.is_transaction_rollback_exception_step(step):
                self.state.non_rollback_object_values.setdefault(object_uid, {}).update(values)
            self._ingest_locking_info_values(object_name, values)
            self._ingest_locking_values(step, object_name, object_uid, values)
            self.debug(f"step {step.get('index')}: updated object {object_uid} values={values}")
        self._ingest_datastore_write(step, object_name)
        self._ingest_byte_table_write(step, object_name)
        self._ingest_acl_values(step, object_name)
        removal = self.facts.active_data_removal_value(step)
        if removal is not None:
            self.state.active_data_removal_mechanism = removal
        if object_name == "C_PIN":
            credential = values.get("3")
            if credential is not None:
                self._learn_credential(step, credential)
                self.debug(f"step {step.get('index')}: updated credential for {self.facts.credential_key(step)}")
            authority_uid = self._authority_for_cpin_object(object_uid)
            try_limit = self.facts.parse_int(values.get("5"))
            if authority_uid is not None and try_limit is not None:
                self.state.authority_try_limits[authority_uid] = try_limit
            tries = self.facts.parse_int(values.get("6"))
            if authority_uid is not None and tries is not None:
                self.state.authority_failed_attempts[authority_uid] = tries
        elif object_name == "AUTHORITY" and object_uid:
            enabled = self.facts.parse_bool(values.get("5"))
            if enabled is not None:
                self.state.authority_enabled[object_uid] = enabled
            is_class = self.facts.parse_bool(values.get("3"))
            if is_class is True:
                self.state.authority_is_class.add(object_uid)
            class_uid = normalize_uid(values.get("4"))
            if class_uid is not None:
                self.state.authority_classes.setdefault(object_uid, set()).add(class_uid)

    def _ingest_activate(self, step: dict[str, Any]) -> None:
        if self.facts.output_status(step) != "SUCCESS":
            self.debug(f"step {step.get('index')}: ACTIVATE failed with status={self.facts.output_status(step)}")
            return
        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        if object_uid:
            self.state.activated_sps.add(object_uid)
            if object_uid == LOCKING_SP:
                self.state.ata_security.clear()
            self._copy_sid_credential_to_admin1()
            self.debug(f"step {step.get('index')}: activated SP uid={object_uid}")

    def _ingest_ata_security_facts(self, step: dict[str, Any]) -> None:
        facts = self.facts.extract_ata_security_facts(step)
        if facts:
            self.state.ata_security.update(facts)
            self.debug(f"step {step.get('index')}: learned ATA Security facts={facts}")

    def _ingest_genkey(self, step: dict[str, Any]) -> None:
        status = self.facts.output_status(step)
        self.state.last_genkey_attempt_status = status
        key_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        if status == "SUCCESS":
            if key_uid is not None:
                self.state.media_model.bump_key_epoch(key_uid)
                self._ensure_range_for_key(key_uid)
            self.state.genkey_effective = True
        self.debug(
            f"step {step.get('index')}: GenKey status={status} "
            f"key={key_uid} effective_genkey={self.state.genkey_effective}"
        )

    def _ingest_authenticate(self, step: dict[str, Any]) -> None:
        authority = self.facts.authentication_authority(step)
        if authority is None:
            return
        explicit_success = self.facts.authenticate_result_success(step)
        status = self.facts.output_status(step)
        if status == "SUCCESS" and explicit_success is not False:
            self.state.session.authenticated = True
            self.state.session.authority = authority
            self.state.session.authenticated_authorities.add(authority)
            self.state.authority_failed_attempts.pop(authority, None)
            proof = self.facts.authentication_proof(step)
            if proof is not None:
                credential_uid = AUTHORITY_CREDENTIAL_UIDS.get(authority)
                self.state.credential_store.learn(
                    authority,
                    proof,
                    authority_uid=authority,
                    credential_uid=credential_uid,
                    spid=AUTHORITY_SPIDS.get(authority),
                )
            self.debug(f"step {step.get('index')}: Authenticate succeeded for {AUTHORITY_NAMES.get(authority, authority)}")
            return
        self.state.authority_failed_attempts[authority] = self.state.authority_failed_attempts.get(authority, 0) + 1
        self.debug(f"step {step.get('index')}: Authenticate failed for {AUTHORITY_NAMES.get(authority, authority)}")

    def _ingest_read(self, step: dict[str, Any]) -> None:
        result = get_path(step, "output", "args", "result")
        if result is not None:
            normalized_result = self.facts.normalize_read_result(result)
            self.state.pre_genkey_read_result = normalized_result
            span = self._media_lba_span(step)
            if span is not None:
                namespace_id = self.facts.media_namespace_id(step)
                range_state = self._locking_range_for_span(*span, namespace_id=namespace_id)
                key_uid = range_state.key_uid if range_state is not None else None
                self.state.media_model.remember_read(span[0], span[1], normalized_result, key_uid, namespace_id)
            self.debug(f"step {step.get('index')}: remembered read result={self.state.pre_genkey_read_result}")

    def _ingest_write(self, step: dict[str, Any]) -> None:
        if not self.facts.media_result_succeeded(step):
            self.debug(f"step {step.get('index')}: WRITE failed; media state unchanged")
            return
        pattern = self.facts.media_write_pattern(step)
        span = self._media_lba_span(step)
        if pattern is None or span is None:
            return
        namespace_id = self.facts.media_namespace_id(step)
        range_state = self._locking_range_for_span(*span, namespace_id=namespace_id)
        key_uid = range_state.key_uid if range_state is not None else None
        self.state.media_model.remember_write(span[0], span[1], pattern, key_uid, namespace_id)
        self.debug(f"step {step.get('index')}: remembered write span={span} pattern={pattern}")

    def _remember_session(self, session: SessionState) -> None:
        self.state.session_registry.remember(session)

    def _forget_session_for_step(self, step: dict[str, Any]) -> None:
        self.state.session_registry.forget_for_step(step)

    def _copy_sid_credential_to_admin1(self) -> None:
        sid_credential_uid = AUTHORITY_CREDENTIAL_UIDS.get(SID_AUTHORITY)
        admin1_credential_uid = AUTHORITY_CREDENTIAL_UIDS.get(LOCKING_ADMIN_AUTHORITY)
        sid_credential = None
        for key in (sid_credential_uid, SID_AUTHORITY):
            if key is not None and key in self.state.credentials:
                sid_credential = self.state.credentials[key]
                break
        if sid_credential is None:
            sid_credential = self.state.latest_credential
        if sid_credential is None or admin1_credential_uid is None:
            return
        self.state.credential_store.learn(
            admin1_credential_uid,
            sid_credential,
            authority_uid=LOCKING_ADMIN_AUTHORITY,
            credential_uid=admin1_credential_uid,
            spid=AUTHORITY_SPIDS.get(LOCKING_ADMIN_AUTHORITY),
            aliases=(LOCKING_ADMIN_AUTHORITY,),
        )
        self.debug("copied SID credential to LockingSP Admin1 credential after Activate")

    def _authority_for_cpin_object(self, object_uid: str | None) -> str | None:
        if object_uid is None:
            return None
        for authority_uid, credential_uid in AUTHORITY_CREDENTIAL_UIDS.items():
            if credential_uid == object_uid:
                return authority_uid
        return None

    def _learn_credential(self, step: dict[str, Any], credential: Any) -> None:
        key = self.facts.credential_key(step)
        authority_uid = normalize_uid(self.facts.method_arg(step, "optional", "HostSigningAuthority"))
        credential_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        if authority_uid is None:
            for candidate_authority, candidate_credential in AUTHORITY_CREDENTIAL_UIDS.items():
                if candidate_credential == credential_uid:
                    authority_uid = candidate_authority
                    break
        mapped_credential_uid = AUTHORITY_CREDENTIAL_UIDS.get(authority_uid, credential_uid)
        spid = AUTHORITY_SPIDS.get(authority_uid)
        aliases = tuple(
            item
            for item in (authority_uid, credential_uid, mapped_credential_uid, self.facts.object_name(step))
            if item is not None and item != key
        )
        self.state.credential_store.learn(
            key,
            credential,
            authority_uid=authority_uid,
            credential_uid=mapped_credential_uid,
            spid=spid,
            aliases=aliases,
        )

    def _ingest_locking_values(self, step: dict[str, Any], object_name: str, object_uid: str, values: dict[str, Any]) -> None:
        if object_name != "LOCKING":
            return
        normalized_values = dict(values)
        if "a" in normalized_values:
            normalized_values["a"] = normalize_uid(normalized_values["a"])
        if "b" in normalized_values:
            normalized_values["b"] = normalize_uid(normalized_values["b"])
        namespace_id = self.facts.media_namespace_id(step)
        if "e" in normalized_values:
            parsed_namespace = self._parse_int(normalized_values["e"])
            if parsed_namespace is not None:
                namespace_id = "global" if parsed_namespace in {0, 0xFFFFFFFF} else str(parsed_namespace)
        range_state = self.state.locking_model.update_values(
            object_uid,
            normalized_values,
            parse_int=self._parse_int,
            parse_bool=self.facts.parse_bool,
            normalize_re_encrypt_state=self.facts.normalize_re_encrypt_state,
            namespace_id=namespace_id,
        )
        if range_state.namespace_id != namespace_id:
            range_state = self.state.locking_model.move_namespace(object_uid, range_state.namespace_id)
        if range_state.namespace_id != "global" and range_state.namespace_global_range is True:
            self.state.namespace_global_ranges[range_state.namespace_id] = range_state.uid
        elif range_state.namespace_id != "global" and range_state.namespace_global_range is False:
            if self.state.namespace_global_ranges.get(range_state.namespace_id) == range_state.uid:
                self.state.namespace_global_ranges.pop(range_state.namespace_id, None)
        self.state.media_model.ensure_key(range_state.key_uid)
        self.state.media_model.ensure_key(range_state.next_key_uid)

    def _ingest_datastore_write(self, step: dict[str, Any], object_name: str) -> None:
        if object_name != "DATASTORE":
            return
        payload = self.facts.datastore_payload(step)
        if payload is None:
            return
        self.state.datastore[self.facts.datastore_key(step)] = {
            "payload": payload,
            "bytes": self.facts.payload_bytes(payload),
            "range": self.facts.datastore_range(step),
            "namespace_id": self.facts.media_namespace_id(step),
        }
        self.debug(f"step {step.get('index')}: updated DataStore key={self.facts.datastore_key(step)}")

    def _ingest_datastore_read(self, step: dict[str, Any], object_name: str) -> None:
        if object_name != "DATASTORE":
            return
        values = self.facts.extract_return_values(step)
        payload = values.get("Data")
        if payload is None:
            return
        self.state.datastore.setdefault(
            self.facts.datastore_key(step),
            {
                "payload": payload,
                "bytes": self.facts.payload_bytes(payload),
                "range": self.facts.datastore_range(step),
                "namespace_id": self.facts.media_namespace_id(step),
            },
        )

    def _ingest_byte_table_write(self, step: dict[str, Any], object_name: str) -> None:
        if object_name != "MBR":
            return
        payload = self.facts.datastore_payload(step)
        if payload is None:
            return
        self.state.byte_tables[self.facts.datastore_key(step)] = {
            "payload": payload,
            "bytes": self.facts.payload_bytes(payload),
            "range": self.facts.datastore_range(step),
            "namespace_id": self.facts.media_namespace_id(step),
            "object_name": object_name,
        }
        self.debug(f"step {step.get('index')}: updated byte table {object_name} key={self.facts.datastore_key(step)}")

    def _ingest_byte_table_read(self, step: dict[str, Any], object_name: str) -> None:
        if object_name != "MBR":
            return
        payload = self.facts.extract_return_values(step).get("Data")
        if payload is None:
            return
        self.state.byte_tables.setdefault(
            self.facts.datastore_key(step),
            {
                "payload": payload,
                "bytes": self.facts.payload_bytes(payload),
                "range": self.facts.datastore_range(step),
                "namespace_id": self.facts.media_namespace_id(step),
                "object_name": object_name,
            },
        )

    def _ingest_acl_values(self, step: dict[str, Any], object_name: str) -> None:
        if object_name == "ACE":
            record = self.facts.ace_record_from_step(step)
            if record is not None:
                self.state.access_control.learn_ace(record)
                self.debug(f"step {step.get('index')}: learned ACE record uid={record.uid}")
        for row in self.facts.access_control_row_associations_from_step(step):
            if self.facts.method_name(step) == "SET" and self.facts.access_control_set_forbidden_columns(step):
                continue
            self.state.access_control.set_acl(row["method"], row["object"], row["acl"], row.get("object_uid"))
            for meta_method, ace_uids in row["meta"].items():
                self.state.access_control.set_meta_acl(row["method"], row["object"], meta_method, ace_uids, row.get("object_uid"))
            if row.get("log_to"):
                self.state.log_targets[(row["method"], row["object"], row.get("object_uid"))] = set(row["log_to"])
            self.debug(f"step {step.get('index')}: learned AccessControl row {row['object']}.{row['method']}")
        if object_name not in {"ACE", "ACCESSCONTROL"}:
            return
        permissions = self.facts.inferred_acl_permissions(step)
        if not permissions:
            return
        self.state.acl_permissions.update(permissions)
        self.debug(f"step {step.get('index')}: learned ACL permissions={sorted(permissions)}")

    def _ingest_acl_method(self, step: dict[str, Any], method: str) -> None:
        if self.facts.output_status(step) != "SUCCESS":
            return
        if method == "DELETEMETHOD":
            target = self.facts.acl_target_for_meta_method(step)
            if target is None:
                return
            self.state.access_control.delete_method(target[0], target[1], target[2])
            self.debug(f"step {step.get('index')}: {method} {target[1]}.{target[0]}")
            return
        association = self.facts.acl_association_from_step(step)
        if association is None:
            return
        method_name, target_object, target_uid, ace_uid = association
        if method == "ADDACE":
            self.state.access_control.add_association(method_name, target_object, ace_uid, target_uid)
        elif method == "REMOVEACE":
            self.state.access_control.remove_association(method_name, target_object, ace_uid, target_uid)
        elif method == "DELETEMETHOD":
            self.state.access_control.delete_method(method_name, target_object, target_uid)
        self.debug(f"step {step.get('index')}: {method} {target_object}.{method_name} ace={ace_uid}")

    def _ingest_acl_create_side_effects(self, step: dict[str, Any], method: str) -> None:
        if self.facts.output_status(step) != "SUCCESS":
            return
        for row in self.facts.create_table_acl_associations_from_step(step):
            for meta_method, ace_uids in row["meta"].items():
                self.state.access_control.set_meta_acl(row["method"], row["object"], meta_method, ace_uids, row.get("object_uid"))
            self.debug(f"step {step.get('index')}: learned {method} meta ACLs for {row['object']}.{row['method']}")

    def _ingest_create_method(self, step: dict[str, Any], method: str) -> None:
        if self.facts.output_status(step) != "SUCCESS":
            return
        target = self.facts.created_or_deleted_object_ref(step)
        if target is None:
            return
        object_name, object_uid = target
        if object_uid is None:
            return
        values = self.facts.created_object_values(step)
        self.state.object_values.setdefault(object_uid, {}).update(values)
        if method in {"CREATETABLE", "CREATEOBJECT", "CREATEROW"}:
            self.state.object_values[object_uid].setdefault("TableKind", object_name)
        if method in {"CREATETABLE", "CREATEOBJECT"}:
            limits = self.facts.create_table_limits(step)
            if limits:
                self.state.table_limits[object_uid] = limits
            self.state.table_rows.setdefault(object_uid, [])
        elif method == "CREATEROW":
            table_uid = self.facts.target_table_uid_for_row_method(step)
            if table_uid is not None:
                rows = self.state.table_rows.setdefault(table_uid, [])
                if object_uid not in rows:
                    rows.append(object_uid)
        self.debug(f"step {step.get('index')}: created {object_name} uid={object_uid} values={values}")

    def _ingest_next(self, step: dict[str, Any]) -> None:
        if self.facts.output_status(step) != "SUCCESS":
            return
        table_uid = self.facts.next_table_uid(step)
        if table_uid is None:
            return
        next_uid = self.facts.next_return_uid(step)
        rows = self.state.table_rows.get(table_uid, [])
        if next_uid is not None and next_uid in rows:
            self.state.next_cursors[table_uid] = rows.index(next_uid) + 1
        elif self.facts.next_allows_empty_result(step):
            self.state.next_cursors[table_uid] = len(rows)

    def _ingest_log_method(self, step: dict[str, Any], method: str) -> None:
        if self.facts.output_status(step) != "SUCCESS":
            return
        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        if object_uid is None:
            return
        values = self.state.object_values.setdefault(object_uid, {})
        if method == "CLEARLOG":
            values["entries"] = []
            self.state.log_entries[object_uid] = []
        elif method == "ADDLOG":
            entry = self.facts.log_entry_from_step(step, method)
            values.setdefault("entries", []).append(entry)
            self.state.log_entries.setdefault(object_uid, []).append(entry)
        elif method == "FLUSHLOG":
            values["flushed"] = True
        elif method == "CREATELOG":
            values.setdefault("created", True)
            self.state.log_entries.setdefault(object_uid, [])
        self.debug(f"step {step.get('index')}: log method {method} updated uid={object_uid}")

    def _ingest_automatic_log_entries(self, step: dict[str, Any], method: str) -> None:
        if self.facts.output_status(step) != "SUCCESS":
            return
        if method in {"GET", "NEXT", "ADDLOG", "CREATELOG", "CLEARLOG", "FLUSHLOG"}:
            return
        for log_uid in self.facts.log_targets_for_step(step):
            entry = self.facts.log_entry_from_step(step, method)
            self.state.log_entries.setdefault(log_uid, []).append(entry)
            self.state.object_values.setdefault(log_uid, {}).setdefault("entries", []).append(entry)

    def _ingest_acl_delete_side_effects(self, step: dict[str, Any], method: str) -> None:
        if self.facts.output_status(step) != "SUCCESS":
            return
        for ace_uid in self.facts.deleted_ace_uids(step):
            self.state.access_control.delete_ace(ace_uid)
            self.debug(f"step {step.get('index')}: removed ACE uid={ace_uid} and ACL references")
        target = self.facts.created_or_deleted_object_ref(step)
        if target is None:
            return
        self.state.access_control.delete_object(target[0], target[1])
        for key in list(self.state.log_targets):
            if key[1] != target[0].upper():
                continue
            if target[1] is not None and key[2] != target[1]:
                continue
            self.state.log_targets.pop(key, None)
        if target[1] is not None:
            self.state.object_values.pop(target[1], None)
            self.state.object_reads.pop(target[1], None)
            for rows in self.state.table_rows.values():
                if target[1] in rows:
                    rows.remove(target[1])
            self.state.table_rows.pop(target[1], None)
            self.state.table_limits.pop(target[1], None)
            self.state.next_cursors.pop(target[1], None)
            self.state.log_entries.pop(target[1], None)
        self.debug(f"step {step.get('index')}: removed ACL associations for deleted {target[0]} uid={target[1]}")

    def _seed_core_catalog(self) -> None:
        for table_name, rows in CORE_TABLE_ROW_CATALOG.items():
            existing = self.state.table_rows.setdefault(table_name, [])
            for row_uid in rows:
                if row_uid not in existing:
                    existing.append(row_uid)
                self.state.object_values.setdefault(row_uid, {}).setdefault("TableKind", table_name)
        for table_name, limits in CORE_TABLE_LIMITS.items():
            self.state.table_limits.setdefault(table_name, dict(limits))

    def _ingest_set_package(self, step: dict[str, Any]) -> None:
        if self.facts.output_status(step) != "SUCCESS":
            return
        payload = self.facts.package_payload(step)
        if payload is None:
            return
        self.state.package_blobs[self.facts.package_key(step)] = {
            "payload": payload,
            "bytes": self.facts.payload_bytes(payload),
            "range": self.facts.datastore_range(step),
            "namespace_id": self.facts.media_namespace_id(step),
        }
        self.debug(f"step {step.get('index')}: updated package key={self.facts.package_key(step)}")

    def _ingest_get_package(self, step: dict[str, Any]) -> None:
        if self.facts.output_status(step) != "SUCCESS":
            return
        payload = self.facts.package_return_payload(step)
        if payload is None:
            return
        self.state.package_blobs.setdefault(
            self.facts.package_key(step),
            {
                "payload": payload,
                "bytes": self.facts.payload_bytes(payload),
                "range": self.facts.datastore_range(step),
                "namespace_id": self.facts.media_namespace_id(step),
            },
        )

    def _ingest_assign(self, step: dict[str, Any]) -> None:
        if self.facts.output_status(step) != "SUCCESS":
            return
        range_uid = self.facts.assign_range_uid(step)
        if range_uid is None:
            return
        namespace_id = self.facts.assign_namespace_id(step)
        range_state = self.state.locking_model.move_namespace(range_uid, namespace_id)
        is_namespace_global = self.facts.assign_is_namespace_global(step)
        range_state.namespace_global_range = is_namespace_global
        if is_namespace_global:
            self.state.namespace_global_ranges[namespace_id] = range_uid
        values = self.facts.assign_namespace_values(step)
        self.state.namespace_locking_enabled = True
        if range_state.key_uid is None:
            range_state.key_uid = self.state.locking_model.default_key_for_range(range_uid)
        if values:
            self._ingest_locking_values(step, "LOCKING", range_uid, values)
        self.debug(f"step {step.get('index')}: assigned locking range {range_uid} to namespace={namespace_id}")

    def _ingest_deassign(self, step: dict[str, Any]) -> None:
        if self.facts.output_status(step) != "SUCCESS":
            return
        range_uid = self.facts.assign_range_uid(step)
        if range_uid is None:
            return
        before = self.facts.range_state_by_uid(range_uid)
        namespace_id = before.namespace_id if before is not None else "global"
        was_namespace_global = self.facts.namespace_locking_range_is_global(before)
        if was_namespace_global:
            self.state.namespace_global_ranges.pop(namespace_id, None)
        range_state = self.state.locking_model.deassign(range_uid, keep_key=self.facts.deassign_keep_key(step))
        if range_state.key_uid is not None:
            self.state.media_model.bump_key_epoch(range_state.key_uid)
        self.debug(f"step {step.get('index')}: deassigned locking range {range_uid}")

    def _ingest_locking_info_values(self, object_name: str, values: dict[str, Any]) -> None:
        if object_name != "LOCKINGINFO":
            return
        self.state.locking_info.update(values)

    def _ensure_range_for_key(self, key_uid: str) -> None:
        range_state = self.state.locking_model.ensure_range_for_key(key_uid)
        if range_state is not None:
            self.state.media_model.ensure_key(range_state.key_uid)

    def _locking_range_for_span(self, lba_start: int, lba_end: int, *, namespace_id: str = "global") -> LockingRangeState | None:
        return self.state.locking_model.range_for_span(lba_start, lba_end, namespace_id=namespace_id)

    def _media_lba_span(self, step: dict[str, Any]) -> tuple[int, int] | None:
        raw_lba = get_path(step, "input", "args", "LBA")
        if raw_lba is None:
            return None
        numbers = [self.facts.parse_lba_int(item) for item in re.findall(r"[0-9A-Fa-fx]+", str(raw_lba))]
        numbers = [item for item in numbers if item is not None]
        if not numbers:
            return None
        if len(numbers) == 1:
            return numbers[0], numbers[0]
        return numbers[0], numbers[-1]

    def _parse_int(self, value: Any) -> int | None:
        return self.facts.parse_int(value)

    def _verify_failed_step_preserves_state(self, step: dict[str, Any], before: Any) -> None:
        after = self._state_fingerprint()
        if after != before:
            raise AssertionError(
                f"Failed step changed protocol state unexpectedly: "
                f"index={step.get('index')} method={self.facts.method_name(step)} status={self.facts.output_status(step)}"
            )

    def _state_fingerprint(self) -> Any:
        return self._freeze(
            {
                "session_spid": self.state.session.spid,
                "session_authority": self.state.session.authority,
                "session_authenticated": self.state.session.authenticated,
                "host_session_id": self.state.session.host_session_id,
                "sp_session_id": self.state.session.sp_session_id,
                "credentials": self.state.credentials,
                "sessions_by_host_id": self.state.sessions_by_host_id,
                "sessions_by_sp_id": self.state.sessions_by_sp_id,
                "activated_sps": self.state.activated_sps,
                "max_sessions": self.state.max_sessions,
                "ata_security": self.state.ata_security,
                "object_values": self.state.object_values,
                "object_reads": self.state.object_reads,
                "non_rollback_object_values": self.state.non_rollback_object_values,
                "non_rollback_object_reads": self.state.non_rollback_object_reads,
                "discovery_features": self.state.discovery_features,
                "unsupported_methods": self.state.unsupported_methods,
                "unsupported_features": self.state.unsupported_features,
                "namespace_locking_enabled": self.state.namespace_locking_enabled,
                "namespace_global_ranges": self.state.namespace_global_ranges,
                "datastore": self.state.datastore,
                "byte_tables": self.state.byte_tables,
                "acl_permissions": self.state.acl_permissions,
                "access_control": self.state.access_control,
                "latest_credential": self.state.latest_credential,
                "last_sp_uid_read": self.state.last_sp_uid_read,
                "pre_genkey_read_result": self.state.pre_genkey_read_result,
                "genkey_effective": self.state.genkey_effective,
                "revert_operation": self.state.revert_operation,
                "active_data_removal_mechanism": self.state.active_data_removal_mechanism,
                "vendor_lifecycle": self.state.vendor_lifecycle,
                "locking_ranges": self.state.locking_ranges,
                "media_key_epochs": self.state.media_key_epochs,
                "media_reads": self.state.media_reads,
                "media_writes": self.state.media_writes,
            }
        )

    def _freeze(self, value: Any) -> Any:
        if isinstance(value, dict):
            return tuple(sorted((key, self._freeze(item)) for key, item in value.items()))
        if isinstance(value, list):
            return tuple(self._freeze(item) for item in value)
        if isinstance(value, set):
            return tuple(sorted(self._freeze(item) for item in value))
        return value
