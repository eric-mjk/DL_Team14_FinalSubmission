from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from .utils import ExpectedOutcome, flatten_nested_dicts, format_session_id, get_path, normalize_status, normalize_uid
from .spec_tables import AUTHORITY_CREDENTIAL_UIDS, AUTHORITY_NAMES, CommandPolicy, CREDENTIAL_NAMES, LOCKING_ADMIN_AUTHORITY, LOCKING_SP, OBJECT_SEMANTICS, POLICIES, SID_AUTHORITY, SP_NAMES, UID_OBJECT_FAMILIES, USER1_AUTHORITY, USER2_AUTHORITY
from .spec_tables import AUTHORITY_SPIDS
from .state import ACERecord, ReEncryptStateModel


UINT64_MAX = (1 << 64) - 1

DISCOVERY_FEATURE_NAMES = {
    0x0001: "tper",
    0x0002: "locking",
    0x0003: "geometry",
    0x0100: "enterprise",
    0x0200: "opal_v1",
    0x0201: "single_user_mode",
    0x0202: "datastore",
    0x0203: "opal_v2",
    0x0301: "opalite",
    0x0302: "pyrite_v1",
    0x0303: "pyrite_v2",
    0x0304: "ruby",
    0x0402: "block_sid",
    0x0403: "namespace_locking",
    0x0404: "data_removal",
    0x0405: "namespace_geometry",
}

OPAL_FAMILY_PROFILE_CODES = {
    0x0100: "enterprise",
    0x0200: "opal_v1",
    0x0203: "opal_v2",
    0x0301: "opalite",
    0x0302: "pyrite_v1",
    0x0303: "pyrite_v2",
    0x0304: "ruby",
}

RE_ENCRYPT_STATES = {
    1: "IDLE",
    2: "PENDING",
    3: "ACTIVE",
    4: "COMPLETED",
    5: "PAUSED",
}


@dataclass(frozen=True)
class TransactionSignal:
    control: str | None = None
    status: str | None = None
    confidence: str = "low"
    source: str = ""


@dataclass(frozen=True)
class HostInterfaceFacts:
    present: bool = False
    interface: str | None = None
    direction: str | None = None
    security_protocol: int | None = None
    comid: int | None = None
    transfer_length: int | None = None
    payload_length: int | None = None
    nsid: int | None = None
    raw: dict[str, Any] | None = None


class ProtocolFacts:
    """Extract normalized protocol facts for simulators, resolvers, and qualifiers."""

    def __init__(self, state: Any):
        self.state = state

    def policy_failure(self, method: str, object_name: str, step: dict[str, Any] | None = None) -> str | None:
        """Return the policy failure status, or None when policy passes."""
        policy = self.command_policy(method, object_name)
        if policy is None:
            return None
        if policy.session_spid is not None and self.state.session.spid != policy.session_spid:
            return policy.failure_status
        if policy.require_authenticated and not self.state.session.authenticated:
            return policy.failure_status
        acl_override = self.locking_sp_acl_override(method, object_name, step)
        if acl_override is True:
            return None
        if acl_override is False:
            return policy.failure_status
        if policy.allowed_authorities and self.state.session.authority not in policy.allowed_authorities:
            return policy.failure_status
        if policy.require_activated_sp is not None and policy.require_activated_sp not in self.state.activated_sps:
            return policy.failure_status
        return None

    def locking_sp_acl_override(self, method: str, object_name: str, step: dict[str, Any] | None) -> bool | None:
        """Return True for narrow LockingSP ACL cases modeled beyond Admin1."""
        acl_override = self.dynamic_acl_override(method, object_name, step)
        if acl_override is not None:
            return acl_override
        if self.state.session.authority not in {LOCKING_ADMIN_AUTHORITY, USER1_AUTHORITY, USER2_AUTHORITY}:
            return None
        if object_name == "LOCKING" and method == "GET":
            return True
        if object_name == "LOCKING" and method == "SET" and self.state.session.authority == USER1_AUTHORITY:
            if step is None:
                return None
            values = self.extract_set_values(step)
            if values and set(values).issubset({"7", "8"}):
                return True
        return None

    def dynamic_acl_override(self, method: str, object_name: str, step: dict[str, Any] | None) -> bool | None:
        """Return ACL permissions learned from successful ACE mutations."""
        authority = self.state.session.authority
        if authority is None:
            return None
        access_control = getattr(self.state, "access_control", None)
        if access_control is not None:
            if method in {"ADDACE", "REMOVEACE", "GETACL", "DELETEMETHOD"}:
                target = self.acl_target_for_meta_method(step)
                model_result = (
                    access_control.is_meta_allowed(
                        authority=authority,
                        authorities=self.authenticated_authorities(),
                        target_method=target[0],
                        object_name=target[1],
                        object_uid=target[2],
                        meta_method=method,
                    )
                    if target is not None
                    else None
                )
            else:
                model_result = access_control.is_allowed(
                    authority=authority,
                    authorities=self.authenticated_authorities(),
                    method=method,
                    object_name=object_name,
                    object_uid=normalize_uid(get_path(step, "input", "invoking_id", "uid")) if step is not None else None,
                    requested_columns=self.requested_columns(step),
                )
            if model_result is not None:
                return model_result
        permissions = getattr(self.state, "acl_permissions", set())
        method_name = method.upper()
        object_key = object_name.upper() if object_name else ""
        if (authority, method_name, object_key) in permissions or (authority, method_name, "*") in permissions:
            return True
        if ("*", method_name, object_key) in permissions:
            return True
        return None

    def authenticated_authorities(self) -> set[str]:
        session = self.state.session
        authorities = set(getattr(session, "authenticated_authorities", set()))
        if session.authenticated and session.authority is not None:
            authorities.add(session.authority)
        return authorities

    def command_policy(self, method: str, object_name: str) -> CommandPolicy | None:
        """Return explicit or semantic-derived policy for a command."""
        explicit = POLICIES.get((method, object_name))
        if explicit is not None:
            return explicit

        semantic = OBJECT_SEMANTICS.get(object_name)
        if semantic is None or semantic.spid is None:
            return None

        if method == "GET":
            return CommandPolicy(session_spid=semantic.spid, failure_status="NOT_AUTHORIZED")
        if method in {"SET", "ACTIVATE", "GENKEY"}:
            return CommandPolicy(
                session_spid=semantic.spid,
                require_authenticated=True,
                failure_status="NOT_AUTHORIZED",
            )
        return None

    def unsupported_method_failure(self, method: str, object_name: str) -> str | None:
        """Return a conservative failure for methods unsupported by a known table family."""
        if not method or method in {
            "READ",
            "WRITE",
            "STARTSESSION",
            "ENDSESSION",
            "PROPERTIES",
            "SYNCSESSION",
            "ACK",
            "NACK",
            "AUTHENTICATE",
            "GETFREEROWS",
            "GETFREESPACE",
            "GETPACKAGE",
            "SETPACKAGE",
            "ISSUESP",
            "DELETESP",
        }:
            return None
        if method in {"NEXT", "CREATETABLE", "CREATEOBJECT", "CREATEROW"}:
            return None
        semantic = OBJECT_SEMANTICS.get(object_name)
        if semantic is None or not semantic.supported_methods:
            return None
        if method not in semantic.supported_methods:
            return "INVALID_PARAMETER"
        return None

    def object_family_for_uid(self, object_uid: str | None) -> str | None:
        """Infer an object/table family from a UID prefix."""
        normalized = normalize_uid(object_uid)
        if normalized is None:
            return None
        for prefix, object_name in UID_OBJECT_FAMILIES:
            if normalized.startswith(prefix):
                return object_name
        return None

    def object_registry_category(self, step: dict[str, Any]) -> str:
        """Categorize object/method coverage for debugging hidden-like cases."""
        explicit_name = normalize_status(get_path(step, "input", "invoking_id", "name"))
        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        inferred_name = self.object_family_for_uid(object_uid)
        object_name = self.object_name(step)
        method = self.method_name(step)
        if method in {"READ", "WRITE"}:
            return "media_command"
        if object_name not in OBJECT_SEMANTICS:
            return "unknown_object"
        semantic = OBJECT_SEMANTICS[object_name]
        if not explicit_name and inferred_name is not None:
            return "inferred_object"
        if explicit_name and explicit_name not in OBJECT_SEMANTICS and inferred_name is not None:
            return "inferred_object"
        if self.unsupported_method_failure(method, object_name) is not None:
            return "unsupported_known_method"
        if object_uid is not None and semantic.row_uid_prefixes and not self.invoking_uid_exists(object_name, object_uid):
            return "unknown_row_family"
        return "known_object"

    def host_interface_facts(self, step: dict[str, Any]) -> HostInterfaceFacts:
        """Extract IF-SEND/IF-RECV wrapper facts from broad host-interface schemas."""
        interface = self._host_interface_name(step)
        direction = self._host_interface_direction(step)
        security_protocol = self._find_first_int(
            step,
            (
                "security_protocol",
                "securityProtocol",
                "security protocol",
                "sec_protocol",
                "secProtocol",
                "protocol",
            ),
        )
        comid = self._find_first_int(
            step,
            (
                "comid",
                "com_id",
                "sp_specific",
                "spSpecific",
                "spspecific",
                "security_protocol_specific",
                "securityProtocolSpecific",
            ),
        )
        transfer_length = self._find_first_int(
            step,
            (
                "transfer_length",
                "transferLength",
                "allocation_length",
                "allocationLength",
                "tl",
            ),
        )
        payload_length = self._host_payload_length(step)
        nsid = self._find_first_int(step, ("nsid", "namespace_id", "namespaceId", "namespace"))
        present = any(
            item is not None
            for item in (interface, direction, security_protocol, comid, transfer_length, payload_length, nsid)
        ) or self._contains_host_interface_key(step)
        return HostInterfaceFacts(
            present=present,
            interface=interface,
            direction=direction,
            security_protocol=security_protocol,
            comid=comid,
            transfer_length=transfer_length,
            payload_length=payload_length,
            nsid=nsid,
            raw={
                "interface": interface,
                "direction": direction,
                "security_protocol": security_protocol,
                "comid": comid,
                "transfer_length": transfer_length,
                "payload_length": payload_length,
                "nsid": nsid,
            },
        )

    def host_interface_parameter_failure(self, step: dict[str, Any]) -> str | None:
        """Return a conservative failure reason for invalid IF-SEND/IF-RECV wrappers."""
        facts = self.host_interface_facts(step)
        if not facts.present:
            return None
        if facts.security_protocol == 0x00 and facts.direction != "RECV":
            return f"invalid security protocol 0x{facts.security_protocol:02X}"
        if facts.security_protocol == 0x06:
            return f"invalid security protocol 0x{facts.security_protocol:02X}"
        if facts.transfer_length is not None and facts.transfer_length <= 0:
            return "zero transfer length"
        if facts.comid is not None and (facts.comid <= 0 or facts.comid > 0xFFFF):
            return "invalid ComID/SP Specific value"
        if facts.comid is not None:
            base_comid = self.parse_int(getattr(self.state, "discovery_features", {}).get("base_comid"))
            num_comids = self.parse_int(getattr(self.state, "discovery_features", {}).get("num_comids"))
            if base_comid is not None and num_comids is not None and num_comids > 0:
                if not base_comid <= facts.comid < base_comid + num_comids:
                    return "ComID outside discovered static ComID range"
        if facts.interface == "NVME" and facts.nsid is not None and facts.nsid not in {0, 0xFFFFFFFF}:
            return "NVMe Security Send/Receive should use controller scope NSID"
        if (
            facts.direction == "SEND"
            and facts.payload_length is not None
            and facts.transfer_length is not None
            and facts.payload_length != facts.transfer_length
        ):
            return "payload length does not match transfer length"
        return None

    def host_interface_summary(self, step: dict[str, Any]) -> dict[str, Any]:
        facts = self.host_interface_facts(step)
        return {
            "present": facts.present,
            "interface": facts.interface,
            "direction": facts.direction,
            "security_protocol": facts.security_protocol,
            "comid": facts.comid,
            "transfer_length": facts.transfer_length,
            "payload_length": facts.payload_length,
            "nsid": facts.nsid,
            "failure_reason": self.host_interface_parameter_failure(step),
        }

    def resolved_credential_for_target(self, step: dict[str, Any]) -> str | None:
        """Resolve the credential used to authenticate a target command."""
        authority = self.authentication_authority(step)
        target_spid = normalize_uid(self.method_arg(step, "required", "SPID"))
        mapped_credential_uid = AUTHORITY_CREDENTIAL_UIDS.get(authority)
        credential_store = getattr(self.state, "credential_store", None)
        if credential_store is not None:
            return credential_store.resolve(
                authority_uid=authority,
                credential_uid=mapped_credential_uid,
                spid=target_spid or AUTHORITY_SPIDS.get(authority),
                candidate_keys=self.credential_candidate_keys(step),
                allow_single_fallback=authority == SID_AUTHORITY,
            )
        for key in self.credential_candidate_keys(step):
            credential = self.state.credentials.get(key)
            if credential is not None:
                return credential
        values = set(getattr(self.state, "credentials", {}).values())
        if len(values) == 1:
            return next(iter(values))
        return None

    def credential_candidate_keys(self, step: dict[str, Any]) -> list[str]:
        """Return candidate credential lookup keys ordered by specificity."""
        candidates: list[str] = []
        authority = self.authentication_authority(step)
        if authority is not None:
            candidates.append(authority)
            mapped_credential_uid = AUTHORITY_CREDENTIAL_UIDS.get(authority)
            if mapped_credential_uid is not None:
                candidates.append(mapped_credential_uid)

        invoking_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        if invoking_uid is not None:
            candidates.append(invoking_uid)

        object_name = self.object_name(step)
        if object_name:
            candidates.append(object_name)

        deduped: list[str] = []
        for candidate in candidates:
            if candidate not in deduped:
                deduped.append(candidate)
        return deduped

    def method_name(self, step: dict[str, Any]) -> str:
        """Return normalized method name for a step."""
        method = get_path(step, "input", "method", "name")
        if method is None:
            method = get_path(step, "input", "command")
        normalized_method = normalize_status(method)
        if normalized_method:
            method_control = self._normalize_transaction_control(method, ("input", "method", "name"))
            if method_control == "START":
                return "STARTTRANSACTION"
            if method_control == "END":
                return "ENDTRANSACTION"
            return self._canonical_method_name(normalized_method)
        transaction_control = self.transaction_signal(step).control
        if transaction_control == "START":
            return "STARTTRANSACTION"
        if transaction_control == "END":
            return "ENDTRANSACTION"
        if self.is_reset_event(step):
            return "RESET"
        return ""

    def is_revert_method(self, step: dict[str, Any]) -> bool:
        return self.method_name(step) in {"REVERT", "REVERTSP", "REVERTTSP", "REVERTTPER", "PSIDREVERT"}

    def keep_global_range_key(self, step: dict[str, Any]) -> bool:
        for key in (
            "KeepGlobalRangeKey",
            "KeepGlobalRange",
            "PreserveGlobalRangeKey",
            "KeepGlobalKey",
            "KeepData",
        ):
            value = self.method_arg(step, "required", key)
            if value is None:
                value = self.method_arg(step, "optional", key)
            parsed = self.parse_bool(value)
            if parsed is not None:
                return parsed
        return False

    def revert_in_progress(self, step: dict[str, Any]) -> bool:
        text = str(get_path(step, "output", default={})).upper().replace("-", "_").replace(" ", "_")
        return any(token in text for token in ("IN_PROGRESS", "PROCESSING", "BUSY", "PENDING_REVERT", "SANITIZE_IN_PROGRESS", "ERASE_IN_PROGRESS"))

    def vendor_lifecycle_from_step(self, step: dict[str, Any], method: str | None = None) -> dict[str, Any]:
        text = str(step)
        normalized = text.upper().replace("_", "").replace("-", "").replace(" ", "")
        lifecycle: dict[str, Any] = {}
        vendor = self._known_vendor_from_text(text)
        if vendor is not None:
            lifecycle["vendor_name"] = vendor
        if "TCGISE" in normalized or ("TCG" in normalized and "ISE" in normalized):
            lifecycle["tcg_ise_switchable"] = True
        if "IEEE1667" in normalized or "EDRIVE" in normalized or "BITLOCKER" in normalized:
            lifecycle["ieee1667_supported"] = True
        if "BLOCKSID" in normalized or "SIDBLOCKED" in normalized:
            lifecycle["block_sid_supported"] = True
        if "PSID" in normalized:
            lifecycle["psid_present"] = True
        if "SANITIZE" in normalized:
            lifecycle["sanitize_path"] = True
        if "ISEMODE" in normalized or (method == "PSIDREVERT" and getattr(self.state, "discovery_features", {}).get("tcg_ise_switchable")):
            lifecycle["lifecycle_mode"] = "ISE"
        if "TCGMODE" in normalized and "ISEMODE" not in normalized:
            lifecycle["lifecycle_mode"] = "TCG"
        if method == "PSIDREVERT":
            lifecycle["psid_reverted"] = True
            lifecycle.setdefault("factory_default", True)
            lifecycle.setdefault("data_erased", True)
        return lifecycle

    def revert_method_failure(self, step: dict[str, Any]) -> str | None:
        method = self.method_name(step)
        if method not in {"REVERT", "REVERTSP", "REVERTTSP", "REVERTTPER", "PSIDREVERT"}:
            return None
        if method == "REVERTSP" and getattr(self.state, "transaction_depth", 0) > 0:
            return "FAIL"
        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        if method == "REVERTSP" and object_uid not in {LOCKING_SP, "0000020500000001", None}:
            return "FAIL"
        if method == "REVERTSP" and object_uid == LOCKING_SP and self.keep_global_range_key(step):
            global_range = self.global_locking_range_state()
            if (
                global_range is not None
                and global_range.read_locked is True
                and global_range.write_locked is True
            ):
                return "FAIL"
        return None

    def global_locking_range_state(self) -> Any:
        locking_model = getattr(self.state, "locking_model", None)
        if locking_model is None:
            return None
        for range_state in locking_model.ranges.values():
            if range_state.uid == "0000080200000001" and range_state.namespace_id == "global":
                return range_state
        return None

    def active_data_removal_value(self, step: dict[str, Any]) -> Any:
        values = self.extract_set_values(step)
        for key in ("ActiveDataRemovalMechanism", "DataRemovalMechanism", "RemovalMechanism"):
            column = self.column_key(key)
            if column in values:
                return values[column]
            value = self.method_arg(step, "required", key)
            if value is None:
                value = self.method_arg(step, "optional", key)
            if value is not None:
                return value
        for key in ("1", "01"):
            if key in values and self.object_name(step) in {"DATAREMOVALMECHANISM", "DATAREMOVAL"}:
                return values[key]
        return None

    def is_reset_event(self, step: dict[str, Any]) -> bool:
        text = str(step).upper().replace("_", "").replace("-", "").replace(" ", "")
        return any(term in text for term in ("COMRESET", "POWERCYCLE", "TPERRESET", "NVMERESET", "SCSIRESET", "HARDRESET"))

    def _canonical_method_name(self, method: str) -> str:
        """Collapse method spelling variants that appear in tokenized/vendor schemas."""
        compact = method.replace("_", "").replace("-", "").replace(" ", "")
        aliases = {
            "SYNCHRONIZESESSION": "SYNCSESSION",
            "SYNCSESSION": "SYNCSESSION",
            "SYNC": "SYNCSESSION",
            "ACK": "ACK",
            "ACKNOWLEDGE": "ACK",
            "ACKNOWLEDGEMENT": "ACK",
            "NACK": "NACK",
            "NAK": "NACK",
            "NOTACK": "NACK",
            "NEGATIVEACK": "NACK",
            "NEGATIVEACKNOWLEDGE": "NACK",
            "ADDACE": "ADDACE",
            "REMOVEACE": "REMOVEACE",
            "GETACL": "GETACL",
            "DELETEMETHOD": "DELETEMETHOD",
            "CREATETABLE": "CREATETABLE",
            "CREATE TABLE": "CREATETABLE",
            "CREATEOBJECT": "CREATEOBJECT",
            "CREATE OBJECT": "CREATEOBJECT",
            "CREATEROW": "CREATEROW",
            "CREATE ROW": "CREATEROW",
            "DELETEROW": "DELETEROW",
            "DELETE ROW": "DELETEROW",
            "NEXT": "NEXT",
            "ADDLOG": "ADDLOG",
            "ADD LOG": "ADDLOG",
            "CREATELOG": "CREATELOG",
            "CREATE LOG": "CREATELOG",
            "CLEARLOG": "CLEARLOG",
            "CLEAR LOG": "CLEARLOG",
            "FLUSHLOG": "FLUSHLOG",
            "FLUSH LOG": "FLUSHLOG",
            "AUTHENTICATE": "AUTHENTICATE",
            "RANDOM": "RANDOM",
            "GETFREEROWS": "GETFREEROWS",
            "GET FREE ROWS": "GETFREEROWS",
            "GETFREESPACE": "GETFREESPACE",
            "GET FREE SPACE": "GETFREESPACE",
            "GETPACKAGE": "GETPACKAGE",
            "GET PACKAGE": "GETPACKAGE",
            "SETPACKAGE": "SETPACKAGE",
            "SET PACKAGE": "SETPACKAGE",
            "ISSUESP": "ISSUESP",
            "ISSUE SP": "ISSUESP",
            "DELETESP": "DELETESP",
            "DELETE SP": "DELETESP",
        }
        return aliases.get(compact, method)

    def reset_event_kind(self, step: dict[str, Any]) -> str | None:
        text = str(step).upper().replace("_", "").replace("-", "").replace(" ", "")
        for term in ("COMRESET", "POWERCYCLE", "TPERRESET", "NVMERESET", "SCSIRESET", "HARDRESET"):
            if term in text:
                return term
        return None

    def namespace_id(self, step: dict[str, Any]) -> str:
        value = self._find_first_int(step, ("nsid", "namespace_id", "namespaceId", "lun", "lun_id", "logical_unit"))
        if value is None or value in {0, 0xFFFFFFFF}:
            return "global"
        return str(value)

    def media_namespace_id(self, step: dict[str, Any]) -> str:
        if getattr(self.state, "namespace_locking_enabled", False):
            return self.namespace_id(step)
        return "global"

    def capability_failure(self, method: str, object_name: str) -> str | None:
        if (method, object_name) in getattr(self.state, "unsupported_methods", set()):
            return "FAIL"
        if object_name and object_name in getattr(self.state, "unsupported_features", set()):
            return "FAIL"
        return None

    def discovery_features_from_step(self, step: dict[str, Any]) -> dict[str, Any]:
        """Extract broad Discovery0/Properties capability facts from return values or wrapper data."""
        features: dict[str, Any] = {}
        payload = {
            **self.extract_return_values(step),
            **(get_path(step, "output", "features", default={}) if isinstance(get_path(step, "output", "features"), dict) else {}),
            **(get_path(step, "output", "capabilities", default={}) if isinstance(get_path(step, "output", "capabilities"), dict) else {}),
        }
        for key, value in payload.items():
            normalized = self._normalize_key(key)
            parsed_bool = self.parse_bool(value)
            if parsed_bool is not None:
                if "locking" in normalized:
                    features["locking_supported"] = parsed_bool
                if "mbr" in normalized:
                    features["mbr_supported"] = parsed_bool
                if "datastore" in normalized:
                    features["datastore_supported"] = parsed_bool
                if "namespace" in normalized or "lun" in normalized:
                    features["namespace_locking_supported"] = parsed_bool
            parsed_int = self.parse_int(value)
            if parsed_int is not None:
                if normalized in {"basecomid", "comid"}:
                    features["base_comid"] = parsed_int
                if normalized in {"numcomids", "numberofcomids"}:
                    features["num_comids"] = parsed_int
                if normalized in {"rangecrossingbehavior", "rangecrossing", "rangecrossingpolicy"}:
                    features["range_crossing_behavior"] = parsed_int
                if normalized in {"numadmins", "numberofadmins", "numberoflockingspadminauthorities", "adminauthoritycount"}:
                    features["admin_authority_count"] = parsed_int
                if normalized in {"numusers", "numberofusers", "numberoflockingspuserauthorities", "userauthoritycount"}:
                    features["user_authority_count"] = parsed_int
                if normalized in {"initialcpinsidpinindicator", "sidpinindicator"}:
                    features["initial_sid_pin_indicator"] = parsed_int
                if normalized in {"tperrevertsidpinbehavior", "revertsidpinbehavior", "sidpinonrevert"}:
                    features["revert_sid_pin_behavior"] = parsed_int
        features.update(self._discovery_features_from_text(step))
        features.update(self._discovery_features_from_binary_payload(step))
        return features

    def _discovery_features_from_text(self, step: dict[str, Any]) -> dict[str, Any]:
        """Extract Discovery facts from descriptive payload strings or vendor field names."""
        text = str(step)
        normalized = text.upper().replace("_", "").replace("-", "").replace(" ", "")
        features: dict[str, Any] = {}

        bool_patterns = (
            ("locking_supported", r"LOCKING(?:SUPPORTED|FEATURE|SSC)?[^A-Z0-9]{0,8}(TRUE|FALSE|YES|NO|ON|OFF|0|1)"),
            ("mbr_supported", r"MBR(?:SUPPORTED|FEATURE)?[^A-Z0-9]{0,8}(TRUE|FALSE|YES|NO|ON|OFF|0|1)"),
            ("datastore_supported", r"DATASTORE(?:SUPPORTED|FEATURE)?[^A-Z0-9]{0,8}(TRUE|FALSE|YES|NO|ON|OFF|0|1)"),
            ("namespace_locking_supported", r"(?:NAMESPACE|LUN)(?:LOCKING)?(?:SUPPORTED|FEATURE)?[^A-Z0-9]{0,8}(TRUE|FALSE|YES|NO|ON|OFF|0|1)"),
        )
        for key, pattern in bool_patterns:
            match = re.search(pattern, text, flags=re.IGNORECASE)
            if match:
                parsed = self.parse_bool(match.group(1))
                if parsed is not None:
                    features[key] = parsed

        int_patterns = (
            ("range_crossing_behavior", r"RANGE\s*[-_ ]?\s*CROSSING(?:\s*[-_ ]?\s*BEHAVIOU?R|\s*[-_ ]?\s*POLICY)?\D+(0X[0-9A-F]+|\d+)"),
            ("base_comid", r"BASE\s*[-_ ]?\s*COMID\D+(0X[0-9A-F]+|\d+)"),
            ("num_comids", r"(?:NUM|NUMBER\s*OF)\s*[-_ ]?\s*COMIDS?\D+(0X[0-9A-F]+|\d+)"),
            ("admin_authority_count", r"(?:NUM|NUMBER\s*OF)\s*[-_ ]?\s*ADMINS?\D+(0X[0-9A-F]+|\d+)"),
            ("user_authority_count", r"(?:NUM|NUMBER\s*OF)\s*[-_ ]?\s*USERS?\D+(0X[0-9A-F]+|\d+)"),
        )
        for key, pattern in int_patterns:
            match = re.search(pattern, text, flags=re.IGNORECASE)
            if match:
                parsed = self.parse_int(match.group(1))
                if parsed is not None:
                    features[key] = parsed

        if "NAMESPACELOCKING" in normalized or "LUNLOCKING" in normalized:
            features.setdefault("namespace_locking_supported", True)
        vendor = self._known_vendor_from_text(text)
        if vendor is not None:
            features["vendor_name"] = vendor
        if "PSIDREVERT" in normalized or ("PSID" in normalized and "REVERT" in normalized):
            features["psid_revert_supported"] = True
        if "IEEE1667" in normalized or "EDRIVE" in normalized or "BITLOCKER" in normalized:
            features["ieee1667_supported"] = True
        if "BLOCKSID" in normalized or "SIDBLOCKED" in normalized:
            features["block_sid_supported"] = True
            if any(token in normalized for token in ("SIDBLOCKEDTRUE", "BLOCKSIDTRUE", "SIDISBLOCKED", "SIDBLOCKED1")):
                features["sid_blocked_state"] = True
        if "TCGISE" in normalized or ("TCG" in normalized and "ISE" in normalized):
            features["tcg_ise_switchable"] = True
        if "SHIPISEMODEASDEFAULT" in normalized or "ISEMODEASDEFAULT" in normalized:
            features["lifecycle_mode"] = "ISE"
        if "TCGMODE" in normalized and "ISEMODE" not in normalized:
            features.setdefault("lifecycle_mode", "TCG")
        return features

    def _known_vendor_from_text(self, text: str) -> str | None:
        normalized = text.upper().replace("_", "").replace("-", "").replace(" ", "")
        vendors = (
            ("SAMSUNG", "Samsung"),
            ("WESTERNDIGITAL", "WesternDigital"),
            ("WDC", "WesternDigital"),
            ("WD", "WesternDigital"),
            ("MICRON", "Micron"),
            ("CRUCIAL", "Micron"),
            ("SOLIDIGM", "Solidigm"),
            ("INTEL", "Intel"),
            ("DELL", "Dell"),
            ("SEAGATE", "Seagate"),
            ("KIOXIA", "Kioxia"),
            ("TOSHIBA", "Kioxia"),
            ("SKHYNIX", "SKHynix"),
        )
        for token, vendor in vendors:
            if token in normalized:
                return vendor
        return None

    def _discovery_features_from_binary_payload(self, step: dict[str, Any]) -> dict[str, Any]:
        """Decode Level 0 Discovery descriptors from byte/hex payload schemas."""
        payload = self._find_first_payload(get_path(step, "output", default=step))
        data = self._payload_bytes(payload)
        if not data:
            return {}
        features: dict[str, Any] = {}
        descriptors = self._level0_discovery_descriptors(data)
        if descriptors:
            feature_codes = {descriptor["code"] for descriptor in descriptors}
            features["feature_codes"] = sorted(feature_codes)
            features["feature_names"] = [
                DISCOVERY_FEATURE_NAMES.get(code, f"vendor_{code:04x}") for code in sorted(feature_codes)
            ]
            features["discovery_level0_complete"] = self._looks_like_level0_discovery_response(data)
            for descriptor in descriptors:
                decoded = self._decode_discovery_descriptor(descriptor, step)
                for key, value in decoded.items():
                    if key == "vendor_feature_codes":
                        features.setdefault(key, [])
                        features[key].extend(value)
                    else:
                        features[key] = value
            return features

        feature_codes = self._discovery_feature_codes(data)
        if feature_codes:
            features["feature_codes"] = sorted(feature_codes)
            features["feature_names"] = [
                DISCOVERY_FEATURE_NAMES.get(code, f"vendor_{code:04x}") for code in sorted(feature_codes)
            ]
        for code in feature_codes:
            name = DISCOVERY_FEATURE_NAMES.get(code)
            if name is not None:
                features.setdefault(f"{name}_supported", True)
        if 0x0002 in feature_codes or any(code in feature_codes for code in OPAL_FAMILY_PROFILE_CODES):
            features.setdefault("locking_supported", True)
        if 0x0203 in feature_codes:
            features.setdefault("opal_v2_supported", True)
        if 0x0403 in feature_codes:
            features["namespace_locking_supported"] = True
        if 0x0405 in feature_codes:
            features["namespace_geometry_supported"] = True
        return features

    def range_crossing_forbidden(self) -> bool:
        return getattr(self.state, "discovery_features", {}).get("range_crossing_behavior") == 1

    def datastore_range(self, step: dict[str, Any]) -> tuple[int, int] | None:
        start = self._find_first_int(step, ("start", "offset", "byte_offset", "byteOffset", "startByte"))
        length = self._find_first_int(step, ("length", "byte_length", "byteLength", "count", "size"))
        if start is None:
            start = self.parse_int(self.method_arg(step, "required", "Start"))
        if length is None:
            length = self.parse_int(self.method_arg(step, "required", "Length"))
        if start is None or length is None or length < 0:
            return None
        return start, start + max(length, 1) - 1

    def datastore_payload(self, step: dict[str, Any]) -> Any:
        for key in ("Data", "data", "Payload", "payload", "Buffer", "buffer"):
            value = self.method_arg(step, "optional", key)
            if value is not None:
                return value
            value = self.method_arg(step, "required", key)
            if value is not None:
                return value
        return self._find_first_payload(get_path(step, "input", default=step))

    def package_payload(self, step: dict[str, Any]) -> Any:
        for key in ("Package", "package", "Data", "data", "Payload", "payload", "Buffer", "buffer"):
            value = self.method_arg(step, "optional", key)
            if value is not None:
                return value
            value = self.method_arg(step, "required", key)
            if value is not None:
                return value
        return self._find_first_payload(get_path(step, "input", default=step))

    def package_return_payload(self, step: dict[str, Any]) -> Any:
        values = self.extract_return_values(step)
        for key in ("Package", "Data", "Payload", "Buffer", "Result"):
            if key in values:
                return values[key]
        return self._find_first_payload(get_path(step, "output", default={}))

    def package_key(self, step: dict[str, Any]) -> str:
        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid")) or self.object_name(step) or "PACKAGE"
        package_id = (
            self.method_arg(step, "required", "PackageID")
            or self.method_arg(step, "optional", "PackageID")
            or self.method_arg(step, "required", "PackageUID")
            or self.method_arg(step, "optional", "PackageUID")
            or self.method_arg(step, "required", "PackageName")
            or self.method_arg(step, "optional", "PackageName")
            or "default"
        )
        if isinstance(package_id, (bytes, bytearray, list, dict)):
            package_id = "default"
        namespace_id = self.media_namespace_id(step)
        span = self.datastore_range(step)
        suffix = "whole" if span is None else f"{span[0]}:{span[1]}"
        return f"{namespace_id}:{object_uid}:{normalize_uid(package_id) or str(package_id)}:{suffix}"

    def payload_bytes(self, payload: Any) -> bytes:
        return self._payload_bytes(payload)

    def byte_payload_readback(self, store: dict[str, dict[str, Any]], step: dict[str, Any]) -> Any:
        exact = store.get(self.datastore_key(step))
        if exact is not None and "payload" in exact:
            return exact["payload"]
        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid")) or self.object_name(step) or ""
        namespace_id = self.media_namespace_id(step)
        requested = self.datastore_range(step)
        for key, record in store.items():
            if record.get("namespace_id") != namespace_id:
                continue
            if f":{object_uid}:" not in key:
                continue
            payload = record.get("payload")
            stored_range = record.get("range")
            if requested is None:
                return payload
            data = record.get("bytes") or self._payload_bytes(payload)
            if not data or stored_range is None:
                continue
            start, end = stored_range
            req_start, req_end = requested
            if req_start < start or req_end > end:
                continue
            return data[req_start - start:req_end - start + 1].hex().upper()
        return None

    def package_readback(self, step: dict[str, Any]) -> Any:
        exact = getattr(self.state, "package_blobs", {}).get(self.package_key(step))
        if exact is not None and "payload" in exact:
            return exact["payload"]
        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid")) or self.object_name(step) or ""
        namespace_id = self.media_namespace_id(step)
        requested = self.datastore_range(step)
        package_key_prefix = f"{namespace_id}:{object_uid}:"
        for key, record in getattr(self.state, "package_blobs", {}).items():
            if not key.startswith(package_key_prefix):
                continue
            payload = record.get("payload")
            stored_range = record.get("range")
            if requested is None:
                return payload
            data = record.get("bytes") or self._payload_bytes(payload)
            if not data or stored_range is None:
                continue
            start, end = stored_range
            req_start, req_end = requested
            if req_start < start or req_end > end:
                continue
            return data[req_start - start:req_end - start + 1].hex().upper()
        return None

    def datastore_key(self, step: dict[str, Any]) -> str:
        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid")) or self.object_name(step) or "DATASTORE"
        namespace_id = self.media_namespace_id(step)
        span = self.datastore_range(step)
        if span is None:
            return f"{namespace_id}:{object_uid}:whole"
        return f"{namespace_id}:{object_uid}:{span[0]}:{span[1]}"

    def assign_range_uid(self, step: dict[str, Any]) -> str | None:
        for key in ("UID", "LockingObjectUID", "LockingObject", "RangeUID", "Range"):
            value = self.method_arg(step, "required", key)
            if value is None:
                value = self.method_arg(step, "optional", key)
            normalized = normalize_uid(value)
            if normalized is not None:
                return normalized
        return normalize_uid(get_path(step, "input", "invoking_id", "uid"))

    def assign_namespace_id(self, step: dict[str, Any]) -> str:
        for key in ("NamespaceID", "NamespaceId", "NSID", "LUN", "LUNID"):
            value = self.method_arg(step, "required", key)
            if value is None:
                value = self.method_arg(step, "optional", key)
            parsed = self.parse_int(value)
            if parsed is not None:
                return "global" if parsed in {0, 0xFFFFFFFF} else str(parsed)
        return self.namespace_id(step)

    def deassign_keep_key(self, step: dict[str, Any]) -> bool:
        value = self.method_arg(step, "required", "KeepNamespaceGlobalRangeKey")
        if value is None:
            value = self.method_arg(step, "optional", "KeepNamespaceGlobalRangeKey")
        return self.parse_bool(value) is True

    def namespace_feature_supported(self) -> bool | None:
        value = getattr(self.state, "discovery_features", {}).get("namespace_locking_supported")
        parsed = self.parse_bool(value)
        if parsed is not None:
            return parsed
        if getattr(self.state, "namespace_locking_enabled", False):
            return True
        return None

    def namespace_range_capable(self) -> bool | None:
        value = getattr(self.state, "discovery_features", {}).get("namespace_range_capable")
        parsed = self.parse_bool(value)
        if parsed is not None:
            return parsed
        return None

    def namespace_unused_key_count(self) -> int | None:
        value = getattr(self.state, "discovery_features", {}).get("namespace_unused_key_count")
        parsed = self.parse_int(value)
        if parsed is None or parsed < 0:
            return None
        return parsed

    def namespace_max_ranges_per_namespace(self) -> int | None:
        value = getattr(self.state, "discovery_features", {}).get("namespace_max_ranges_per_namespace")
        parsed = self.parse_int(value)
        if parsed is None or parsed <= 0:
            return None
        return parsed

    def namespace_global_range_uid(self, namespace_id: str) -> str | None:
        explicit = getattr(self.state, "namespace_global_ranges", {}).get(namespace_id)
        if explicit is not None:
            return explicit
        locking_model = getattr(self.state, "locking_model", None)
        if locking_model is None:
            return None
        global_range = locking_model.global_range(namespace_id)
        if global_range is not None:
            return global_range.uid
        for range_state in getattr(locking_model, "ranges", {}).values():
            if range_state.namespace_id == namespace_id and range_state.namespace_global_range is True:
                return range_state.uid
        return None

    def namespace_assigned_ranges(self, namespace_id: str) -> list[Any]:
        locking_model = getattr(self.state, "locking_model", None)
        if locking_model is None:
            return []
        return [
            item
            for item in getattr(locking_model, "ranges", {}).values()
            if item.namespace_id == namespace_id and namespace_id != "global"
        ]

    def namespace_non_global_ranges(self, namespace_id: str) -> list[Any]:
        return [
            item
            for item in self.namespace_assigned_ranges(namespace_id)
            if not self.namespace_locking_range_is_global(item)
        ]

    def namespace_locking_range_is_global(self, range_state: Any) -> bool:
        if range_state is None:
            return False
        if range_state.namespace_global_range is True:
            return True
        locking_model = getattr(self.state, "locking_model", None)
        if locking_model is not None and locking_model.is_global_range(range_state.uid):
            return True
        return self.namespace_global_range_uid(range_state.namespace_id) == range_state.uid

    def assign_is_namespace_global(self, step: dict[str, Any]) -> bool:
        explicit = self.method_arg(step, "optional", "NamespaceGlobalRange")
        if explicit is None:
            explicit = self.method_arg(step, "required", "NamespaceGlobalRange")
        parsed = self.parse_bool(explicit)
        if parsed is not None:
            return parsed
        range_uid = self.assign_range_uid(step)
        namespace_id = self.assign_namespace_id(step)
        if self.is_global_locking_range(range_uid):
            return True
        global_uid = self.namespace_global_range_uid(namespace_id)
        return global_uid is None or global_uid == range_uid

    def assign_namespace_values(self, step: dict[str, Any]) -> dict[str, Any]:
        values = self.extract_set_values(step)
        namespace_id = self.assign_namespace_id(step)
        if namespace_id != "global":
            values.setdefault("e", namespace_id)
        values.setdefault("f", self.assign_is_namespace_global(step))
        return values

    def assign_range_geometry(self, step: dict[str, Any]) -> tuple[int | None, int | None]:
        range_uid = self.assign_range_uid(step)
        current = self.range_state_by_uid(range_uid)
        values = self.extract_set_values(step)
        start = self.parse_int(values.get("3", values.get("RangeStart")))
        length = self.parse_int(values.get("4", values.get("RangeLength")))
        if start is None and current is not None:
            start = current.range_start
        if length is None and current is not None:
            length = current.range_length
        return start, length

    def range_state_by_uid(self, range_uid: str | None) -> Any:
        normalized_uid = normalize_uid(range_uid)
        if normalized_uid is None:
            return None
        for range_state in getattr(self.state, "locking_ranges", {}).values():
            if range_state.uid == normalized_uid:
                return range_state
        return None

    def namespace_assign_failure(self, step: dict[str, Any]) -> ExpectedOutcome | None:
        supported = self.namespace_feature_supported()
        if supported is False:
            return ExpectedOutcome(status="FAIL")

        range_uid = self.assign_range_uid(step)
        if range_uid is None:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        namespace_id = self.assign_namespace_id(step)
        if namespace_id == "global":
            return ExpectedOutcome(status="INVALID_PARAMETER")

        existing = self.range_state_by_uid(range_uid)
        already_assigned_to_namespace = existing is not None and existing.namespace_id == namespace_id
        is_namespace_global = self.assign_is_namespace_global(step)
        global_uid = self.namespace_global_range_uid(namespace_id)

        if not is_namespace_global and global_uid is None:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        if is_namespace_global and global_uid is not None and global_uid != range_uid:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        if not is_namespace_global and self.namespace_range_capable() is False:
            return ExpectedOutcome(status="INVALID_PARAMETER")

        if not already_assigned_to_namespace:
            unused = self.namespace_unused_key_count()
            if unused == 0:
                return ExpectedOutcome(acceptable_statuses=("INSUFFICIENT_ROWS", "INSUFFICIENT_SPACE", "FAIL"))
            max_ranges = self.namespace_max_ranges_per_namespace()
            if max_ranges is not None and len(self.namespace_assigned_ranges(namespace_id)) >= max_ranges:
                return ExpectedOutcome(acceptable_statuses=("INSUFFICIENT_ROWS", "INSUFFICIENT_SPACE", "FAIL"))

        start, length = self.assign_range_geometry(step)
        if length is not None and length < 0:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        if start is not None and start < 0:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        if start is not None:
            alignment = self.range_alignment_violation(start, length, namespace_id=namespace_id)
            if alignment is not None:
                return ExpectedOutcome(status="INVALID_PARAMETER")
        if not is_namespace_global and start is not None and length is not None and length > 0:
            end = start + length - 1
            if end > UINT64_MAX:
                return ExpectedOutcome(status="INVALID_PARAMETER")
            for other in self.namespace_non_global_ranges(namespace_id):
                if other.uid == range_uid:
                    continue
                other_start = other.range_start
                other_length = other.range_length
                if other_start is None or other_length is None or other_length <= 0:
                    continue
                other_end = other_start + other_length - 1
                if start <= other_end and other_start <= end:
                    return ExpectedOutcome(status="INVALID_PARAMETER")
        return None

    def namespace_deassign_failure(self, step: dict[str, Any]) -> ExpectedOutcome | None:
        supported = self.namespace_feature_supported()
        if supported is False:
            return ExpectedOutcome(status="FAIL")
        range_uid = self.assign_range_uid(step)
        if range_uid is None:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        range_state = self.range_state_by_uid(range_uid)
        if range_state is None or range_state.namespace_id == "global":
            return ExpectedOutcome(status="INVALID_PARAMETER")
        is_namespace_global = self.namespace_locking_range_is_global(range_state)
        if self.deassign_keep_key(step) and not is_namespace_global:
            return ExpectedOutcome(status="INVALID_PARAMETER")
        if is_namespace_global and self.namespace_non_global_ranges(range_state.namespace_id):
            return ExpectedOutcome(status="FAIL")
        if not is_namespace_global:
            read_unlocked = range_state.read_lock_enabled is False or range_state.read_locked is False
            write_unlocked = range_state.write_lock_enabled is False or range_state.write_locked is False
            if not (read_unlocked and write_unlocked):
                return ExpectedOutcome(status="FAIL")
        return None

    def requested_columns(self, step: dict[str, Any] | None) -> set[str]:
        if step is None:
            return set()
        values = self.extract_set_values(step)
        if values:
            return set(values)
        start_col, end_col = self.cellblock_range(step)
        if start_col is None or end_col is None:
            return set()
        try:
            return {self.column_key(item) for item in range(int(start_col), int(end_col) + 1)}
        except (TypeError, ValueError):
            return set()

    def ace_record_from_step(self, step: dict[str, Any]) -> ACERecord | None:
        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        if self.object_name(step) != "ACE" or object_uid is None:
            return None
        values = self.extract_set_values(step)
        raw_expr = self._first_acl_field(values, step, ("BooleanExpr", "BooleanExpression", "ACElement", "AC_element", "Expr", "3"))
        raw_columns = self._first_acl_field(values, step, ("Columns", "ACEColumns", "ACE_columns", "Column", "4"))
        common_name = self._first_acl_text(values, step, ("CommonName", "common_name", "2"))
        tokens = (
            self._ace_expression_tokens(raw_expr, assume_expression=True)
            if raw_expr is not None
            else self._ace_expression_tokens(values or step)
        )
        authorities = {token for token in tokens if token not in {"AND", "OR", "NOT"}}
        operators = [token for token in tokens if token in {"AND", "OR", "NOT"}]
        columns = self._ace_columns(raw_columns)
        if common_name:
            tokens_from_name = self._ace_expression_tokens(common_name, assume_expression=False)
            authorities.update(token for token in tokens_from_name if token not in {"AND", "OR", "NOT"})
            operators.extend(token for token in tokens_from_name if token in {"AND", "OR", "NOT"})
        if not authorities and not columns and common_name is None:
            return None
        return ACERecord(
            uid=object_uid,
            authorities=authorities,
            operators=operators,
            expression_tokens=tokens,
            columns=columns,
            common_name=common_name,
            raw_values=values,
        )

    def acl_association_from_step(self, step: dict[str, Any]) -> tuple[str, str, str | None, str] | None:
        method = self.method_name(step)
        if method not in {"ADDACE", "REMOVEACE"}:
            return None
        target = self.acl_target_for_meta_method(step)
        if target is None:
            return None
        method_name, object_name, object_uid = target
        ace_uid = normalize_uid(self.method_arg(step, "required", "ACE"))
        if ace_uid is None:
            ace_uid = self._first_uid_with_prefix(step, "00000008")
        if object_name and method_name and ace_uid:
            return method_name, object_name, object_uid, ace_uid
        return None

    def acl_target_for_meta_method(self, step: dict[str, Any]) -> tuple[str, str, str | None] | None:
        invoking_arg = (
            self.method_arg(step, "required", "InvokingID")
            or self.method_arg(step, "required", "Object")
            or self.method_arg(step, "optional", "InvokingID")
            or get_path(step, "input", "invoking_id", "uid")
        )
        object_name = self._object_name_from_acl_arg(invoking_arg)
        object_uid = self._uid_from_acl_arg(invoking_arg)
        method_name = self._method_name_from_acl_arg(
            self.method_arg(step, "required", "MethodID")
            or self.method_arg(step, "required", "Method")
            or self.method_arg(step, "optional", "MethodID")
        )
        if object_name and method_name:
            return method_name, object_name, object_uid
        object_name = self.object_name(step)
        if object_name != "ACCESSCONTROL":
            return None
        values = self.extract_set_values(step)
        target_object_value = self._first_acl_field(values, step, ("InvokingID", "Object", "Table", "SP", "1"))
        target_object = self._object_name_from_acl_arg(target_object_value)
        target_uid = self._uid_from_acl_arg(target_object_value)
        target_method = self._method_name_from_acl_arg(self._first_acl_field(values, step, ("MethodID", "Method", "2")))
        if target_object and target_method:
            return target_method, target_object, target_uid
        return None

    def access_control_row_associations_from_step(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        object_name = self.object_name(step)
        if object_name != "ACCESSCONTROL":
            return []
        values = self.extract_set_values(step)
        if not values:
            values = self.extract_return_values(step)
        target_object_value = self._first_acl_field(values, step, ("InvokingID", "Object", "Table", "SP", "1"))
        target_object = self._object_name_from_acl_arg(target_object_value)
        target_uid = self._uid_from_acl_arg(target_object_value)
        method_name = self._method_name_from_acl_arg(self._first_acl_field(values, step, ("MethodID", "Method", "2")))
        acl_value = self._first_acl_field(values, step, ("ACL", "ACE", "ACEs", "ACEList", "4"))
        ace_uids = self._uids_with_prefix(acl_value if acl_value is not None else values, "00000008")
        if not target_object or not method_name or not ace_uids:
            return []
        rows = [{"method": method_name, "object": target_object, "object_uid": target_uid, "acl": set(ace_uids), "meta": {}}]
        for meta_method, keys in {
            "ADDACE": ("AddACEACL", "AddACL", "6"),
            "REMOVEACE": ("RemoveACEACL", "RemoveACL", "7"),
            "GETACL": ("GetACLACL", "GetACL", "8"),
            "DELETEMETHOD": ("DeleteMethodACL", "DeleteACL", "9"),
        }.items():
            meta_value = self._first_acl_field(values, step, keys)
            meta_uids = set(self._uids_with_prefix(meta_value, "00000008"))
            if meta_uids:
                rows[0]["meta"][meta_method] = meta_uids
        log_to = self._first_acl_field(values, step, ("LogTo", "Log", "LogUID", "e"))
        log_uids = set(self._uids_with_prefix(log_to, "0000000A"))
        if log_uids:
            rows[0]["log_to"] = log_uids
        return rows

    def access_control_row_association_from_step(self, step: dict[str, Any]) -> list[tuple[str, str, str | None, str]]:
        rows = []
        for row in self.access_control_row_associations_from_step(step):
            for ace_uid in row["acl"]:
                rows.append((row["method"], row["object"], row.get("object_uid"), ace_uid))
        return rows

    def access_control_set_forbidden_columns(self, step: dict[str, Any]) -> set[str]:
        if self.object_name(step) != "ACCESSCONTROL":
            return set()
        values = self.extract_set_values(step)
        return set(values) & {"1", "2", "3", "4"}

    def access_control_meta_allowed(self, step: dict[str, Any]) -> bool | None:
        method = self.method_name(step)
        if method not in {"ADDACE", "REMOVEACE", "GETACL", "DELETEMETHOD"}:
            return None
        target = self.acl_target_for_meta_method(step)
        if target is None:
            return None
        return self.state.access_control.is_meta_allowed(
            authority=self.state.session.authority,
            authorities=self.authenticated_authorities(),
            target_method=target[0],
            object_name=target[1],
            object_uid=target[2],
            meta_method=method,
        )

    def expected_getacl_values(self, step: dict[str, Any]) -> dict[str, Any]:
        target = self.acl_target_for_meta_method(step)
        if target is None:
            return {}
        ace_uids = self.state.access_control.acl_for(target[0], target[1], target[2])
        if ace_uids is None:
            return {}
        return {"ACL": sorted(ace_uids)}

    def core_create_failure(self, step: dict[str, Any]) -> str | None:
        """Return a Core table creation failure when the spec-visible precondition is definite."""
        method = self.method_name(step)
        object_name = self.object_name(step)
        if method == "CREATEROW" and object_name in {"METHODID", "ACCESSCONTROL", "LOG", "COLUMN"}:
            return "INVALID_PARAMETER"
        if method in {"CREATETABLE", "CREATEOBJECT"} and object_name in {"METHODID", "ACCESSCONTROL", "COLUMN", "LOGLIST"}:
            return "INVALID_PARAMETER"
        min_size = self._first_method_int(step, ("MinSize", "MinimumSize", "MinRows", "InitialRows"))
        max_size = self._first_method_int(step, ("MaxSize", "MaximumSize", "MaxRows"))
        if min_size is not None and min_size < 0:
            return "INVALID_PARAMETER"
        if max_size is not None and max_size < 0:
            return "INVALID_PARAMETER"
        if min_size is not None and max_size is not None and min_size > max_size:
            return "INVALID_PARAMETER"
        target = self.created_or_deleted_object_ref(step)
        if target is not None and target[1] is not None and target[1] in getattr(self.state, "object_values", {}):
            return "INVALID_PARAMETER"
        return None

    def core_create_capacity_failure(self, step: dict[str, Any]) -> bool:
        if self.method_name(step) != "CREATEROW":
            return False
        table_uid = self.target_table_uid_for_row_method(step)
        if table_uid is None:
            return False
        limits = getattr(self.state, "table_limits", {}).get(table_uid, {})
        max_rows = self.parse_int(limits.get("max_rows") if isinstance(limits, dict) else None)
        if max_rows is None:
            return False
        return len(getattr(self.state, "table_rows", {}).get(table_uid, [])) >= max_rows

    def core_delete_failure(self, step: dict[str, Any]) -> str | None:
        """Return a Core delete failure for tables whose rows are maintained only by side effects."""
        method = self.method_name(step)
        object_name = self.object_name(step)
        if method in {"DELETE", "DELETEROW"} and object_name in {"METHODID", "ACCESSCONTROL", "COLUMN", "LOGLIST"}:
            return "INVALID_PARAMETER"
        return None

    def log_method_failure(self, step: dict[str, Any]) -> str | None:
        """Return explicit Log-method parameter failures."""
        method = self.method_name(step)
        object_name = self.object_name(step)
        if method in {"ADDLOG", "CREATELOG", "CLEARLOG", "FLUSHLOG"} and object_name not in {"LOG", ""}:
            return "INVALID_PARAMETER"
        if method == "ADDLOG" and not (self.extract_set_values(step) or self.extract_return_values(step) or self._find_first_payload(step)):
            return "INVALID_PARAMETER"
        return None

    def next_return_values(self, step: dict[str, Any]) -> dict[str, Any]:
        """Return minimal required values for Core Next when the schema exposes them."""
        expected_uid = self.expected_next_uid(step)
        if expected_uid is not None:
            return {"UID": expected_uid}
        values = self.extract_return_values(step)
        for key in ("UID", "NextUID", "Row", "Rows", "Result", "Object"):
            if key in values:
                return {key: values[key]}
        uid = self._first_uid_with_prefix(values, "")
        if uid is not None:
            return {"UID": uid}
        return {}

    def next_table_uid(self, step: dict[str, Any]) -> str | None:
        for key in ("Table", "TableUID", "StartTable", "InTable"):
            value = self.method_arg(step, "required", key)
            if value is None:
                value = self.method_arg(step, "optional", key)
            uid = normalize_uid(value)
            if uid is not None:
                return uid
        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        if object_uid in getattr(self.state, "table_rows", {}):
            return object_uid
        object_name = self.object_name(step)
        if object_name in getattr(self.state, "table_rows", {}):
            return object_name
        return object_uid

    def expected_next_uid(self, step: dict[str, Any]) -> str | None:
        table_uid = self.next_table_uid(step)
        if table_uid is None:
            return None
        rows = getattr(self.state, "table_rows", {}).get(table_uid)
        if not rows:
            return None
        invoking_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        if invoking_uid in rows:
            cursor = rows.index(invoking_uid) + 1
        else:
            cursor = getattr(self.state, "next_cursors", {}).get(table_uid, 0)
        if cursor < 0 or cursor >= len(rows):
            return None
        return rows[cursor]

    def next_return_uid(self, step: dict[str, Any]) -> str | None:
        values = self.extract_return_values(step)
        for key in ("UID", "NextUID", "Row", "Result", "Object"):
            uid = normalize_uid(values.get(key))
            if uid is not None:
                return uid
        return self._first_uid_with_prefix(values or step, "")

    def next_allows_empty_result(self, step: dict[str, Any]) -> bool:
        """Return True when a Next response explicitly looks like end-of-table."""
        status = self.output_status(step)
        if status and status not in {"SUCCESS", "END_OF_TABLE", "NO_MORE_ROWS", "NOT_FOUND"}:
            return False
        if not self.extract_return_values(step):
            output = get_path(step, "output", default={})
            if isinstance(output, dict) and any(key in output for key in ("return_values", "values", "rows", "args")):
                return True
        text = str(get_path(step, "output", default={})).upper().replace("-", "_").replace(" ", "_")
        return any(token in text for token in ("END_OF_TABLE", "NO_MORE_ROWS", "NO_NEXT", "EMPTY", "NOT_FOUND"))

    def create_table_acl_associations_from_step(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        method_name = self.method_name(step)
        if method_name not in {"CREATETABLE", "CREATEOBJECT", "CREATEROW"} or self.output_status(step) != "SUCCESS":
            return []
        get_set_acl = (
            self.method_arg(step, "required", "GetSetACL")
            or self.method_arg(step, "optional", "GetSetACL")
            or self.method_arg(step, "required", "ACL")
            or self.method_arg(step, "optional", "ACL")
            or self.method_arg(step, "required", "Row")
            or self.method_arg(step, "optional", "Row")
        )
        ace_uids = set(self._uids_with_prefix(get_set_acl, "00000008"))
        if not ace_uids:
            return []
        return_values = self.extract_return_values(step)
        rows: list[dict[str, Any]] = []
        created_uids = self._created_row_uids(return_values)
        if not created_uids:
            created_uids = [normalize_uid(return_values.get("UID") or return_values.get("Result") or self._first_uid_with_prefix(return_values, ""))]
        for object_uid in created_uids:
            object_name = self._created_object_name(step, object_uid)
            for method in ("GET", "SET"):
                rows.append(
                    {
                        "method": method,
                        "object": object_name,
                        "object_uid": object_uid,
                        "acl": set(),
                        "meta": {
                            "ADDACE": set(ace_uids),
                            "REMOVEACE": set(ace_uids),
                            "GETACL": set(ace_uids),
                            "DELETEMETHOD": set(ace_uids),
                        },
                    }
                )
        return rows

    def created_or_deleted_object_ref(self, step: dict[str, Any]) -> tuple[str, str | None] | None:
        method = self.method_name(step)
        if method in {"DELETE", "DELETEROW"}:
            object_name = self.object_name(step)
            object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
            return (object_name, object_uid) if object_name else None
        if method in {"CREATETABLE", "CREATEOBJECT", "CREATEROW"}:
            return_values = self.extract_return_values(step)
            object_uid = normalize_uid(return_values.get("UID") or return_values.get("Result") or self._first_uid_with_prefix(return_values, ""))
            object_name = self._created_object_name(step, object_uid)
            return object_name, object_uid
        return None

    def target_table_uid_for_row_method(self, step: dict[str, Any]) -> str | None:
        for key in ("Table", "TableUID", "ParentTable", "ObjectTable", "InTable"):
            value = self.method_arg(step, "required", key)
            if value is None:
                value = self.method_arg(step, "optional", key)
            if value is None:
                value = self._find_key(step, key)
            uid = normalize_uid(value)
            if uid is not None:
                return uid
        invoking_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        if invoking_uid in getattr(self.state, "table_rows", {}):
            return invoking_uid
        return None

    def create_table_limits(self, step: dict[str, Any]) -> dict[str, int | None]:
        return {
            "min_rows": self._first_method_int(step, ("MinSize", "MinimumSize", "MinRows", "InitialRows")),
            "max_rows": self._first_method_int(step, ("MaxSize", "MaximumSize", "MaxRows")),
        }

    def created_object_values(self, step: dict[str, Any]) -> dict[str, Any]:
        """Extract initial row/table values from broad Create* schemas."""
        values = self.extract_set_values(step)
        for key in ("Values", "InitialValues", "Row", "Rows", "Template", "Columns", "RowValues", "TableColumns"):
            candidate = self.method_arg(step, "required", key)
            if candidate is None:
                candidate = self.method_arg(step, "optional", key)
            for item in flatten_nested_dicts(candidate or []):
                for column, value in item.items():
                    values[self.column_key(column)] = value
        return values

    def log_targets_for_step(self, step: dict[str, Any]) -> set[str]:
        method = self.method_name(step)
        object_name = self.object_name(step)
        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        targets = set()
        log_targets = getattr(self.state, "log_targets", {})
        for key in ((method, object_name, object_uid), (method, object_name, None)):
            values = log_targets.get(key)
            if values:
                targets.update(values)
        return targets

    def log_entry_from_step(self, step: dict[str, Any], method: str) -> dict[str, Any]:
        return {
            "step": step.get("index"),
            "method": method,
            "object": self.object_name(step),
            "uid": normalize_uid(get_path(step, "input", "invoking_id", "uid")),
            "values": self.extract_set_values(step),
        }

    def _first_method_int(self, step: dict[str, Any], keys: tuple[str, ...]) -> int | None:
        for key in keys:
            value = self.method_arg(step, "required", key)
            if value is None:
                value = self.method_arg(step, "optional", key)
            if value is None:
                value = self._find_key(step, key)
            parsed = self.parse_int(value)
            if parsed is not None:
                return parsed
        return None

    def deleted_ace_uids(self, step: dict[str, Any]) -> set[str]:
        if self.method_name(step) not in {"DELETE", "DELETEROW"} or self.object_name(step) != "ACE":
            return set()
        uids = set(self._uids_with_prefix(self.method_arg(step, "required", "Rows"), "00000008"))
        uids.update(self._uids_with_prefix(self.method_arg(step, "optional", "Rows"), "00000008"))
        invoking_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        if invoking_uid is not None and invoking_uid.startswith("00000008"):
            uids.add(invoking_uid)
        return uids

    def inferred_acl_permissions(self, step: dict[str, Any]) -> set[tuple[str, str, str]]:
        """Infer broad ACL effects from ACE rows used by the Opal application note examples."""
        text = str(step).upper().replace("-", "_")
        authorities: set[str] = set()
        if "USER1" in text or "USER_1" in text or "00030001" in text:
            authorities.add(USER1_AUTHORITY)
        if "USER2" in text or "USER_2" in text or "00030002" in text:
            authorities.add(USER2_AUTHORITY)
        if not authorities and self.state.session.authority in {LOCKING_ADMIN_AUTHORITY, USER1_AUTHORITY, USER2_AUTHORITY}:
            authorities.add(self.state.session.authority)

        permissions: set[tuple[str, str, str]] = set()
        for authority in authorities:
            if "DATASTORE" in text:
                if "GET" in text or "READ" in text:
                    permissions.add((authority, "GET", "DATASTORE"))
                if "SET" in text or "WRITE" in text:
                    permissions.add((authority, "SET", "DATASTORE"))
                if not any(item[0] == authority and item[2] == "DATASTORE" for item in permissions):
                    permissions.update({(authority, "GET", "DATASTORE"), (authority, "SET", "DATASTORE")})
            if "MBRCONTROL" in text or "MBR_CONTROL" in text:
                if "GET" in text:
                    permissions.add((authority, "GET", "MBRCONTROL"))
                if "SET" in text or "DONE" in text:
                    permissions.add((authority, "SET", "MBRCONTROL"))
                if not any(item[0] == authority and item[2] == "MBRCONTROL" for item in permissions):
                    permissions.update({(authority, "GET", "MBRCONTROL"), (authority, "SET", "MBRCONTROL")})
            if "LOCKING" in text:
                if "GET" in text:
                    permissions.add((authority, "GET", "LOCKING"))
                if "SET" in text or "RDLOCKED" in text or "WRLOCKED" in text:
                    permissions.add((authority, "SET", "LOCKING"))
                if not any(item[0] == authority and item[2] == "LOCKING" for item in permissions):
                    permissions.update({(authority, "GET", "LOCKING"), (authority, "SET", "LOCKING")})
        return permissions

    def transaction_control(self, step: dict[str, Any]) -> str | None:
        """Return START/END when a step encodes a transaction control token."""
        return self.transaction_signal(step).control

    def transaction_signal(self, step: dict[str, Any]) -> TransactionSignal:
        """Return the strongest transaction control signal from broad schema variants."""
        direct_paths = (
            ("input", "transaction"),
            ("input", "transaction_control"),
            ("input", "control_token"),
            ("input", "token"),
            ("input", "atom"),
            ("input", "control"),
            ("transaction"),
            ("transaction_control"),
            ("control_token"),
            ("token"),
            ("atom"),
            ("control"),
        )
        for path in direct_paths:
            signal = self._transaction_signal_from_value(get_path(step, *path), path)
            if signal.control is not None:
                return signal
        return self._walk_for_transaction_signal(step, ())

    def transaction_signal_summary(self, step: dict[str, Any]) -> dict[str, Any]:
        """Return transaction signal metadata for debugging and LLM judging."""
        signal = self.transaction_signal(step)
        return {
            "control": signal.control,
            "status": signal.status,
            "confidence": signal.confidence,
            "source": signal.source,
        }

    def control_token_sequence(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        """Return ordered control tokens from raw token-stream shaped fields."""
        candidates: list[dict[str, Any]] = []
        self._collect_control_tokens(step, (), candidates)
        candidates.sort(key=lambda item: item["order"])
        for item in candidates:
            item.pop("order", None)
        return candidates

    def transaction_session_abort_reason(self, step: dict[str, Any], transaction_depth: int = 0) -> str | None:
        """Return a spec-backed reason why raw control-token ordering aborts the session."""
        sequence = self.control_token_sequence(get_path(step, "input", default=step))
        if not sequence:
            return None
        inside_call = False
        depth = transaction_depth
        for token in sequence:
            kind = token.get("token")
            if kind == "CALL":
                if inside_call:
                    return "nested CALL token before EOD"
                inside_call = True
            elif kind == "EOD":
                if not inside_call:
                    return "EOD token without matching CALL"
                inside_call = False
            elif kind == "EOS":
                if inside_call:
                    return "EOS token inside method invocation"
                if depth > 0:
                    return "EOS token while transaction is open"
            elif kind in {"START", "END"}:
                if inside_call:
                    return "transaction control token inside method invocation"
                if kind == "START":
                    depth += 1
                elif depth <= 0:
                    return "EndTransaction token without matching StartTransaction"
                else:
                    depth -= 1
        return None

    def step_contains_method_internal_transaction_control(self, step: dict[str, Any]) -> bool:
        """Return whether a raw method token stream contains ST/ET before EOD."""
        sequence = self.control_token_sequence(step)
        inside_call = False
        for token in sequence:
            kind = token.get("token")
            if kind == "CALL":
                inside_call = True
            elif kind == "EOD":
                inside_call = False
            elif inside_call and kind in {"START", "END"}:
                return True
        return False

    def is_transaction_rollback_exception_step(self, step: dict[str, Any]) -> bool:
        """Return whether a step appears to update state exempt from transaction rollback."""
        object_name = self.object_name(step)
        haystack = " ".join(
            str(item)
            for item in (
                object_name,
                get_path(step, "input", "invoking_id", "name"),
                get_path(step, "input", "invoking_id", "uid"),
                self.extract_set_values(step),
                self.extract_return_values(step),
            )
        ).upper()
        return any(term in haystack for term in ("LOG", "AUDIT", "TRYCOUNT", "TRIES", "PINTRY", "TRY_COUNT"))

    def transaction_host_status(self, step: dict[str, Any]) -> str | None:
        """Return COMMIT/ABORT/RESERVED for the host End Transaction status, if encoded."""
        for path in (
            ("input", "transaction_status"),
            ("input", "transaction", "status"),
            ("input", "transaction_control", "status"),
            ("input", "control_token", "status"),
            ("input", "token", "status"),
            ("input", "status"),
        ):
            status = self._normalize_transaction_status(get_path(step, *path))
            if status is not None:
                return status
        signal = self.transaction_signal(step)
        if signal.status is not None and signal.source.startswith("input."):
            return signal.status
        return None

    def transaction_response_status(self, step: dict[str, Any]) -> str | None:
        """Return COMMIT/ABORT/RESERVED for a transaction control response, if encoded."""
        for path in (
            ("output", "transaction_status"),
            ("output", "transaction", "status"),
            ("output", "transaction_control", "status"),
            ("output", "control_token", "status"),
            ("output", "token", "status"),
            ("output", "status_codes"),
            ("output", "status"),
        ):
            status = self._normalize_transaction_status(get_path(step, *path))
            if status is not None:
                return status
        signal = self._walk_for_transaction_signal(get_path(step, "output", default={}), ("output",))
        if signal.status is not None:
            return signal.status
        return None

    def transaction_response_matches_request(self, step: dict[str, Any]) -> bool | None:
        """Return whether an End Transaction response mirrors commit/abort semantics."""
        if self.transaction_control(step) == "START":
            response = self.transaction_response_status(step)
            if response is None:
                return None
            return response == "COMMIT"
        if self.transaction_control(step) != "END":
            return None
        requested = self.transaction_host_status(step) or "COMMIT"
        response = self.transaction_response_status(step)
        if response is None:
            return None
        if requested == "COMMIT":
            return response == "COMMIT"
        return response == "ABORT"

    def _transaction_signal_from_value(self, value: Any, path: tuple[Any, ...]) -> TransactionSignal:
        control = self._normalize_transaction_control(value, path)
        status = None
        if isinstance(value, dict):
            for key in ("status", "code", "value", "result"):
                status = self._normalize_transaction_status(value.get(key))
                if status is not None:
                    break
        path_text = self._path_text(path)
        if control is None:
            return TransactionSignal(status=status, source=path_text)
        return TransactionSignal(
            control=control,
            status=status,
            confidence=self._transaction_signal_confidence(value, path, control),
            source=path_text,
        )

    def _normalize_transaction_control(self, value: Any, path: tuple[Any, ...] = ()) -> str | None:
        if value is None:
            return None
        if isinstance(value, dict):
            for key in ("type", "name", "token", "control", "command", "kind", "code", "value", "id", "byte"):
                control = self._normalize_transaction_control(value.get(key), (*path, key))
                if control is not None:
                    return control
            return None
        if isinstance(value, list):
            for index, item in enumerate(value):
                control = self._normalize_transaction_control(item, (*path, index))
                if control is not None:
                    return control
            return None
        if isinstance(value, int):
            if self._path_suggests_token(path):
                if value == 0xFB:
                    return "START"
                if value == 0xFC:
                    return "END"
            return None
        text = normalize_status(value).replace("_", "").replace("-", "").replace(" ", "")
        if text.startswith("0X"):
            try:
                return self._normalize_transaction_control(int(text, 16), path)
            except ValueError:
                pass
        if re.fullmatch(r"[0-9A-F]+", text):
            try:
                return self._normalize_transaction_control(int(text, 16), path)
            except ValueError:
                pass
        if text in {
            "STARTTRANSACTION",
            "TRANSACTIONSTART",
            "STARTTRANS",
            "STARTTXN",
            "BEGINTRANSACTION",
            "TRANSACTIONBEGIN",
            "BEGINTRANS",
            "BEGIN",
        }:
            return "START"
        if text in {
            "ENDTRANSACTION",
            "TRANSACTIONEND",
            "ENDTRANS",
            "ENDTXN",
            "STOPTRANSACTION",
            "TRANSACTIONSTOP",
        }:
            return "END"
        if text == "ST" and self._path_suggests_transaction(path):
            return "START"
        if text == "ET" and self._path_suggests_transaction(path):
            return "END"
        return None

    def _walk_for_transaction_control(self, node: Any) -> str | None:
        return self._walk_for_transaction_signal(node, ()).control

    def _walk_for_transaction_signal(self, node: Any, path: tuple[Any, ...]) -> TransactionSignal:
        signal = self._transaction_signal_from_value(node, path)
        if signal.control is not None and signal.confidence in {"high", "medium"}:
            return signal
        if isinstance(node, dict):
            for key, value in node.items():
                child = self._walk_for_transaction_signal(value, (*path, key))
                if child.control is not None and child.confidence in {"high", "medium"}:
                    return child
        elif isinstance(node, list):
            for index, value in enumerate(node):
                child = self._walk_for_transaction_signal(value, (*path, index))
                if child.control is not None and child.confidence in {"high", "medium"}:
                    return child
        return signal if signal.control is not None else TransactionSignal(source=self._path_text(path))

    def _transaction_signal_confidence(self, value: Any, path: tuple[Any, ...], control: str) -> str:
        path_text = self._path_text(path)
        if self._path_suggests_transaction(path):
            return "high"
        if self._path_suggests_token(path):
            return "high"
        text = normalize_status(value).replace("_", "").replace("-", "").replace(" ", "")
        if "TRANSACTION" in text:
            return "high"
        if text in {"ST", "ET"}:
            return "medium"
        return "medium" if control in {"START", "END"} else "low"

    def _path_text(self, path: tuple[Any, ...]) -> str:
        return ".".join(str(item) for item in path)

    def _path_suggests_transaction(self, path: tuple[Any, ...]) -> bool:
        return "TRANSACTION" in self._path_text(path).upper().replace("_", "").replace("-", "")

    def _path_suggests_token(self, path: tuple[Any, ...]) -> bool:
        normalized = self._path_text(path).upper().replace("_", "").replace("-", "")
        return any(term in normalized for term in ("TOKEN", "CONTROL", "ATOM"))

    def _normalize_transaction_status(self, value: Any) -> str | None:
        if value is None:
            return None
        if isinstance(value, dict):
            for key in ("status", "code", "value", "name", "result"):
                status = self._normalize_transaction_status(value.get(key))
                if status is not None:
                    return status
            return None
        if isinstance(value, (list, tuple)):
            for item in value:
                status = self._normalize_transaction_status(item)
                if status is not None:
                    return status
            return None
        if isinstance(value, int):
            if value == 0:
                return "COMMIT"
            if value == 1:
                return "ABORT"
            return "RESERVED"
        text = str(value).strip().upper().replace("_", "").replace("-", "").replace(" ", "")
        if text in {"0", "00", "0X00", "SUCCESS", "COMMIT"}:
            return "COMMIT"
        if text in {"1", "01", "0X01", "ABORT", "FAIL", "FAILED"}:
            return "ABORT"
        if text.startswith("0X"):
            try:
                return "RESERVED" if int(text, 16) > 1 else None
            except ValueError:
                return None
        return None

    def _collect_control_tokens(self, node: Any, path: tuple[Any, ...], tokens: list[dict[str, Any]]) -> None:
        token = self._normalize_control_token(node, path)
        if token is not None:
            tokens.append(
                {
                    "token": token,
                    "status": self._status_from_control_token_node(node),
                    "source": self._path_text(path),
                    "order": len(tokens),
                }
            )
            return
        if isinstance(node, dict):
            for key, value in node.items():
                self._collect_control_tokens(value, (*path, key), tokens)
        elif isinstance(node, list):
            for index, value in enumerate(node):
                self._collect_control_tokens(value, (*path, index), tokens)

    def _normalize_control_token(self, value: Any, path: tuple[Any, ...]) -> str | None:
        if isinstance(value, list):
            return None
        transaction = self._normalize_transaction_control(value, path)
        if transaction is not None:
            return transaction
        if isinstance(value, dict):
            for key in ("type", "name", "token", "control", "command", "kind", "code", "value", "id", "byte"):
                token = self._normalize_control_token(value.get(key), (*path, key))
                if token is not None:
                    return token
            return None
        if isinstance(value, int):
            if not self._path_suggests_token(path):
                return None
            return {
                0xF8: "CALL",
                0xF9: "EOD",
                0xFA: "EOS",
                0xFB: "START",
                0xFC: "END",
            }.get(value)
        text = normalize_status(value).replace("_", "").replace("-", "").replace(" ", "")
        if text.startswith("0X"):
            try:
                return self._normalize_control_token(int(text, 16), path)
            except ValueError:
                pass
        if re.fullmatch(r"[0-9A-F]+", text):
            try:
                return self._normalize_control_token(int(text, 16), path)
            except ValueError:
                pass
        aliases = {
            "CALL": "CALL",
            "ENDDATA": "EOD",
            "ENDOFDATA": "EOD",
            "EOD": "EOD",
            "ENDSESSION": "EOS",
            "ENDOFSESSION": "EOS",
            "EOS": "EOS",
        }
        return aliases.get(text)

    def _status_from_control_token_node(self, node: Any) -> str | None:
        if isinstance(node, dict):
            for key in ("status", "status_code", "code_status", "result"):
                status = self._normalize_transaction_status(node.get(key))
                if status is not None:
                    return status
        return None

    def object_name(self, step: dict[str, Any]) -> str:
        """Return normalized invoking object name for a step."""
        explicit = normalize_status(get_path(step, "input", "invoking_id", "name"))
        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        inferred = self.object_family_for_uid(object_uid)
        if not explicit:
            return inferred or ""
        if explicit in OBJECT_SEMANTICS:
            return explicit
        return inferred or explicit

    def method_arg(self, step: dict[str, Any], section: str, key: str) -> Any:
        """Return a method argument from required/optional args with a broad fallback."""
        direct = get_path(step, "input", "method", "args", section, key)
        if direct is not None:
            return direct
        args = get_path(step, "input", "method", "args")
        return self._find_key(args, key)

    def _find_key(self, node: Any, key: str) -> Any:
        wanted = self._normalize_key(key)
        if isinstance(node, dict):
            if key in node:
                return node[key]
            for node_key, value in node.items():
                if self._normalize_key(node_key) == wanted:
                    return value
            for value in node.values():
                found = self._find_key(value, key)
                if found is not None:
                    return found
        elif isinstance(node, list):
            for value in node:
                found = self._find_key(value, key)
                if found is not None:
                    return found
        return None

    def _find_first_int(self, node: Any, keys: tuple[str, ...]) -> int | None:
        normalized_keys = {self._normalize_key(key) for key in keys}

        def walk(value: Any) -> int | None:
            if isinstance(value, dict):
                for key, item in value.items():
                    if self._normalize_key(key) in normalized_keys:
                        parsed = self.parse_int(item)
                        if parsed is not None:
                            return parsed
                    found = walk(item)
                    if found is not None:
                        return found
            elif isinstance(value, list):
                for item in value:
                    found = walk(item)
                    if found is not None:
                        return found
            return None

        return walk(node)

    def _find_first_text(self, node: Any, keys: tuple[str, ...]) -> str | None:
        normalized_keys = {self._normalize_key(key) for key in keys}

        def walk(value: Any) -> str | None:
            if isinstance(value, dict):
                for key, item in value.items():
                    if self._normalize_key(key) in normalized_keys and item is not None:
                        return str(item)
                    found = walk(item)
                    if found is not None:
                        return found
            elif isinstance(value, list):
                for item in value:
                    found = walk(item)
                    if found is not None:
                        return found
            return None

        return walk(node)

    def _normalize_key(self, value: Any) -> str:
        return str(value).strip().lower().replace("_", "").replace("-", "").replace(" ", "")

    def _contains_host_interface_key(self, node: Any) -> bool:
        markers = {
            "ifsend",
            "ifrecv",
            "securitysend",
            "securityreceive",
            "securityprotocol",
            "spspecific",
            "comid",
            "cdb",
            "nvmesecuritysend",
            "nvmesecurityreceive",
            "cmd54",
            "cmd23",
        }
        if isinstance(node, dict):
            for key, value in node.items():
                if self._normalize_key(key) in markers:
                    return True
                if self._contains_host_interface_key(value):
                    return True
        elif isinstance(node, list):
            return any(self._contains_host_interface_key(item) for item in node)
        return False

    def _host_interface_name(self, step: dict[str, Any]) -> str | None:
        text = self._find_first_text(step, ("interface", "transport", "protocol", "command_set", "commandSet", "host_interface"))
        haystack = json_text = str(step).upper()
        if text is not None:
            haystack = text.upper() + " " + json_text
        for name in ("NVME", "SCSI", "ATA", "EMMC"):
            if name in haystack:
                return name
        return None

    def _host_interface_direction(self, step: dict[str, Any]) -> str | None:
        text = self._find_first_text(step, ("direction", "command", "opcode", "operation", "name"))
        haystack = str(step).upper()
        if text is not None:
            haystack = text.upper() + " " + haystack
        if any(term in haystack for term in ("IF-SEND", "IF_SEND", "SECURITY SEND", "SECURITYSEND", "CMD54")):
            return "SEND"
        if any(term in haystack for term in ("IF-RECV", "IF_RECV", "IF-RECEIVE", "SECURITY RECEIVE", "SECURITYRECEIVE", "CMD23")):
            return "RECV"
        return None

    def _host_payload_length(self, step: dict[str, Any]) -> int | None:
        explicit = self._find_first_int(step, ("payload_length", "payloadLength", "data_length", "dataLength"))
        if explicit is not None:
            return explicit
        payload = self._find_first_payload(step)
        if payload is None:
            return None
        if isinstance(payload, (bytes, bytearray)):
            return len(payload)
        if isinstance(payload, list):
            return len(payload)
        if isinstance(payload, str):
            text = payload.strip().replace(" ", "")
            if text.startswith("0x") or text.startswith("0X"):
                text = text[2:]
            if text and re.fullmatch(r"[0-9A-Fa-f]+", text):
                return (len(text) + 1) // 2
            return len(payload)
        return None

    def _find_first_payload(self, node: Any) -> Any:
        payload_keys = {"payload", "data", "buffer", "request", "commanddata"}
        if isinstance(node, dict):
            for key, value in node.items():
                if self._normalize_key(key) in payload_keys:
                    return value
                found = self._find_first_payload(value)
                if found is not None:
                    return found
        elif isinstance(node, list):
            for value in node:
                found = self._find_first_payload(value)
                if found is not None:
                    return found
        return None

    def _first_acl_field(self, values: dict[str, Any], step: dict[str, Any], keys: tuple[str, ...]) -> Any:
        for key in keys:
            if key in values:
                return values[key]
            column = self.column_key(key)
            if column in values:
                return values[column]
        for key in keys:
            found = self._find_key(get_path(step, "input", default=step), key)
            if found is not None:
                return found
        return None

    def _first_acl_text(self, values: dict[str, Any], step: dict[str, Any], keys: tuple[str, ...]) -> str | None:
        value = self._first_acl_field(values, step, keys)
        return str(value) if value is not None else None

    def _object_name_from_acl_arg(self, value: Any) -> str | None:
        if isinstance(value, dict):
            explicit = normalize_status(value.get("name") or value.get("object") or value.get("table"))
            if explicit:
                if explicit in OBJECT_SEMANTICS:
                    return explicit
                uid = normalize_uid(value.get("uid") or value.get("UID"))
                return self.object_family_for_uid(uid) or explicit
            return self._object_name_from_acl_arg(value.get("uid") or value.get("UID"))
        text = str(value or "")
        explicit = normalize_status(text)
        if explicit in OBJECT_SEMANTICS:
            return explicit
        uid = normalize_uid(value)
        inferred = self.object_family_for_uid(uid)
        if inferred is not None:
            return inferred
        upper = text.upper().replace("_", "")
        for name in OBJECT_SEMANTICS:
            if name.replace("_", "") in upper:
                return name
        return None

    def _uid_from_acl_arg(self, value: Any) -> str | None:
        if isinstance(value, dict):
            for key in ("uid", "UID", "ref", "Ref", "object_uid", "objectUID", "table_uid", "tableUID"):
                uid = normalize_uid(value.get(key))
                if uid is not None:
                    return uid
            return None
        return normalize_uid(value)

    def _created_object_name(self, step: dict[str, Any], object_uid: str | None = None) -> str:
        if self.method_name(step) == "CREATEROW":
            invoking = self.object_name(step)
            if invoking:
                return invoking
        for key in ("NewTableName", "TableName", "ObjectName", "CommonName", "Name"):
            value = self.method_arg(step, "required", key)
            if value is None:
                value = self.method_arg(step, "optional", key)
            explicit = normalize_status(value)
            if explicit:
                return explicit
        inferred = self.object_family_for_uid(object_uid)
        if inferred is not None:
            return inferred
        object_name = self.object_name(step)
        return object_name or "CREATED_OBJECT"

    def _created_row_uids(self, return_values: dict[str, Any]) -> list[str]:
        candidates: list[str] = []
        for key in ("UID", "UIDs", "Result", "Rows"):
            value = return_values.get(key)
            if value is None:
                continue
            for uid in self._uids_with_prefix(value, ""):
                if uid not in candidates:
                    candidates.append(uid)
        if not candidates:
            for uid in self._uids_with_prefix(return_values, ""):
                if uid not in candidates:
                    candidates.append(uid)
        return candidates

    def _method_name_from_acl_arg(self, value: Any) -> str | None:
        if isinstance(value, dict):
            for key in ("name", "method", "Method", "uid", "UID"):
                method = self._method_name_from_acl_arg(value.get(key))
                if method is not None:
                    return method
            return None
        compact = normalize_status(value).replace("_", "").replace("-", "").replace(" ", "")
        uid = normalize_uid(value)
        method_uid_map = {
            "0000000600000001": "PROPERTIES",
            "0000000600000002": "CREATETABLE",
            "0000000600000003": "SYNCSESSION",
            "0000000600000004": "GET",
            "0000000600000005": "SET",
            "0000000600000006": "NEXT",
            "0000000600000007": "DELETE",
            "0000000600000008": "GENKEY",
            "0000000600000009": "REVERT",
            "000000060000000A": "ACTIVATE",
            "000000060000000B": "DELETEMETHOD",
            "000000060000000C": "EGET",
            "000000060000000D": "GETACL",
            "000000060000000E": "ADDACE",
            "000000060000000F": "REMOVEACE",
            "0000000600000010": "GENKEY",
            "0000000600000012": "GETPACKAGE",
            "0000000600000013": "SETPACKAGE",
            "0000000600000016": "GET",
            "0000000600000017": "SET",
            "000000060000001C": "AUTHENTICATE",
            "000000060000001D": "RANDOM",
            "0000000600000601": "RANDOM",
            "0000000600000201": "ISSUESP",
            "0000000600000A01": "ADDLOG",
            "0000000600000A02": "CREATELOG",
            "0000000600000A03": "CLEARLOG",
            "0000000600000A04": "FLUSHLOG",
        }
        if uid in method_uid_map:
            return method_uid_map[uid]
        if uid is not None and uid.startswith("00000006"):
            suffix = uid[-2:]
            suffix_map = {
                "02": "CREATETABLE",
                "03": "SYNCSESSION",
                "04": "GET",
                "05": "SET",
                "06": "NEXT",
                "07": "DELETE",
                "08": "GENKEY",
                "09": "REVERT",
                "0A": "ACTIVATE",
                "0B": "DELETEMETHOD",
                "0D": "GETACL",
                "0E": "ADDACE",
                "0F": "REMOVEACE",
                "10": "GENKEY",
                "16": "GET",
                "17": "SET",
                "1C": "AUTHENTICATE",
                "1D": "RANDOM",
            }
            if suffix in suffix_map:
                return suffix_map[suffix]
        aliases = {
            "GET": "GET",
            "SET": "SET",
            "NEXT": "NEXT",
            "CREATETABLE": "CREATETABLE",
            "CREATEOBJECT": "CREATEOBJECT",
            "CREATEROW": "CREATEROW",
            "ACTIVATE": "ACTIVATE",
            "GENKEY": "GENKEY",
            "DELETE": "DELETE",
            "DELETEROW": "DELETEROW",
            "ADDACE": "ADDACE",
            "REMOVEACE": "REMOVEACE",
            "GETACL": "GETACL",
            "DELETEMETHOD": "DELETEMETHOD",
            "ADDLOG": "ADDLOG",
            "CREATELOG": "CREATELOG",
            "CLEARLOG": "CLEARLOG",
            "FLUSHLOG": "FLUSHLOG",
            "GETFREEROWS": "GETFREEROWS",
            "GETFREESPACE": "GETFREESPACE",
            "GETPACKAGE": "GETPACKAGE",
            "SETPACKAGE": "SETPACKAGE",
            "ISSUESP": "ISSUESP",
            "DELETESP": "DELETESP",
            "AUTHENTICATE": "AUTHENTICATE",
            "RANDOM": "RANDOM",
        }
        for key, method in aliases.items():
            if key in compact:
                return method
        return None

    def _ace_expression_tokens(self, value: Any, *, assume_expression: bool = False) -> list[str]:
        """Parse Core-spec BooleanExpr AC_element lists into postfix tokens.

        The Core model represents an ACE BooleanExpr as an ordered list of
        AC_element entries. Each entry is either an Authority reference or a
        BooleanACE operator. Preserve that order because AND/OR/NOT are postfix
        operators over the preceding authority results.
        """

        def token_from_scalar(node: Any, path: tuple[Any, ...], expression_context: bool) -> str | None:
            path_text = self._path_text(path).upper().replace("_", "").replace("-", "")
            if isinstance(node, int):
                return self._boolean_ace_operator(node) if expression_context or self._path_suggests_boolean_ace(path_text) else None
            text = str(node).strip()
            if not text:
                return None
            compact = text.upper().replace("-", "").replace("_", "").replace(" ", "")
            if compact in {"AND", "OR", "NOT"}:
                return compact
            if compact in {"BOOLEANACEAND", "BOOLEANAND", "BOOLOPAND", "BOOLEANACEOR", "BOOLEANOR", "BOOLOPOR", "BOOLEANACENOT", "BOOLOPNOT"}:
                if "AND" in compact:
                    return "AND"
                if "OR" in compact:
                    return "OR"
                if "NOT" in compact:
                    return "NOT"
            if expression_context or self._path_suggests_boolean_ace(path_text):
                parsed = self.parse_int(text)
                operator = self._boolean_ace_operator(parsed)
                if operator is not None:
                    return operator
            normalized = normalize_uid(text)
            if normalized in AUTHORITY_NAMES:
                return normalized
            for authority_uid, authority_name in AUTHORITY_NAMES.items():
                if authority_uid in compact or authority_name.upper().replace("_", "") in compact:
                    return authority_uid
            return None

        def walk(node: Any, path: tuple[Any, ...] = (), expression_context: bool = False) -> list[str]:
            if isinstance(node, dict):
                direct_operator = self._operator_from_mapping(node)
                if direct_operator is not None:
                    return [direct_operator]
                direct_authority = self._authority_from_mapping(node)
                if direct_authority is not None:
                    return [direct_authority]
                tokens: list[str] = []
                for key, item in node.items():
                    key_context = expression_context or self._is_ace_expression_key(key)
                    tokens.extend(walk(item, (*path, key), key_context))
                return tokens
            if isinstance(node, list):
                tokens: list[str] = []
                for index, item in enumerate(node):
                    tokens.extend(walk(item, (*path, index), expression_context))
                return tokens
            token = token_from_scalar(node, path, expression_context)
            return [token] if token is not None else []

        return walk(value, expression_context=assume_expression)

    def _path_suggests_boolean_ace(self, path_text: str) -> bool:
        return any(term in path_text for term in ("BOOLEANEXPR", "BOOLEANACE", "ACEEXPR", "ACELEMENT", "BOOLOP", "OPERATOR"))

    def _is_ace_expression_key(self, key: Any) -> bool:
        compact = str(key).upper().replace("_", "").replace("-", "").replace(" ", "")
        return compact in {"BOOLEANEXPR", "BOOLEANEXPRESSION", "ACELEMENT", "ACELEMENTS", "ACEXPR", "EXPR", "3"}

    def _boolean_ace_operator(self, value: int | None) -> str | None:
        return {0: "AND", 1: "OR", 2: "NOT"}.get(value)

    def _operator_from_mapping(self, node: dict[str, Any]) -> str | None:
        for key in ("operator", "op", "boolean_ace", "BooleanACE", "booleanACE", "booleanAce"):
            if key not in node:
                continue
            value = node[key]
            if isinstance(value, str):
                compact = value.upper().replace("_", "").replace("-", "").replace(" ", "")
                if compact in {"AND", "OR", "NOT"}:
                    return compact
            parsed = self.parse_int(value)
            operator = self._boolean_ace_operator(parsed)
            if operator is not None:
                return operator
        return None

    def _authority_from_mapping(self, node: dict[str, Any]) -> str | None:
        for key in ("authority", "Authority", "authority_uid", "authorityUID", "uid", "UID", "ref", "authorityRef"):
            if key not in node:
                continue
            value = node[key]
            normalized = normalize_uid(value)
            if normalized in AUTHORITY_NAMES:
                return normalized
            if isinstance(value, str):
                compact = value.upper().replace("_", "").replace("-", "").replace(" ", "")
                for authority_uid, authority_name in AUTHORITY_NAMES.items():
                    if authority_uid in compact or authority_name.upper().replace("_", "") in compact:
                        return authority_uid
        return None

    def _ace_columns(self, value: Any) -> set[str]:
        columns: set[str] = set()

        def walk(node: Any) -> None:
            if node is None:
                return
            if isinstance(node, dict):
                for key, item in node.items():
                    if self._normalize_key(key) in {"column", "columns", "startcolumn", "endcolumn"}:
                        parsed = self.parse_int(item)
                        if parsed is not None:
                            columns.add(self.column_key(parsed))
                    walk(item)
                return
            if isinstance(node, list):
                for item in node:
                    walk(item)
                return
            parsed = self.parse_int(node)
            if parsed is not None and 0 <= parsed <= 0xFF:
                columns.add(self.column_key(parsed))

        walk(value)
        return columns

    def _first_uid_with_prefix(self, value: Any, prefix: str) -> str | None:
        uids = self._uids_with_prefix(value, prefix)
        return uids[0] if uids else None

    def _uids_with_prefix(self, value: Any, prefix: str) -> list[str]:
        found: list[str] = []

        def walk(node: Any) -> None:
            normalized = normalize_uid(node)
            if normalized is not None and normalized.startswith(prefix) and len(normalized) >= 16:
                candidate = normalized[:16]
                if candidate not in found:
                    found.append(candidate)
            if isinstance(node, dict):
                for item in node.values():
                    walk(item)
            elif isinstance(node, list):
                for item in node:
                    walk(item)
            elif isinstance(node, str):
                for match in re.findall(r"(?:[0-9A-Fa-f]{2}[\s:_-]*){8}", node):
                    normalized_match = normalize_uid(match)
                    if normalized_match is not None and normalized_match.startswith(prefix):
                        candidate = normalized_match[:16]
                        if candidate not in found:
                            found.append(candidate)

        walk(value)
        return found

    def _payload_bytes(self, payload: Any) -> bytes:
        if payload is None:
            return b""
        if isinstance(payload, bytes):
            return payload
        if isinstance(payload, bytearray):
            return bytes(payload)
        if isinstance(payload, list):
            values: list[int] = []
            for item in payload:
                parsed = self.parse_int(item)
                if parsed is None or parsed < 0 or parsed > 0xFF:
                    return b""
                values.append(parsed)
            return bytes(values)
        if isinstance(payload, str):
            text = payload.strip()
            if not text:
                return b""
            hex_text = text.replace(" ", "").replace(":", "").replace("-", "").replace("_", "")
            if hex_text.lower().startswith("0x"):
                hex_text = hex_text[2:]
            if len(hex_text) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", hex_text):
                try:
                    return bytes.fromhex(hex_text)
                except ValueError:
                    return b""
        return b""

    def _discovery_feature_codes(self, data: bytes) -> set[int]:
        """Return plausible two-byte Discovery feature codes from descriptor-like data."""
        codes: set[int] = set()
        for index in range(0, max(len(data) - 1, 0)):
            code = (data[index] << 8) | data[index + 1]
            if code in {
                0x0001,
                0x0002,
                0x0003,
                0x0100,
                0x0200,
                0x0201,
                0x0202,
                0x0203,
                0x0301,
                0x0302,
                0x0303,
                0x0304,
                0x0402,
                0x0403,
                0x0404,
                0x0405,
            }:
                codes.add(code)
        return codes

    def _level0_discovery_descriptors(self, data: bytes) -> list[dict[str, Any]]:
        """Return descriptor slices using the Core Feature Descriptor Template."""
        candidates: list[list[dict[str, Any]]] = []
        for offset in self._level0_descriptor_offsets(data):
            descriptors = self._parse_descriptor_sequence(data, offset)
            if descriptors:
                candidates.append(descriptors)
        if not candidates:
            return []
        return max(candidates, key=len)

    def _level0_descriptor_offsets(self, data: bytes) -> tuple[int, ...]:
        offsets: list[int] = []
        if self._looks_like_level0_discovery_response(data):
            offsets.append(48)
        offsets.append(0)
        if len(data) > 48:
            offsets.append(48)
        deduped: list[int] = []
        for offset in offsets:
            if offset not in deduped and 0 <= offset < len(data):
                deduped.append(offset)
        return tuple(deduped)

    def _looks_like_level0_discovery_response(self, data: bytes) -> bool:
        if len(data) < 48:
            return False
        declared = self._u32(data, 0)
        revision = self._u32(data, 4)
        return revision in {0, 1} and declared is not None and declared + 4 <= len(data)

    def _parse_descriptor_sequence(self, data: bytes, offset: int) -> list[dict[str, Any]]:
        descriptors: list[dict[str, Any]] = []
        cursor = offset
        previous_code = -1
        while cursor + 4 <= len(data):
            code = self._u16(data, cursor)
            length = data[cursor + 3]
            total_length = 4 + length
            if code is None or not self._is_known_discovery_feature_code(code):
                break
            if total_length <= 4 or cursor + total_length > len(data):
                break
            if previous_code >= 0 and code < previous_code:
                break
            descriptors.append(
                {
                    "code": code,
                    "version": data[cursor + 2] >> 4,
                    "raw_version": data[cursor + 2],
                    "length": length,
                    "start": cursor,
                    "data": data[cursor : cursor + total_length],
                }
            )
            previous_code = code
            cursor += total_length
        return descriptors

    def _is_known_discovery_feature_code(self, code: int) -> bool:
        return code in {
            0x0001,
            0x0002,
            0x0003,
            0x0100,
            0x0200,
            0x0201,
            0x0202,
            0x0203,
            0x0301,
            0x0302,
            0x0303,
            0x0304,
            0x0402,
            0x0403,
            0x0404,
            0x0405,
        } or 0xC000 <= code <= 0xFFFF

    def _decode_discovery_descriptor(self, descriptor: dict[str, Any], step: dict[str, Any]) -> dict[str, Any]:
        code = descriptor["code"]
        data = descriptor["data"]
        if code == 0x0001:
            return self._decode_tper_feature(data)
        if code == 0x0002:
            return self._decode_locking_feature(data)
        if code == 0x0003:
            return self._decode_geometry_feature(data)
        if code == 0x0201:
            return self._decode_single_user_mode_feature(data)
        if code == 0x0202:
            return self._decode_datastore_feature(data)
        if code in OPAL_FAMILY_PROFILE_CODES:
            return self._decode_opal_family_profile_feature(code, data)
        if code == 0x0402:
            return self._decode_block_sid_feature(data)
        if code == 0x0403:
            return self._decode_namespace_locking_feature(data)
        if code == 0x0404:
            return self._decode_data_removal_feature(data)
        if code == 0x0405:
            return self._decode_namespace_geometry_feature(data, step)
        if 0xC000 <= code <= 0xFFFF:
            return self._decode_vendor_feature(descriptor)
        return {}

    def _decode_tper_feature(self, data: bytes) -> dict[str, Any]:
        if len(data) < 5:
            return {}
        flags = data[4]
        return {
            "tper_supported": True,
            "sync_supported": bool(flags & 0x01),
            "async_supported": bool(flags & 0x02),
            "acknak_supported": bool(flags & 0x04),
            "buffer_mgmt_supported": bool(flags & 0x08),
            "streaming_supported": bool(flags & 0x10),
            "comid_mgmt_supported": bool(flags & 0x40),
        }

    def _decode_locking_feature(self, data: bytes) -> dict[str, Any]:
        if len(data) < 5:
            return {}
        flags = data[4]
        locking_supported = bool(flags & 0x01)
        mbr_shadowing_not_supported = bool(flags & 0x40)
        return {
            "locking_supported": locking_supported,
            "locking_enabled": bool(flags & 0x02),
            "media_locked": bool(flags & 0x04),
            "media_encryption": bool(flags & 0x08),
            "mbr_enabled": bool(flags & 0x10),
            "mbr_done": bool(flags & 0x20),
            "mbr_shadowing_not_supported": mbr_shadowing_not_supported,
            "mbr_supported": not mbr_shadowing_not_supported,
            "hw_reset_lor_dor_supported": bool(flags & 0x80),
        }

    def _decode_geometry_feature(self, data: bytes) -> dict[str, Any]:
        geometry = self._geometry_fields(data)
        if not geometry:
            return {}
        return {
            "geometry_supported": True,
            "alignment_required": geometry["alignment_required"],
            "logical_block_size": geometry["logical_block_size"],
            "alignment_granularity": geometry["alignment_granularity"],
            "lowest_aligned_lba": geometry["lowest_aligned_lba"],
        }

    def _decode_single_user_mode_feature(self, data: bytes) -> dict[str, Any]:
        result: dict[str, Any] = {"single_user_mode_supported": True}
        if len(data) >= 9:
            flags = data[8]
            result.update(
                {
                    "single_user_mode_locking_objects_supported": self._u32(data, 4),
                    "single_user_mode_any": bool(flags & 0x01),
                    "single_user_mode_all": bool(flags & 0x02),
                    "single_user_mode_policy": bool(flags & 0x04),
                }
            )
        return result

    def _decode_datastore_feature(self, data: bytes) -> dict[str, Any]:
        result: dict[str, Any] = {"datastore_supported": True}
        if len(data) >= 16:
            result.update(
                {
                    "datastore_max_tables": self._u16(data, 4),
                    "datastore_max_table_size": self._u32(data, 6),
                    "datastore_alignment": self._u32(data, 10),
                }
            )
        return result

    def _decode_opal_family_profile_feature(self, code: int, data: bytes) -> dict[str, Any]:
        profile = OPAL_FAMILY_PROFILE_CODES[code]
        result: dict[str, Any] = {
            f"{profile}_supported": True,
            "ssc_profile": profile,
        }
        if profile in {"opal_v1", "opal_v2", "opalite", "ruby"}:
            result["locking_supported"] = True
        if len(data) >= 8:
            result.update(
                {
                    "base_comid": self._u16(data, 4),
                    "num_comids": self._u16(data, 6),
                }
            )
        if len(data) >= 9:
            result["range_crossing_behavior"] = data[8] & 0x0F
        if len(data) < 15:
            return result
        result.update(
            {
                f"{profile}_feature_descriptor_version": data[2] >> 4,
                f"{profile}_ssc_minor_version": data[2] & 0x0F,
                "admin_authority_count": self._u16(data, 9),
                "user_authority_count": self._u16(data, 11),
                "initial_sid_pin_indicator": data[13],
                "revert_sid_pin_behavior": data[14],
            }
        )
        if code == 0x0203:
            result["opal_v2_supported"] = True
            result["opal_feature_descriptor_version"] = result[f"{profile}_feature_descriptor_version"]
            result["opal_ssc_minor_version"] = result[f"{profile}_ssc_minor_version"]
        return result

    def _decode_block_sid_feature(self, data: bytes) -> dict[str, Any]:
        result: dict[str, Any] = {"block_sid_supported": True}
        if len(data) >= 5:
            result["sid_value_state"] = data[4] & 0x0F
            result["sid_blocked_state"] = bool(data[4] & 0x10)
        return result

    def _decode_namespace_locking_feature(self, data: bytes) -> dict[str, Any]:
        if len(data) < 5:
            return {"namespace_locking_supported": True}
        flags = data[4]
        result: dict[str, Any] = {
            "namespace_locking_supported": True,
            "namespace_range_capable": bool(flags & 0x80),
            "namespace_range_persistent": bool(flags & 0x40),
        }
        if len(data) >= 16:
            result["namespace_max_key_count"] = self._u32(data, 8)
            result["namespace_unused_key_count"] = self._u32(data, 12)
        if len(data) >= 20:
            result["namespace_max_ranges_per_namespace"] = self._u32(data, 16)
        return result

    def _decode_namespace_geometry_feature(self, data: bytes, step: dict[str, Any]) -> dict[str, Any]:
        geometry = self._geometry_fields(data)
        if not geometry:
            return {"namespace_geometry_supported": True}
        namespace_id = self.namespace_id(step)
        return {
            "namespace_geometry_supported": True,
            "namespace_geometry": {
                namespace_id: {
                    "alignment_required": geometry["alignment_required"],
                    "logical_block_size": geometry["logical_block_size"],
                    "alignment_granularity": geometry["alignment_granularity"],
                    "lowest_aligned_lba": geometry["lowest_aligned_lba"],
                }
            },
        }

    def _decode_data_removal_feature(self, data: bytes) -> dict[str, Any]:
        result: dict[str, Any] = {"data_removal_supported": True}
        if len(data) >= 8:
            result.update(
                {
                    "data_removal_operation_processing": bool(data[4] & 0x01),
                    "data_removal_operation_interrupted": bool(data[5] & 0x01),
                    "data_removal_mechanism_mask": data[6],
                    "data_removal_time_format_mask": data[7],
                    "crypto_erase_supported": bool(data[6] & 0x01),
                    "block_erase_supported": bool(data[6] & 0x02),
                    "overwrite_erase_supported": bool(data[6] & 0x04),
                }
            )
        times: dict[str, int] = {}
        for name, offset in (
            ("bit0", 8),
            ("bit1", 10),
            ("bit2", 12),
            ("bit5", 18),
        ):
            value = self._u16(data, offset)
            if value is not None:
                times[name] = value
        if times:
            result["data_removal_times"] = times
        return result

    def _decode_vendor_feature(self, descriptor: dict[str, Any]) -> dict[str, Any]:
        code = descriptor["code"]
        return {
            "vendor_feature_codes": [code],
            f"vendor_feature_{code:04x}_length": descriptor["length"],
        }

    def _geometry_fields(self, data: bytes) -> dict[str, Any]:
        if len(data) < 32:
            return {}
        return {
            "alignment_required": bool(data[4] & 0x01),
            "logical_block_size": self._u32(data, 12),
            "alignment_granularity": self._u64(data, 16),
            "lowest_aligned_lba": self._u64(data, 24),
        }

    def _u16(self, data: bytes, offset: int) -> int | None:
        if offset < 0 or offset + 2 > len(data):
            return None
        return int.from_bytes(data[offset : offset + 2], "big")

    def _u32(self, data: bytes, offset: int) -> int | None:
        if offset < 0 or offset + 4 > len(data):
            return None
        return int.from_bytes(data[offset : offset + 4], "big")

    def _u64(self, data: bytes, offset: int) -> int | None:
        if offset < 0 or offset + 8 > len(data):
            return None
        return int.from_bytes(data[offset : offset + 8], "big")

    def output_status(self, step: dict[str, Any]) -> str:
        """Return normalized output status for a step."""
        for path in (
            ("output", "status_codes"),
            ("output", "status"),
            ("output", "args", "status"),
            ("output", "error"),
        ):
            status = normalize_status(get_path(step, *path))
            if status:
                return status
        return ""

    def credential_key(self, step: dict[str, Any]) -> str:
        """Return the primary credential key for learning credential updates."""
        authority = normalize_uid(self.method_arg(step, "optional", "HostSigningAuthority"))
        if authority is not None:
            return authority
        invoking_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        if invoking_uid is not None:
            return invoking_uid
        return self.object_name(step)

    def start_session_parameter_failure(self, step: dict[str, Any]) -> str | None:
        """Return INVALID_PARAMETER for StartSession inputs that are definitely malformed."""
        target_spid = normalize_uid(self.method_arg(step, "required", "SPID"))
        host_session_id = self.method_arg(step, "required", "HostSessionID")
        if target_spid is None or host_session_id is None:
            return "INVALID_PARAMETER"
        if target_spid not in SP_NAMES:
            return "INVALID_PARAMETER"
        return None

    def start_session_state_failure(self, step: dict[str, Any]) -> str | None:
        """Return a lifecycle/session-capacity failure for otherwise valid StartSession."""
        target_spid = normalize_uid(self.method_arg(step, "required", "SPID"))
        if target_spid == LOCKING_SP and LOCKING_SP not in self.state.activated_sps:
            return "INVALID_PARAMETER"
        max_sessions = getattr(self.state, "max_sessions", None)
        if max_sessions is not None and max_sessions >= 0:
            active_count = self.state.session_registry.active_session_count()
            if active_count >= max_sessions:
                return "SESSION_LIMIT"
        return None

    def invoking_uid_failure(self, object_name: str, step: dict[str, Any]) -> str | None:
        """Return a row-existence failure when a known object table is invoked with an impossible UID."""
        object_uid = normalize_uid(get_path(step, "input", "invoking_id", "uid"))
        if object_uid is None:
            return None
        if self.invoking_uid_exists(object_name, object_uid):
            return None
        if object_name in {
            "SP",
            "LOCKINGINFO",
            "LOCKING",
            "K_AES_128",
            "K_AES_256",
            "C_PIN",
            "AUTHORITY",
        }:
            return "NOT_AUTHORIZED"
        semantic = OBJECT_SEMANTICS.get(object_name)
        if semantic is not None and semantic.row_uid_prefixes:
            return semantic.row_existence_status
        return None

    def invoking_uid_exists(self, object_name: str, object_uid: str) -> bool:
        """Return whether the UID is a known/preconfigured row for the modeled object."""
        semantic = OBJECT_SEMANTICS.get(object_name)
        if object_uid in getattr(self.state, "object_values", {}):
            inferred = self.object_family_for_uid(object_uid)
            stored_kind = getattr(self.state, "object_values", {}).get(object_uid, {}).get("TableKind")
            if inferred == object_name or normalize_status(stored_kind) == object_name:
                return True
        if object_name == "TABLE" and (
            object_uid in getattr(self.state, "table_rows", {})
            or object_uid in getattr(self.state, "table_limits", {})
        ):
            return True
        if object_name in getattr(self.state, "table_rows", {}) and object_uid in getattr(self.state, "table_rows", {}).get(object_name, []):
            return True
        if semantic is not None:
            if semantic.mandatory_uids and object_uid in semantic.mandatory_uids:
                return True
            if semantic.row_uid_prefixes and not any(object_uid.startswith(prefix) for prefix in semantic.row_uid_prefixes):
                return False
            if semantic.mandatory_uids and object_name in {"SP", "LOCKINGINFO", "MBRCONTROL", "MBR"}:
                return False
            if semantic.row_uid_prefixes and not semantic.mandatory_uids:
                return True
        if object_name == "SP":
            return object_uid in SP_NAMES
        if object_name == "LOCKINGINFO":
            return object_uid == "0000080100000001"
        if object_name == "C_PIN":
            return object_uid in CREDENTIAL_NAMES
        if object_name == "AUTHORITY":
            return object_uid in AUTHORITY_NAMES
        if object_name == "LOCKING":
            return self._range_like_uid(object_uid, "00000802")
        if object_name == "K_AES_128":
            return self._range_like_uid(object_uid, "00000805")
        if object_name == "K_AES_256":
            return self._range_like_uid(object_uid, "00000806")
        return True

    def _range_like_uid(self, object_uid: str, prefix: str) -> bool:
        if len(object_uid) != 16 or not object_uid.startswith(prefix):
            return False
        suffix = object_uid[8:]
        if suffix == "00000001":
            return True
        return suffix.startswith("0003") and bool(re.fullmatch(r"[0-9A-F]{8}", suffix))

    def extract_ata_security_facts(self, step: dict[str, Any]) -> dict[str, bool]:
        """Extract explicit ATA Security facts without inferring them from unrelated fields."""
        facts: dict[str, bool] = {}

        def walk(node: Any, path: tuple[str, ...] = ()) -> None:
            if isinstance(node, dict):
                for key, value in node.items():
                    walk(value, (*path, str(key)))
                return
            if isinstance(node, list):
                for index, value in enumerate(node):
                    walk(value, (*path, str(index)))
                return

            joined = "_".join(path).upper().replace(" ", "_").replace("-", "_")
            has_ata_security = "ATA" in joined and "SECURITY" in joined
            if not has_ata_security:
                return
            parsed = self.parse_bool(node)
            if parsed is None:
                return
            if "ENABLED" in joined or joined.endswith("_ENABLE"):
                facts["enabled"] = parsed
            if "UNLOCKED" in joined:
                facts["unlocked"] = parsed
            if "LOCKED" in joined and "UNLOCKED" not in joined:
                facts["locked"] = parsed

        walk(step)
        return facts

    def ata_security_blocks_activate(self, step: dict[str, Any]) -> bool:
        """Return whether explicit ATA Security state blocks LockingSP activation."""
        facts = dict(getattr(self.state, "ata_security", {}))
        facts.update(self.extract_ata_security_facts(step))
        if not facts.get("enabled"):
            return False
        if facts.get("unlocked") is True:
            return True
        if facts.get("locked") is False:
            return True
        return False

    def extract_return_values(self, step: dict[str, Any]) -> dict[str, Any]:
        """Flatten return values and format session identifiers."""
        merged: dict[str, Any] = {}
        for item in flatten_nested_dicts(get_path(step, "output", "return_values", default=[])):
            for key, value in item.items():
                normalized_key = str(key)
                if normalized_key in {"HostSessionID", "SPSessionID"}:
                    merged[normalized_key] = format_session_id(value)
                elif self.is_column_key(normalized_key):
                    merged[self.column_key(normalized_key)] = value
                else:
                    merged[normalized_key] = value
        if self.object_name(step) in {"DATASTORE", "MBR"}:
            payload = self._find_first_payload(get_path(step, "output", default={}))
            if payload is not None:
                merged.setdefault("Data", payload)
        return merged

    def extract_set_values(self, step: dict[str, Any]) -> dict[str, Any]:
        """Flatten Set Values arguments into a column-value dictionary."""
        merged: dict[str, Any] = {}
        values = get_path(step, "input", "method", "args", "optional", "Values", default=[])
        if not isinstance(values, list):
            return merged
        for item in values:
            if isinstance(item, dict):
                for key, value in item.items():
                    merged[self.column_key(key)] = value
        return merged

    def column_key(self, value: Any) -> str:
        """Normalize table column identifiers to the compact lowercase form."""
        named_columns = {
            "rangestart": "3",
            "rangelength": "4",
            "readlockenabled": "5",
            "writelockenabled": "6",
            "readlocked": "7",
            "writelocked": "8",
            "lockonreset": "9",
            "activekey": "a",
            "nextkey": "b",
            "reencryptstate": "c",
            "reencryptrequest": "d",
            "namespaceid": "e",
            "nsid": "e",
            "lun": "e",
            "activedataremovalmechanism": "10",
            "dataremovalmechanism": "10",
            "removalmechanism": "10",
            "namespaceglobalrange": "f",
            "namespaceglobal": "f",
            "invokingid": "1",
            "methodid": "2",
            "isclass": "3",
            "authorityclass": "4",
            "class": "4",
            "enabled": "5",
            "trylimit": "5",
            "tries": "6",
            "credential": "a",
            "acl": "4",
            "ace": "4",
            "aces": "4",
            "acelist": "4",
            "log": "5",
            "addaceacl": "6",
            "removeaceacl": "7",
            "getaclacl": "8",
            "deletemethodacl": "9",
            "addacelog": "a",
            "removeacelog": "b",
            "getacllog": "c",
            "deletemethodlog": "d",
            "logto": "e",
        }
        normalized_name = self._normalize_key(value)
        if normalized_name in named_columns:
            return named_columns[normalized_name]
        text = str(value).strip().lower()
        if text.startswith("0x"):
            text = text[2:]
        text = text.lstrip("0") or "0"
        return text

    def is_column_key(self, value: Any) -> bool:
        """Return whether a return/set key looks like a table column id."""
        text = str(value).strip().lower()
        if text.startswith("0x"):
            text = text[2:]
        return bool(re.fullmatch(r"[0-9a-f]+", text))

    def normalize_read_result(self, value: Any) -> str:
        """Normalize media read output for equality comparisons."""
        text = str(value).strip()
        upper = text.upper()
        if upper.startswith("PATTERN "):
            return text.split(None, 1)[1].strip().upper()
        return upper

    def media_write_pattern(self, step: dict[str, Any]) -> str | None:
        """Return normalized media Write pattern, if present."""
        pattern = get_path(step, "input", "args", "pattern")
        if pattern is None:
            return None
        return self.normalize_read_result(pattern)

    def media_result_text(self, step: dict[str, Any]) -> str | None:
        """Return the dataset-level media command result text."""
        for path in (
            ("output", "result"),
            ("output", "args", "result"),
            ("output", "status"),
            ("output", "status_codes"),
            ("output", "error"),
        ):
            result = get_path(step, *path)
            if result is not None:
                return str(result).strip()
        return None

    def media_result_succeeded(self, step: dict[str, Any]) -> bool:
        """Return whether a media command output looks successful."""
        text = self.media_result_text(step)
        if text is None:
            return False
        normalized = text.strip().upper().replace("-", "_").replace(" ", "_")
        failure_tokens = {
            "FAIL",
            "FAILED",
            "ERROR",
            "DENIED",
            "LOCKED",
            "READ_LOCKED",
            "WRITE_LOCKED",
            "NOT_AUTHORIZED",
            "INVALID_PARAMETER",
        }
        if normalized in failure_tokens or any(token in normalized for token in ("ERROR", "DENIED", "LOCKED")):
            return False
        return True

    def media_result_failed(self, step: dict[str, Any]) -> bool:
        """Return whether a media command output explicitly looks failed."""
        text = self.media_result_text(step)
        if text is None:
            return True
        normalized = text.strip().upper().replace("-", "_").replace(" ", "_")
        return (
            normalized in {"FAIL", "FAILED", "ERROR", "DENIED", "LOCKED", "READ_LOCKED", "WRITE_LOCKED", "NOT_AUTHORIZED", "INVALID_PARAMETER"}
            or any(token in normalized for token in ("FAIL", "ERROR", "DENIED", "LOCKED", "NOT_AUTHORIZED", "INVALID_PARAMETER"))
        )

    def authentication_authority(self, step: dict[str, Any]) -> str | None:
        """Return the Authority argument used by Authenticate-like methods."""
        for key in ("HostSigningAuthority", "Authority", "SigningAuthority", "HostAuthority"):
            value = normalize_uid(self.method_arg(step, "optional", key))
            if value is not None:
                return value
            value = normalize_uid(self.method_arg(step, "required", key))
            if value is not None:
                return value
        return None

    def authentication_proof(self, step: dict[str, Any]) -> Any:
        """Return the Proof/Challenge payload used by Authenticate."""
        for key in ("Proof", "HostChallenge", "Challenge", "Credential", "PIN"):
            value = self.method_arg(step, "optional", key)
            if value is not None:
                return value
            value = self.method_arg(step, "required", key)
            if value is not None:
                return value
        return None

    def authenticate_result_success(self, step: dict[str, Any]) -> bool | None:
        """Return explicit Authenticate result boolean when encoded separately from method status."""
        values = self.extract_return_values(step)
        for key in ("Success", "Result", "Authenticated", "AuthResult"):
            if key in values:
                parsed = self.parse_bool(values[key])
                if parsed is not None:
                    return parsed
        parsed = self.parse_bool(get_path(step, "output", "result"))
        return parsed

    def authority_disabled(self, authority_uid: str | None) -> bool:
        if authority_uid is None:
            return False
        return getattr(self.state, "authority_enabled", {}).get(authority_uid) is False

    def authority_locked_out(self, authority_uid: str | None) -> bool:
        if authority_uid is None:
            return False
        limit = getattr(self.state, "authority_try_limits", {}).get(authority_uid)
        if limit is None or limit <= 0:
            return False
        attempts = getattr(self.state, "authority_failed_attempts", {}).get(authority_uid, 0)
        return attempts >= limit

    def cellblock_range(self, step: dict[str, Any]) -> tuple[int | None, int | None]:
        """Return the requested Cellblock column range."""
        cellblock = get_path(step, "input", "method", "args", "required", "Cellblock", default=[])
        if not isinstance(cellblock, list) or len(cellblock) < 2:
            return None, None
        return get_path(cellblock, 0, "startColumn"), get_path(cellblock, 1, "endColumn")

    def read_must_differ_previous(self, step: dict[str, Any]) -> tuple[bool, str | None]:
        """Return whether a media read must differ due to a range-specific key epoch change."""
        span = self.media_lba_span(step)
        if span is None:
            return False, None
        namespace_id = self.media_namespace_id(step)
        previous = getattr(self.state, "media_reads", {}).get(self.span_key(*span, namespace_id=namespace_id))
        if previous is None:
            return False, None
        if previous.key_uid is None:
            return False, previous.result
        current_range = self.locking_range_for_span(*span, namespace_id=namespace_id)
        current_key = current_range.key_uid if current_range is not None else previous.key_uid
        if current_key != previous.key_uid:
            return False, previous.result
        current_epoch = getattr(self.state, "media_key_epochs", {}).get(current_key, 0)
        return current_epoch != previous.key_epoch, previous.result

    def media_lba_span(self, step: dict[str, Any]) -> tuple[int, int] | None:
        """Return inclusive LBA span for media commands."""
        raw_lba = get_path(step, "input", "args", "LBA")
        if raw_lba is None:
            return None
        numbers = [self.parse_lba_int(item) for item in re.findall(r"[0-9A-Fa-fx]+", str(raw_lba))]
        numbers = [item for item in numbers if item is not None]
        if not numbers:
            return None
        if len(numbers) == 1:
            return numbers[0], numbers[0]
        return numbers[0], numbers[-1]

    def span_key(self, lba_start: int, lba_end: int, namespace_id: str = "global") -> str:
        """Return a stable key for an inclusive LBA span."""
        media_model = getattr(self.state, "media_model", None)
        if media_model is not None:
            return media_model.span_key(lba_start, lba_end, namespace_id)
        return f"{namespace_id}:{lba_start}:{lba_end}"

    def locking_range_for_span(self, lba_start: int, lba_end: int, namespace_id: str = "global") -> Any:
        """Resolve the most specific tracked locking range that covers the LBA span."""
        locking_model = getattr(self.state, "locking_model", None)
        if locking_model is not None:
            return locking_model.range_for_span(lba_start, lba_end, namespace_id=namespace_id)
        return None

    def media_span_classification(self, step: dict[str, Any]) -> Any:
        """Return LockingRangeModel's classification for the media command span."""
        span = self.media_lba_span(step)
        if span is None:
            return None
        locking_model = getattr(self.state, "locking_model", None)
        if locking_model is None:
            return None
        return locking_model.classify_span(*span, namespace_id=self.media_namespace_id(step))

    def media_span_uncertain_reason(self, step: dict[str, Any]) -> str | None:
        """Return why a media span should not be judged as a simple single-range case."""
        classification = self.media_span_classification(step)
        if classification is None:
            return "no_lba_span"
        if classification.covered_by_single_range:
            return None
        return classification.reason

    def media_locking_range_for_span(self, lba_start: int, lba_end: int, namespace_id: str = "global") -> Any:
        """Resolve a tracked range for media lock checks using only explicit geometry."""
        locking_model = getattr(self.state, "locking_model", None)
        if locking_model is not None:
            classification = locking_model.classify_span(lba_start, lba_end, namespace_id=namespace_id)
            if classification.covered_by_single_range:
                return classification.covering_range
        return None

    def media_lock_failure(self, step: dict[str, Any]) -> str | None:
        """Return whether a media Read/Write is blocked by tracked range lock state."""
        method = self.method_name(step)
        span = self.media_lba_span(step)
        if span is None:
            return None
        range_state = self.media_locking_range_for_span(*span, namespace_id=self.media_namespace_id(step))
        if range_state is None:
            return None
        if method == "READ" and range_state.read_lock_enabled is True and range_state.read_locked is True:
            return f"Read blocked by range {range_state.uid}."
        if method == "WRITE" and range_state.write_lock_enabled is True and range_state.write_locked is True:
            return f"Write blocked by range {range_state.uid}."
        return None

    def previous_write_for_read(self, step: dict[str, Any]) -> Any:
        """Return a previous write state that should still read back unchanged."""
        span = self.media_lba_span(step)
        if span is None:
            return None
        namespace_id = self.media_namespace_id(step)
        media_model = getattr(self.state, "media_model", None)
        previous = media_model.covering_write(*span, namespace_id=namespace_id) if media_model is not None else None
        if previous is None:
            previous = getattr(self.state, "media_writes", {}).get(self.span_key(*span, namespace_id=namespace_id))
        if previous is None:
            return None
        if previous.key_uid is None:
            return previous
        current_range = self.locking_range_for_span(*span, namespace_id=namespace_id)
        current_key = current_range.key_uid if current_range is not None else previous.key_uid
        if current_key != previous.key_uid:
            return None
        current_epoch = getattr(self.state, "media_key_epochs", {}).get(current_key, 0)
        if current_epoch != previous.key_epoch:
            return None
        return previous

    def parse_bool(self, value: Any) -> bool | None:
        """Parse protocol boolean-ish values."""
        if value is None:
            return None
        if isinstance(value, bool):
            return value
        parsed = self.parse_int(value)
        if parsed is not None:
            if parsed == 0:
                return False
            if parsed == 1:
                return True
        text = str(value).strip().lower()
        if text in {"true", "yes", "on"}:
            return True
        if text in {"false", "no", "off"}:
            return False
        return None

    def locking_range_geometry_violation(self, range_uid: str | None, values: dict[str, Any]) -> str | None:
        """Return a clear Locking range geometry violation for a proposed Set."""
        normalized_uid = normalize_uid(range_uid)
        if normalized_uid is None:
            return None
        if "3" not in values and "4" not in values:
            return None

        parsed_values: dict[str, int] = {}
        for column in ("3", "4"):
            if column not in values:
                continue
            parsed = self.parse_int(values[column])
            if parsed is None:
                return f"Locking Range column {column} must be numeric."
            parsed_values[column] = parsed

        current = getattr(self.state, "locking_ranges", {}).get(normalized_uid)
        start = parsed_values.get("3", current.range_start if current is not None else None)
        length = parsed_values.get("4", current.range_length if current is not None else None)

        if self.is_global_locking_range(normalized_uid):
            if start is not None and start != 0:
                return "Global Range RangeStart must be zero."
            if length is not None and length != 0:
                return "Global Range RangeLength must be zero."
            return None

        if start is not None and start < 0:
            return "Locking Range RangeStart must be non-negative."
        if length is not None and length < 0:
            return "Locking Range RangeLength must be non-negative."
        if start is not None:
            namespace_id = None
            if "e" in values:
                parsed_namespace = self.parse_int(values["e"])
                if parsed_namespace is not None:
                    namespace_id = "global" if parsed_namespace in {0, 0xFFFFFFFF} else str(parsed_namespace)
            alignment = self.range_alignment_violation(start, length, namespace_id=namespace_id)
            if alignment is not None:
                return alignment
        if start is not None and length is not None:
            end = start + length
            if end > UINT64_MAX:
                return "Locking Range RangeStart + RangeLength exceeded uint64."
            overlap = self.range_overlap_violation(normalized_uid, start, length, namespace_id=namespace_id)
            if overlap is not None:
                return overlap
        return None

    def range_alignment_violation(self, start: int, length: int | None, namespace_id: str | None = None) -> str | None:
        """Return Opal LockingInfo alignment violation when the needed facts are known."""
        locking_info = self._alignment_source(namespace_id)
        alignment_required = self.parse_bool(locking_info.get("7") or locking_info.get("alignment_required"))
        if alignment_required is not True:
            return None
        granularity = self.parse_int(locking_info.get("9") or locking_info.get("alignment_granularity"))
        lowest_aligned_lba = self.parse_int(locking_info.get("a") or locking_info.get("lowest_aligned_lba"))
        if granularity is None or granularity <= 0 or lowest_aligned_lba is None:
            return None
        if start != 0 and (start - lowest_aligned_lba) % granularity != 0:
            return "Locking Range RangeStart is not aligned to LockingInfo alignment requirements."
        if length is None or length == 0:
            return None
        if start == 0:
            length_alignment = (length - lowest_aligned_lba) % granularity
        else:
            length_alignment = length % granularity
        if length_alignment != 0:
            return "Locking Range RangeLength is not aligned to LockingInfo alignment requirements."
        return None

    def _alignment_source(self, namespace_id: str | None) -> dict[str, Any]:
        if namespace_id is not None:
            namespace_geometry = getattr(self.state, "discovery_features", {}).get("namespace_geometry", {})
            if isinstance(namespace_geometry, dict):
                geometry = namespace_geometry.get(namespace_id)
                if isinstance(geometry, dict):
                    return geometry
        return getattr(self.state, "locking_info", {})

    def is_global_locking_range(self, range_uid: str | None) -> bool:
        return range_uid == "0000080200000001"

    def range_overlap_violation(self, range_uid: str | None, start: int, length: int, namespace_id: str | None = None) -> str | None:
        if length <= 0:
            return None
        end = start + length
        own_uid = normalize_uid(range_uid)
        own_state = self.range_state_by_uid(own_uid)
        target_namespace = namespace_id if namespace_id is not None else (own_state.namespace_id if own_state is not None else None)
        for other in getattr(self.state, "locking_ranges", {}).values():
            if other.uid == own_uid or self.is_global_locking_range(other.uid):
                continue
            if target_namespace is not None and other.namespace_id != target_namespace:
                continue
            other_start = other.range_start
            other_length = other.range_length
            if other_start is None or other_length is None or other_length <= 0:
                continue
            other_end = other_start + other_length
            if start < other_end and other_start < end:
                return f"Locking Range geometry overlaps existing range {other.uid}."
        return None

    def locking_range_reencrypt_modification_violation(
        self,
        range_uid: str | None,
        values: dict[str, Any],
    ) -> str | None:
        """Return a re-encryption-state violation for a Locking Range Set."""
        normalized_uid = normalize_uid(range_uid)
        if normalized_uid is None:
            return None
        if "3" not in values and "4" not in values and "b" not in values and "d" not in values:
            return None

        global_range = self.global_locking_range()
        own_range = getattr(self.state, "locking_ranges", {}).get(normalized_uid)
        own_state = self.re_encrypt_state_name(own_range)
        global_state = self.re_encrypt_state_name(global_range)

        if ("3" in values or "4" in values) and ReEncryptStateModel.blocks_geometry_write(own_state):
            return f"Range geometry is not writable while ReEncryptState is {own_state}."
        if (
            ("3" in values or "4" in values)
            and not self.is_global_locking_range(normalized_uid)
            and ReEncryptStateModel.blocks_geometry_write(global_state)
        ):
            return f"Range geometry is not writable while Global Range ReEncryptState is {global_state}."
        if "b" in values and ReEncryptStateModel.blocks_next_key_write(own_state):
            return f"NextKey is not writable while ReEncryptState is {own_state}."
        if "d" in values:
            request = self.parse_int(values["d"])
            allowed, _next_state = ReEncryptStateModel.request_transition(own_state or ReEncryptStateModel.IDLE, request)
            if not allowed:
                return f"ReEncryptRequest {values['d']} is not valid while ReEncryptState is {own_state}."
        return None

    def genkey_reencrypt_violation(self, key_uid: str | None) -> str | None:
        """Return a violation when GenKey targets a key tied to non-IDLE re-encryption."""
        normalized_key = normalize_uid(key_uid)
        if normalized_key is None:
            return None
        for range_state in getattr(self.state, "locking_ranges", {}).values():
            if normalized_key not in {range_state.key_uid, range_state.next_key_uid}:
                continue
            state_name = self.re_encrypt_state_name(range_state)
            if ReEncryptStateModel.blocks_key_mutation(state_name):
                return f"Media key {normalized_key} is not writable while range {range_state.uid} ReEncryptState is {state_name}."
        return None

    def locking_delete_reencrypt_violation(self, range_uid: str | None) -> str | None:
        """Return a violation when deleting a Locking object is blocked by re-encryption."""
        normalized_uid = normalize_uid(range_uid)
        if normalized_uid is None:
            return None
        global_range = self.global_locking_range()
        global_state = self.re_encrypt_state_name(global_range)
        if (
            global_range is not None
            and not self.is_global_locking_range(normalized_uid)
            and ReEncryptStateModel.blocks_locking_object_delete(global_state, global_range=True)
        ):
            return f"Locking object delete is blocked while Global Range ReEncryptState is {global_state}."
        own_range = getattr(self.state, "locking_ranges", {}).get(normalized_uid)
        own_state = self.re_encrypt_state_name(own_range)
        if ReEncryptStateModel.blocks_locking_object_delete(own_state):
            return f"Locking object delete is blocked while ReEncryptState is {own_state}."
        return None

    def global_locking_range(self) -> Any:
        locking_model = getattr(self.state, "locking_model", None)
        if locking_model is not None:
            return locking_model.global_range()
        return getattr(self.state, "locking_ranges", {}).get("0000080200000001")

    def re_encrypt_state_name(self, range_state: Any) -> str | None:
        if range_state is None:
            return None
        return self.normalize_re_encrypt_state(getattr(range_state, "re_encrypt_state", None))

    def normalize_re_encrypt_state(self, value: Any) -> str | None:
        return ReEncryptStateModel.normalize(value, parse_int=self.parse_int)

    def parse_int(self, value: Any) -> int | None:
        """Parse protocol/table scalar integers, where zero-padded atoms are hexadecimal."""
        if value is None:
            return None
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, int):
            return value
        text = str(value).strip().replace(" ", "")
        if not text:
            return None
        try:
            if text.lower().startswith("0x"):
                return int(text, 16)
            if any(char in "ABCDEFabcdef" for char in text):
                return int(text, 16)
            if len(text) > 1 and text.startswith("0"):
                return int(text, 16)
            return int(text, 10)
        except ValueError:
            return None

    def parse_lba_int(self, value: Any) -> int | None:
        """Parse human-readable LBA values, keeping leading-zero decimals decimal."""
        if value is None:
            return None
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, int):
            return value
        text = str(value).strip().replace(" ", "")
        if not text:
            return None
        try:
            if text.lower().startswith("0x"):
                return int(text, 16)
            if any(char in "ABCDEFabcdef" for char in text):
                return int(text, 16)
            return int(text, 10)
        except ValueError:
            return None
