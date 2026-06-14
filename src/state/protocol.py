from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .credentials import CredentialStore
from .acl import AccessControlModel
from .locking import LockingRangeModel, LockingRangeState
from .media import MediaModel, MediaReadState, MediaWriteState
from .sessions import SessionRegistry, SessionState


@dataclass
class ProtocolState:
    session_registry: SessionRegistry = field(default_factory=SessionRegistry)
    credential_store: CredentialStore = field(default_factory=CredentialStore)
    access_control: AccessControlModel = field(default_factory=AccessControlModel)
    locking_model: LockingRangeModel = field(default_factory=LockingRangeModel)
    media_model: MediaModel = field(default_factory=MediaModel)
    activated_sps: set[str] = field(default_factory=set)
    object_values: dict[str, dict[str, Any]] = field(default_factory=dict)
    object_reads: dict[str, dict[str, Any]] = field(default_factory=dict)
    locking_info: dict[str, Any] = field(default_factory=dict)
    max_sessions: int | None = None
    ata_security: dict[str, Any] = field(default_factory=dict)
    last_sp_uid_read: str | None = None
    pre_genkey_read_result: str | None = None
    genkey_effective: bool = False
    last_genkey_attempt_status: str = ""
    transaction_depth: int = 0
    transaction_snapshots: list[dict[str, Any]] = field(default_factory=list)
    max_transaction_limit: int | None = None
    transaction_session_aborted: bool = False
    transaction_abort_count: int = 0
    revert_operation: dict[str, Any] | None = None
    active_data_removal_mechanism: Any = None
    vendor_lifecycle: dict[str, Any] = field(default_factory=dict)
    non_rollback_object_values: dict[str, dict[str, Any]] = field(default_factory=dict)
    non_rollback_object_reads: dict[str, dict[str, Any]] = field(default_factory=dict)
    discovery_features: dict[str, Any] = field(default_factory=dict)
    unsupported_methods: set[tuple[str, str]] = field(default_factory=set)
    unsupported_features: set[str] = field(default_factory=set)
    namespace_locking_enabled: bool = False
    namespace_global_ranges: dict[str, str] = field(default_factory=dict)
    datastore: dict[str, dict[str, Any]] = field(default_factory=dict)
    byte_tables: dict[str, dict[str, Any]] = field(default_factory=dict)
    package_blobs: dict[str, dict[str, Any]] = field(default_factory=dict)
    acl_permissions: set[tuple[str, str, str]] = field(default_factory=set)
    table_rows: dict[str, list[str]] = field(default_factory=dict)
    table_limits: dict[str, dict[str, int | None]] = field(default_factory=dict)
    next_cursors: dict[str, int] = field(default_factory=dict)
    log_entries: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    log_targets: dict[tuple[str, str, str | None], set[str]] = field(default_factory=dict)
    authority_enabled: dict[str, bool] = field(default_factory=dict)
    authority_try_limits: dict[str, int] = field(default_factory=dict)
    authority_failed_attempts: dict[str, int] = field(default_factory=dict)
    authority_classes: dict[str, set[str]] = field(default_factory=dict)
    authority_is_class: set[str] = field(default_factory=set)

    @property
    def session(self) -> SessionState:
        return self.session_registry.current

    @session.setter
    def session(self, value: SessionState) -> None:
        self.session_registry.current = value

    @property
    def sessions_by_host_id(self) -> dict[str, SessionState]:
        return self.session_registry.by_host_id

    @property
    def sessions_by_sp_id(self) -> dict[str, SessionState]:
        return self.session_registry.by_sp_id

    @property
    def credentials(self) -> dict[str, str]:
        return self.credential_store.values

    @property
    def latest_credential(self) -> str | None:
        return self.credential_store.latest

    @latest_credential.setter
    def latest_credential(self, value: str | None) -> None:
        self.credential_store.latest = value

    @property
    def locking_ranges(self) -> dict[str, LockingRangeState]:
        return self.locking_model.ranges

    @property
    def media_key_epochs(self) -> dict[str, int]:
        return self.media_model.key_epochs

    @property
    def media_reads(self) -> dict[str, MediaReadState]:
        return self.media_model.reads

    @property
    def media_writes(self) -> dict[str, MediaWriteState]:
        return self.media_model.writes
