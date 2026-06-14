from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..utils import canonical_session_id, get_path


@dataclass
class SessionState:
    spid: str | None = None
    authority: str | None = None
    authenticated_authorities: set[str] = field(default_factory=set)
    authenticated: bool = False
    host_session_id: str | None = None
    sp_session_id: str | None = None


@dataclass
class SessionRegistry:
    current: SessionState = field(default_factory=SessionState)
    by_host_id: dict[str, SessionState] = field(default_factory=dict)
    by_sp_id: dict[str, SessionState] = field(default_factory=dict)

    def remember(self, session: SessionState) -> None:
        host_key = canonical_session_id(session.host_session_id)
        sp_key = canonical_session_id(session.sp_session_id)
        if host_key is not None:
            self.by_host_id[host_key] = session
        if sp_key is not None:
            self.by_sp_id[sp_key] = session

    def active_sessions(self) -> tuple[SessionState, ...]:
        by_identity: dict[int, SessionState] = {}
        for session in (*self.by_host_id.values(), *self.by_sp_id.values()):
            by_identity[id(session)] = session
        return tuple(by_identity.values())

    def active_session_count(self) -> int:
        return len(self.active_sessions())

    def resolve_step(self, step: dict[str, Any]) -> SessionState | None:
        required = get_path(step, "input", "method", "args", "required", default={})
        optional = get_path(step, "input", "method", "args", "optional", default={})
        for args in (required, optional):
            if not isinstance(args, dict):
                continue
            host_key = canonical_session_id(args.get("HostSessionID"))
            if host_key is not None and host_key in self.by_host_id:
                return self.by_host_id[host_key]
            sp_key = canonical_session_id(args.get("SPSessionID"))
            if sp_key is not None and sp_key in self.by_sp_id:
                return self.by_sp_id[sp_key]
        return None

    def select_for_step(self, step: dict[str, Any]) -> None:
        session = self.resolve_step(step)
        if session is not None:
            self.current = session

    def forget_for_step(self, step: dict[str, Any]) -> None:
        session = self.resolve_step(step) or self.current
        host_key = canonical_session_id(session.host_session_id)
        sp_key = canonical_session_id(session.sp_session_id)
        if host_key is not None:
            self.by_host_id.pop(host_key, None)
        if sp_key is not None:
            self.by_sp_id.pop(sp_key, None)
        if session == self.current:
            self.current = SessionState()
