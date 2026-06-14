from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class CredentialStore:
    values: dict[str, str] = field(default_factory=dict)
    latest: str | None = None
    authority_values: dict[str, str] = field(default_factory=dict)
    credential_values: dict[str, str] = field(default_factory=dict)
    sp_scoped_values: dict[str, str] = field(default_factory=dict)

    def learn(
        self,
        key: str,
        credential: Any,
        *,
        authority_uid: str | None = None,
        credential_uid: str | None = None,
        spid: str | None = None,
        aliases: tuple[str, ...] = (),
    ) -> str:
        normalized = str(credential)
        self.values[key] = normalized
        for alias in aliases:
            self.values[alias] = normalized
        if authority_uid is not None:
            self.authority_values[authority_uid] = normalized
            self.values[authority_uid] = normalized
        if credential_uid is not None:
            self.credential_values[credential_uid] = normalized
            self.values[credential_uid] = normalized
        if spid is not None:
            self.sp_scoped_values[spid] = normalized
        self.latest = normalized
        return normalized

    def get(self, key: str | None) -> str | None:
        if key is None:
            return None
        return self.values.get(key)

    def resolve(
        self,
        *,
        authority_uid: str | None,
        credential_uid: str | None,
        spid: str | None,
        candidate_keys: list[str],
        allow_single_fallback: bool = False,
    ) -> str | None:
        if authority_uid is not None and authority_uid in self.authority_values:
            return self.authority_values[authority_uid]
        if credential_uid is not None and credential_uid in self.credential_values:
            return self.credential_values[credential_uid]
        if authority_uid is None and credential_uid is None and spid is not None and spid in self.sp_scoped_values:
            return self.sp_scoped_values[spid]
        for key in candidate_keys:
            credential = self.values.get(key)
            if credential is not None:
                return credential
        if allow_single_fallback and len(set(self.values.values())) == 1:
            return next(iter(self.values.values()))
        return None
