from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..spec_tables import ADMINS_AUTHORITY, ANYBODY_AUTHORITY, LOCKING_ADMIN_AUTHORITY, SID_AUTHORITY


def expand_authorities(authorities: set[str]) -> set[str]:
    """Expand directly authenticated authorities into modeled authority groups."""
    expanded = set(authorities)
    expanded.add(ANYBODY_AUTHORITY)
    if SID_AUTHORITY in expanded or LOCKING_ADMIN_AUTHORITY in expanded:
        expanded.add(ADMINS_AUTHORITY)
    return expanded


@dataclass
class ACERecord:
    uid: str
    authorities: set[str] = field(default_factory=set)
    operators: list[str] = field(default_factory=list)
    expression_tokens: list[str] = field(default_factory=list)
    columns: set[str] = field(default_factory=set)
    common_name: str | None = None
    raw_values: dict[str, Any] = field(default_factory=dict)

    def applies_to_columns(self, requested_columns: set[str]) -> bool:
        if not self.columns or not requested_columns:
            return True
        return requested_columns.issubset(self.columns)

    def is_satisfied(self, authenticated_authorities: set[str]) -> bool:
        if not self.authorities:
            return False
        expanded_authorities = expand_authorities(authenticated_authorities)
        if not self.operators:
            return bool(self.authorities & expanded_authorities)

        tokens = self.expression_tokens or [*self.authorities, *self.operators]
        stack: list[bool] = []
        postfix_valid = True
        for token in tokens:
            if token in {"AND", "OR"}:
                if len(stack) < 2:
                    postfix_valid = False
                    break
                right = stack.pop()
                left = stack.pop()
                stack.append(left and right if token == "AND" else left or right)
            elif token == "NOT":
                if not stack:
                    postfix_valid = False
                    break
                stack.append(not stack.pop())
            else:
                stack.append(token in expanded_authorities)
        if postfix_valid and len(stack) == 1:
            return stack[-1]
        if "AND" in self.operators:
            return self.authorities.issubset(expanded_authorities)
        if "NOT" in self.operators and len(self.authorities) == 1:
            return not bool(self.authorities & expanded_authorities)
        return bool(self.authorities & expanded_authorities)


@dataclass
class ACLAssociation:
    method: str
    object_name: str
    object_uid: str | None = None
    ace_uids: set[str] = field(default_factory=set)
    meta_acl_uids: dict[str, set[str]] = field(default_factory=dict)
    observed_complete: bool = False


@dataclass
class AccessControlModel:
    ace_records: dict[str, ACERecord] = field(default_factory=dict)
    associations: dict[tuple[str, str, str | None], ACLAssociation] = field(default_factory=dict)

    def learn_ace(self, record: ACERecord) -> None:
        current = self.ace_records.get(record.uid)
        if current is None:
            self.ace_records[record.uid] = record
            return
        current.authorities.update(record.authorities)
        if record.operators:
            current.operators = list(record.operators)
        if record.expression_tokens:
            current.expression_tokens = list(record.expression_tokens)
        if record.columns:
            current.columns.update(record.columns)
        if record.common_name is not None:
            current.common_name = record.common_name
        current.raw_values.update(record.raw_values)

    def add_association(self, method: str, object_name: str, ace_uid: str, object_uid: str | None = None) -> None:
        key = self._key(method, object_name, object_uid)
        association = self.associations.setdefault(key, ACLAssociation(method=key[0], object_name=key[1], object_uid=key[2]))
        association.ace_uids.add(ace_uid)

    def set_acl(self, method: str, object_name: str, ace_uids: set[str], object_uid: str | None = None) -> None:
        key = self._key(method, object_name, object_uid)
        association = self.associations.setdefault(key, ACLAssociation(method=key[0], object_name=key[1], object_uid=key[2]))
        association.ace_uids = set(ace_uids)
        association.observed_complete = True

    def remove_association(self, method: str, object_name: str, ace_uid: str, object_uid: str | None = None) -> None:
        association = self._association(method, object_name, object_uid)
        if association is not None:
            association.ace_uids.discard(ace_uid)

    def set_meta_acl(self, method: str, object_name: str, meta_method: str, ace_uids: set[str], object_uid: str | None = None) -> None:
        key = self._key(method, object_name, object_uid)
        association = self.associations.setdefault(key, ACLAssociation(method=key[0], object_name=key[1], object_uid=key[2]))
        association.meta_acl_uids[meta_method.upper()] = set(ace_uids)

    def is_allowed(
        self,
        *,
        authority: str | None,
        authorities: set[str] | None = None,
        method: str,
        object_name: str,
        object_uid: str | None = None,
        requested_columns: set[str],
    ) -> bool | None:
        association = self._association(method, object_name, object_uid)
        return self._is_allowed_for_acl(
            authority=authority,
            authorities=authorities,
            ace_uids=association.ace_uids if association is not None else None,
            observed_complete=association.observed_complete if association is not None else False,
            requested_columns=requested_columns,
        )

    def is_meta_allowed(
        self,
        *,
        authority: str | None,
        authorities: set[str] | None = None,
        target_method: str,
        object_name: str,
        object_uid: str | None = None,
        meta_method: str,
    ) -> bool | None:
        association = self._association(target_method, object_name, object_uid)
        if association is None:
            return None
        return self._is_allowed_for_acl(
            authority=authority,
            authorities=authorities,
            ace_uids=association.meta_acl_uids.get(meta_method.upper()),
            observed_complete=True,
            requested_columns=set(),
        )

    def _is_allowed_for_acl(
        self,
        *,
        authority: str | None,
        authorities: set[str] | None,
        ace_uids: set[str] | None,
        observed_complete: bool,
        requested_columns: set[str],
    ) -> bool | None:
        authenticated = set(authorities or set())
        if authority is not None:
            authenticated.add(authority)
        if ace_uids is None:
            return None
        any_known = False
        for ace_uid in ace_uids:
            record = self.ace_records.get(ace_uid)
            if record is None:
                continue
            any_known = True
            if record.applies_to_columns(requested_columns) and record.is_satisfied(authenticated):
                return True
        return False if any_known and observed_complete else None

    def acl_for(self, method: str, object_name: str, object_uid: str | None = None) -> set[str] | None:
        association = self._association(method, object_name, object_uid)
        if association is None:
            return None
        if not association.observed_complete and not association.ace_uids:
            return None
        return set(association.ace_uids)

    def delete_ace(self, ace_uid: str) -> None:
        self.ace_records.pop(ace_uid, None)
        for association in self.associations.values():
            association.ace_uids.discard(ace_uid)
            for meta_ace_uids in association.meta_acl_uids.values():
                meta_ace_uids.discard(ace_uid)

    def delete_method(self, method: str, object_name: str, object_uid: str | None = None) -> None:
        self.associations.pop(self._key(method, object_name, object_uid), None)
        if object_uid is None:
            self.associations.pop(self._key(method, object_name, None), None)

    def delete_object(self, object_name: str, object_uid: str | None = None) -> None:
        object_key = object_name.upper()
        for key, association in list(self.associations.items()):
            if association.object_name != object_key:
                continue
            if object_uid is not None and association.object_uid != object_uid:
                continue
            self.associations.pop(key, None)

    def _association(self, method: str, object_name: str, object_uid: str | None = None) -> ACLAssociation | None:
        exact = self.associations.get(self._key(method, object_name, object_uid))
        if exact is not None:
            return exact
        if object_uid is not None:
            return self.associations.get(self._key(method, object_name, None))
        return None

    def _key(self, method: str, object_name: str, object_uid: str | None = None) -> tuple[str, str, str | None]:
        return method.upper(), object_name.upper(), object_uid
