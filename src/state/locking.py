from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class LockingRangeState:
    uid: str
    namespace_id: str = "global"
    range_start: int | None = None
    range_length: int | None = None
    read_lock_enabled: bool | None = None
    write_lock_enabled: bool | None = None
    read_locked: bool | None = None
    write_locked: bool | None = None
    key_uid: str | None = None
    next_key_uid: str | None = None
    re_encrypt_state: str | None = None
    lock_on_reset: bool | None = None
    lock_on_reset_events: set[str] | None = None
    namespace_global_range: bool | None = None


class ReEncryptStateModel:
    IDLE = "IDLE"
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    COMPLETED = "COMPLETED"
    PAUSED = "PAUSED"

    STATES_BY_VALUE = {
        1: IDLE,
        2: PENDING,
        3: ACTIVE,
        4: COMPLETED,
        5: PAUSED,
    }

    @classmethod
    def normalize(cls, value: Any, parse_int: Callable[[Any], int | None] | None = None) -> str | None:
        if value is None:
            return None
        if isinstance(value, str):
            text = value.strip().upper()
            if not text:
                return None
            for name in cls.STATES_BY_VALUE.values():
                if name in text:
                    return name
        parsed = parse_int(value) if parse_int is not None else None
        if parsed is None:
            try:
                parsed = int(str(value).strip(), 0)
            except (TypeError, ValueError):
                parsed = None
        if parsed is not None:
            return cls.STATES_BY_VALUE.get(parsed, str(parsed))
        return str(value).strip().upper()

    @classmethod
    def is_idle(cls, value: Any) -> bool:
        return value in {None, cls.IDLE}

    @classmethod
    def blocks_geometry_write(cls, value: Any) -> bool:
        return not cls.is_idle(value)

    @classmethod
    def blocks_next_key_write(cls, value: Any) -> bool:
        return not cls.is_idle(value)

    @classmethod
    def blocks_key_mutation(cls, value: Any) -> bool:
        return not cls.is_idle(value)

    @classmethod
    def blocks_locking_object_delete(cls, value: Any, *, global_range: bool = False) -> bool:
        if global_range:
            return not cls.is_idle(value)
        return value == cls.ACTIVE

    @classmethod
    def request_transition(cls, current: Any, request: int | None) -> tuple[bool, str | None]:
        if request == 1:
            return current == cls.IDLE, cls.PENDING
        if request == 2:
            return current in {cls.COMPLETED, cls.PAUSED}, cls.IDLE
        if request == 3:
            return current == cls.PAUSED, cls.IDLE
        if request == 4:
            return current == cls.PAUSED, cls.PENDING
        if request == 5:
            return current in {cls.ACTIVE, cls.PENDING}, cls.PAUSED
        return False, None


@dataclass(frozen=True)
class SpanClassification:
    lba_start: int
    lba_end: int
    covering_range: LockingRangeState | None = None
    overlapping_ranges: tuple[LockingRangeState, ...] = ()
    covered_by_single_range: bool = False
    crosses_multiple_ranges: bool = False
    partially_uncovered: bool = False
    fully_uncovered: bool = False
    only_global_range_applies: bool = False
    reason: str = "unclassified"


@dataclass
class LockingRangeModel:
    ranges: dict[str, LockingRangeState] = field(default_factory=dict)

    def key_for(self, range_uid: str, namespace_id: str = "global") -> str:
        return f"{namespace_id}:{range_uid}"

    def get_or_create(self, range_uid: str, namespace_id: str = "global") -> LockingRangeState:
        key = self.key_for(range_uid, namespace_id)
        range_state = self.ranges.get(key)
        if range_state is None:
            range_state = LockingRangeState(uid=range_uid, namespace_id=namespace_id, key_uid=self.default_key_for_range(range_uid))
            self.ranges[key] = range_state
        return range_state

    def update_values(
        self,
        range_uid: str,
        values: dict[str, Any],
        parse_int: Callable[[Any], int | None],
        parse_bool: Callable[[Any], bool | None],
        normalize_re_encrypt_state: Callable[[Any], str | None],
        namespace_id: str = "global",
    ) -> LockingRangeState:
        range_state = self.get_or_create(range_uid, namespace_id)
        if "3" in values:
            range_state.range_start = parse_int(values["3"])
        if "4" in values:
            range_state.range_length = parse_int(values["4"])
        if "5" in values:
            range_state.read_lock_enabled = parse_bool(values["5"])
        if "6" in values:
            range_state.write_lock_enabled = parse_bool(values["6"])
        if "7" in values:
            range_state.read_locked = parse_bool(values["7"])
        if "8" in values:
            range_state.write_locked = parse_bool(values["8"])
        if "a" in values:
            range_state.key_uid = values["a"]
        if "b" in values:
            range_state.next_key_uid = values["b"]
        if "c" in values:
            range_state.re_encrypt_state = normalize_re_encrypt_state(values["c"])
        if "d" in values:
            request = parse_int(values["d"])
            allowed, next_state = ReEncryptStateModel.request_transition(range_state.re_encrypt_state, request)
            if allowed:
                if request == 2:
                    range_state.key_uid = range_state.next_key_uid
                    range_state.next_key_uid = None
                range_state.re_encrypt_state = next_state
        if "9" in values:
            range_state.lock_on_reset = parse_bool(values["9"])
            range_state.lock_on_reset_events = self._parse_reset_events(values["9"])
        if "e" in values:
            parsed_namespace = parse_int(values["e"])
            if parsed_namespace is not None:
                range_state.namespace_id = self.namespace_key(parsed_namespace)
        if "f" in values:
            range_state.namespace_global_range = parse_bool(values["f"])
        return range_state

    def move_namespace(self, range_uid: str, namespace_id: str) -> LockingRangeState:
        existing_key = None
        existing_state = None
        for key, item in self.ranges.items():
            if item.uid == range_uid:
                existing_key = key
                existing_state = item
                break
        if existing_state is None:
            return self.get_or_create(range_uid, namespace_id)
        if existing_key == self.key_for(range_uid, namespace_id):
            existing_state.namespace_id = namespace_id
            return existing_state
        self.ranges.pop(existing_key, None)
        existing_state.namespace_id = namespace_id
        self.ranges[self.key_for(range_uid, namespace_id)] = existing_state
        return existing_state

    def deassign(self, range_uid: str, *, keep_key: bool = False) -> LockingRangeState:
        range_state = self.move_namespace(range_uid, "global")
        range_state.namespace_global_range = False
        range_state.range_start = None
        range_state.range_length = None
        range_state.read_lock_enabled = None
        range_state.write_lock_enabled = None
        range_state.read_locked = None
        range_state.write_locked = None
        if not keep_key:
            range_state.key_uid = self.default_key_for_range(range_uid)
            range_state.next_key_uid = None
        return range_state

    def ensure_range_for_key(self, key_uid: str) -> LockingRangeState | None:
        for range_state in self.ranges.values():
            if range_state.key_uid == key_uid:
                return range_state
        range_uid = self.default_range_for_key(key_uid)
        if range_uid is None:
            return None
        range_state = self.get_or_create(range_uid)
        range_state.key_uid = key_uid
        return range_state

    def range_for_span(self, lba_start: int, lba_end: int, *, allow_single_key_fallback: bool = True, namespace_id: str = "global") -> LockingRangeState | None:
        matches = self.ranges_covering_span(lba_start, lba_end, include_global=False, namespace_id=namespace_id)
        if matches:
            return sorted(matches, key=lambda item: item.range_length or 0)[0]
        if not allow_single_key_fallback:
            return None
        keyed_ranges = [item for item in self.ranges.values() if item.key_uid is not None and item.namespace_id == namespace_id]
        if len(keyed_ranges) == 1:
            return keyed_ranges[0]
        return None

    def classify_span(self, lba_start: int, lba_end: int, namespace_id: str = "global") -> SpanClassification:
        if lba_end < lba_start:
            lba_start, lba_end = lba_end, lba_start

        covering = self.ranges_covering_span(lba_start, lba_end, include_global=False, namespace_id=namespace_id)
        if covering:
            range_state = sorted(covering, key=lambda item: item.range_length or 0)[0]
            return SpanClassification(
                lba_start=lba_start,
                lba_end=lba_end,
                covering_range=range_state,
                overlapping_ranges=tuple(covering),
                covered_by_single_range=True,
                reason="covered_by_single_range",
            )

        overlaps = self.ranges_overlapping_span(lba_start, lba_end, include_global=False, namespace_id=namespace_id)
        global_range = self.global_range(namespace_id)
        if len(overlaps) > 1:
            return SpanClassification(
                lba_start=lba_start,
                lba_end=lba_end,
                overlapping_ranges=tuple(overlaps),
                crosses_multiple_ranges=True,
                partially_uncovered=not self._intervals_cover_span(overlaps, lba_start, lba_end),
                reason="crosses_multiple_ranges",
            )
        if len(overlaps) == 1:
            return SpanClassification(
                lba_start=lba_start,
                lba_end=lba_end,
                overlapping_ranges=tuple(overlaps),
                partially_uncovered=True,
                reason="partially_uncovered",
            )
        if global_range is not None:
            return SpanClassification(
                lba_start=lba_start,
                lba_end=lba_end,
                covering_range=global_range,
                overlapping_ranges=(global_range,),
                only_global_range_applies=True,
                reason="only_global_range_applies",
            )
        return SpanClassification(
            lba_start=lba_start,
            lba_end=lba_end,
            fully_uncovered=True,
            reason="fully_uncovered",
        )

    def ranges_covering_span(self, lba_start: int, lba_end: int, *, include_global: bool, namespace_id: str = "global") -> list[LockingRangeState]:
        matches = []
        for range_state in self.ranges.values():
            if range_state.namespace_id != namespace_id:
                continue
            if not include_global and self.is_global_range(range_state.uid):
                continue
            start = range_state.range_start
            length = range_state.range_length
            if start is None or length is None or length <= 0:
                continue
            if start <= lba_start and lba_end < start + length:
                matches.append(range_state)
        return matches

    def ranges_overlapping_span(self, lba_start: int, lba_end: int, *, include_global: bool, namespace_id: str = "global") -> list[LockingRangeState]:
        matches = []
        for range_state in self.ranges.values():
            if range_state.namespace_id != namespace_id:
                continue
            if not include_global and self.is_global_range(range_state.uid):
                continue
            start = range_state.range_start
            length = range_state.range_length
            if start is None or length is None or length <= 0:
                continue
            end = start + length - 1
            if start <= lba_end and lba_start <= end:
                matches.append(range_state)
        return sorted(matches, key=lambda item: (item.range_start or 0, item.range_length or 0))

    def global_range(self, namespace_id: str = "global") -> LockingRangeState | None:
        direct = self.ranges.get(self.key_for("0000080200000001", namespace_id))
        if direct is not None:
            return direct
        for range_state in self.ranges.values():
            if range_state.namespace_id == namespace_id and self.is_global_range(range_state.uid):
                return range_state
        return None

    @staticmethod
    def is_global_range(range_uid: str | None) -> bool:
        return range_uid == "0000080200000001"

    @staticmethod
    def _intervals_cover_span(ranges: list[LockingRangeState], lba_start: int, lba_end: int) -> bool:
        cursor = lba_start
        intervals = []
        for range_state in ranges:
            start = range_state.range_start
            length = range_state.range_length
            if start is None or length is None or length <= 0:
                continue
            intervals.append((start, start + length - 1))
        for start, end in sorted(intervals):
            if end < cursor:
                continue
            if start > cursor:
                return False
            cursor = max(cursor, end + 1)
            if cursor > lba_end:
                return True
        return cursor > lba_end

    @staticmethod
    def default_key_for_range(range_uid: str) -> str | None:
        if len(range_uid) < 16 or not range_uid.startswith("00000802"):
            return None
        return "00000806" + range_uid[8:]

    @staticmethod
    def default_range_for_key(key_uid: str) -> str | None:
        if len(key_uid) < 16 or not (key_uid.startswith("00000805") or key_uid.startswith("00000806")):
            return None
        return "00000802" + key_uid[8:]

    @staticmethod
    def namespace_key(value: int | str | None) -> str:
        if value is None:
            return "global"
        try:
            parsed = int(str(value), 0)
        except ValueError:
            return str(value)
        if parsed in {0, 0xFFFFFFFF}:
            return "global"
        return str(parsed)

    @staticmethod
    def _parse_reset_events(value: Any) -> set[str] | None:
        if value is None or isinstance(value, bool):
            return None
        text = str(value).upper()
        events = {
            token
            for token in ("COMRESET", "POWERCYCLE", "POWER", "TPERRESET", "NVMERESET", "SCSIRESET", "HARDRESET")
            if token in text.replace("_", "").replace("-", "").replace(" ", "")
        }
        return events or None
