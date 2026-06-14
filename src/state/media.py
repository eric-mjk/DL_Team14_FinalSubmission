from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class MediaReadState:
    lba_start: int
    lba_end: int
    result: str
    key_uid: str | None = None
    key_epoch: int = 0
    namespace_id: str = "global"


@dataclass
class MediaWriteState:
    lba_start: int
    lba_end: int
    pattern: str
    key_uid: str | None = None
    key_epoch: int = 0
    namespace_id: str = "global"


@dataclass
class MediaModel:
    key_epochs: dict[str, int] = field(default_factory=dict)
    reads: dict[str, MediaReadState] = field(default_factory=dict)
    writes: dict[str, MediaWriteState] = field(default_factory=dict)

    @staticmethod
    def span_key(lba_start: int, lba_end: int, namespace_id: str = "global") -> str:
        return f"{namespace_id}:{lba_start}:{lba_end}"

    def ensure_key(self, key_uid: str | None) -> None:
        if key_uid is not None:
            self.key_epochs.setdefault(key_uid, 0)

    def bump_key_epoch(self, key_uid: str) -> None:
        self.key_epochs[key_uid] = self.key_epochs.get(key_uid, 0) + 1

    def bump_all_key_epochs(self, *, except_keys: set[str] | None = None) -> None:
        preserved = except_keys or set()
        known = set(self.key_epochs)
        for item in (*self.reads.values(), *self.writes.values()):
            if item.key_uid is not None:
                known.add(item.key_uid)
        for key_uid in known:
            if key_uid not in preserved:
                self.bump_key_epoch(key_uid)

    def key_epoch(self, key_uid: str | None) -> int:
        if key_uid is None:
            return 0
        return self.key_epochs.get(key_uid, 0)

    def remember_read(self, lba_start: int, lba_end: int, result: str, key_uid: str | None, namespace_id: str = "global") -> None:
        self.reads[self.span_key(lba_start, lba_end, namespace_id)] = MediaReadState(
            lba_start=lba_start,
            lba_end=lba_end,
            result=result,
            key_uid=key_uid,
            key_epoch=self.key_epoch(key_uid),
            namespace_id=namespace_id,
        )

    def remember_write(self, lba_start: int, lba_end: int, pattern: str, key_uid: str | None, namespace_id: str = "global") -> None:
        self.writes[self.span_key(lba_start, lba_end, namespace_id)] = MediaWriteState(
            lba_start=lba_start,
            lba_end=lba_end,
            pattern=pattern,
            key_uid=key_uid,
            key_epoch=self.key_epoch(key_uid),
            namespace_id=namespace_id,
        )

    def covering_write(self, lba_start: int, lba_end: int, namespace_id: str = "global") -> MediaWriteState | None:
        for write in reversed(list(self.writes.values())):
            if write.namespace_id == namespace_id and write.lba_start <= lba_start and lba_end <= write.lba_end:
                return write
        return None
