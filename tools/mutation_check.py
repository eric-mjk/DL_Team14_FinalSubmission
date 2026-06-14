#!/usr/bin/env python3
from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def load_dotenv(path: Path) -> None:
    """Load simple KEY=VALUE environment files without overriding the shell."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


load_dotenv(ROOT / ".env")

from src.solver import Solver  # noqa: E402


DATASET_ROOT = Path(os.environ.get("DATASET_DIR", "/workspace/dataset"))
DATASET_DIR = DATASET_ROOT / "testcases"
LABEL_PATH = Path(os.environ.get("LABEL_PATH", DATASET_ROOT / "label.jsonl"))


def case_number(path: Path) -> int:
    """Return the numeric testcase prefix for sorting."""
    return int(path.stem.removeprefix("tc").split("_")[0])


def load_dataset() -> list[dict[str, Any]]:
    """Load public testcases in evaluation order."""
    return [
        {"id": path.name, "steps": json.loads(path.read_text())}
        for path in sorted(DATASET_DIR.glob("tc*.json"), key=case_number)
    ]


def load_labels() -> dict[str, str]:
    """Load public labels keyed by filename."""
    labels: dict[str, str] = {}
    for line in LABEL_PATH.read_text().splitlines():
        if line.strip():
            record = json.loads(line)
            labels[record["filename"]] = record["label"].strip().lower()
    return labels


def get_path(value: Any, *path: Any, default: Any = None) -> Any:
    """Read a nested dict/list path."""
    current = value
    for key in path:
        if isinstance(current, dict):
            current = current.get(key, default)
        elif isinstance(current, list) and isinstance(key, int) and 0 <= key < len(current):
            current = current[key]
        else:
            return default
    return current


def set_path(value: Any, path: tuple[Any, ...], new_value: Any) -> bool:
    """Set a nested dict/list path when it already exists."""
    current = value
    for key in path[:-1]:
        if isinstance(current, dict) and key in current:
            current = current[key]
        elif isinstance(current, list) and isinstance(key, int) and 0 <= key < len(current):
            current = current[key]
        else:
            return False
    last = path[-1]
    if isinstance(current, dict) and last in current:
        current[last] = new_value
        return True
    if isinstance(current, list) and isinstance(last, int) and 0 <= last < len(current):
        current[last] = new_value
        return True
    return False


def method_name(step: dict[str, Any]) -> str:
    return str(get_path(step, "input", "method", "name", default=get_path(step, "input", "command", default=""))).upper()


def object_name(step: dict[str, Any]) -> str:
    return str(get_path(step, "input", "invoking_id", "name", default="")).upper()


def mutate_status(steps: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    """Flip a successful target status to NOT_AUTHORIZED."""
    mutated = copy.deepcopy(steps)
    target = mutated[-1]
    if get_path(target, "output", "status_codes") != "SUCCESS":
        return None
    set_path(target, ("output", "status_codes"), "NOT_AUTHORIZED")
    return mutated


def mutate_host_challenge(steps: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    """Corrupt target HostChallenge when present."""
    mutated = copy.deepcopy(steps)
    target = mutated[-1]
    challenge = get_path(target, "input", "method", "args", "optional", "HostChallenge")
    if challenge is None:
        return None
    set_path(target, ("input", "method", "args", "optional", "HostChallenge"), f"{challenge}X")
    return mutated


def mutate_spid(steps: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    """Route a target StartSession to the other known SP."""
    mutated = copy.deepcopy(steps)
    target = mutated[-1]
    spid = get_path(target, "input", "method", "args", "required", "SPID")
    if spid not in {"0000020500000001", "0000020500000002"}:
        return None
    replacement = "0000020500000002" if spid == "0000020500000001" else "0000020500000001"
    set_path(target, ("input", "method", "args", "required", "SPID"), replacement)
    return mutated


def mutate_empty_return_values(steps: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    """Remove target return values for successful Get-like responses."""
    mutated = copy.deepcopy(steps)
    target = mutated[-1]
    if get_path(target, "output", "status_codes") != "SUCCESS":
        return None
    if method_name(target) != "GET":
        return None
    set_path(target, ("output", "return_values"), [])
    return mutated


def mutate_set_column(steps: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    """Replace the first target Set column with an invalid-looking column."""
    mutated = copy.deepcopy(steps)
    target = mutated[-1]
    values = get_path(target, "input", "method", "args", "optional", "Values")
    if not isinstance(values, list) or not values or not isinstance(values[0], dict):
        return None
    first_value = next(iter(values[0].values()))
    values[0].clear()
    values[0]["ff"] = first_value
    return mutated


def mutate_uid_family(steps: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    """Move a known target object to a conflicting UID table family."""
    mutated = copy.deepcopy(steps)
    target = mutated[-1]
    name = object_name(target)
    replacements = {
        "LOCKING": "0000080600030001",
        "K_AES_256": "0000080200030001",
        "K_AES_128": "0000080200030001",
        "MBRCONTROL": "0000080200000001",
        "C_PIN": "0000080200030001",
        "AUTHORITY": "0000000B00030001",
    }
    replacement = replacements.get(name)
    if replacement is None:
        return None
    set_path(target, ("input", "invoking_id", "uid"), replacement)
    if get_path(target, "output", "status_codes") == "SUCCESS":
        return mutated
    return None


def mutate_object_name_removed(steps: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    """Remove object name so solver must rely on UID-family inference."""
    mutated = copy.deepcopy(steps)
    target = mutated[-1]
    uid = get_path(target, "input", "invoking_id", "uid")
    name = get_path(target, "input", "invoking_id", "name")
    if uid is None or not name:
        return None
    set_path(target, ("input", "invoking_id", "name"), None)
    return mutated


def mutate_invalid_row_uid(steps: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    """Change target row within the same known table family to a likely invalid row."""
    mutated = copy.deepcopy(steps)
    target = mutated[-1]
    name = object_name(target)
    replacements = {
        "LOCKINGINFO": "0000080100000002",
        "SP": "00000205000000FF",
        "C_PIN": "0000000B0000FFFF",
        "AUTHORITY": "000000090000FFFF",
        "MBRCONTROL": "0000080300000002",
    }
    replacement = replacements.get(name)
    if replacement is None:
        return None
    if get_path(target, "output", "status_codes") != "SUCCESS":
        return None
    set_path(target, ("input", "invoking_id", "uid"), replacement)
    return mutated


def mutate_cellblock_range(steps: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    """Replace target Cellblock with a range outside modeled readable columns."""
    mutated = copy.deepcopy(steps)
    target = mutated[-1]
    cellblock = get_path(target, "input", "method", "args", "required", "Cellblock")
    if not isinstance(cellblock, list) or len(cellblock) < 2:
        return None
    if get_path(target, "output", "status_codes") != "SUCCESS":
        return None
    set_path(target, ("input", "method", "args", "required", "Cellblock"), [{"startColumn": 255}, {"endColumn": 255}])
    return mutated


def mutate_unsupported_method(steps: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    """Change a known read-only metadata Get target to Set."""
    mutated = copy.deepcopy(steps)
    target = mutated[-1]
    if method_name(target) != "GET":
        return None
    if object_name(target) not in {"SP", "LOCKINGINFO", "K_AES_256", "K_AES_128"}:
        return None
    if get_path(target, "output", "status_codes") != "SUCCESS":
        return None
    set_path(target, ("input", "method", "name"), "Set")
    args = get_path(target, "input", "method", "args")
    if isinstance(args, dict):
        args.setdefault("optional", {})["Values"] = [{"1": 1}]
    return mutated


def mutate_session_scope(steps: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    """Corrupt target HostSessionID/SPSessionID to simulate stale session routing."""
    mutated = copy.deepcopy(steps)
    target = mutated[-1]
    if method_name(target) in {"STARTSESSION", "PROPERTIES"}:
        return None
    required = get_path(target, "input", "method", "args", "required")
    optional = get_path(target, "input", "method", "args", "optional")
    if not isinstance(required, dict) and not isinstance(optional, dict):
        return None
    changed = False
    for section_name, section in (("required", required), ("optional", optional)):
        if not isinstance(section, dict):
            continue
        if "HostSessionID" in section:
            section["HostSessionID"] = "DEADBEEF"
            changed = True
        if "SPSessionID" in section:
            section["SPSessionID"] = "DEADBEEF"
            changed = True
    return mutated if changed else None


MUTATORS: dict[str, Callable[[list[dict[str, Any]]], list[dict[str, Any]] | None]] = {
    "flip_status": mutate_status,
    "bad_host_challenge": mutate_host_challenge,
    "wrong_spid": mutate_spid,
    "empty_return_values": mutate_empty_return_values,
    "bad_set_column": mutate_set_column,
    "wrong_uid_family": mutate_uid_family,
    "object_name_removed": mutate_object_name_removed,
    "invalid_row_uid": mutate_invalid_row_uid,
    "bad_cellblock_range": mutate_cellblock_range,
    "unsupported_method": mutate_unsupported_method,
    "bad_session_scope": mutate_session_scope,
}

PASS_PRESERVING_MUTATIONS = {"object_name_removed"}


def main() -> None:
    dataset = load_dataset()
    labels = load_labels()
    solver = Solver()
    total = 0
    caught = 0
    misses: list[dict[str, str]] = []

    for item in dataset:
        if labels.get(item["id"]) != "pass":
            continue
        for name, mutator in MUTATORS.items():
            mutated_steps = mutator(item["steps"])
            if mutated_steps is None:
                continue
            total += 1
            expected = "pass" if name in PASS_PRESERVING_MUTATIONS else "fail"
            prediction = solver.predict_one(mutated_steps)
            if prediction == expected:
                caught += 1
            else:
                misses.append({"id": item["id"], "mutation": name, "expected": expected, "prediction": prediction})

    rate = 100.0 * caught / total if total else 0.0
    print(json.dumps({"caught": caught, "total": total, "rate": rate, "misses": misses}, indent=2))


if __name__ == "__main__":
    main()
