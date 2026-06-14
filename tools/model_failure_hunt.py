#!/usr/bin/env python3
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any, Callable


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.solver import Solver  # noqa: E402


PUBLIC_ROOT = Path("/workspace/myeongseok/dataset/testcases")
SYN_ROOT = Path("/workspace/Eric/ws/v6/customtest_84/synthetic_testcases")


def load_case(root: Path, name: str) -> list[dict[str, Any]]:
    return json.loads((root / name).read_text())


def add_case(
    cases: list[dict[str, Any]],
    *,
    case_id: str,
    group: str,
    expected: str,
    steps: list[dict[str, Any]],
    rationale: str,
) -> None:
    cases.append(
        {
            "id": case_id,
            "group": group,
            "expected": expected,
            "rationale": rationale,
            "steps": steps,
        }
    )


def mutate_step(steps: list[dict[str, Any]], index: int, mutator: Callable[[dict[str, Any]], None]) -> list[dict[str, Any]]:
    mutated = copy.deepcopy(steps)
    for step in mutated:
        if step.get("index") == index:
            mutator(step)
            return mutated
    raise KeyError(index)


def set_return_values(step: dict[str, Any], value: Any) -> None:
    step.setdefault("output", {})["return_values"] = value


def set_output_method(step: dict[str, Any], name: str) -> None:
    step.setdefault("output", {})["method"] = {
        "name": name,
        "uid": "00 00 00 06 00 00 00 16",
        "args": {"required": {}, "optional": {}},
    }


def drop_return_values(step: dict[str, Any]) -> None:
    step.setdefault("output", {}).pop("return_values", None)


def set_command_result(step: dict[str, Any], result: str) -> None:
    step.setdefault("output", {})["result"] = result
    step.setdefault("output", {}).setdefault("args", {})["result"] = result


def command_name(step: dict[str, Any]) -> str:
    return str((step.get("input") or {}).get("command") or "").strip().lower()


def set_method_args(step: dict[str, Any], required: dict[str, Any] | None = None, optional: dict[str, Any] | None = None) -> None:
    step.setdefault("input", {}).setdefault("method", {})["args"] = {
        "required": required or {},
        "optional": optional or {},
    }


def set_invoking_id(step: dict[str, Any], uid: str, name: str) -> None:
    step.setdefault("input", {})["invoking_id"] = {"uid": uid, "name": name, "type": None}


def cell_omit_pass_candidates() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    tc9 = load_case(PUBLIC_ROOT, "tc9.json")
    locking_get = copy.deepcopy(tc9[17])

    for suffix, payload in (
        ("empty_list", []),
        ("empty_dict", {}),
    ):
        step = copy.deepcopy(locking_get)
        set_return_values(step, payload)
        add_case(
            cases,
            case_id=f"nonadmin_locking_get_protected_omitted_{suffix}",
            group="cell_omit_pass",
            expected="pass",
            steps=tc9[:11] + [step],
            rationale=(
                "A non-admin LockingSP session may receive SUCCESS with protected Locking cells omitted "
                "rather than leaked."
            ),
        )

    return cases


def io_state_consistency_candidates() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    known_write_flow = load_case(SYN_ROOT, "syn_pass_28_write_read_same.json")
    write_index = next(idx for idx, step in enumerate(known_write_flow) if command_name(step) == "write")
    read_index = next(idx for idx, step in enumerate(known_write_flow) if idx > write_index and command_name(step) == "read")
    known_pattern = ((known_write_flow[write_index].get("input") or {}).get("args") or {}).get("pattern", "PLAINTEXT_DATA")
    failed_pattern = "PATTERN_B"

    failed_write = copy.deepcopy(known_write_flow[write_index])
    failed_write["index"] = known_write_flow[write_index]["index"] + 0.5
    failed_write.setdefault("input", {}).setdefault("args", {})["pattern"] = failed_pattern
    set_command_result(failed_write, "FAIL")

    failed_write_same = copy.deepcopy(known_write_flow[: write_index + 1])
    failed_read = copy.deepcopy(known_write_flow[read_index])
    failed_read["index"] = known_write_flow[read_index]["index"] + 1
    set_command_result(failed_read, f"Pattern {failed_pattern}")
    failed_write_same.extend([copy.deepcopy(failed_write), failed_read])
    add_case(
        cases,
        case_id="successful_write_then_failed_write_then_read_failed_pattern",
        group="io_state_consistency",
        expected="fail",
        steps=failed_write_same,
        rationale="After a known successful Write, a later failed Write must not replace media contents.",
    )

    failed_write_old = copy.deepcopy(known_write_flow[: write_index + 1])
    old_read = copy.deepcopy(known_write_flow[read_index])
    old_read["index"] = known_write_flow[read_index]["index"] + 1
    set_command_result(old_read, f"Pattern {known_pattern}")
    failed_write_old.extend([copy.deepcopy(failed_write), old_read])
    add_case(
        cases,
        case_id="successful_write_then_failed_write_then_read_old_pattern",
        group="io_state_consistency",
        expected="pass",
        steps=failed_write_old,
        rationale="After a failed Write, the previously successful data may still be read.",
    )

    for path in sorted(SYN_ROOT.glob("*read_locked_error*.json")):
        steps = load_case(path.parent, path.name)
        read_index = next((idx for idx, step in enumerate(steps) if command_name(step) == "read"), None)
        if read_index is None:
            continue

        zeroes = copy.deepcopy(steps[: read_index + 1])
        set_command_result(zeroes[-1], "00000000")
        add_case(
            cases,
            case_id=f"locked_read_returns_zeroes_{path.stem}",
            group="io_state_consistency",
            expected="pass",
            steps=zeroes,
            rationale="A locked Read may return zeroes instead of user data.",
        )

        leak = copy.deepcopy(steps[: read_index + 1])
        set_command_result(leak[-1], "SOME_DATA")
        add_case(
            cases,
            case_id=f"locked_read_returns_user_data_{path.stem}",
            group="io_state_consistency",
            expected="fail",
            steps=leak,
            rationale="A locked Read must not return user data.",
        )
        break

    return cases


def response_shape_sanity_candidates() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    sid_flow = load_case(SYN_ROOT, "syn_pass_03_sid_correct.json")
    empty_wrapper = {"required": {}, "optional": {}}

    add_case(
        cases,
        case_id="set_success_empty_return_values",
        group="response_shape_sanity",
        expected="pass",
        steps=mutate_step(sid_flow[:5], 5, lambda step: set_return_values(step, [])),
        rationale="A no-result Set may represent an empty payload as an empty list.",
    )
    add_case(
        cases,
        case_id="set_success_empty_required_optional_return_values",
        group="response_shape_sanity",
        expected="pass",
        steps=mutate_step(sid_flow[:5], 5, lambda step: set_return_values(step, empty_wrapper)),
        rationale="A no-result Set may represent an empty payload as required/optional empty maps.",
    )
    add_case(
        cases,
        case_id="set_success_absent_return_values",
        group="response_shape_sanity",
        expected="pass",
        steps=mutate_step(sid_flow[:5], 5, drop_return_values),
        rationale="A no-result Set may omit return_values entirely.",
    )
    add_case(
        cases,
        case_id="endsession_success_empty_required_optional_return_values",
        group="response_shape_sanity",
        expected="pass",
        steps=mutate_step(sid_flow[:3], 3, lambda step: set_return_values(step, empty_wrapper)),
        rationale="A no-result EndSession may represent an empty payload as required/optional empty maps.",
    )
    user_flow = load_case(SYN_ROOT, "syn_pass_05_user1_correct.json")
    add_case(
        cases,
        case_id="activate_success_empty_required_optional_return_values",
        group="response_shape_sanity",
        expected="pass",
        steps=mutate_step(user_flow[:8], 8, lambda step: set_return_values(step, empty_wrapper)),
        rationale="A no-result Activate may represent an empty payload as required/optional empty maps.",
    )
    genkey_flow = load_case(SYN_ROOT, "syn_fail_08_genkey_read_old.json")
    add_case(
        cases,
        case_id="genkey_success_empty_required_optional_return_values",
        group="response_shape_sanity",
        expected="pass",
        steps=mutate_step(genkey_flow[:15], 15, lambda step: set_return_values(step, empty_wrapper)),
        rationale="A no-result GenKey may represent an empty payload as required/optional empty maps.",
    )
    add_case(
        cases,
        case_id="get_requested_column_plus_extra",
        group="response_shape_sanity",
        expected="pass",
        steps=mutate_step(
            sid_flow[:2],
            2,
            lambda step: set_return_values(step, [[{"3": "MSID_INITIAL_VALUE"}, {"2": "CommonName"}]]),
        ),
        rationale="An authorized Get may return the requested column plus additional readable metadata.",
    )

    return cases


def access_control_leak_candidates() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    tc9 = load_case(PUBLIC_ROOT, "tc9.json")
    user_flow = load_case(SYN_ROOT, "syn_pass_05_user1_correct.json")

    authority_get = copy.deepcopy(user_flow[11])
    authority_get["index"] = 12
    authority_get["input"]["method"]["name"] = "Get"
    set_output_method(authority_get, "Get")
    set_method_args(authority_get, {"Cellblock": [{"startColumn": 5}, {"endColumn": 5}]})
    set_invoking_id(authority_get, "0000000900030001", "Authority")

    omitted = copy.deepcopy(authority_get)
    set_return_values(omitted, [])
    add_case(
        cases,
        case_id="unauthorized_authority_get_omitted_cells",
        group="access_control_leak",
        expected="pass",
        steps=tc9[:11] + [omitted],
        rationale="Unauthorized object-table cells may be omitted with SUCCESS.",
    )

    leaked = copy.deepcopy(authority_get)
    set_return_values(leaked, [[{"5": 1}]])
    add_case(
        cases,
        case_id="unauthorized_authority_get_leaks_enabled_cell",
        group="access_control_leak",
        expected="fail",
        steps=tc9[:11] + [leaked],
        rationale="Unauthorized object-table Get must not leak protected Authority.Enabled.",
    )

    return cases


def response_method_consistency_candidates() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    sid_flow = load_case(SYN_ROOT, "syn_pass_03_sid_correct.json")

    add_case(
        cases,
        case_id="startsession_success_output_method_get",
        group="response_method_consistency",
        expected="fail",
        steps=mutate_step(sid_flow[:1], 1, lambda step: set_output_method(step, "Get")),
        rationale="A successful StartSession response must be a SyncSession response.",
    )
    add_case(
        cases,
        case_id="get_success_output_method_set",
        group="response_method_consistency",
        expected="fail",
        steps=mutate_step(sid_flow[:2], 2, lambda step: set_output_method(step, "Set")),
        rationale="A successful Get response must not self-identify as a Set response.",
    )
    add_case(
        cases,
        case_id="set_success_output_method_get_empty_payload",
        group="response_method_consistency",
        expected="fail",
        steps=mutate_step(sid_flow[:5], 5, lambda step: set_output_method(step, "Get")),
        rationale="A successful Set response must not self-identify as a Get response.",
    )
    add_case(
        cases,
        case_id="endsession_success_output_method_get_empty_payload",
        group="response_method_consistency",
        expected="fail",
        steps=mutate_step(sid_flow[:3], 3, lambda step: set_output_method(step, "Get")),
        rationale="A successful EndSession response must not self-identify as a Get response.",
    )

    user_flow = load_case(SYN_ROOT, "syn_pass_05_user1_correct.json")
    add_case(
        cases,
        case_id="activate_success_output_method_get_empty_payload",
        group="response_method_consistency",
        expected="fail",
        steps=mutate_step(user_flow[:8], 8, lambda step: set_output_method(step, "Get")),
        rationale="A successful Activate response must not self-identify as a Get response.",
    )

    genkey_flow = load_case(SYN_ROOT, "syn_fail_08_genkey_read_old.json")
    add_case(
        cases,
        case_id="genkey_success_output_method_get_empty_payload",
        group="response_method_consistency",
        expected="fail",
        steps=mutate_step(genkey_flow[:15], 15, lambda step: set_output_method(step, "Get")),
        rationale="A successful GenKey response must not self-identify as a Get response.",
    )

    return cases


def build_candidates() -> list[dict[str, Any]]:
    return (
        cell_omit_pass_candidates()
        + io_state_consistency_candidates()
        + response_shape_sanity_candidates()
        + access_control_leak_candidates()
        + response_method_consistency_candidates()
    )


def write_cases(cases: list[dict[str, Any]], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    labels_path = out_dir / "labels.jsonl"
    if labels_path.exists():
        for line in labels_path.read_text().splitlines():
            if not line.strip():
                continue
            try:
                old_label = json.loads(line)
            except json.JSONDecodeError:
                continue
            filename = old_label.get("filename")
            if isinstance(filename, str) and filename.endswith(".json"):
                (out_dir / filename).unlink(missing_ok=True)

    labels = []
    for case in cases:
        filename = f"{case['id']}.json"
        (out_dir / filename).write_text(json.dumps(case["steps"], indent=2, sort_keys=True) + "\n")
        labels.append(
            {
                "filename": filename,
                "label": case["expected"],
                "prediction": case["prediction"],
                "group": case["group"],
                "rationale": case["rationale"],
            }
        )
    labels_path.write_text("\n".join(json.dumps(item, sort_keys=True) for item in labels) + ("\n" if labels else ""))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", type=Path, default=None, help="Write current solver failures to this directory.")
    args = parser.parse_args()

    solver = Solver()
    candidates = build_candidates()
    misses = []
    group_counts: dict[str, int] = {}
    group_misses: dict[str, int] = {}

    for case in candidates:
        group = case["group"]
        group_counts[group] = group_counts.get(group, 0) + 1
        prediction = solver.predict_one(case["steps"])
        if prediction == case["expected"]:
            continue
        missed = copy.deepcopy(case)
        missed["prediction"] = prediction
        misses.append(missed)
        group_misses[group] = group_misses.get(group, 0) + 1

    if args.write is not None:
        write_cases(misses, args.write)

    print(
        json.dumps(
            {
                "total_candidates": len(candidates),
                "misses": len(misses),
                "groups": group_counts,
                "group_misses": group_misses,
                "miss_examples": [
                    {
                        "id": case["id"],
                        "group": case["group"],
                        "expected": case["expected"],
                        "prediction": case["prediction"],
                    }
                    for case in misses[:50]
                ],
            },
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
