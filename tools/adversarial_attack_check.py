#!/usr/bin/env python3
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.solver import Solver  # noqa: E402
from tools import model_failure_hunt  # noqa: E402
from tools import mutation_check  # noqa: E402


PUBLIC_ROOT = Path("/workspace/myeongseok/dataset/testcases")
SYN_ROOT = Path("/workspace/Eric/ws/v6/customtest_84/synthetic_testcases")
MODEL_FAILURE_REGRESSION_IDS = frozenset(
    {
        "nonadmin_locking_get_protected_omitted_empty_list",
        "nonadmin_locking_get_protected_omitted_empty_dict",
        "set_success_empty_required_optional_return_values",
        "endsession_success_empty_required_optional_return_values",
        "activate_success_empty_required_optional_return_values",
        "genkey_success_empty_required_optional_return_values",
        "startsession_success_output_method_get",
        "get_success_output_method_set",
        "set_success_output_method_get_empty_payload",
        "endsession_success_output_method_get_empty_payload",
        "activate_success_output_method_get_empty_payload",
        "genkey_success_output_method_get_empty_payload",
    }
)


def load_case(root: Path, name: str) -> list[dict[str, Any]]:
    return json.loads((root / name).read_text())


def set_status(step: dict[str, Any], status: str) -> dict[str, Any]:
    updated = copy.deepcopy(step)
    updated.setdefault("input", {})["status_codes"] = status
    updated.setdefault("output", {})["status_codes"] = status
    return updated


def mutate_status(steps: list[dict[str, Any]], index: int, status: str = "NOT_AUTHORIZED") -> list[dict[str, Any]]:
    mutated = copy.deepcopy(steps)
    for step in mutated:
        if step.get("index") == index:
            step.setdefault("input", {})["status_codes"] = status
            step.setdefault("output", {})["status_codes"] = status
            return mutated
    raise KeyError(index)


def mutate_return_values(steps: list[dict[str, Any]], index: int, return_values: Any) -> list[dict[str, Any]]:
    mutated = copy.deepcopy(steps)
    for step in mutated:
        if step.get("index") == index:
            step.setdefault("output", {})["return_values"] = return_values
            return mutated
    raise KeyError(index)


def strip_uid_dict_names(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    mutated = copy.deepcopy(steps)

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            if "name" in value and any(key in value for key in ("uid", "UID", "Uid")):
                value.pop("name", None)
            for nested in list(value.values()):
                walk(nested)
        elif isinstance(value, list):
            for nested in value:
                walk(nested)

    walk(mutated)
    return mutated


def strip_method_names(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    mutated = copy.deepcopy(steps)
    for step in mutated:
        method = (step.get("input") or {}).get("method")
        if isinstance(method, dict):
            method.pop("name", None)
    return mutated


def public_target_attacks() -> list[dict[str, Any]]:
    dataset = mutation_check.load_dataset()
    labels = mutation_check.load_labels()
    cases: list[dict[str, Any]] = []
    for item in dataset:
        if labels.get(item["id"]) != "pass":
            continue
        for mutation_name, mutator in mutation_check.MUTATORS.items():
            mutated = mutator(item["steps"])
            if mutated is None:
                continue
            expected = "pass" if mutation_name in mutation_check.PASS_PRESERVING_MUTATIONS else "fail"
            cases.append(
                {
                    "id": f"public_{item['id']}_{mutation_name}",
                    "group": "public_target_mutation",
                    "expected": expected,
                    "steps": mutated,
                }
            )
    return cases


def intermediate_failure_attacks() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    def add(case_id: str, steps: list[dict[str, Any]], expected: str) -> None:
        cases.append({"id": case_id, "group": "intermediate_failure", "expected": expected, "steps": steps})

    add("failed_set_sid_does_not_update", mutate_status(load_case(SYN_ROOT, "syn_pass_03_sid_correct.json"), 5), "fail")
    add("failed_second_set_sid_does_not_update", mutate_status(load_case(SYN_ROOT, "syn_pass_16_cred_update_latest.json"), 8), "fail")
    add("failed_activate_does_not_activate", mutate_status(load_case(SYN_ROOT, "syn_pass_05_user1_correct.json"), 8), "fail")
    add("failed_enable_user_does_not_enable", mutate_status(load_case(SYN_ROOT, "syn_pass_05_user1_correct.json"), 12), "fail")
    add("failed_lock_set_does_not_lock_read_fail_bad", mutate_status(load_case(SYN_ROOT, "syn_pass_30_read_locked_error.json"), 11), "fail")
    add("failed_genkey_old_read_is_ok", mutate_status(load_case(SYN_ROOT, "syn_fail_08_genkey_read_old.json"), 15), "pass")
    add("failed_revertsp_does_not_deactivate", mutate_status(load_case(SYN_ROOT, "syn_pass_15_revertsp_session_fails.json"), 11), "fail")
    add("failed_createlog_no_duplicate", mutate_status(load_case(SYN_ROOT, "syn_fail_34_createlog_duplicate.json"), 8), "fail")

    base = load_case(SYN_ROOT, "syn_pass_03_sid_correct.json")
    failed_end = set_status(base[2], "FAIL")
    failed_end["index"] = 4.5
    set_step = copy.deepcopy(base[4])
    set_step["index"] = 5
    add("failed_endsession_keeps_session_for_set", base[:4] + [failed_end, set_step], "pass")
    return cases


def parser_invariance_attacks() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    sources = [
        ("public", PUBLIC_ROOT, sorted(PUBLIC_ROOT.glob("tc*.json"), key=lambda p: p.name)),
        ("synthetic", SYN_ROOT, sorted(SYN_ROOT.glob("*.json"), key=lambda p: p.name)),
    ]
    solver = Solver()
    for prefix, _root, paths in sources:
        data = [{"id": path.name, "steps": json.loads(path.read_text())} for path in paths]
        base_predictions = solver.predict(data)
        for item in data:
            cases.append(
                {
                    "id": f"{prefix}_{item['id']}_strip_uid_dict_names",
                    "group": "parser_invariance",
                    "expected": base_predictions[item["id"]],
                    "steps": strip_uid_dict_names(item["steps"]),
                }
            )
            cases.append(
                {
                    "id": f"{prefix}_{item['id']}_strip_method_names",
                    "group": "parser_invariance",
                    "expected": base_predictions[item["id"]],
                    "steps": strip_method_names(item["steps"]),
                }
            )
    return cases


def state_value_contradiction_attacks() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    def add(case_id: str, steps: list[dict[str, Any]], rationale: str) -> None:
        cases.append(
            {
                "id": case_id,
                "group": "state_value_contradiction",
                "expected": "fail",
                "rationale": rationale,
                "steps": steps,
            }
        )

    sid_flow = load_case(SYN_ROOT, "syn_pass_03_sid_correct.json")
    repeated_msid_get = copy.deepcopy(sid_flow[:2])
    wrong_msid_get = copy.deepcopy(sid_flow[1])
    wrong_msid_get["index"] = 3
    wrong_msid_get.setdefault("output", {})["return_values"] = [[{"3": "WRONG_MSID"}]]
    repeated_msid_get.append(wrong_msid_get)
    add(
        "msid_second_get_returns_wrong_known_pin",
        repeated_msid_get,
        "A second successful C_PIN_MSID Get must return the same PIN value learned from the first successful Get.",
    )
    add(
        "msid_get_missing_requested_pin_column",
        mutate_return_values(sid_flow[:2], 2, [[{"2": "CommonName"}]]),
        "A successful C_PIN_MSID Get for column 3 must return the requested PIN column.",
    )

    wrong_host_echo = mutate_return_values(
        sid_flow,
        7,
        {"required": {"HostSessionID": "00000002", "SPSessionID": "00006572"}, "optional": {}},
    )
    add(
        "startsession_success_wrong_host_session_echo",
        wrong_host_echo,
        "A successful StartSession SyncSession payload must echo the requested HostSessionID.",
    )

    tc9 = load_case(PUBLIC_ROOT, "tc9.json")
    add(
        "mbrcontrol_initial_get_wrong_default_enable",
        mutate_return_values(tc9[:15], 15, [[{"1": 1}, {"2": 0}]]),
        "Before MBRControl is modified, a successful Get must reflect the default Enable=False state.",
    )
    add(
        "mbrcontrol_initial_get_missing_done_column",
        mutate_return_values(tc9[:15], 15, [[{"1": 0}]]),
        "A successful MBRControl Get for columns 1-2 must return both requested columns.",
    )
    add(
        "mbrcontrol_post_set_get_wrong_enable",
        mutate_return_values(tc9, 27, [[{"1": 0}, {"2": 1}]]),
        "After successful MBRControl Set operations, a successful Get must reflect tracked Enable/Done state.",
    )
    add(
        "locking_global_get_wrong_range_start",
        mutate_return_values(
            tc9[:18],
            18,
            [[{"3": "0000000000000001"}, {"4": "0000000000000000"}, {"5": 0}, {"6": 0}, {"7": 0}, {"8": 0}]],
        ),
        "A successful Locking Global Get must reflect the tracked RangeStart.",
    )
    add(
        "locking_global_get_wrong_range_length",
        mutate_return_values(
            tc9[:18],
            18,
            [[{"3": "0000000000000000"}, {"4": "0000000000000001"}, {"5": 0}, {"6": 0}, {"7": 0}, {"8": 0}]],
        ),
        "A successful Locking Global Get must reflect the tracked RangeLength.",
    )
    add(
        "locking_global_get_missing_range_length",
        mutate_return_values(
            tc9[:18],
            18,
            [[{"3": "0000000000000000"}, {"5": 0}, {"6": 0}, {"7": 0}, {"8": 0}]],
        ),
        "A successful Locking Global Get for columns 3-8 must return the requested RangeLength column.",
    )
    add(
        "lockinginfo_get_missing_requested_maxranges",
        mutate_return_values(tc9[:12], 12, [[{"3": 1}]]),
        "A successful LockingInfo Get for column 4 must return the requested MaxRanges column.",
    )

    return cases


def session_continuity_attacks() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    def add(case_id: str, steps: list[dict[str, Any]], rationale: str) -> None:
        cases.append(
            {
                "id": case_id,
                "group": "session_continuity",
                "expected": "fail",
                "rationale": rationale,
                "steps": steps,
            }
        )

    sid_flow = load_case(SYN_ROOT, "syn_pass_03_sid_correct.json")
    wrong_sp_sync = copy.deepcopy(sid_flow[:1])
    sync_step = copy.deepcopy(sid_flow[0])
    sync_step["index"] = 2
    sync_step.setdefault("input", {}).setdefault("method", {})["name"] = "SyncSession"
    sync_step["input"]["method"]["args"] = {
        "required": {"HostSessionID": 1, "SPSessionID": "00009999"},
        "optional": {},
    }
    sync_step.setdefault("output", {})["return_values"] = {}
    sync_step["input"]["status_codes"] = "SUCCESS"
    sync_step["output"]["status_codes"] = "SUCCESS"
    wrong_sp_sync.append(sync_step)
    add(
        "syncsession_wrong_sp_session_id_after_start",
        wrong_sp_sync,
        "SyncSession must use the SPSessionID assigned by the successful StartSession response.",
    )

    return cases


def authorized_get_missing_columns_attacks() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    def add(case_id: str, steps: list[dict[str, Any]], rationale: str) -> None:
        cases.append(
            {
                "id": case_id,
                "group": "authorized_get_missing_columns",
                "expected": "fail",
                "rationale": rationale,
                "steps": steps,
            }
        )

    sid_flow = load_case(SYN_ROOT, "syn_pass_03_sid_correct.json")
    cpin_trylimit_get = copy.deepcopy(sid_flow[1])
    cpin_trylimit_get["index"] = 5
    cpin_trylimit_get["input"]["invoking_id"] = {"uid": "0000000B00000001", "name": "C_PIN", "type": None}
    cpin_trylimit_get["input"]["method"]["args"] = {
        "required": {"Cellblock": [{"startColumn": 5}, {"endColumn": 5}]},
        "optional": {},
    }
    cpin_trylimit_get["output"]["return_values"] = [[{"2": "CommonName"}]]
    add(
        "authorized_cpin_sid_get_missing_trylimit",
        sid_flow[:4] + [cpin_trylimit_get],
        "An authorized C_PIN Get for TryLimit column 5 must return the requested column on SUCCESS.",
    )

    user_flow = load_case(SYN_ROOT, "syn_pass_05_user1_correct.json")
    authority_enabled_get = copy.deepcopy(user_flow[11])
    authority_enabled_get["index"] = 12
    authority_enabled_get["input"]["method"]["name"] = "Get"
    authority_enabled_get["input"]["method"]["args"] = {
        "required": {"Cellblock": [{"startColumn": 5}, {"endColumn": 5}]},
        "optional": {},
    }
    authority_enabled_get["input"]["invoking_id"] = {"uid": "0000000900030001", "name": "Authority", "type": None}
    authority_enabled_get["output"]["return_values"] = [[{"4": "Users"}]]
    add(
        "authorized_authority_get_missing_enabled",
        user_flow[:11] + [authority_enabled_get],
        "An authorized Authority Get for Enabled column 5 must return the requested column on SUCCESS.",
    )

    access_control_get = copy.deepcopy(sid_flow[1])
    access_control_get["index"] = 5
    access_control_get["input"]["invoking_id"] = {"uid": "0000000700000001", "name": "AccessControl", "type": None}
    access_control_get["input"]["method"]["args"] = {
        "required": {"Cellblock": [{"startColumn": 3}, {"endColumn": 3}]},
        "optional": {},
    }
    access_control_get["output"]["return_values"] = [[{"1": "0000000B00000001"}]]
    add(
        "authorized_accesscontrol_get_missing_commonname",
        sid_flow[:4] + [access_control_get],
        "An authorized AccessControl Get for column 3 must return that requested column on SUCCESS.",
    )

    tc9 = load_case(PUBLIC_ROOT, "tc9.json")
    add(
        "sp_get_missing_lifecycle_col6",
        mutate_return_values(tc9[:8], 8, [[{"5": 1}]]),
        "A successful SP Get for lifecycle column 6 must return the requested column.",
    )

    return cases


def state_backed_table_contradiction_attacks() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    def add(case_id: str, steps: list[dict[str, Any]], rationale: str) -> None:
        cases.append(
            {
                "id": case_id,
                "group": "state_backed_table_contradiction",
                "expected": "fail",
                "rationale": rationale,
                "steps": steps,
            }
        )

    user_flow = load_case(SYN_ROOT, "syn_pass_05_user1_correct.json")
    authority_enabled_get = copy.deepcopy(user_flow[11])
    authority_enabled_get["index"] = 13
    authority_enabled_get["input"]["method"]["name"] = "Get"
    authority_enabled_get["input"]["method"]["args"] = {
        "required": {"Cellblock": [{"startColumn": 5}, {"endColumn": 5}]},
        "optional": {},
    }
    authority_enabled_get["input"]["invoking_id"] = {"uid": "0000000900030001", "name": "Authority", "type": None}
    authority_enabled_get["output"]["return_values"] = [[{"5": 0}]]
    add(
        "authority_enabled_wrong_after_successful_set",
        user_flow[:12] + [authority_enabled_get],
        "After a successful Authority.Enabled Set to true, a successful Get must not report false.",
    )

    return cases


def unexpected_return_payload_attacks() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    def add(case_id: str, steps: list[dict[str, Any]], rationale: str) -> None:
        cases.append(
            {
                "id": case_id,
                "group": "unexpected_return_payload",
                "expected": "fail",
                "rationale": rationale,
                "steps": steps,
            }
        )

    sid_flow = load_case(SYN_ROOT, "syn_pass_03_sid_correct.json")
    add(
        "set_success_with_unexpected_return_values",
        mutate_return_values(sid_flow[:5], 5, [[{"Result": "unexpected"}]]),
        "Set is a no-result method; SUCCESS must not include a return_values payload.",
    )
    add(
        "endsession_success_with_unexpected_return_values",
        mutate_return_values(sid_flow[:3], 3, [[{"Result": "unexpected"}]]),
        "EndSession is a no-result method; SUCCESS must not include a return_values payload.",
    )

    user_flow = load_case(SYN_ROOT, "syn_pass_05_user1_correct.json")
    add(
        "activate_success_with_unexpected_return_values",
        mutate_return_values(user_flow[:8], 8, [[{"Result": "unexpected"}]]),
        "Activate is a no-result method; SUCCESS must not include a return_values payload.",
    )

    genkey_flow = load_case(SYN_ROOT, "syn_fail_08_genkey_read_old.json")
    add(
        "genkey_success_with_unexpected_return_values",
        mutate_return_values(genkey_flow[:15], 15, [[{"Result": "unexpected"}]]),
        "GenKey is a no-result method; SUCCESS must not include a return_values payload.",
    )

    return cases


def authenticate_response_shape_attacks() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    auth_flow = load_case(SYN_ROOT, "syn_pass_38_sign_auth_proof.json")
    missing_result = copy.deepcopy(auth_flow[:3])
    missing_result[-1]["output"]["return_values"] = {}
    cases.append(
        {
            "id": "authenticate_success_missing_result",
            "group": "authenticate_response_shape",
            "expected": "fail",
            "rationale": "Authenticate with Proof is a response-bearing step; SUCCESS must include a boolean Result/Success field.",
            "steps": missing_result,
        }
    )

    return cases


def model_failure_regression_attacks() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for case in model_failure_hunt.build_candidates():
        if case["id"] not in MODEL_FAILURE_REGRESSION_IDS:
            continue
        regression = copy.deepcopy(case)
        regression["group"] = "model_failure_regression"
        cases.append(regression)
    return cases


def build_cases() -> list[dict[str, Any]]:
    return (
        public_target_attacks()
        + intermediate_failure_attacks()
        + parser_invariance_attacks()
        + state_value_contradiction_attacks()
        + session_continuity_attacks()
        + authorized_get_missing_columns_attacks()
        + state_backed_table_contradiction_attacks()
        + unexpected_return_payload_attacks()
        + authenticate_response_shape_attacks()
        + model_failure_regression_attacks()
    )


def write_cases(cases: list[dict[str, Any]], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    labels_path = out_dir / "labels.jsonl"
    if labels_path.exists():
        for line in labels_path.read_text().splitlines():
            if not line.strip():
                continue
            try:
                previous = json.loads(line)
            except json.JSONDecodeError:
                continue
            filename = previous.get("filename")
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
                "group": case["group"],
                "rationale": case.get("rationale"),
                "prediction": case.get("prediction"),
            }
        )
    labels_path.write_text("\n".join(json.dumps(item, sort_keys=True) for item in labels) + ("\n" if labels else ""))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", type=Path, default=None, help="Optional directory to write generated testcase JSON files.")
    parser.add_argument("--write-failures", type=Path, default=None, help="Optional directory to write only cases missed by the solver.")
    args = parser.parse_args()

    cases = build_cases()
    solver = Solver()
    misses = []
    missed_cases = []
    group_counts: dict[str, int] = {}
    group_misses: dict[str, int] = {}
    for case in cases:
        group_counts[case["group"]] = group_counts.get(case["group"], 0) + 1
        prediction = solver.predict_one(case["steps"])
        if prediction != case["expected"]:
            group_misses[case["group"]] = group_misses.get(case["group"], 0) + 1
            misses.append(
                {
                    "id": case["id"],
                    "group": case["group"],
                    "expected": case["expected"],
                    "prediction": prediction,
                }
            )
            missed_case = copy.deepcopy(case)
            missed_case["prediction"] = prediction
            missed_cases.append(missed_case)

    if args.write is not None:
        write_cases(cases, args.write)
    if args.write_failures is not None:
        write_cases(missed_cases, args.write_failures)

    print(
        json.dumps(
            {
                "total": len(cases),
                "passed": len(cases) - len(misses),
                "misses": len(misses),
                "groups": group_counts,
                "group_misses": group_misses,
                "miss_examples": misses[:50],
            },
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
