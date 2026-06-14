#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def configure_mode(full_solver: bool) -> None:
    os.environ.setdefault("USE_EXPECTED_OUTCOME_ENGINE", "0")
    os.environ.setdefault("USE_EVIDENCE_BUILDER", "1")
    os.environ.setdefault("USE_HARD_JUDGER", "1")
    os.environ["USE_LLM_JUDGER"] = "1" if full_solver else "0"
    os.environ.setdefault("MAX_NEW_TOKENS", "16")


def method_step(
    method: str,
    object_name: str | None,
    uid: str | None,
    *,
    required: dict[str, Any] | None = None,
    optional: dict[str, Any] | None = None,
    status: str = "SUCCESS",
    return_values: Any = None,
    index: int = 1,
) -> dict[str, Any]:
    return {
        "index": index,
        "input": {
            "method": {
                "name": method,
                "args": {
                    "required": required or {},
                    "optional": optional or {},
                },
            },
            "invoking_id": {
                "uid": uid,
                "name": object_name,
                "type": None,
            },
        },
        "output": {
            "return_values": [] if return_values is None else return_values,
            "status_codes": status,
        },
    }


def method_step_with_nsid(
    method: str,
    object_name: str | None,
    uid: str | None,
    nsid: int,
    *,
    required: dict[str, Any] | None = None,
    optional: dict[str, Any] | None = None,
    status: str = "SUCCESS",
    return_values: Any = None,
    index: int = 1,
) -> dict[str, Any]:
    step = method_step(
        method,
        object_name,
        uid,
        required=required,
        optional=optional,
        status=status,
        return_values=return_values,
        index=index,
    )
    step["input"]["nsid"] = nsid
    return step


def read_step(*, result: str, index: int = 1) -> dict[str, Any]:
    return {
        "index": index,
        "input": {
            "command": "Read",
            "args": {"LBA": "100-101"},
            "invoking_id": {"uid": None, "name": "", "type": None},
        },
        "output": {"args": {"result": result}},
    }


def media_step(command: str, *, lba: str = "100-101", nsid: int | None = None, result: str = "PATTERN AA", pattern: str | None = None, index: int = 1) -> dict[str, Any]:
    args: dict[str, Any] = {"LBA": lba}
    if pattern is not None:
        args["pattern"] = pattern
    input_data: dict[str, Any] = {
        "command": command,
        "args": args,
        "invoking_id": {"uid": None, "name": "", "type": None},
    }
    if nsid is not None:
        input_data["nsid"] = nsid
    return {
        "index": index,
        "input": input_data,
        "output": {"args": {"result": result}},
    }


def transaction_step(
    control: str,
    *,
    host_status: int | str | None = None,
    response_status: int | str = 0,
    index: int = 1,
) -> dict[str, Any]:
    input_control: dict[str, Any] = {"type": control}
    if host_status is not None:
        input_control["status"] = host_status
    return {
        "index": index,
        "input": {
            "transaction_control": input_control,
            "invoking_id": {"uid": None, "name": "", "type": None},
        },
        "output": {
            "transaction_control": {"status": response_status},
        },
    }


def numeric_transaction_step(
    token: int | str,
    *,
    host_status: int | str | None = None,
    response_token: int | str | None = None,
    response_status: int | str = 0,
    index: int = 1,
) -> dict[str, Any]:
    input_token: dict[str, Any] = {"code": token}
    if host_status is not None:
        input_token["status"] = host_status
    return {
        "index": index,
        "input": {
            "packet": {
                "atoms": [
                    {
                        "controlToken": input_token,
                    }
                ]
            },
            "invoking_id": {"uid": None, "name": "", "type": None},
        },
        "output": {
            "packet": {
                "atoms": [
                    {
                        "controlToken": {
                            "code": response_token if response_token is not None else token,
                            "status": response_status,
                        }
                    }
                ]
            }
        },
    }


def raw_token_stream_step(tokens: list[int | str | dict[str, Any]], *, status: str = "SUCCESS", index: int = 1) -> dict[str, Any]:
    return {
        "index": index,
        "input": {
            "packet": {
                "tokens": tokens,
            },
            "invoking_id": {"uid": None, "name": "", "type": None},
        },
        "output": {"status_codes": status},
    }


def method_with_raw_tokens(
    method: str,
    object_name: str,
    uid: str,
    tokens: list[int | str | dict[str, Any]],
    *,
    status: str = "SUCCESS",
    return_values: Any = None,
    index: int = 1,
) -> dict[str, Any]:
    step = method_step(method, object_name, uid, status=status, return_values=return_values, index=index)
    step["input"]["packet"] = {"tokens": tokens}
    return step


def host_interface_get_step(
    *,
    security_protocol: int | str = 0x01,
    comid: int | str = 1,
    transfer_length: int | str = 4,
    payload: str = "AABBCCDD",
    command: str = "IF-SEND",
    interface: str = "SCSI",
    status: str = "SUCCESS",
    index: int = 1,
) -> dict[str, Any]:
    step = method_step(
        "Get",
        "C_PIN",
        "00 00 00 0B 00 00 84 02",
        required={"Cellblock": [{"startColumn": 3}, {"endColumn": 3}]},
        status=status,
        return_values=[{"3": "secret"}] if status == "SUCCESS" else [],
        index=index,
    )
    step["input"]["host_interface"] = {
        "interface": interface,
        "command": command,
        "security_protocol": security_protocol,
        "sp_specific": comid,
        "transfer_length": transfer_length,
        "payload": payload,
    }
    return step


def discovery_descriptor(code: int, body: list[int], version: int = 1) -> list[int]:
    return [(code >> 8) & 0xFF, code & 0xFF, (version & 0x0F) << 4, len(body), *body]


def discovery_payload(*descriptors: list[int]) -> str:
    body = [byte for descriptor in descriptors for byte in descriptor]
    header = [0] * 48
    length = 44 + len(body)
    header[0:4] = list(length.to_bytes(4, "big"))
    header[4:8] = [0, 0, 0, 1]
    return bytes(header + body).hex()


def u16(value: int) -> list[int]:
    return list(value.to_bytes(2, "big"))


def u32(value: int) -> list[int]:
    return list(value.to_bytes(4, "big"))


def u64(value: int) -> list[int]:
    return list(value.to_bytes(8, "big"))


def discovery_properties_step(payload: str, *, nsid: int | None = None, index: int = 1) -> dict[str, Any]:
    step = method_step(
        "Properties",
        "Session Manager UID",
        "00 00 00 00 00 00 00 FF",
        status="SUCCESS",
        return_values=[],
        index=index,
    )
    step["output"]["payload"] = payload
    if nsid is not None:
        step["input"]["nsid"] = nsid
    return step


def assert_discovery_decoder_covers_extended_descriptors() -> None:
    from src.protocol_facts import ProtocolFacts
    from src.state import ProtocolState

    payload = discovery_payload(
        discovery_descriptor(0x0201, u32(4) + [0x00, 0x05] + [0x00] * 6),
        discovery_descriptor(0x0202, u16(2) + u32(0xA0000) + u32(4) + [0x00, 0x00]),
        discovery_descriptor(0x0304, u16(0x1001) + u16(2) + [0x01] + u16(1) + u16(2) + [0xFF, 0x00] + [0x00] * 5),
        discovery_descriptor(0x0402, [0x11] + [0x00] * 3),
        discovery_descriptor(0x0404, [0x01, 0x01, 0x06, 0x07] + u16(3) + u16(4) + u16(5) + [0x00] * 4 + u16(6) + [0x00] * 12),
        discovery_descriptor(0xC001, [0xAA, 0xBB, 0xCC, 0xDD]),
    )
    facts = ProtocolFacts(ProtocolState())
    features = facts.discovery_features_from_step(discovery_properties_step(payload))
    expected = {
        "single_user_mode_supported": True,
        "datastore_supported": True,
        "ruby_supported": True,
        "block_sid_supported": True,
        "data_removal_supported": True,
    }
    for key, value in expected.items():
        if features.get(key) != value:
            raise AssertionError(f"discovery {key}: expected {value}, got {features.get(key)}")
    if features.get("single_user_mode_locking_objects_supported") != 4:
        raise AssertionError("single user mode locking object count was not decoded")
    if features.get("datastore_max_tables") != 2 or features.get("datastore_alignment") != 4:
        raise AssertionError("DataStore descriptor fields were not decoded")
    if features.get("base_comid") != 0x1001 or features.get("num_comids") != 2:
        raise AssertionError("Ruby profile ComID fields were not decoded")
    if features.get("sid_value_state") != 1 or features.get("sid_blocked_state") is not True:
        raise AssertionError("Block SID descriptor fields were not decoded")
    if features.get("data_removal_mechanism_mask") != 0x06 or features.get("data_removal_times", {}).get("bit5") != 6:
        raise AssertionError("Data Removal descriptor fields were not decoded")
    if 0xC001 not in features.get("vendor_feature_codes", []):
        raise AssertionError("vendor descriptor code was not preserved")
    vendor_step = method_step(
        "Properties",
        "Session Manager UID",
        "00 00 00 00 00 00 00 FF",
        status="SUCCESS",
        return_values=[{"Description": "Western Digital TCG/ISE switchable SED; PSID Revert returns ISE mode and regenerates encryption key"}],
    )
    vendor_features = facts.discovery_features_from_step(vendor_step)
    if vendor_features.get("vendor_name") != "WesternDigital":
        raise AssertionError("well-known vendor name was not detected from Discovery text")
    if vendor_features.get("tcg_ise_switchable") is not True or vendor_features.get("psid_revert_supported") is not True:
        raise AssertionError("vendor TCG/ISE PSID lifecycle text was not decoded")


def assert_core_method_universe_helpers() -> None:
    from src.protocol_facts import ProtocolFacts
    from src.state import ProtocolState

    facts = ProtocolFacts(ProtocolState())
    if facts._method_name_from_acl_arg("00 00 00 06 00 00 00 16") != "GET":
        raise AssertionError("Core MethodID UID 0x16 should decode as GET")
    if facts._method_name_from_acl_arg("00 00 00 06 00 00 00 17") != "SET":
        raise AssertionError("Core MethodID UID 0x17 should decode as SET")
    if facts._method_name_from_acl_arg("00 00 00 06 00 00 00 0B") != "DELETEMETHOD":
        raise AssertionError("Core MethodID UID 0x0B should decode as DeleteMethod")
    if facts._method_name_from_acl_arg("00 00 00 06 00 00 0A 01") != "ADDLOG":
        raise AssertionError("Core MethodID UID 0x0A01 should decode as AddLog")


def admin_session_step(index: int = 1) -> dict[str, Any]:
    return method_step(
        "StartSession",
        "Session Manager UID",
        "00 00 00 00 00 00 00 FF",
        required={"SPID": "0000020500000001", "HostSessionID": 1},
        status="SUCCESS",
        return_values=[{"HostSessionID": "00000001", "SPSessionID": "00000002"}],
        index=index,
    )


def cases() -> list[tuple[str, list[dict[str, Any]], str]]:
    return [
        (
            "unknown vendor object success is plausible",
            [
                method_step(
                    "Get",
                    "VendorTable",
                    "00 00 FE ED 00 00 00 01",
                    status="SUCCESS",
                    return_values=[{"1": 1}],
                )
            ],
            "pass",
        ),
        (
            "known table inferred from UID invalid row fails",
            [
                method_step(
                    "Get",
                    None,
                    "00 00 08 01 00 00 00 02",
                    status="SUCCESS",
                    return_values=[{"7": 1}],
                )
            ],
            "fail",
        ),
        (
            "unsupported known method fails",
            [
                method_step(
                    "Set",
                    "MethodID",
                    "00 00 00 06 00 00 00 01",
                    optional={"Values": [{"1": 1}]},
                    status="SUCCESS",
                )
            ],
            "fail",
        ),
        (
            "Core Next over MethodID succeeds with returned row UID",
            [
                method_step(
                    "Next",
                    "MethodID",
                    "00 00 00 06 00 00 00 16",
                    status="SUCCESS",
                    return_values=[{"UID": "00 00 00 06 00 00 00 17"}],
                )
            ],
            "pass",
        ),
        (
            "Core Next explicit end-of-table empty response is allowed",
            [
                method_step(
                    "Next",
                    "MethodID",
                    "00 00 00 06 00 00 00 16",
                    status="SUCCESS",
                    return_values=[],
                    index=1,
                )
            ],
            "pass",
        ),
        (
            "Core CreateRow is forbidden on MethodID table",
            [
                method_step(
                    "CreateRow",
                    "MethodID",
                    "00 00 00 06 00 00 00 00",
                    optional={"Values": [{"1": "VendorMethod"}]},
                    status="SUCCESS",
                    return_values=[{"UID": "00 00 00 06 00 00 FF 01"}],
                    index=1,
                )
            ],
            "fail",
        ),
        (
            "Core DeleteRow is forbidden on AccessControl table",
            [
                method_step(
                    "DeleteRow",
                    "AccessControl",
                    "00 00 00 07 00 00 00 01",
                    status="SUCCESS",
                    index=1,
                )
            ],
            "fail",
        ),
        (
            "Core CreateTable rejects impossible MinSize MaxSize parameters",
            [
                method_step(
                    "CreateTable",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"MinSize": 8, "MaxSize": 2},
                    status="SUCCESS",
                    return_values=[{"UID": "00 00 00 01 00 00 80 01"}],
                    index=1,
                )
            ],
            "fail",
        ),
        (
            "Core GetFreeRows recognized with returned count",
            [
                method_step(
                    "GetFreeRows",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    status="SUCCESS",
                    return_values=[{"Rows": 3}],
                    index=1,
                )
            ],
            "pass",
        ),
        (
            "Core GetFreeRows over fixed MethodID catalog rejects wrong free count",
            [
                method_step(
                    "GetFreeRows",
                    "MethodID",
                    "00 00 00 06 00 00 00 16",
                    status="SUCCESS",
                    return_values=[{"Count": 1}],
                    index=1,
                )
            ],
            "fail",
        ),
        (
            "Core CreateTable and CreateRow drive exact Next row ordering",
            [
                method_step(
                    "CreateTable",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    optional={"NewTableName": "AuditTable", "MaxRows": 2},
                    status="SUCCESS",
                    return_values=[{"UID": "00 00 10 00 00 00 00 10"}],
                    index=1,
                ),
                method_step(
                    "CreateRow",
                    "AuditTable",
                    "00 00 10 00 00 00 00 10",
                    optional={"TableUID": "00 00 10 00 00 00 00 10", "Values": [{"1": "row1"}]},
                    status="SUCCESS",
                    return_values=[{"UID": "00 00 10 00 00 00 00 11"}],
                    index=2,
                ),
                method_step(
                    "Next",
                    "Table",
                    "00 00 10 00 00 00 00 10",
                    status="SUCCESS",
                    return_values=[{"UID": "00 00 10 00 00 00 00 11"}],
                    index=3,
                ),
            ],
            "pass",
        ),
        (
            "Core Next wrong row fails when table row ordering is known",
            [
                method_step(
                    "CreateTable",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    optional={"NewTableName": "AuditTable", "MaxRows": 2},
                    status="SUCCESS",
                    return_values=[{"UID": "00 00 10 00 00 00 00 20"}],
                    index=1,
                ),
                method_step(
                    "CreateRow",
                    "AuditTable",
                    "00 00 10 00 00 00 00 20",
                    optional={"TableUID": "00 00 10 00 00 00 00 20", "Values": [{"1": "row1"}]},
                    status="SUCCESS",
                    return_values=[{"UID": "00 00 10 00 00 00 00 21"}],
                    index=2,
                ),
                method_step(
                    "Next",
                    "Table",
                    "00 00 10 00 00 00 00 20",
                    status="SUCCESS",
                    return_values=[{"UID": "00 00 10 00 00 00 00 22"}],
                    index=3,
                ),
            ],
            "fail",
        ),
        (
            "Core CreateRow over table capacity fails",
            [
                method_step(
                    "CreateTable",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    optional={"NewTableName": "AuditTable", "MaxRows": 1},
                    status="SUCCESS",
                    return_values=[{"UID": "00 00 10 00 00 00 00 30"}],
                    index=1,
                ),
                method_step(
                    "CreateRow",
                    "AuditTable",
                    "00 00 10 00 00 00 00 30",
                    optional={"TableUID": "00 00 10 00 00 00 00 30", "Values": [{"1": "row1"}]},
                    status="SUCCESS",
                    return_values=[{"UID": "00 00 10 00 00 00 00 31"}],
                    index=2,
                ),
                method_step(
                    "CreateRow",
                    "AuditTable",
                    "00 00 10 00 00 00 00 30",
                    optional={"TableUID": "00 00 10 00 00 00 00 30", "Values": [{"1": "row2"}]},
                    status="SUCCESS",
                    return_values=[{"UID": "00 00 10 00 00 00 00 32"}],
                    index=3,
                ),
            ],
            "fail",
        ),
        (
            "Core SetPackage and GetPackage read back package bytes",
            [
                method_step(
                    "SetPackage",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    optional={"PackageID": "AuditPackage", "Data": "AABBCCDD"},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "GetPackage",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    optional={"PackageID": "AuditPackage"},
                    status="SUCCESS",
                    return_values=[{"Data": "AABBCCDD"}],
                    index=2,
                ),
            ],
            "pass",
        ),
        (
            "Core GetPackage rejects stale package bytes",
            [
                method_step(
                    "SetPackage",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    optional={"PackageID": "AuditPackage", "Data": "AABBCCDD"},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "GetPackage",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    optional={"PackageID": "AuditPackage"},
                    status="SUCCESS",
                    return_values=[{"Data": "AABBCCDE"}],
                    index=2,
                ),
            ],
            "fail",
        ),
        (
            "DataStore byte table range read returns written subrange",
            [
                method_step(
                    "Set",
                    "DataStore",
                    "00 00 10 01 00 00 00 01",
                    required={"Start": 0, "Length": 4},
                    optional={"Data": "AABBCCDD"},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "Get",
                    "DataStore",
                    "00 00 10 01 00 00 00 01",
                    required={"Start": 1, "Length": 2},
                    status="SUCCESS",
                    return_values=[{"Data": "BBCC"}],
                    index=2,
                ),
            ],
            "pass",
        ),
        (
            "DataStore byte table range read rejects wrong subrange data",
            [
                method_step(
                    "Set",
                    "DataStore",
                    "00 00 10 01 00 00 00 01",
                    required={"Start": 0, "Length": 4},
                    optional={"Data": "AABBCCDD"},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "Get",
                    "DataStore",
                    "00 00 10 01 00 00 00 01",
                    required={"Start": 1, "Length": 2},
                    status="SUCCESS",
                    return_values=[{"Data": "BBDD"}],
                    index=2,
                ),
            ],
            "fail",
        ),
        (
            "Core Log AddLog is recognized as a modeled Log method",
            [
                method_step(
                    "AddLog",
                    "Log",
                    "00 00 00 0A 00 00 00 01",
                    optional={"Values": [{"1": "event"}]},
                    status="SUCCESS",
                )
            ],
            "pass",
        ),
        (
            "Core AddLog without entry payload is invalid",
            [
                method_step(
                    "AddLog",
                    "Log",
                    "00 00 00 0A 00 00 00 01",
                    status="SUCCESS",
                    index=1,
                )
            ],
            "fail",
        ),
        (
            "AccessControl LogTo records successful target method in Log",
            [
                method_step(
                    "Set",
                    "AccessControl",
                    "00 00 00 07 00 00 90 01",
                    optional={
                        "Values": [
                            {"InvokingID": {"name": "MBRControl", "uid": "00 00 08 03 00 00 00 01"}},
                            {"MethodID": {"name": "Set"}},
                            {"ACL": ["00 00 00 08 00 03 80 24"]},
                            {"LogTo": "00 00 00 0A 00 00 00 01"},
                        ]
                    },
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "Set",
                    "MBRControl",
                    "00 00 08 03 00 00 00 01",
                    optional={"Values": [{"1": 1}]},
                    status="SUCCESS",
                    index=2,
                ),
                method_step(
                    "Get",
                    "Log",
                    "00 00 00 0A 00 00 00 01",
                    status="SUCCESS",
                    return_values=[
                        {
                            "entries": [
                                {
                                    "step": 2,
                                    "method": "SET",
                                    "object": "MBRCONTROL",
                                    "uid": "0000080300000001",
                                    "values": {"1": 1},
                                }
                            ]
                        }
                    ],
                    index=3,
                ),
            ],
            "pass",
        ),
        (
            "CreateRow learns nonstandard created Locking row UID for later access",
            [
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=1),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 9},
                    optional={"HostSigningAuthority": "0000000900010001"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "00000009", "SPSessionID": "0000000A"}],
                    index=2,
                ),
                method_step(
                    "CreateRow",
                    "Locking",
                    "00 00 08 02 00 00 00 00",
                    optional={"Values": [{"3": 777}, {"4": 1}]},
                    status="SUCCESS",
                    return_values=[{"UID": "00 00 08 02 00 00 00 02"}],
                    index=3,
                ),
                method_step(
                    "Get",
                    "Locking",
                    "00 00 08 02 00 00 00 02",
                    status="SUCCESS",
                    return_values=[{"3": 777}],
                    index=4,
                ),
            ],
            "pass",
        ),
        (
            "session scoped known object without session fails",
            [
                method_step(
                    "Get",
                    "Locking",
                    "00 00 08 02 00 03 00 01",
                    status="SUCCESS",
                    return_values=[{"3": 0}],
                )
            ],
            "fail",
        ),
        (
            "session manager properties invalid status fails",
            [
                method_step(
                    "Properties",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    status="INVALID_PARAMETER",
                )
            ],
            "fail",
        ),
        (
            "media read shaped response passes",
            [read_step(result="PATTERN AA")],
            "pass",
        ),
        (
            "admin session followed by C_PIN read passes",
            [
                admin_session_step(index=1),
                method_step(
                    "Get",
                    "C_PIN",
                    "00 00 00 0B 00 00 84 02",
                    required={"Cellblock": [{"startColumn": 3}, {"endColumn": 3}]},
                    status="SUCCESS",
                    return_values=[{"3": "secret"}],
                    index=2,
                ),
            ],
            "pass",
        ),
        (
            "transaction abort rolls back credential update",
            [
                admin_session_step(index=1),
                transaction_step("StartTransaction", index=2),
                method_step(
                    "Set",
                    "C_PIN",
                    "00 00 00 0B 00 00 84 02",
                    optional={"Values": [{"3": "new-secret"}]},
                    status="SUCCESS",
                    index=3,
                ),
                transaction_step("EndTransaction", host_status=1, response_status=1, index=4),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000001", "HostSessionID": 2},
                    optional={"HostSigningAuthority": "0000000900000006", "HostChallenge": "new-secret"},
                    status="NOT_AUTHORIZED",
                    index=5,
                ),
            ],
            "pass",
        ),
        (
            "transaction control commit response mismatch fails",
            [
                admin_session_step(index=1),
                transaction_step("StartTransaction", index=2),
                transaction_step("EndTransaction", host_status=0, response_status=1, index=3),
            ],
            "fail",
        ),
        (
            "transaction nesting limit marks context failure",
            [
                admin_session_step(index=1),
                method_step(
                    "Properties",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    status="SUCCESS",
                    return_values=[{"MaxTransactionLimit": 1}],
                    index=2,
                ),
                transaction_step("StartTransaction", index=3),
                transaction_step("StartTransaction", response_status=1, index=4),
                method_step(
                    "Get",
                    "C_PIN",
                    "00 00 00 0B 00 00 84 02",
                    required={"Cellblock": [{"startColumn": 3}, {"endColumn": 3}]},
                    status="SUCCESS",
                    return_values=[{"3": "secret"}],
                    index=5,
                ),
            ],
            "fail",
        ),
        (
            "numeric token schema transaction abort rolls back credential update",
            [
                admin_session_step(index=1),
                numeric_transaction_step("0xFB", index=2),
                method_step(
                    "Set",
                    "C_PIN",
                    "00 00 00 0B 00 00 84 02",
                    optional={"Values": [{"3": "new-secret"}]},
                    status="SUCCESS",
                    index=3,
                ),
                numeric_transaction_step(0xFC, host_status=1, response_status=1, index=4),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000001", "HostSessionID": 2},
                    optional={"HostSigningAuthority": "0000000900000006", "HostChallenge": "new-secret"},
                    status="NOT_AUTHORIZED",
                    index=5,
                ),
            ],
            "pass",
        ),
        (
            "out-of-order EOD aborts session context",
            [
                admin_session_step(index=1),
                raw_token_stream_step([0xF9], index=2),
                method_step(
                    "Get",
                    "C_PIN",
                    "00 00 00 0B 00 00 84 02",
                    required={"Cellblock": [{"startColumn": 3}, {"endColumn": 3}]},
                    status="SUCCESS",
                    return_values=[{"3": "secret"}],
                    index=3,
                ),
            ],
            "fail",
        ),
        (
            "transaction control inside method invocation aborts target",
            [
                admin_session_step(index=1),
                method_with_raw_tokens(
                    "Get",
                    "C_PIN",
                    "00 00 00 0B 00 00 84 02",
                    [0xF8, 0xFB, 0xF9],
                    status="SUCCESS",
                    return_values=[{"3": "secret"}],
                    index=2,
                ),
            ],
            "fail",
        ),
        (
            "StartTransaction unable to start aborts session context",
            [
                admin_session_step(index=1),
                numeric_transaction_step(0xFB, response_status=1, index=2),
                method_step(
                    "Get",
                    "C_PIN",
                    "00 00 00 0B 00 00 84 02",
                    required={"Cellblock": [{"startColumn": 3}, {"endColumn": 3}]},
                    status="SUCCESS",
                    return_values=[{"3": "secret"}],
                    index=3,
                ),
            ],
            "fail",
        ),
        (
            "invalid IF-SEND security protocol success fails",
            [
                admin_session_step(index=1),
                host_interface_get_step(security_protocol=0x00, status="SUCCESS", index=2),
            ],
            "fail",
        ),
        (
            "invalid IF-SEND security protocol non-success passes",
            [
                admin_session_step(index=1),
                host_interface_get_step(security_protocol=0x06, status="CHECK_CONDITION", index=2),
            ],
            "pass",
        ),
        (
            "zero IF-SEND transfer length success fails",
            [
                admin_session_step(index=1),
                host_interface_get_step(transfer_length=0, payload="", status="SUCCESS", index=2),
            ],
            "fail",
        ),
        (
            "IF-SEND payload length mismatch success fails",
            [
                admin_session_step(index=1),
                host_interface_get_step(transfer_length=8, payload="AABBCCDD", status="SUCCESS", index=2),
            ],
            "fail",
        ),
        (
            "valid IF-SEND wrapper does not block method success",
            [
                admin_session_step(index=1),
                host_interface_get_step(status="SUCCESS", index=2),
            ],
            "pass",
        ),
        (
            "IF-RECV security protocol zero is allowed for discovery-like receive",
            [
                admin_session_step(index=1),
                host_interface_get_step(
                    command="IF-RECV",
                    interface="NVME",
                    security_protocol=0x00,
                    transfer_length=4,
                    payload="AABBCCDD",
                    status="SUCCESS",
                    index=2,
                ),
            ],
            "pass",
        ),
        (
            "RevertSP success deactivates LockingSP for later StartSession",
            [
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=1),
                method_step("RevertSP", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=2),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 3},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "00000003", "SPSessionID": "00000004"}],
                    index=3,
                ),
            ],
            "fail",
        ),
        (
            "RevertSP KeepGlobalRangeKey fails when Global Range is fully locked",
            [
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 00 00 01",
                    optional={"Values": [{"3": 0}, {"4": 0}, {"5": 1}, {"6": 1}, {"7": 1}, {"8": 1}]},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "RevertSP",
                    "SP",
                    "00 00 02 05 00 00 00 02",
                    optional={"KeepGlobalRangeKey": True},
                    status="SUCCESS",
                    index=2,
                ),
            ],
            "fail",
        ),
        (
            "RevertSP without KeepGlobalRangeKey erases protected media key",
            [
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 00 00 01",
                    optional={"Values": [{"3": 100}, {"4": 2}, {"a": "00 00 08 06 00 00 00 01"}]},
                    status="SUCCESS",
                    index=1,
                ),
                media_step("Write", lba="100-101", pattern="AA", result="OK", index=2),
                media_step("Read", lba="100-101", result="PATTERN AA", index=3),
                method_step("RevertSP", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=4),
                media_step("Read", lba="100-101", result="PATTERN AA", index=5),
            ],
            "fail",
        ),
        (
            "RevertSP KeepGlobalRangeKey preserves Global Range media key",
            [
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 00 00 01",
                    optional={"Values": [{"3": 100}, {"4": 2}, {"a": "00 00 08 06 00 00 00 01"}]},
                    status="SUCCESS",
                    index=1,
                ),
                media_step("Write", lba="100-101", pattern="AA", result="OK", index=2),
                media_step("Read", lba="100-101", result="PATTERN AA", index=3),
                method_step(
                    "RevertSP",
                    "SP",
                    "00 00 02 05 00 00 00 02",
                    optional={"KeepGlobalRangeKey": True},
                    status="SUCCESS",
                    index=4,
                ),
                media_step("Read", lba="100-101", result="PATTERN AA", index=5),
            ],
            "pass",
        ),
        (
            "PSIDRevert erases Global Range media key even if data was readable before",
            [
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 00 00 01",
                    optional={"Values": [{"3": 100}, {"4": 2}, {"a": "00 00 08 06 00 00 00 01"}]},
                    status="SUCCESS",
                    index=1,
                ),
                media_step("Write", lba="100-101", pattern="AA", result="OK", index=2),
                media_step("Read", lba="100-101", result="PATTERN AA", index=3),
                method_step("PSIDRevert", "SP", "00 00 02 05 00 00 00 01", status="SUCCESS", index=4),
                media_step("Read", lba="100-101", result="PATTERN AA", index=5),
            ],
            "fail",
        ),
        (
            "Vendor PSIDRevert in progress does not erase media until completion",
            [
                method_step(
                    "Properties",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    status="SUCCESS",
                    return_values=[{"Description": "Micron Storage Executive PSID Revert sanitize in progress"}],
                    index=1,
                ),
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 00 00 01",
                    optional={"Values": [{"3": 100}, {"4": 2}, {"a": "00 00 08 06 00 00 00 01"}]},
                    status="SUCCESS",
                    index=2,
                ),
                media_step("Write", lba="100-101", pattern="AA", result="OK", index=3),
                method_step(
                    "PSIDRevert",
                    "SP",
                    "00 00 02 05 00 00 00 01",
                    status="IN_PROGRESS",
                    return_values=[{"Status": "sanitize in progress"}],
                    index=4,
                ),
                media_step("Read", lba="100-101", result="PATTERN AA", index=5),
            ],
            "pass",
        ),
        (
            "WD TCG ISE PSIDRevert erases data through lifecycle transition",
            [
                method_step(
                    "Properties",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    status="SUCCESS",
                    return_values=[{"Description": "Western Digital TCG/ISE switchable; PSID Revert switches to ISE mode"}],
                    index=1,
                ),
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 00 00 01",
                    optional={"Values": [{"3": 100}, {"4": 2}, {"a": "00 00 08 06 00 00 00 01"}]},
                    status="SUCCESS",
                    index=2,
                ),
                media_step("Write", lba="100-101", pattern="AA", result="OK", index=3),
                media_step("Read", lba="100-101", result="PATTERN AA", index=4),
                method_step("PSIDRevert", "SP", "00 00 02 05 00 00 00 01", status="SUCCESS", index=5),
                media_step("Read", lba="100-101", result="PATTERN AA", index=6),
            ],
            "fail",
        ),
        (
            "LockOnReset locks an enabled read range after reset",
            [
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 01",
                    optional={"Values": [{"3": 100}, {"4": 2}, {"5": 1}, {"7": 0}, {"9": 1}]},
                    status="SUCCESS",
                    index=1,
                ),
                {"index": 2, "input": {"event": "COMRESET"}, "output": {}},
                media_step("Read", lba="100-101", result="PATTERN AA", index=3),
            ],
            "fail",
        ),
        (
            "Discovery unsupported locking feature blocks later Locking command success",
            [
                method_step(
                    "Properties",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    status="SUCCESS",
                    return_values=[{"LockingSupported": False}],
                    index=1,
                ),
                method_step(
                    "Get",
                    "Locking",
                    "00 00 08 02 00 03 00 01",
                    status="SUCCESS",
                    return_values=[{"3": 0}],
                    index=2,
                ),
            ],
            "fail",
        ),
        (
            "binary Discovery Locking descriptor unsupported blocks later Locking command success",
            [
                discovery_properties_step(
                    discovery_payload(discovery_descriptor(0x0002, [0x00] + [0x00] * 11, version=3)),
                    index=1,
                ),
                method_step(
                    "Get",
                    "Locking",
                    "00 00 08 02 00 03 00 01",
                    status="SUCCESS",
                    return_values=[{"3": 0}],
                    index=2,
                ),
            ],
            "fail",
        ),
        (
            "binary Discovery Geometry descriptor enforces locking range alignment",
            [
                discovery_properties_step(
                    discovery_payload(
                        discovery_descriptor(
                            0x0003,
                            [0x01] + [0x00] * 7 + u32(512) + u64(8) + u64(0),
                            version=1,
                        )
                    ),
                    index=1,
                ),
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 01",
                    optional={"Values": [{"3": 3}, {"4": 8}]},
                    status="SUCCESS",
                    index=2,
                ),
            ],
            "fail",
        ),
        (
            "binary Discovery Opal V2 descriptor range crossing blocks multi-range media command",
            [
                discovery_properties_step(
                    discovery_payload(
                        discovery_descriptor(
                            0x0203,
                            u16(1) + u16(1) + [0x01] + u16(1) + u16(2) + [0x00, 0x00] + [0x00] * 5,
                            version=2,
                        )
                    ),
                    index=1,
                ),
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 01",
                    optional={"Values": [{"3": 300}, {"4": 1}, {"5": 1}, {"7": 0}]},
                    status="SUCCESS",
                    index=2,
                ),
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 02",
                    optional={"Values": [{"3": 301}, {"4": 1}, {"5": 1}, {"7": 0}]},
                    status="SUCCESS",
                    index=3,
                ),
                media_step("Read", lba="300-301", result="PATTERN AA", index=4),
            ],
            "fail",
        ),
        (
            "binary Discovery Namespace Locking descriptor enables namespace-specific locking",
            [
                discovery_properties_step(
                    discovery_payload(discovery_descriptor(0x0403, [0x80] + [0x00] * 3 + u32(8) + u32(7) + u32(4))),
                    index=1,
                ),
                method_step_with_nsid(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 01",
                    1,
                    optional={"Values": [{"3": 100}, {"4": 2}, {"5": 1}, {"7": 1}]},
                    status="SUCCESS",
                    index=2,
                ),
                media_step("Read", lba="100-101", nsid=2, result="PATTERN AA", index=3),
            ],
            "pass",
        ),
        (
            "binary Namespace Geometry descriptor enforces namespace range alignment",
            [
                discovery_properties_step(
                    discovery_payload(
                        discovery_descriptor(
                            0x0405,
                            [0x01] + [0x00] * 7 + u32(4096) + u64(16) + u64(0),
                            version=1,
                        )
                    ),
                    nsid=9,
                    index=1,
                ),
                method_step_with_nsid(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 01",
                    9,
                    optional={"Values": [{"3": 8}, {"4": 16}, {"e": 9}]},
                    status="SUCCESS",
                    index=2,
                ),
            ],
            "fail",
        ),
        (
            "namespace locking keeps same LBA in another namespace independent",
            [
                method_step(
                    "Properties",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    status="SUCCESS",
                    return_values=[{"NamespaceLockingSupported": True}],
                    index=1,
                ),
                method_step_with_nsid(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 01",
                    1,
                    optional={"Values": [{"3": 100}, {"4": 2}, {"5": 1}, {"7": 1}]},
                    status="SUCCESS",
                    index=2,
                ),
                media_step("Read", lba="100-101", nsid=2, result="PATTERN AA", index=3),
            ],
            "pass",
        ),
        (
            "namespace locking blocks only the matching namespace",
            [
                method_step(
                    "Properties",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    status="SUCCESS",
                    return_values=[{"NamespaceLockingSupported": True}],
                    index=1,
                ),
                method_step_with_nsid(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 01",
                    1,
                    optional={"Values": [{"3": 100}, {"4": 2}, {"5": 1}, {"7": 1}]},
                    status="SUCCESS",
                    index=2,
                ),
                media_step("Read", lba="100-101", nsid=1, result="PATTERN AA", index=3),
            ],
            "fail",
        ),
        (
            "DataStore Set then matching Get returns persisted payload",
            [
                method_step(
                    "Set",
                    "DataStore",
                    "00 00 10 01 00 00 00 01",
                    required={"Start": 0, "Length": 2},
                    optional={"Data": "AABB"},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "Get",
                    "DataStore",
                    "00 00 10 01 00 00 00 01",
                    required={"Start": 0, "Length": 2},
                    status="SUCCESS",
                    return_values=[{"Data": "AABB"}],
                    index=2,
                ),
            ],
            "pass",
        ),
        (
            "DataStore Get with mismatched persisted payload fails",
            [
                method_step(
                    "Set",
                    "DataStore",
                    "00 00 10 01 00 00 00 01",
                    required={"Start": 0, "Length": 2},
                    optional={"Data": "AABB"},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "Get",
                    "DataStore",
                    "00 00 10 01 00 00 00 01",
                    required={"Start": 0, "Length": 2},
                    status="SUCCESS",
                    return_values=[{"Data": "CCDD"}],
                    index=2,
                ),
            ],
            "fail",
        ),
        (
            "Assign associates a locking range with a namespace",
            [
                method_step(
                    "Assign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 01", "NamespaceID": 7},
                    optional={"Values": [{"RangeStart": 200}, {"RangeLength": 1}, {"ReadLockEnabled": 1}, {"ReadLocked": 1}]},
                    status="SUCCESS",
                    index=1,
                ),
                media_step("Read", lba="200", nsid=7, result="PATTERN AA", index=2),
            ],
            "fail",
        ),
        (
            "Deassign removes namespace-specific lock association",
            [
                method_step(
                    "Assign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 01", "NamespaceID": 7},
                    optional={"Values": [{"RangeStart": 200}, {"RangeLength": 1}, {"ReadLockEnabled": 1}, {"ReadLocked": 1}]},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "Deassign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 01"},
                    status="SUCCESS",
                    index=2,
                ),
                media_step("Read", lba="200", nsid=7, result="PATTERN AA", index=3),
            ],
            "pass",
        ),
        (
            "namespace Assign rejects non-global range when Range_C is false",
            [
                discovery_properties_step(
                    discovery_payload(discovery_descriptor(0x0403, [0x00] + [0x00] * 3 + u32(8) + u32(7) + u32(4))),
                    index=1,
                ),
                method_step(
                    "Assign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 01", "NamespaceID": 7},
                    status="SUCCESS",
                    index=2,
                ),
                method_step(
                    "Assign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 02", "NamespaceID": 7},
                    optional={"Values": [{"RangeStart": 20}, {"RangeLength": 4}]},
                    status="INVALID_PARAMETER",
                    index=3,
                ),
            ],
            "pass",
        ),
        (
            "namespace Assign rejects exhausted namespace key pool",
            [
                discovery_properties_step(
                    discovery_payload(discovery_descriptor(0x0403, [0x80] + [0x00] * 3 + u32(8) + u32(0) + u32(4))),
                    index=1,
                ),
                method_step(
                    "Assign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 01", "NamespaceID": 7},
                    status="FAIL",
                    index=2,
                ),
            ],
            "pass",
        ),
        (
            "namespace Assign enforces maximum ranges per namespace",
            [
                discovery_properties_step(
                    discovery_payload(discovery_descriptor(0x0403, [0x80] + [0x00] * 3 + u32(8) + u32(7) + u32(1))),
                    index=1,
                ),
                method_step(
                    "Assign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 01", "NamespaceID": 7},
                    status="SUCCESS",
                    index=2,
                ),
                method_step(
                    "Assign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 02", "NamespaceID": 7},
                    optional={"Values": [{"RangeStart": 40}, {"RangeLength": 2}]},
                    status="INSUFFICIENT_ROWS",
                    index=3,
                ),
            ],
            "pass",
        ),
        (
            "namespace Assign rejects overlapping non-global ranges in same namespace",
            [
                discovery_properties_step(
                    discovery_payload(discovery_descriptor(0x0403, [0x80] + [0x00] * 3 + u32(8) + u32(7) + u32(4))),
                    index=1,
                ),
                method_step(
                    "Assign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 01", "NamespaceID": 7},
                    status="SUCCESS",
                    index=2,
                ),
                method_step(
                    "Assign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 02", "NamespaceID": 7},
                    optional={"Values": [{"RangeStart": 40}, {"RangeLength": 8}]},
                    status="SUCCESS",
                    index=3,
                ),
                method_step(
                    "Assign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 03", "NamespaceID": 7},
                    optional={"Values": [{"RangeStart": 44}, {"RangeLength": 2}]},
                    status="INVALID_PARAMETER",
                    index=4,
                ),
            ],
            "pass",
        ),
        (
            "namespace Deassign rejects keeping key for non-global range",
            [
                discovery_properties_step(
                    discovery_payload(discovery_descriptor(0x0403, [0x80] + [0x00] * 3 + u32(8) + u32(7) + u32(4))),
                    index=1,
                ),
                method_step("Assign", "Table", "00 00 00 01 00 00 00 01", required={"UID": "00 00 08 02 00 03 00 01", "NamespaceID": 7}, status="SUCCESS", index=2),
                method_step(
                    "Assign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 02", "NamespaceID": 7},
                    optional={"Values": [{"RangeStart": 50}, {"RangeLength": 2}, {"ReadLockEnabled": 0}, {"WriteLockEnabled": 0}]},
                    status="SUCCESS",
                    index=3,
                ),
                method_step(
                    "Deassign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 02", "KeepNamespaceGlobalRangeKey": True},
                    status="INVALID_PARAMETER",
                    index=4,
                ),
            ],
            "pass",
        ),
        (
            "namespace Deassign rejects namespace global while non-global ranges remain",
            [
                discovery_properties_step(
                    discovery_payload(discovery_descriptor(0x0403, [0x80] + [0x00] * 3 + u32(8) + u32(7) + u32(4))),
                    index=1,
                ),
                method_step("Assign", "Table", "00 00 00 01 00 00 00 01", required={"UID": "00 00 08 02 00 03 00 01", "NamespaceID": 7}, status="SUCCESS", index=2),
                method_step(
                    "Assign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 02", "NamespaceID": 7},
                    optional={"Values": [{"RangeStart": 60}, {"RangeLength": 2}, {"ReadLockEnabled": 0}, {"WriteLockEnabled": 0}]},
                    status="SUCCESS",
                    index=3,
                ),
                method_step(
                    "Deassign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 01"},
                    status="FAIL",
                    index=4,
                ),
            ],
            "pass",
        ),
        (
            "namespace Deassign rejects locked non-global range",
            [
                discovery_properties_step(
                    discovery_payload(discovery_descriptor(0x0403, [0x80] + [0x00] * 3 + u32(8) + u32(7) + u32(4))),
                    index=1,
                ),
                method_step("Assign", "Table", "00 00 00 01 00 00 00 01", required={"UID": "00 00 08 02 00 03 00 01", "NamespaceID": 7}, status="SUCCESS", index=2),
                method_step(
                    "Assign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 02", "NamespaceID": 7},
                    optional={"Values": [{"RangeStart": 70}, {"RangeLength": 2}, {"ReadLockEnabled": 1}, {"ReadLocked": 1}]},
                    status="SUCCESS",
                    index=3,
                ),
                method_step(
                    "Deassign",
                    "Table",
                    "00 00 00 01 00 00 00 01",
                    required={"UID": "00 00 08 02 00 03 00 02"},
                    status="FAIL",
                    index=4,
                ),
            ],
            "pass",
        ),
        (
            "range crossing behavior one blocks multi-range media command",
            [
                method_step(
                    "Properties",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    status="SUCCESS",
                    return_values=[{"RangeCrossingBehavior": 1}],
                    index=1,
                ),
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 01",
                    optional={"Values": [{"3": 300}, {"4": 1}, {"5": 1}, {"7": 0}]},
                    status="SUCCESS",
                    index=2,
                ),
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 02",
                    optional={"Values": [{"3": 301}, {"4": 1}, {"5": 1}, {"7": 0}]},
                    status="SUCCESS",
                    index=3,
                ),
                media_step("Read", lba="300-301", result="PATTERN AA", index=4),
            ],
            "fail",
        ),
        (
            "range crossing text payload blocks multi-range media command",
            [
                method_step(
                    "Properties",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    status="SUCCESS",
                    return_values=[],
                    index=1,
                )
                | {"output": {"status_codes": "SUCCESS", "payload": "Range Crossing Behavior: 1"}},
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 01",
                    optional={"Values": [{"3": 300}, {"4": 1}, {"5": 1}, {"7": 0}]},
                    status="SUCCESS",
                    index=2,
                ),
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 02",
                    optional={"Values": [{"3": 301}, {"4": 1}, {"5": 1}, {"7": 0}]},
                    status="SUCCESS",
                    index=3,
                ),
                media_step("Read", lba="300-301", result="PATTERN AA", index=4),
            ],
            "fail",
        ),
        (
            "MBR byte table Set then Get returns persisted payload",
            [
                method_step(
                    "Set",
                    "MBR",
                    "00 00 08 04 00 00 00 01",
                    required={"Start": 0, "Length": 2},
                    optional={"Data": "BEEF"},
                    status="SUCCESS",
                    index=1,
                ),
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=2),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 7},
                    optional={"HostSigningAuthority": "0000000900010001"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "00000007", "SPSessionID": "00000008"}],
                    index=3,
                ),
                method_step(
                    "Get",
                    "MBR",
                    "00 00 08 04 00 00 00 01",
                    required={"Start": 0, "Length": 2},
                    status="SUCCESS",
                    return_values=[{"Data": "BEEF"}],
                    index=4,
                ),
            ],
            "pass",
        ),
        (
            "ACE grant allows User2 to set MBRControl done",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 22",
                    optional={"Values": [{"CommonName": "ACE_MBRControl_Set_Done_User2"}]},
                    status="SUCCESS",
                    index=1,
                ),
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=2),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 8},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "00000008", "SPSessionID": "00000009"}],
                    index=3,
                ),
                method_step(
                    "Set",
                    "MBRControl",
                    "00 00 08 03 00 00 00 01",
                    optional={"Values": [{"3": 1}]},
                    status="SUCCESS",
                    index=4,
                ),
            ],
            "pass",
        ),
        (
            "structured ACE object grant allows User2 MBRControl Set",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 23",
                    optional={"Values": [{"Authority": "User2"}, {"Object": "MBRControl"}]},
                    status="SUCCESS",
                    index=1,
                ),
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=2),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 9},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "00000009", "SPSessionID": "0000000A"}],
                    index=3,
                ),
                method_step(
                    "Set",
                    "MBRControl",
                    "00 00 08 03 00 00 00 01",
                    optional={"Values": [{"3": 1}]},
                    status="SUCCESS",
                    index=4,
                ),
            ],
            "pass",
        ),
        (
            "ACE BooleanExpr plus AddACE grants User2 column-scoped MBRControl Set",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 24",
                    optional={
                        "Values": [
                            {"BooleanExpr": [{"Authority": "0000000900030002"}]},
                            {"Columns": [3]},
                        ]
                    },
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "AddACE",
                    "AccessControl",
                    "00 00 00 07 00 00 00 01",
                    required={"InvokingID": {"name": "MBRControl"}, "MethodID": {"name": "Set"}, "ACE": "00 00 00 08 00 03 80 24"},
                    status="SUCCESS",
                    index=2,
                ),
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=3),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 10},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "0000000A", "SPSessionID": "0000000B"}],
                    index=4,
                ),
                method_step(
                    "Set",
                    "MBRControl",
                    "00 00 08 03 00 00 00 01",
                    optional={"Values": [{"3": 1}]},
                    status="SUCCESS",
                    index=5,
                ),
            ],
            "pass",
        ),
        (
            "ACE column restriction does not grant User2 unrelated MBRControl column",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 25",
                    optional={
                        "Values": [
                            {"BooleanExpr": [{"Authority": "0000000900030002"}]},
                            {"Columns": [3]},
                        ]
                    },
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "AddACE",
                    "AccessControl",
                    "00 00 00 07 00 00 00 01",
                    required={"InvokingID": {"name": "MBRControl"}, "MethodID": {"name": "Set"}, "ACE": "00 00 00 08 00 03 80 25"},
                    status="SUCCESS",
                    index=2,
                ),
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=3),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 11},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "0000000B", "SPSessionID": "0000000C"}],
                    index=4,
                ),
                method_step(
                    "Set",
                    "MBRControl",
                    "00 00 08 03 00 00 00 01",
                    optional={"Values": [{"2": 1}]},
                    status="SUCCESS",
                    index=5,
                ),
            ],
            "fail",
        ),
        (
            "ACE BooleanExpr numeric OR grants User2 MBRControl Set",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 30",
                    optional={
                        "Values": [
                            {
                                "BooleanExpr": [
                                    {"Authority": "0000000900030001"},
                                    {"Authority": "0000000900030002"},
                                    {"BooleanACE": 1},
                                ]
                            }
                        ]
                    },
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "AddACE",
                    "AccessControl",
                    "00 00 00 07 00 00 00 01",
                    required={"InvokingID": {"name": "MBRControl"}, "MethodID": {"name": "Set"}, "ACE": "00 00 00 08 00 03 80 30"},
                    status="SUCCESS",
                    index=2,
                ),
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=3),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 16},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "00000010", "SPSessionID": "00000011"}],
                    index=4,
                ),
                method_step(
                    "Set",
                    "MBRControl",
                    "00 00 08 03 00 00 00 01",
                    optional={"Values": [{"3": 1}]},
                    status="SUCCESS",
                    index=5,
                ),
            ],
            "pass",
        ),
        (
            "ACE BooleanExpr numeric AND rejects single User2 authority",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 31",
                    optional={
                        "Values": [
                            {
                                "BooleanExpr": [
                                    {"Authority": "0000000900030001"},
                                    {"Authority": "0000000900030002"},
                                    {"BooleanACE": 0},
                                ]
                            }
                        ]
                    },
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "AddACE",
                    "AccessControl",
                    "00 00 00 07 00 00 00 01",
                    required={"InvokingID": {"name": "MBRControl"}, "MethodID": {"name": "Set"}, "ACE": "00 00 00 08 00 03 80 31"},
                    status="SUCCESS",
                    index=2,
                ),
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=3),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 17},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "00000011", "SPSessionID": "00000012"}],
                    index=4,
                ),
                method_step(
                    "Set",
                    "MBRControl",
                    "00 00 08 03 00 00 00 01",
                    optional={"Values": [{"3": 1}]},
                    status="SUCCESS",
                    index=5,
                ),
            ],
            "fail",
        ),
        (
            "ACE BooleanExpr NOT grants users other than User1",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 32",
                    optional={"Values": [{"BooleanExpr": [{"Authority": "0000000900030001"}, {"BooleanACE": 2}]}]},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "AddACE",
                    "AccessControl",
                    "00 00 00 07 00 00 00 01",
                    required={"InvokingID": {"name": "MBRControl"}, "MethodID": {"name": "Set"}, "ACE": "00 00 00 08 00 03 80 32"},
                    status="SUCCESS",
                    index=2,
                ),
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=3),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 18},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "00000012", "SPSessionID": "00000013"}],
                    index=4,
                ),
                method_step(
                    "Set",
                    "MBRControl",
                    "00 00 08 03 00 00 00 01",
                    optional={"Values": [{"3": 1}]},
                    status="SUCCESS",
                    index=5,
                ),
            ],
            "pass",
        ),
        (
            "AccessControl row ACL list grants User2 MBRControl Set",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 26",
                    optional={"Values": [{"BooleanExpr": [{"Authority": "User2"}]}]},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "Get",
                    "AccessControl",
                    "00 00 00 07 00 00 00 02",
                    status="SUCCESS",
                    return_values=[
                        {"InvokingID": {"name": "MBRControl"}},
                        {"MethodID": {"name": "Set"}},
                        {"ACL": ["00 00 00 08 00 03 80 26"]},
                    ],
                    index=2,
                ),
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=3),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 12},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "0000000C", "SPSessionID": "0000000D"}],
                    index=4,
                ),
                method_step(
                    "Set",
                    "MBRControl",
                    "00 00 08 03 00 00 00 01",
                    optional={"Values": [{"3": 1}]},
                    status="SUCCESS",
                    index=5,
                ),
            ],
            "pass",
        ),
        (
            "row-specific AccessControl ACL grants User2 only on the matching Locking row",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 33",
                    optional={"Values": [{"BooleanExpr": [{"Authority": "User2"}]}]},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "Get",
                    "AccessControl",
                    "00 00 00 07 00 00 00 05",
                    status="SUCCESS",
                    return_values=[
                        {"InvokingID": {"name": "Locking", "uid": "00 00 08 02 00 03 00 01"}},
                        {"MethodID": {"name": "Set"}},
                        {"ACL": ["00 00 00 08 00 03 80 33"]},
                    ],
                    index=2,
                ),
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=3),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 19},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "00000013", "SPSessionID": "00000014"}],
                    index=4,
                ),
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 01",
                    optional={"Values": [{"7": 0}]},
                    status="SUCCESS",
                    index=5,
                ),
            ],
            "pass",
        ),
        (
            "row-specific AccessControl ACL does not grant User2 on another Locking row",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 34",
                    optional={"Values": [{"BooleanExpr": [{"Authority": "User2"}]}]},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "Get",
                    "AccessControl",
                    "00 00 00 07 00 00 00 06",
                    status="SUCCESS",
                    return_values=[
                        {"InvokingID": {"name": "Locking", "uid": "00 00 08 02 00 03 00 01"}},
                        {"MethodID": {"name": "Set"}},
                        {"ACL": ["00 00 00 08 00 03 80 34"]},
                    ],
                    index=2,
                ),
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=3),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 20},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "00000014", "SPSessionID": "00000015"}],
                    index=4,
                ),
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 02",
                    optional={"Values": [{"7": 0}]},
                    status="SUCCESS",
                    index=5,
                ),
            ],
            "fail",
        ),
        (
            "Delete removes learned AccessControl associations for the deleted row",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 35",
                    optional={"Values": [{"BooleanExpr": [{"Authority": "User2"}]}]},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "Get",
                    "AccessControl",
                    "00 00 00 07 00 00 00 07",
                    status="SUCCESS",
                    return_values=[
                        {"InvokingID": {"name": "Locking", "uid": "00 00 08 02 00 03 00 01"}},
                        {"MethodID": {"name": "Set"}},
                        {"ACL": ["00 00 00 08 00 03 80 35"]},
                    ],
                    index=2,
                ),
                method_step("Delete", "Locking", "00 00 08 02 00 03 00 01", status="SUCCESS", index=3),
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=4),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 21},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "00000015", "SPSessionID": "00000016"}],
                    index=5,
                ),
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 01",
                    optional={"Values": [{"7": 0}]},
                    status="SUCCESS",
                    index=6,
                ),
            ],
            "fail",
        ),
        (
            "CreateTable GetSetACL seeds meta ACLs for GetACL",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 36",
                    optional={"Values": [{"BooleanExpr": [{"Authority": "User2"}]}]},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "CreateTable",
                    "SP",
                    "00 00 02 05 00 00 00 02",
                    required={"NewTableName": "AuditTable", "Kind": "object", "GetSetACL": ["00 00 00 08 00 03 80 36"], "Columns": []},
                    status="SUCCESS",
                    return_values=[{"UID": "00 00 10 00 00 00 00 01"}, {"Rows": 0}],
                    index=2,
                ),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 22},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "00000016", "SPSessionID": "00000017"}],
                    index=3,
                ),
                method_step(
                    "GetACL",
                    "AccessControl",
                    "00 00 00 07 00 00 00 08",
                    required={"InvokingID": {"name": "AuditTable", "uid": "00 00 10 00 00 00 00 01"}, "MethodID": {"name": "Set"}},
                    status="SUCCESS",
                    index=4,
                ),
            ],
            "pass",
        ),
        (
            "CreateRow explicit ACL seeds meta ACLs for the created row",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 37",
                    optional={"Values": [{"BooleanExpr": [{"Authority": "User2"}]}]},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "CreateRow",
                    "AuditTable",
                    "00 00 10 00 00 00 00 01",
                    required={"Row": [{"CommonName": "Entry1"}, {"GetSetACL": ["00 00 00 08 00 03 80 37"]}]},
                    status="SUCCESS",
                    return_values=[{"Result": ["00 00 10 00 00 00 00 02"]}],
                    index=2,
                ),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 23},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "00000017", "SPSessionID": "00000018"}],
                    index=3,
                ),
                method_step(
                    "GetACL",
                    "AccessControl",
                    "00 00 00 07 00 00 00 09",
                    required={"InvokingID": {"name": "AuditTable", "uid": "00 00 10 00 00 00 00 02"}, "MethodID": {"name": "Set"}},
                    status="SUCCESS",
                    index=4,
                ),
            ],
            "pass",
        ),
        (
            "DeleteRow on ACE removes its ACL references",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 38",
                    optional={"Values": [{"BooleanExpr": [{"Authority": "User2"}]}]},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "Get",
                    "AccessControl",
                    "00 00 00 07 00 00 00 0A",
                    status="SUCCESS",
                    return_values=[
                        {"InvokingID": {"name": "Locking", "uid": "00 00 08 02 00 03 00 01"}},
                        {"MethodID": {"name": "Set"}},
                        {"ACL": ["00 00 00 08 00 03 80 38"]},
                    ],
                    index=2,
                ),
                method_step(
                    "DeleteRow",
                    "ACE",
                    "00 00 00 08 00 00 00 00",
                    required={"Rows": ["00 00 00 08 00 03 80 38"]},
                    status="SUCCESS",
                    index=3,
                ),
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=4),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 24},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "00000018", "SPSessionID": "00000019"}],
                    index=5,
                ),
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 01",
                    optional={"Values": [{"7": 0}]},
                    status="SUCCESS",
                    index=6,
                ),
            ],
            "fail",
        ),
        (
            "AccessControl direct ACL Set is invalid",
            [
                method_step(
                    "Set",
                    "AccessControl",
                    "00 00 00 07 00 00 00 02",
                    optional={"Values": [{"ACL": ["00 00 00 08 00 03 80 26"]}]},
                    status="SUCCESS",
                    index=1,
                ),
            ],
            "fail",
        ),
        (
            "RemoveACE revokes a previously granted ACL entry",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 27",
                    optional={"Values": [{"BooleanExpr": [{"Authority": "User2"}]}]},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "AddACE",
                    "AccessControl",
                    "00 00 00 07 00 00 00 02",
                    required={"InvokingID": {"name": "MBRControl"}, "MethodID": {"name": "Set"}, "ACE": "00 00 00 08 00 03 80 27"},
                    status="SUCCESS",
                    index=2,
                ),
                method_step(
                    "RemoveACE",
                    "AccessControl",
                    "00 00 00 07 00 00 00 02",
                    required={"InvokingID": {"name": "MBRControl"}, "MethodID": {"name": "Set"}, "ACE": "00 00 00 08 00 03 80 27"},
                    status="SUCCESS",
                    index=3,
                ),
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=4),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 13},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "0000000D", "SPSessionID": "0000000E"}],
                    index=5,
                ),
                method_step(
                    "Set",
                    "MBRControl",
                    "00 00 08 03 00 00 00 01",
                    optional={"Values": [{"3": 1}]},
                    status="SUCCESS",
                    index=6,
                ),
            ],
            "fail",
        ),
        (
            "GetACL returns observed ACL when meta ACL authorizes User2",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 28",
                    optional={"Values": [{"BooleanExpr": [{"Authority": "User2"}]}]},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 29",
                    optional={"Values": [{"BooleanExpr": [{"Authority": "User2"}]}]},
                    status="SUCCESS",
                    index=2,
                ),
                method_step(
                    "Get",
                    "AccessControl",
                    "00 00 00 07 00 00 00 03",
                    status="SUCCESS",
                    return_values=[
                        {"InvokingID": {"name": "MBRControl"}},
                        {"MethodID": "00 00 00 06 00 00 00 05"},
                        {"ACL": ["00 00 00 08 00 03 80 28"]},
                        {"GetACLACL": ["00 00 00 08 00 03 80 29"]},
                    ],
                    index=3,
                ),
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=4),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 14},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "0000000E", "SPSessionID": "0000000F"}],
                    index=5,
                ),
                method_step(
                    "GetACL",
                    "AccessControl",
                    "00 00 00 07 00 00 00 03",
                    required={"InvokingID": {"name": "MBRControl"}, "MethodID": {"name": "Set"}},
                    status="SUCCESS",
                    return_values=[{"ACL": ["00 00 00 08 00 03 80 28"]}],
                    index=6,
                ),
            ],
            "pass",
        ),
        (
            "GetACL mismatched returned ACL fails when observed ACL is known",
            [
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 2A",
                    optional={"Values": [{"BooleanExpr": [{"Authority": "User2"}]}]},
                    status="SUCCESS",
                    index=1,
                ),
                method_step(
                    "Set",
                    "ACE",
                    "00 00 00 08 00 03 80 2B",
                    optional={"Values": [{"BooleanExpr": [{"Authority": "User2"}]}]},
                    status="SUCCESS",
                    index=2,
                ),
                method_step(
                    "Get",
                    "AccessControl",
                    "00 00 00 07 00 00 00 04",
                    status="SUCCESS",
                    return_values=[
                        {"InvokingID": {"name": "MBRControl"}},
                        {"MethodID": {"name": "Set"}},
                        {"ACL": ["00 00 00 08 00 03 80 2A"]},
                        {"GetACLACL": ["00 00 00 08 00 03 80 2B"]},
                    ],
                    index=3,
                ),
                method_step("Activate", "SP", "00 00 02 05 00 00 00 02", status="SUCCESS", index=4),
                method_step(
                    "StartSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"SPID": "0000020500000002", "HostSessionID": 15},
                    optional={"HostSigningAuthority": "0000000900030002"},
                    status="SUCCESS",
                    return_values=[{"HostSessionID": "0000000F", "SPSessionID": "00000010"}],
                    index=5,
                ),
                method_step(
                    "GetACL",
                    "AccessControl",
                    "00 00 00 07 00 00 00 04",
                    required={"InvokingID": {"name": "MBRControl"}, "MethodID": {"name": "Set"}},
                    status="SUCCESS",
                    return_values=[{"ACL": ["00 00 00 08 00 03 80 FF"]}],
                    index=6,
                ),
            ],
            "fail",
        ),
        (
            "SyncSession alias is recognized as conservative session control",
            [
                admin_session_step(index=1),
                method_step(
                    "SynchronizeSession",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    status="SUCCESS",
                    index=2,
                ),
            ],
            "pass",
        ),
        (
            "LockOnReset with nonmatching event does not lock range",
            [
                method_step(
                    "Set",
                    "Locking",
                    "00 00 08 02 00 03 00 01",
                    optional={"Values": [{"3": 100}, {"4": 2}, {"5": 1}, {"7": 0}, {"LockOnReset": "PowerCycle"}]},
                    status="SUCCESS",
                    index=1,
                ),
                {"index": 2, "input": {"event": "COMRESET"}, "output": {}},
                media_step("Read", lba="100-101", result="PATTERN AA", index=3),
            ],
            "pass",
        ),
        (
            "Authenticate without an open session rejects success",
            [
                method_step(
                    "Authenticate",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    optional={"Authority": "00 00 00 09 00 03 00 02", "Proof": "secret"},
                    status="SUCCESS",
                    return_values=[{"Success": True}],
                    index=1,
                ),
            ],
            "fail",
        ),
        (
            "Random without an open session rejects success",
            [
                method_step(
                    "Random",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"Count": 16},
                    status="SUCCESS",
                    return_values=[{"Data": "AABB"}],
                    index=1,
                ),
            ],
            "fail",
        ),
        (
            "Random accepts vendor failure status class",
            [
                method_step(
                    "Random",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    required={"Count": 16},
                    status="ERROR",
                    index=1,
                ),
            ],
            "pass",
        ),
        (
            "Authenticate with tracked proof succeeds",
            [
                admin_session_step(index=1),
                method_step(
                    "Set",
                    "C_PIN",
                    "00 00 00 0B 00 00 00 01",
                    optional={"Values": [{"3": "sid-secret"}]},
                    status="SUCCESS",
                    index=2,
                ),
                method_step("EndSession", "Session Manager UID", "00 00 00 00 00 00 00 FF", status="SUCCESS", index=3),
                admin_session_step(index=4),
                method_step(
                    "Authenticate",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    optional={"Authority": "00 00 00 09 00 00 00 06", "Proof": "sid-secret"},
                    status="SUCCESS",
                    return_values=[{"Success": True}],
                    index=5,
                ),
            ],
            "pass",
        ),
        (
            "Authenticate cannot target an Authority class row directly",
            [
                admin_session_step(index=1),
                method_step(
                    "Set",
                    "Authority",
                    "00 00 00 09 00 00 00 02",
                    optional={"Values": [{"IsClass": True}]},
                    status="SUCCESS",
                    index=2,
                ),
                method_step(
                    "Authenticate",
                    "Session Manager UID",
                    "00 00 00 00 00 00 00 FF",
                    optional={"Authority": "00 00 00 09 00 00 00 02", "Proof": "secret"},
                    status="SUCCESS",
                    return_values=[{"Success": True}],
                    index=3,
                ),
            ],
            "fail",
        ),
    ]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--full-solver", action="store_true", help="Enable LLM path; slower because it loads the model.")
    args = parser.parse_args()
    configure_mode(args.full_solver)

    from src.solver import Solver
    from src.utils import format_spid

    expected_spid = "SPID::LockingSP::0000020500000002::END"
    actual_spid = format_spid("00 00 02 05 00 00 00 02")
    if actual_spid != expected_spid:
        raise AssertionError(f"format_spid: expected {expected_spid}, got {actual_spid}")
    assert_discovery_decoder_covers_extended_descriptors()
    assert_core_method_universe_helpers()

    solver = Solver()
    failures: list[str] = []
    for name, steps, expected in cases():
        actual = solver.predict_one(steps, case_id=name)
        if actual != expected:
            failures.append(f"{name}: expected {expected}, got {actual}")
    if failures:
        raise AssertionError("\n".join(failures))
    mode = "full" if args.full_solver else "deterministic"
    print(f"full prediction synthetic checks passed: {len(cases())} mode={mode}")


if __name__ == "__main__":
    main()
