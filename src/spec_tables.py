from __future__ import annotations

from dataclasses import dataclass, field


ADMIN_SP = "0000020500000001"
LOCKING_SP = "0000020500000002"

ANYBODY_AUTHORITY = "0000000900000001"
ADMINS_AUTHORITY = "0000000900000002"
MAKERS_AUTHORITY = "0000000900000003"
SID_AUTHORITY = "0000000900000006"
LOCKING_ADMIN_AUTHORITY = "0000000900010001"
USER1_AUTHORITY = "0000000900030001"
USER2_AUTHORITY = "0000000900030002"

SP_NAMES: dict[str, str] = {
    ADMIN_SP: "AdminSP",
    LOCKING_SP: "LockingSP",
}

AUTHORITY_NAMES: dict[str, str] = {
    ANYBODY_AUTHORITY: "Anybody",
    ADMINS_AUTHORITY: "Admins",
    MAKERS_AUTHORITY: "Makers",
    SID_AUTHORITY: "SID",
    LOCKING_ADMIN_AUTHORITY: "Admin1",
    USER1_AUTHORITY: "User1",
    USER2_AUTHORITY: "User2",
}

CREDENTIAL_NAMES: dict[str, str] = {
    "0000000B00008402": "C_PIN_MSID",
    "0000000B00000001": "C_PIN_SID",
    "0000000B00010001": "C_PIN_Admin1",
    "0000000B00030001": "C_PIN_User1",
    "0000000B00030002": "C_PIN_User2",
}

AUTHORITY_CREDENTIAL_UIDS: dict[str, str] = {
    SID_AUTHORITY: "0000000B00000001",
    LOCKING_ADMIN_AUTHORITY: "0000000B00010001",
    USER1_AUTHORITY: "0000000B00030001",
    USER2_AUTHORITY: "0000000B00030002",
}

AUTHORITY_SPIDS: dict[str, str] = {
    SID_AUTHORITY: ADMIN_SP,
    LOCKING_ADMIN_AUTHORITY: LOCKING_SP,
    USER1_AUTHORITY: LOCKING_SP,
    USER2_AUTHORITY: LOCKING_SP,
}


@dataclass(frozen=True)
class CommandPolicy:
    session_spid: str | None = None
    require_authenticated: bool = False
    allowed_authorities: tuple[str, ...] = ()
    require_activated_sp: str | None = None
    failure_status: str = "FAIL"


@dataclass(frozen=True)
class ObjectSemantic:
    name: str
    spid: str | None = None
    readable_column_sets: dict[tuple[int, int], tuple[str, ...]] = field(default_factory=dict)
    writable_columns: tuple[str, ...] = ()
    authority_update_columns: tuple[str, ...] = ()
    supported_methods: tuple[str, ...] = ()
    row_uid_prefixes: tuple[str, ...] = ()
    mandatory_uids: tuple[str, ...] = ()
    row_existence_status: str = "INVALID_PARAMETER"
    inferred_from_uid: bool = False
    notes: tuple[str, ...] = ()


OBJECT_SEMANTICS: dict[str, ObjectSemantic] = {
    "SESSION MANAGER UID": ObjectSemantic(
        name="SessionManager",
        supported_methods=("PROPERTIES", "STARTSESSION"),
        notes=("Synthetic dataset invoking object for Properties and StartSession.",),
    ),
    "C_PIN": ObjectSemantic(
        name="C_PIN",
        spid=ADMIN_SP,
        readable_column_sets={(3, 3): ("3",)},
        writable_columns=("3",),
        supported_methods=("GET", "SET"),
        row_uid_prefixes=("0000000B",),
        mandatory_uids=tuple(CREDENTIAL_NAMES),
        row_existence_status="NOT_AUTHORIZED",
    ),
    "SP": ObjectSemantic(
        name="SP",
        spid=ADMIN_SP,
        readable_column_sets={(6, 6): ("6",)},
        supported_methods=("GET", "ACTIVATE"),
        row_uid_prefixes=("00000205",),
        mandatory_uids=(ADMIN_SP, LOCKING_SP),
        row_existence_status="FAIL",
        notes=("column 6 reflects SP life cycle state in the public task flow",),
    ),
    "LOCKINGINFO": ObjectSemantic(
        name="LockingInfo",
        spid=LOCKING_SP,
        readable_column_sets={
            (4, 4): ("4",),
            (5, 5): ("5",),
            (6, 6): ("6",),
            (7, 7): ("7",),
            (8, 8): ("8",),
            (9, 9): ("9",),
            (10, 10): ("a",),
            (7, 10): ("7", "8", "9", "a"),
        },
        supported_methods=("GET",),
        row_uid_prefixes=("00000801",),
        mandatory_uids=("0000080100000001",),
        notes=(
            "Opal columns 7/8/9/a map to AlignmentRequired, LogicalBlockSize, AlignmentGranularity, LowestAlignedLBA",
            "LockingInfo is readable and does not appear writable in the project flow",
        ),
    ),
    "LOCKING": ObjectSemantic(
        name="Locking",
        spid=LOCKING_SP,
        readable_column_sets={
            (3, 8): ("3", "4", "5", "6", "7", "8"),
            (3, 9): ("3", "4", "5", "6", "7", "8", "9"),
            (9, 9): ("9",),
            (10, 10): ("a",),
            (11, 11): ("b",),
            (12, 12): ("c",),
            (13, 13): ("d",),
            (14, 14): ("e",),
            (15, 15): ("f",),
            (10, 12): ("a", "b", "c"),
        },
        writable_columns=("3", "4", "5", "6", "7", "8", "9", "b", "c", "d", "e", "f"),
        supported_methods=("GET", "SET", "DELETE", "DELETEROW", "ASSIGN", "DEASSIGN"),
        row_uid_prefixes=("00000802",),
        mandatory_uids=("0000080200000001",),
        row_existence_status="NOT_AUTHORIZED",
        notes=(
            "3/4 map to range start and range length",
            "5/6 map to read-lock enable/state",
            "7/8 map to write-lock enable/state",
            "a references the active media key object",
            "b references the next media key object",
            "c tracks ReEncryptState where 1=IDLE, 2=PENDING, 3=ACTIVE, 4=COMPLETED, 5=PAUSED",
            "d tracks ReEncryptRequest where validity depends on current ReEncryptState",
            "9 is modeled as a LockOnReset-like boolean when exposed by hidden schemas",
            "e/f are accepted as NamespaceID/NamespaceGlobalRange aliases for Configurable Namespace Locking schemas",
        ),
    ),
    "MBRCONTROL": ObjectSemantic(
        name="MBRControl",
        spid=LOCKING_SP,
        readable_column_sets={
            (1, 2): ("1", "2"),
            (1, 3): ("1", "2", "3"),
            (2, 3): ("2", "3"),
            (3, 3): ("3",),
        },
        writable_columns=("1", "2", "3"),
        supported_methods=("GET", "SET"),
        row_uid_prefixes=("00000803",),
        mandatory_uids=("0000080300000001",),
        notes=(
            "1=Enable, 2=Done, 3=MBRDoneOnReset per locking template summary",
        ),
    ),
    "AUTHORITY": ObjectSemantic(
        name="Authority",
        spid=LOCKING_SP,
        authority_update_columns=("5",),
        readable_column_sets={
            (1, 1): ("1",),
            (2, 2): ("2",),
            (5, 5): ("5",),
        },
        supported_methods=("GET", "SET"),
        row_uid_prefixes=("00000009",),
        mandatory_uids=tuple(AUTHORITY_NAMES),
        row_existence_status="NOT_AUTHORIZED",
        notes=(
            "public project flow only mutates the Enabled-like control via column 5",
        ),
    ),
    "MBR": ObjectSemantic(
        name="MBR",
        spid=LOCKING_SP,
        supported_methods=("GET", "SET"),
        row_uid_prefixes=("00000804",),
        mandatory_uids=("0000080400000001",),
        notes=("byte table carrying the shadow MBR contents",),
    ),
    "K_AES_128": ObjectSemantic(
        name="K_AES_128",
        spid=LOCKING_SP,
        readable_column_sets={(5, 5): ("5",)},
        supported_methods=("GET", "GENKEY", "DELETE", "DELETEROW"),
        row_uid_prefixes=("00000805",),
        mandatory_uids=("0000080500000001",),
        row_existence_status="NOT_AUTHORIZED",
        notes=("mode column is readable; GenKey operates on the object",),
    ),
    "K_AES_256": ObjectSemantic(
        name="K_AES_256",
        spid=LOCKING_SP,
        readable_column_sets={(5, 5): ("5",)},
        supported_methods=("GET", "GENKEY", "DELETE", "DELETEROW"),
        row_uid_prefixes=("00000806",),
        mandatory_uids=("0000080600000001",),
        row_existence_status="NOT_AUTHORIZED",
        notes=("mode column is readable; GenKey rotates the media encryption key",),
    ),
    "DATASTORE": ObjectSemantic(
        name="DataStore",
        spid=LOCKING_SP,
        supported_methods=("GET", "SET"),
        row_uid_prefixes=("00001001", "00001002"),
        notes=("Locking SP access control example allows generic Get/Set",),
    ),
    "ACE": ObjectSemantic(
        name="ACE",
        spid=LOCKING_SP,
        readable_column_sets={(1, 1): ("1",), (2, 2): ("2",), (3, 3): ("3",), (4, 4): ("4",)},
        supported_methods=("GET", "SET"),
        row_uid_prefixes=("00000008",),
        row_existence_status="NOT_AUTHORIZED",
        notes=("Access-control entries are common Opal table rows; exact row set is profile-specific.",),
    ),
    "ACCESSCONTROL": ObjectSemantic(
        name="AccessControl",
        spid=LOCKING_SP,
        readable_column_sets={
            (1, 1): ("1",),
            (2, 2): ("2",),
            (3, 3): ("3",),
            (4, 4): ("4",),
            (5, 5): ("5",),
            (6, 9): ("6", "7", "8", "9"),
            (10, 14): ("a", "b", "c", "d", "e"),
        },
        writable_columns=("5", "a", "b", "c", "d", "e"),
        supported_methods=("GET", "SET", "ADDACE", "REMOVEACE", "GETACL", "DELETEMETHOD"),
        row_uid_prefixes=("00000007",),
        row_existence_status="NOT_AUTHORIZED",
        notes=("AccessControl rows associate InvokingID/MethodID with ACL ACE references.",),
    ),
    "COLUMN": ObjectSemantic(
        name="Column",
        readable_column_sets={(1, 1): ("1",), (2, 2): ("2",), (3, 3): ("3",), (4, 4): ("4",)},
        supported_methods=("GET",),
        row_uid_prefixes=("00000005",),
        row_existence_status="NOT_AUTHORIZED",
        notes=("Column rows are created/deleted as CreateTable/DeleteTable side effects, not directly by host CreateRow/DeleteRow.",),
    ),
    "METHODID": ObjectSemantic(
        name="MethodID",
        readable_column_sets={(1, 1): ("1",), (2, 2): ("2",), (3, 3): ("3",)},
        supported_methods=("GET",),
        row_uid_prefixes=("00000006",),
        notes=("MethodID rows are generally read-only method descriptors.",),
    ),
    "TABLE": ObjectSemantic(
        name="Table",
        readable_column_sets={(1, 1): ("1",), (2, 2): ("2",), (3, 3): ("3",), (4, 4): ("4",), (5, 5): ("5",)},
        writable_columns=("3", "4", "5"),
        supported_methods=("GET", "SET", "NEXT", "DELETE", "DELETEROW", "ASSIGN", "DEASSIGN"),
        row_uid_prefixes=("00000001",),
        notes=("Generic table metadata rows; writes are not modeled.",),
    ),
    "SPINFO": ObjectSemantic(
        name="SPInfo",
        spid=ADMIN_SP,
        readable_column_sets={(1, 1): ("1",), (2, 2): ("2",), (3, 3): ("3",), (4, 4): ("4",)},
        supported_methods=("GET",),
        row_uid_prefixes=("00000204",),
        notes=("SPInfo is treated as read-only metadata.",),
    ),
    "TPERINFO": ObjectSemantic(
        name="TPerInfo",
        readable_column_sets={
            (1, 1): ("1",),
            (2, 2): ("2",),
            (3, 3): ("3",),
            (4, 4): ("4",),
            (5, 5): ("5",),
            (6, 6): ("6",),
            (7, 7): ("7",),
            (1, 7): ("1", "2", "3", "4", "5", "6", "7"),
        },
        supported_methods=("GET",),
        row_uid_prefixes=("00000102",),
        notes=("TPerInfo is treated as read-only metadata.",),
    ),
    "TEMPLATE": ObjectSemantic(
        name="Template",
        readable_column_sets={(1, 1): ("1",), (2, 2): ("2",), (3, 3): ("3",)},
        supported_methods=("GET",),
        row_uid_prefixes=("0000000C",),
        notes=("Template rows are treated as read-only descriptors.",),
    ),
    "LOG": ObjectSemantic(
        name="Log",
        readable_column_sets={(1, 1): ("1",), (2, 2): ("2",), (3, 3): ("3",), (4, 4): ("4",)},
        supported_methods=("GET", "ADDLOG", "CREATELOG", "CLEARLOG", "FLUSHLOG", "DELETE", "DELETEROW"),
        row_uid_prefixes=("0000000A",),
        row_existence_status="NOT_AUTHORIZED",
        notes=("Log rows are modeled as Core log records with profile-specific mutation methods.",),
    ),
    "LOGLIST": ObjectSemantic(
        name="LogList",
        readable_column_sets={(1, 1): ("1",), (2, 2): ("2",), (3, 3): ("3",)},
        supported_methods=("GET",),
        row_uid_prefixes=("0000000E",),
        row_existence_status="NOT_AUTHORIZED",
        notes=("LogList rows are maintained as Log table side effects.",),
    ),
    "SECRETPROTECT": ObjectSemantic(
        name="SecretProtect",
        spid=LOCKING_SP,
        readable_column_sets={(1, 1): ("1",)},
        supported_methods=("GET", "SET"),
        row_uid_prefixes=("0000000D",),
        row_existence_status="NOT_AUTHORIZED",
        notes=("SecretProtect is modeled conservatively as LockingSP-scoped.",),
    ),
}


UID_OBJECT_FAMILIES: tuple[tuple[str, str], ...] = tuple(
    sorted(
        (
            (prefix, object_name)
            for object_name, semantic in OBJECT_SEMANTICS.items()
            for prefix in semantic.row_uid_prefixes
        ),
        key=lambda item: len(item[0]),
        reverse=True,
    )
)

CORE_METHOD_ROWS: dict[str, str] = {
    "PROPERTIES": "0000000600000001",
    "CREATETABLE": "0000000600000002",
    "SYNCSESSION": "0000000600000003",
    "GET": "0000000600000004",
    "SET": "0000000600000005",
    "NEXT": "0000000600000006",
    "DELETE": "0000000600000007",
    "GENKEY": "0000000600000008",
    "REVERT": "0000000600000009",
    "ACTIVATE": "000000060000000A",
    "DELETEMETHOD": "000000060000000B",
    "EGET": "000000060000000C",
    "GETACL": "000000060000000D",
    "ADDACE": "000000060000000E",
    "REMOVEACE": "000000060000000F",
    "GENKEY2": "0000000600000010",
    "GETPACKAGE": "0000000600000012",
    "SETPACKAGE": "0000000600000013",
    "GET_ALIAS": "0000000600000016",
    "SET_ALIAS": "0000000600000017",
    "AUTHENTICATE": "000000060000001C",
    "RANDOM": "0000000600000601",
    "ISSUESP": "0000000600000201",
    "ADDLOG": "0000000600000A01",
    "CREATELOG": "0000000600000A02",
    "CLEARLOG": "0000000600000A03",
    "FLUSHLOG": "0000000600000A04",
}

CORE_TABLE_ROW_CATALOG: dict[str, tuple[str, ...]] = {
    "TABLE": (
        "0000000100000001",
        "0000000100000005",
        "0000000100000006",
        "0000000100000007",
        "0000000100000008",
        "000000010000000A",
        "000000010000000B",
        "000000010000000C",
        "000000010000000E",
        "0000020500000001",
        "0000020500000002",
        "0000080100000001",
        "0000080200000001",
        "0000080300000001",
        "0000080400000001",
        "0000080500000001",
        "0000080600000001",
    ),
    "METHODID": tuple(sorted(CORE_METHOD_ROWS.values())),
    "SP": tuple(SP_NAMES),
    "C_PIN": tuple(CREDENTIAL_NAMES),
    "AUTHORITY": tuple(AUTHORITY_NAMES),
    "LOCKINGINFO": ("0000080100000001",),
    "LOCKING": ("0000080200000001",),
    "MBRCONTROL": ("0000080300000001",),
    "MBR": ("0000080400000001",),
    "K_AES_128": ("0000080500000001",),
    "K_AES_256": ("0000080600000001",),
    "ACCESSCONTROL": tuple(f"000000070000{index:04X}" for index in range(1, 16)),
    "ACE": tuple(f"000000080000{index:04X}" for index in range(1, 16)),
    "LOG": ("0000000A00000001",),
    "TEMPLATE": ("0000000C00000001",),
    "LOGLIST": ("0000000E00000001",),
}

CORE_TABLE_LIMITS: dict[str, dict[str, int | None]] = {
    table_name: {"min_rows": len(rows), "max_rows": len(rows)}
    for table_name, rows in CORE_TABLE_ROW_CATALOG.items()
    if table_name in {"METHODID", "COLUMN", "LOGLIST", "TEMPLATE", "SP", "LOCKINGINFO"}
}


POLICIES: dict[tuple[str, str], CommandPolicy] = {
    ("GET", "C_PIN"): CommandPolicy(session_spid=ADMIN_SP, failure_status="NOT_AUTHORIZED"),
    ("SET", "C_PIN"): CommandPolicy(session_spid=ADMIN_SP, require_authenticated=True, failure_status="NOT_AUTHORIZED"),
    ("GET", "SP"): CommandPolicy(session_spid=ADMIN_SP, require_authenticated=True, failure_status="NOT_AUTHORIZED"),
    ("ACTIVATE", "SP"): CommandPolicy(session_spid=ADMIN_SP, require_authenticated=True, failure_status="FAIL"),
    ("GET", "LOCKINGINFO"): CommandPolicy(session_spid=LOCKING_SP, failure_status="NOT_AUTHORIZED"),
    ("GET", "LOCKING"): CommandPolicy(
        session_spid=LOCKING_SP,
        require_authenticated=True,
        allowed_authorities=(LOCKING_ADMIN_AUTHORITY,),
        require_activated_sp=LOCKING_SP,
        failure_status="NOT_AUTHORIZED",
    ),
    ("SET", "LOCKING"): CommandPolicy(
        session_spid=LOCKING_SP,
        require_authenticated=True,
        allowed_authorities=(LOCKING_ADMIN_AUTHORITY,),
        require_activated_sp=LOCKING_SP,
        failure_status="NOT_AUTHORIZED",
    ),
    ("GET", "MBRCONTROL"): CommandPolicy(
        session_spid=LOCKING_SP,
        require_authenticated=True,
        allowed_authorities=(LOCKING_ADMIN_AUTHORITY,),
        require_activated_sp=LOCKING_SP,
        failure_status="NOT_AUTHORIZED",
    ),
    ("SET", "MBRCONTROL"): CommandPolicy(
        session_spid=LOCKING_SP,
        require_authenticated=True,
        allowed_authorities=(LOCKING_ADMIN_AUTHORITY,),
        require_activated_sp=LOCKING_SP,
        failure_status="NOT_AUTHORIZED",
    ),
    ("SET", "AUTHORITY"): CommandPolicy(
        session_spid=LOCKING_SP,
        require_authenticated=True,
        allowed_authorities=(LOCKING_ADMIN_AUTHORITY,),
        require_activated_sp=LOCKING_SP,
        failure_status="NOT_AUTHORIZED",
    ),
    ("GET", "AUTHORITY"): CommandPolicy(
        session_spid=LOCKING_SP,
        require_authenticated=True,
        allowed_authorities=(LOCKING_ADMIN_AUTHORITY,),
        require_activated_sp=LOCKING_SP,
        failure_status="NOT_AUTHORIZED",
    ),
    ("GET", "K_AES_128"): CommandPolicy(
        session_spid=LOCKING_SP,
        require_authenticated=True,
        allowed_authorities=(LOCKING_ADMIN_AUTHORITY,),
        require_activated_sp=LOCKING_SP,
        failure_status="NOT_AUTHORIZED",
    ),
    ("GET", "K_AES_256"): CommandPolicy(
        session_spid=LOCKING_SP,
        require_authenticated=True,
        allowed_authorities=(LOCKING_ADMIN_AUTHORITY,),
        require_activated_sp=LOCKING_SP,
        failure_status="NOT_AUTHORIZED",
    ),
    ("GENKEY", "K_AES_256"): CommandPolicy(
        session_spid=LOCKING_SP,
        require_authenticated=True,
        allowed_authorities=(LOCKING_ADMIN_AUTHORITY,),
        require_activated_sp=LOCKING_SP,
        failure_status="NOT_AUTHORIZED",
    ),
    ("GENKEY", "K_AES_128"): CommandPolicy(
        session_spid=LOCKING_SP,
        require_authenticated=True,
        allowed_authorities=(LOCKING_ADMIN_AUTHORITY,),
        require_activated_sp=LOCKING_SP,
        failure_status="NOT_AUTHORIZED",
    ),
    ("DELETE", "K_AES_256"): CommandPolicy(
        session_spid=LOCKING_SP,
        require_authenticated=True,
        allowed_authorities=(LOCKING_ADMIN_AUTHORITY,),
        require_activated_sp=LOCKING_SP,
        failure_status="NOT_AUTHORIZED",
    ),
    ("DELETE", "K_AES_128"): CommandPolicy(
        session_spid=LOCKING_SP,
        require_authenticated=True,
        allowed_authorities=(LOCKING_ADMIN_AUTHORITY,),
        require_activated_sp=LOCKING_SP,
        failure_status="NOT_AUTHORIZED",
    ),
    ("DELETEROW", "K_AES_256"): CommandPolicy(
        session_spid=LOCKING_SP,
        require_authenticated=True,
        allowed_authorities=(LOCKING_ADMIN_AUTHORITY,),
        require_activated_sp=LOCKING_SP,
        failure_status="NOT_AUTHORIZED",
    ),
    ("DELETEROW", "K_AES_128"): CommandPolicy(
        session_spid=LOCKING_SP,
        require_authenticated=True,
        allowed_authorities=(LOCKING_ADMIN_AUTHORITY,),
        require_activated_sp=LOCKING_SP,
        failure_status="NOT_AUTHORIZED",
    ),
    ("GET", "DATASTORE"): CommandPolicy(failure_status="FAIL"),
    ("SET", "DATASTORE"): CommandPolicy(failure_status="FAIL"),
}
