"""Fixed stored-coefficient Q32 DAG ABI; caller owns objective and graph identity."""
SCALE = 1 << 32
HALF = 1 << 31
LOW_MASK = SCALE - 1
MASK64 = (1 << 64) - 1
I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1
MAX_STATES = 1024
MAX_ACTIONS = 4096
MAX_ACTIONS_PER_STATE = 16
MAX_EDGES = 8192
MAX_EDGES_PER_ACTION = 64
REWARD_LIMIT = 1 << 30
VALUE_LIMIT_EXCLUSIVE = 1 << 41
ERROR_RAW_UNIFORM = MAX_STATES * MAX_EDGES_PER_ACTION // 2
HEADER_BYTES = 48
STATE_BYTES = 32
ACTION_BYTES = 32
EDGE_BYTES = 16
OUTPUT_HEADER_BYTES = 24
OUTPUT_STATE_BYTES = 16
MIN_INPUT_BYTES = HEADER_BYTES + STATE_BYTES
MAX_INPUT_BYTES = (HEADER_BYTES + STATE_BYTES * MAX_STATES
                   + ACTION_BYTES * MAX_ACTIONS + EDGE_BYTES * MAX_EDGES)
MIN_OUTPUT_BYTES = OUTPUT_HEADER_BYTES + OUTPUT_STATE_BYTES
MAX_OUTPUT_BYTES = OUTPUT_HEADER_BYTES + OUTPUT_STATE_BYTES * MAX_STATES
FOREIGN_MAX_EXTENT = MAX_INPUT_BYTES
MAGIC = 0x3142444e  # b"NDB1\0\0\0\0", little endian
NO_ACTION = 0xffffffff  # stored u64; no legal row can have this index
INVALID_OUTPUT = 0xffffffff
INVALID_INPUT_EXTENT = 0xfffffffe
INVALID_MAGIC = 0xfffffffd
INVALID_COUNTS = 0xfffffffc
INVALID_RESERVED = 0xfffffffb
INVALID_STATE_FLAG = 0xfffffffa
INVALID_STATE_ACTION_RANGE = 0xfffffff9
INVALID_TERMINAL = 0xfffffff8
INVALID_NONTERMINAL = 0xfffffff7
INVALID_ACTION_MASK = 0xfffffff6
INVALID_ACTION_EDGE_RANGE = 0xfffffff5
INVALID_REWARD = 0xfffffff4
INVALID_SUCCESSOR = 0xfffffff3
INVALID_WEIGHT = 0xfffffff2
INVALID_WEIGHT_SUM = 0xfffffff1
INVALID_NO_LEGAL_ACTION = 0xfffffff0
INVALID_TOTAL_ACTIONS = 0xffffffef
INVALID_TOTAL_EDGES = 0xffffffee
ABI_EXTENT = 1 << 32
ABI_ALIAS = 4 << 32

COMPILER_REPOSITORY = "TrillionniumFoundation/Hepta"
COMPILER_PINS = {
    "hepta/hia_native_byte_abi.py": "65393efd9d0fee950b45e06976f07c917e77843ad6ba151e39f20c763e54be39",
    "hepta/hia_program_native.py": "df9b5dd322ff0d4fa896704fcba042ced1fa4361d52fa335bf2411bab1b3a05b",
    "tools/generate_hia_selfhost.py": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0"
}
COMPILER_COMMIT = "4eb5d1242f49745f5bceb2134e2db5f189952478"
SOURCE_COMMIT = "e94b8e00735fcb4f6f73b70bd9e6f954c1dbf30d"
SUPPORT_PINS = {
    "wsp18_native_ldlt/author_support.py":
        "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "wsp18_native_ldlt/upstream/finite_binary64.hepta":
        "9c79fd920948720c56b1f4713c17c9eb6a23ab17338ffd6394a3795ef717313b",
    "wsp18_native_ldlt/upstream/provenance.json":
        "9afb573894049f4916f3df450bb7da36446dc2639cb88ec68a45014ba0535603",
    "wsp_ndu_q32_native/q32_path.pseudo":
        "1fe924468357a514949395b25ebb06a2cea6bc0c2fd914786227f4176a7b6041",
}
HIA_CONSTANTS = {
    "Q32_SCALE": SCALE, "Q32_HALF": HALF, "LOW_MASK": LOW_MASK,
    "MAX_STATES": MAX_STATES, "MAX_ACTIONS": MAX_ACTIONS,
    "MAX_ACTIONS_PER_STATE": MAX_ACTIONS_PER_STATE, "MAX_EDGES": MAX_EDGES,
    "MAX_EDGES_PER_ACTION": MAX_EDGES_PER_ACTION, "REWARD_LIMIT": REWARD_LIMIT,
    "HEADER_BYTES": HEADER_BYTES, "STATE_BYTES": STATE_BYTES,
    "ACTION_BYTES": ACTION_BYTES, "EDGE_BYTES": EDGE_BYTES,
    "OUTPUT_HEADER_BYTES": OUTPUT_HEADER_BYTES,
    "OUTPUT_STATE_BYTES": OUTPUT_STATE_BYTES,
    "MIN_INPUT": MIN_INPUT_BYTES, "MAX_INPUT": MAX_INPUT_BYTES,
    "MIN_OUTPUT": MIN_OUTPUT_BYTES, "MAX_OUTPUT": MAX_OUTPUT_BYTES,
    "MAGIC": MAGIC, "NO_ACTION": NO_ACTION,
    "INVALID_OUTPUT": INVALID_OUTPUT,
    "INVALID_INPUT_EXTENT": INVALID_INPUT_EXTENT,
    "INVALID_MAGIC": INVALID_MAGIC, "INVALID_COUNTS": INVALID_COUNTS,
    "INVALID_RESERVED": INVALID_RESERVED,
    "INVALID_STATE_FLAG": INVALID_STATE_FLAG,
    "INVALID_STATE_ACTION_RANGE": INVALID_STATE_ACTION_RANGE,
    "INVALID_TERMINAL": INVALID_TERMINAL,
    "INVALID_NONTERMINAL": INVALID_NONTERMINAL,
    "INVALID_ACTION_MASK": INVALID_ACTION_MASK,
    "INVALID_ACTION_EDGE_RANGE": INVALID_ACTION_EDGE_RANGE,
    "INVALID_REWARD": INVALID_REWARD, "INVALID_SUCCESSOR": INVALID_SUCCESSOR,
    "INVALID_WEIGHT": INVALID_WEIGHT, "INVALID_WEIGHT_SUM": INVALID_WEIGHT_SUM,
    "INVALID_NO_LEGAL_ACTION": INVALID_NO_LEGAL_ACTION,
    "INVALID_TOTAL_ACTIONS": INVALID_TOTAL_ACTIONS,
    "INVALID_TOTAL_EDGES": INVALID_TOTAL_EDGES,
}

BUILD_BUDGET = {
    "build_api_calls_maximum": 1, "shared_artifacts_maximum": 1,
    "object_artifacts": 0, "native_calls": 0, "model_calls": 0,
    "solver_calls": 0, "checkpoint_reads": 0,
    "cpu_affinity_count": 1, "address_space_bytes": 1024**3,
    "cpu_seconds": 120, "cooperative_acceptance_seconds": 120,
    "external_operator_wall_seconds": 180,
}
QUALIFICATION_BUDGET = {
    "valid_native": 33, "invalid_native": 43, "alias_native": 2,
    "host_refusals": 10, "maximum_native_call_intents": 78,
    "maximum_reference_dp_intents": 66, "compiler_calls": 0,
    "model_calls": 0, "solver_calls": 0, "checkpoint_reads": 0,
    "parameter_writes": 0, "cpu_affinity_count": 1,
    "address_space_bytes": 256*1024**2, "cpu_seconds": 30,
    "cooperative_acceptance_seconds": 30,
    "external_operator_wall_seconds": 60,
}
