"""Independent F64 wire identities. No old F32 profile is reinterpreted."""
HEAD_MAGIC = int.from_bytes(b"HQ64HD01", "little")
PATCH_MAGIC = int.from_bytes(b"HQ64PT01", "little")
ARGMAX_MAGIC = int.from_bytes(b"HFARGM01", "little")
VERSION = 1
PROFILE_VERSION = 1
HEAD_HEADER = 256
PATCH_HEADER = 384
Q_WORDS = 147
HEAD_WORDS = 196
WORD_BYTES = 8
HEAD_BYTES = HEAD_WORDS * WORD_BYTES
WEIGHTS_BYTES = Q_WORDS * WORD_BYTES
HIDDEN_WORDS = 49
ROW_BYTES = 424
MAX_ROWS = 2048
MAX_TOTAL_ROWS = 13452
PATCH_RECORD_BYTES = 32
MAX_EDITS = 147
EXP = 0x7ff0000000000000
MAG = 0x7fffffffffffffff
SIGN = 0x8000000000000000
ONE = 0x3ff0000000000000
WEIGHT_CAP = 0x5f30000000000000  # exactly 2**500 as binary64
U64_MAX = (1 << 64) - 1

HEAD_BINDINGS = {
    "owner": 64, "checkpoint": 96, "body": 128,
    "dataset": 160, "problem": 192,
}
PATCH_BINDINGS = {
    "owner": 64, "source_gzip": 96, "target_gzip": 128,
    "source_head": 160, "target_head": 192, "problem": 224,
    "request": 288, "protocol": 320, "original_parent_gzip": 352,
}
HEAD_RETURN = {
    "ok": 0, "schema": 1, "shape": 2, "binding": 3,
    "weight": 4, "hidden_or_fixed": 5, "mask": 6,
}
PATCH_RETURN = {
    "ok": 0, "schema": 1, "shape": 2, "binding": 3,
    "generation": 4, "record": 5, "before": 6, "word_bound": 7,
}
