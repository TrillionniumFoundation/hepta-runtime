"""Closed byte ABI for saved-H B49 chain and standalone sigmoid probe."""
HEADER_BYTES = 256
OUT_HEADER_BYTES = 128
OUT_ROW_BYTES = 72
WEIGHTS = 49
WEIGHT_BYTES = WEIGHTS * 8
HIDDEN_WORDS = 49
HEAD_ROW_BYTES = HIDDEN_WORDS * 8
MAX_HEAD_ROWS = 2288
MAX_PROBE_ROWS = 64
MAX_TOTAL_STATES = 2288
HEAD_MAGIC = int.from_bytes(b"HB49CH01", "little")
PROBE_MAGIC = int.from_bytes(b"HB49SG01", "little")
OUT_MAGIC = int.from_bytes(b"HB49OUT1", "little")
VERSION = 1
MAG = 0x7fffffffffffffff
SIGN = 0x8000000000000000
EXP = 0x7ff0000000000000
FRAC = 0x000fffffffffffff
ONE = 0x3ff0000000000000
HALF = 0x3fe0000000000000
TWO = 0x4000000000000000
CLIP_700 = 0x4085e00000000000
TWO52 = 0x4330000000000000
BINDING_ROLES = (
    "candidate_checkpoint_sha256", "saved_hidden_payload_sha256",
    "ordered_state_identity_sha256", "math_source_profile_sha256",
    "source_owner_identity_sha256", "parameter_payload_sha256",
)
OUT_ROW_FIELDS = (
    "raw_logit_f64_bits", "clipped_logit_f64_bits", "range_index_u64",
    "reduced_argument_f64_bits", "exp_negative_abs_f64_bits",
    "one_plus_exp_f64_bits", "belief_f64_bits",
    "minus_terminal_f64_bits", "plus_terminal_f64_bits",
)
ERRORS = {
    0: "success", 1: "ABI metadata mismatch", 2: "exact extent or count mismatch",
    3: "expected header binding mismatch",
    4: "invalid finite zero-extended F32 parameter word",
    5: "hidden outside finite [-1,1] or augmented bias not +1",
    6: "nonfinite standalone logit",
}

