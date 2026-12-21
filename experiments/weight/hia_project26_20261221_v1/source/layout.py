"""Explicit pure-integer borrowed-byte layout. No scientific work at import."""
LIMBS = 26
LIMB_BYTES = 8
MAGNITUDE_BITS = 1664
NUMERATOR_BITS = 1617
DENOMINATOR_MAX_EXPONENT = 1075
INPUT_BYTES = 480
OUTPUT_BYTES = 64
WORK_BYTES = 1040
INPUT_N = 64
INPUT_D = 272
WORK_N, WORK_D, WORK_T, WORK_U, WORK_R = 0, 208, 416, 624, 832
INPUT_MAGIC = 0x0031563632504648  # b'HFP26V1\0', little endian
OUTPUT_MAGIC = 0x0031523632504648  # b'HFP26R1\0', little endian
VERSION = 1
K32 = 0x7F7FFFFF
MAX_RANK = 0xFEFFFFFE
PAST_RANK = 0xFEFFFFFF
EMPTY_PACKED = 1
STATUS_OK = 0
STATUS_LENGTH = 1
STATUS_HEADER = 2
STATUS_CONTROL = 3
STATUS_DOMAIN = 4
STATUS_NUMERATOR_CAPACITY = 5
STATUS_DENOMINATOR_CAPACITY = 6
STATUS_ZERO_DENOMINATOR = 7
STATUS_INTERNAL_ARITHMETIC = 8
INTERNAL_ERROR = 0x8300000000000000

# Main v9 direct borrowed-byte profile, independently opt-in at compilation.
# No source exports() declaration: nominal/scalar exports cannot be extended.
FOREIGN_BUFFER_EXPORTS = (("wsp_f32_project26", WORK_BYTES),)
TARGET_ABI = "uint64_t(void*,uint64_t,void*,uint64_t,void*,uint64_t)"
EXPECTED_EXPORTS = ("ip_bitlen64", "ip_pack_positive_grid", "wsp_f32_project26")
