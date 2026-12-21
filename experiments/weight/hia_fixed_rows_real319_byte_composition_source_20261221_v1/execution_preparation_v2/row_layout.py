"""SOURCE_ONLY fixed Q147/H48 row constructor ABI constants."""
INPUT_MAGIC = 0x3130575258494648
OUTPUT_MAGIC = 0x3154554F57524648
VERSION = 1
INPUT_HEADER = 256
OUTPUT_HEADER = 64
Q_WORDS = 147
Q_BYTES = 1176
STATE_INPUT = 416
STATE_OUTPUT = 2608
ROW_OUTPUT = 848
ROW_HEADER = 64
PRODUCTS_OFFSET = 64
PREFIXES_OFFSET = 448
BIAS_OFFSET = 840
MAX_STATES = 319
FOREIGN_BUFFER_CAP = 1 << 20
SIGN = 1 << 63
MAG = SIGN - 1
U64_MAX = (1 << 64) - 1
ONE = 0x3FF0000000000000
CAP500 = 0x5F30000000000000
TARGET = "hia_fixed_q147_rows_v1"
INTERNAL_FUNCTIONS = ("fixed_row_validate", "fixed_row_cache", "fixed_row_competitor")
STATUS = {0: "success", 1: "header", 2: "extent", 3: "binding",
          4: "parameter_domain", 5: "row_domain", 6: "legal_mask"}


def wire_size(n):
    return INPUT_HEADER + Q_BYTES + STATE_INPUT * n


def output_size(n):
    return OUTPUT_HEADER + STATE_OUTPUT * n


def input_state_offset(i):
    return INPUT_HEADER + Q_BYTES + STATE_INPUT * i


def output_state_offset(i):
    return OUTPUT_HEADER + STATE_OUTPUT * i


def output_row_offset(i, row):
    return output_state_offset(i) + 64 + ROW_OUTPUT * row
