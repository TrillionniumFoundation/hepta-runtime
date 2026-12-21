"""Finite saved-FP DAG pair checker ABI; source-only, no execution."""
MAX_STATES=4096
MAX_EDGES=16384
HEADER_BYTES=384
NODE_BYTES=96
EDGE_BYTES=32
OUTPUT_HEADER_BYTES=640
OUTPUT_NODE_BYTES=40
OUTPUT_EDGE_BYTES=16
MAG_LIMBS=34
MAG_BYTES=272
SIGNED_BYTES=280
SLOTS=6
WORKSPACE_BYTES=SLOTS*SIGNED_BYTES
MAX_INPUT_BYTES=HEADER_BYTES+MAX_STATES*NODE_BYTES+MAX_EDGES*EDGE_BYTES
MAX_OUTPUT_BYTES=OUTPUT_HEADER_BYTES+MAX_STATES*OUTPUT_NODE_BYTES+MAX_EDGES*OUTPUT_EDGE_BYTES+WORKSPACE_BYTES
EXPORT_BOUND=1048576
EXPORT="hia_finite_dag_secant_pair_v1"
MAGIC=int.from_bytes(b"HNDS0001","little")
DONE_MAGIC=int.from_bytes(b"NDS_DONE","little")
NO_INDEX=0xffffffffffffffff
# Input word0..15: magic/version/n/E/strides/output/root_count/mode/law_scope/
# H_bound/flags/binding_version/three reserved zero. Eight commitments follow.
# mode=1: saved finite-F64 dyadic pair. law_scope=1: frozen F only.
N_INDEX,N_ID_LO,N_ID_HI,N_FIRST,N_DEGREE,N_ROOT,N_V0,N_V1,N_F0,N_Y0,N_YD,N_RESERVED=range(12)
# Edge: unique ascending child index, local ordinal, before/after hybrid bits.
E_CHILD,E_ORDINAL,E_BEFORE,E_AFTER=range(4)
# Numeric comparison code is 0=equal,1=less,2=greater.
# Node output words: failures, Delta sign, forcing sign, strict reach, b/e0/e1 signs.
O_MAGIC,O_VERSION,O_N,O_E,O_N_DONE,O_E_DONE,O_NEG_FORCING,O_BAD_SECANT=range(8)
O_DELTA_FAILURE,O_STRICT_FAILURE,O_PAIR_PASSED,O_ROOTS,O_SOURCE_QUALIFIED,O_NDU_ADMITTED,O_PRODUCTION,O_LIMBS=range(8,16)
O_FIRST_NODE,O_FIRST_EDGE,O_ZERO_DENOM,O_ZERO_WORD_CHANGE,O_POS_FORCING,O_POS_EDGES,O_STRICT_ROOTS,O_STRICT_OK=range(16,24)
# Output words24..31 reserved. Input complete header echoed at output byte256.
