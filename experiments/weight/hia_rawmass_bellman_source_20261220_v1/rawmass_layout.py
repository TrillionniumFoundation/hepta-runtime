"""New exact raw-mass F64 potential profile; source only, no native calls."""
MAG_LIMBS = 66
MAG_BYTES = 528
SIGNED_BYTES = 536
CAPACITY_BITS = 4224
GRID_SHIFT = 2148
MAX_N = 1536
MAX_EDGES = 16384
MAX_DEGREE = 64
HEADER_BYTES = 384
NODE_BYTES = 64
EDGE_BYTES = 24
OUTPUT_HEADER_BYTES = 256
OUTPUT_NODE_BYTES = 576
WORK_SLOTS = 4
WORKSPACE_BYTES = WORK_SLOTS * SIGNED_BYTES
EXPORT_BOUND = 1 << 20
MAGIC = int.from_bytes(b'HBRMF001', 'little')
OUTPUT_MAGIC = int.from_bytes(b'HBRMO001', 'little')
EXPORT = 'hia_bellman_rawmass_f64_potential_v1'
NO_INDEX = (1 << 64) - 1
MODE_LOWER = 1
MODE_UPPER = 2
ONE_BITS = 0x3ff0000000000000

# Node: potential, selected terminal reward (or +0 for continuation), action,
# mask, tick, CSR edge_begin, edge_count, reserved-zero.
# Edge: original raw mass, original raw fee, child node index.

O_MAGIC = 0
O_VERSION = 1
O_N = 2
O_E = 3
O_MODE = 4
O_ATTEMPTED = 5
O_COMPLETED = 6
O_REFUSED_ROWS = 7
O_FIRST_REFUSED = 8
O_NEGATIVE = 9
O_POSITIVE = 10
O_ZERO = 11
O_DONE = 12
O_SOURCE_QUALIFIED = 13
O_WHOLE_DAG_QUALIFIED = 14
O_NDU_ADMITTED = 15
O_PRODUCTION_ELIGIBLE = 16
O_GRID_SHIFT = 17
O_MAG_LIMBS = 18
# Other output header words remain zero.

def input_bytes(n, edges):
    return HEADER_BYTES + NODE_BYTES*n + EDGE_BYTES*edges

def output_bytes(n):
    return OUTPUT_HEADER_BYTES + OUTPUT_NODE_BYTES*n + WORKSPACE_BYTES
