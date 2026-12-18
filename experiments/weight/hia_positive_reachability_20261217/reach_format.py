"""Frozen integer graph wire format; no Actor, policy value or float planner."""
import struct

MAGIC = int.from_bytes(b'HREACH01', 'little')
MAX_NODES = 4096
MAX_EDGES = 16384
HEADER_BYTES = 64
NODE_BYTES = 40
EDGE_BYTES = 24

def f64_word(value):
    return struct.unpack('<Q', struct.pack('<d', value))[0]

def bitmap(n, indices):
    result = bytearray((n + 7) // 8)
    for index in indices:
        if type(index) is not int or not 0 <= index < n:
            raise ValueError('invalid saved reachable index')
        result[index // 8] |= 1 << (index % 8)
    return bytes(result)

def pack_graph(nodes, rows, root=0):
    """Nodes are (action, mask, tick); edge rows are (action, child, word).

    Preserve supplied order exactly. Exporter sorts with a recorded permutation;
    fault fixtures deliberately supply invalid order or duplicate edges.
    """
    if len(nodes) != len(rows):
        raise ValueError('node/row length mismatch')
    edges = [edge for row in rows for edge in row]
    result = bytearray(struct.pack('<8Q', MAGIC, 1, len(nodes), len(edges), root, 6, 40, 24))
    at = 0
    for (action, mask, tick), row in zip(nodes, rows):
        result.extend(struct.pack('<5Q', action, mask, at, at + len(row), tick))
        at += len(row)
    for edge in edges:
        result.extend(struct.pack('<3Q', *edge))
    return bytes(result)
