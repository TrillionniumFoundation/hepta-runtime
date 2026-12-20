"""Integer-only wire encoding; no weight choice, head, exp or target evaluation."""
import hashlib
import struct
from belief_layout import *

def _word(value):
    if type(value) is not int or not 0 <= value < 1 << 64:
        raise ValueError("exact u64 word")
    return value

def make_header(kind, n, total_states, bindings):
    if kind not in ("head", "probe"):
        raise ValueError("closed input kind")
    maximum = MAX_HEAD_ROWS if kind == "head" else MAX_PROBE_ROWS
    if not (type(n) is int and 1 <= n <= maximum and
            type(total_states) is int and n <= total_states <= MAX_TOTAL_STATES):
        raise ValueError("bounded original state counts")
    if set(bindings) != set(BINDING_ROLES):
        raise ValueError("all six original identity roles")
    fields = (HEAD_MAGIC if kind == "head" else PROBE_MAGIC, VERSION, n,
              HEAD_ROW_BYTES if kind == "head" else 8,
              WEIGHTS if kind == "head" else 0, 8, total_states, 0)
    raw = struct.pack("<8Q", *fields)
    for role in BINDING_ROLES:
        value = bindings[role]
        if (not isinstance(value, str) or len(value) != 64 or
                value.lower() != value or any(c not in "0123456789abcdef" for c in value)):
            raise ValueError("complete lowercase SHA field")
        raw += bytes.fromhex(value)
    assert len(raw) == HEADER_BYTES
    return raw

def pack_head(f32_words, hidden49_words, bindings, total_states):
    if len(f32_words) != WEIGHTS or not all(type(w) is int and 0 <= w < 1 << 32 for w in f32_words):
        raise ValueError("49 exact stored F32 words")
    rows = [tuple(_word(v) for v in row) for row in hidden49_words]
    if any(len(row) != HIDDEN_WORDS for row in rows):
        raise ValueError("49 saved augmented hidden words")
    header = make_header("head", len(rows), total_states, bindings)
    body = struct.pack("<49Q", *f32_words)
    body += b"".join(struct.pack("<49Q", *row) for row in rows)
    return header + body, header

def pack_probe(logit_words, bindings):
    words = [_word(v) for v in logit_words]
    header = make_header("probe", len(words), len(words), bindings)
    return header + struct.pack("<%dQ" % len(words), *words), header

def expected_output_bytes(n):
    return OUT_HEADER_BYTES + n * OUT_ROW_BYTES

def parse_output(raw, input_header):
    if len(input_header) != HEADER_BYTES:
        raise ValueError("full original header")
    h = struct.unpack_from("<8Q", input_header)
    n = h[2]
    if len(raw) != expected_output_bytes(n):
        raise ValueError("exact output extent")
    expected = (OUT_MAGIC, VERSION, n, OUT_ROW_BYTES, h[0], h[6], 0, 0)
    if struct.unpack_from("<8Q", raw) != expected:
        raise ValueError("output ABI identity")
    if raw[64:96] != input_header[64:96] or raw[96:128] != input_header[160:192]:
        raise ValueError("output candidate and math-profile bindings")
    rows = [dict(zip(OUT_ROW_FIELDS, struct.unpack_from("<9Q", raw, OUT_HEADER_BYTES+i*OUT_ROW_BYTES)))
            for i in range(n)]
    return {"rows": rows, "sha256": hashlib.sha256(raw).hexdigest()}

