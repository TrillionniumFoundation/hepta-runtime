"""Typed byte serialization and bounded JSON/F64 projection; no model forward."""
import copy
import gzip
import hashlib
import io
import json
import math
import struct
from f64_layout import *

def need(ok, why):
    if not ok:
        raise ValueError(why)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def commitment(value):
    need(type(value) is str and len(value) == 64 and
         all(c in "0123456789abcdef" for c in value), "64 lowercase hex commitment")
    return bytes.fromhex(value)

def u64(value):
    need(type(value) is int and 0 <= value <= U64_MAX, "uint64 required")
    return value

def put(raw, offset, word):
    struct.pack_into("<Q", raw, offset, u64(word))

def get(raw, offset):
    return struct.unpack_from("<Q", raw, offset)[0]

def words(raw):
    need(len(raw) % 8 == 0, "complete uint64 sequence")
    return tuple(x[0] for x in struct.iter_unpack("<Q", raw))

def word_bytes(values):
    return b"".join(struct.pack("<Q", u64(x)) for x in values)

def head_header(*, count, first, total, generation, identities):
    need(set(identities) == set(HEAD_BINDINGS), "head binding field set")
    need(type(count) is int and 1 <= count <= MAX_ROWS, "head count")
    need(type(total) is int and 1 <= total <= MAX_TOTAL_ROWS, "total state extent")
    need(type(first) is int and 0 <= first and first + count <= total, "global row extent")
    out = bytearray(HEAD_HEADER)
    for offset, value in [(0, HEAD_MAGIC), (8, 1), (16, count), (24, ROW_BYTES),
                          (32, Q_WORDS), (40, 8), (48, first), (56, total),
                          (224, generation), (232, 1)]:
        put(out, offset, value)
    for key, offset in HEAD_BINDINGS.items():
        out[offset:offset+32] = commitment(identities[key])
    return bytes(out)

def pack_head(header, q_words, saved_rows):
    need(len(header) == HEAD_HEADER, "head header length")
    need(len(q_words) == Q_WORDS, "147 exact F64 words")
    need(len(saved_rows) == get(header, 16), "saved row count")
    parts = [header, word_bytes(q_words)]
    for row in saved_rows:
        need(len(row) == 53, "49 H/bias words, STOP/Call/Put, mask")
        parts.append(word_bytes(row))
    return b"".join(parts)

def patch_header(*, count, generation, direction, identities):
    need(set(identities) == set(PATCH_BINDINGS), "patch binding field set")
    need(type(count) is int and 1 <= count <= MAX_EDITS, "edit count")
    need(type(generation) is int and 0 <= generation < U64_MAX, "incrementable generation")
    need(type(direction) is int and direction in (0, 1), "forward or inverse")
    out = bytearray(PATCH_HEADER)
    for offset, value in [(0, PATCH_MAGIC), (8, 1), (16, count),
                          (24, PATCH_RECORD_BYTES), (32, 8), (40, HEAD_BYTES),
                          (48, 0), (56, Q_WORDS), (256, generation),
                          (264, generation + 1), (272, direction), (280, 1)]:
        put(out, offset, value)
    for key, offset in PATCH_BINDINGS.items():
        out[offset:offset+32] = commitment(identities[key])
    return bytes(out)

def pack_patch(header, edits):
    need(len(header) == PATCH_HEADER and len(edits) == get(header, 16), "patch shape")
    out = bytearray(header)
    for index, before, after in edits:
        out += word_bytes((u64(index), u64(index) * 8, before, after))
    return bytes(out)

def canonical(value):
    return (json.dumps(value, ensure_ascii=False, allow_nan=False,
                       sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")

def _unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def _bad_constant(value):
    raise ValueError("nonfinite JSON literal: " + value)

def read_model(raw, expected_sha):
    need(type(raw) is bytes and 0 < len(raw) <= 2 * 1024 * 1024, "bounded original gzip")
    need(digest(raw) == expected_sha, "original complete gzip identity")
    with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as stream:
        decoded = stream.read(8 * 1024 * 1024 + 1)
    need(len(decoded) <= 8 * 1024 * 1024, "expanded JSON cap")
    model = json.loads(decoded.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_bad_constant)
    need(type(model) is dict, "model object")
    return model

def number_word(value):
    need(type(value) in (int, float), "real JSON numeric scalar")
    if type(value) is int:
        need(value.bit_length() <= 1024, "bounded integer literal")
        represented = float(value)
        need(math.isfinite(represented) and int(represented) == value, "exact integer to F64")
    else:
        represented = value
    need(math.isfinite(represented), "finite F64 parameter")
    return struct.unpack("<Q", struct.pack("<d", represented))[0]

def extract_head(model):
    network = model["network"]
    need(type(network) is dict, "network object")
    w2, b2 = network["w2"], network["b2"]
    need(type(w2) is list and len(w2) == 4 and type(b2) is list and len(b2) == 4,
         "four head rows")
    values = []
    for j in range(4):
        need(type(w2[j]) is list and len(w2[j]) == 48, "48 F64 weights per head")
        values.extend(number_word(x) for x in w2[j])
        values.append(number_word(b2[j]))
    need(all((x & MAG) <= WEIGHT_CAP for x in values[:Q_WORDS]), "Q parameter bound")
    return tuple(values)

def check_only_Q_changed(source, candidate):
    before, after = extract_head(source), extract_head(candidate)
    need(before[Q_WORDS:] == after[Q_WORDS:], "literal F64 Belief words unchanged")
    restored = copy.deepcopy(candidate)
    for j in range(3):
        restored["network"]["w2"][j] = copy.deepcopy(source["network"]["w2"][j])
        restored["network"]["b2"][j] = source["network"]["b2"][j]
    need(canonical(restored) == canonical(source), "every non-Q JSON literal unchanged")
    edits = tuple((i, a, b) for i, (a, b) in enumerate(zip(before[:Q_WORDS], after[:Q_WORDS])) if a != b)
    need(1 <= len(edits) <= MAX_EDITS, "nonempty bounded fixed candidate edit")
    return before, after, edits
