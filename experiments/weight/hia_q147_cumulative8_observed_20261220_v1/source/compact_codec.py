"""Lossless byte records for new sweeps 2..8; no work on import."""
import hashlib
import struct

D, M, NMAX, BLOCKS = 147, 13459, 512, 27
FIRST, END, CALLS = 27, 216, 189
HEAD, TRACE, WORD = 384, 128, 8
MAGIC = b"HQ147C01"
FRAME = struct.Struct("<8sHHIII32s8s")
INPUT, OUTPUT = 1, 2
MAX_FULL_INPUT, MAX_FULL_OUTPUT, SEED_BYTES = 716616, 175944, 129224

class LosslessMismatch(ValueError):
    pass

def need(ok, message):
    if not ok:
        raise LosslessMismatch(message)

def digest(raw):
    return hashlib.sha256(raw).digest()

def exact(raw, size, label):
    need(type(raw) is bytes and len(raw) == size, label)
    return raw

def position(ordinal):
    need(type(ordinal) is int and FIRST <= ordinal < END,
         "fixed continuation ordinal 27..215")
    sweep, block = divmod(ordinal, BLOCKS)
    first = block * NMAX
    return sweep, first, min(NMAX, M - first)

def sizes(ordinal):
    _, _, n = position(ordinal)
    return (HEAD + WORD * (2 * D + M + n * (D + 1)),
            HEAD + WORD * (2 * D + M) + TRACE * n,
            HEAD, HEAD + 2 * WORD * D + (WORD + TRACE) * n)

def framed(kind, ordinal, original, payload):
    ni, no, pi, po = sizes(ordinal)
    need(kind in (INPUT, OUTPUT), "closed record kind")
    exact(original, ni if kind == INPUT else no, "complete original extent")
    exact(payload, pi if kind == INPUT else po, "complete payload extent")
    header = FRAME.pack(MAGIC, kind, 0, ordinal, len(original),
                        len(payload), digest(original), bytes(8))
    need(len(header) == 64, "fixed record header size")
    return header + payload

def unframe(record, kind, ordinal):
    need(kind in (INPUT, OUTPUT), "closed expected kind")
    need(type(record) is bytes and len(record) >= FRAME.size,
         "complete immutable record")
    magic, actual_kind, flags, index, nr, np, original_sha, reserved = (
        FRAME.unpack_from(record))
    need(magic == MAGIC and actual_kind == kind and flags == 0
         and index == ordinal and reserved == bytes(8),
         "exact record identity and reserved bytes")
    ni, no, pi, po = sizes(ordinal)
    need(nr == (ni if kind == INPUT else no)
         and np == (pi if kind == INPUT else po)
         and len(record) == 64 + np, "exact record lengths")
    return record[64:], original_sha

def decode_input(record, ordinal, v, previous_x, previous_lambda, matrix):
    payload, original_sha = unframe(record, INPUT, ordinal)
    exact(v, D * WORD, "complete objective")
    exact(previous_x, D * WORD, "complete actual previous x")
    exact(previous_lambda, M * WORD, "complete actual previous lambda")
    exact(matrix, M * (D + 1) * WORD, "complete immutable ordered matrix")
    _, first, n = position(ordinal)
    row_size = (D + 1) * WORD
    rows = matrix[first * row_size:(first + n) * row_size]
    original = payload + v + previous_x + previous_lambda + rows
    exact(original, sizes(ordinal)[0], "complete reconstructed input")
    need(digest(original) == original_sha, "reconstructed input SHA")
    return original

def encode_input(original, ordinal, v, previous_x, previous_lambda, matrix):
    exact(original, sizes(ordinal)[0], "complete original input")
    record = framed(INPUT, ordinal, original, original[:HEAD])
    rebuilt = decode_input(record, ordinal, v, previous_x, previous_lambda, matrix)
    need(rebuilt == original, "input whole-byte roundtrip")
    return record

class CompactChain:
    """Actual old output seeds the state; caller admits its old contract.
    Semantic native admission remains separate from lossless retention.
    """
    def __init__(self, store, v, matrix, seed_output):
        self.store = store
        self.v = exact(v, D * WORD, "fixed original objective")
        self.matrix = exact(matrix, M * (D + 1) * WORD, "fixed full matrix")
        seed = exact(seed_output, SEED_BYTES, "complete old first-round output")
        self.x = seed[HEAD:HEAD + D * WORD]
        self.lambdas = seed[HEAD + D * WORD:HEAD + (D + M) * WORD]
        self.ordinal = FIRST
        self.pending_input = None
        self.failed = False
        self.counters = {
            "compact_input_records": 0, "compact_output_records": 0,
            "input_whole_byte_roundtrips": 0, "output_whole_byte_roundtrips": 0,
            "full_failure_input_records": 0, "full_failure_output_records": 0,
            "new_floating_point_or_native_calls": 0,
        }

    def _full_failure(self, original_input, original_output, error):
        need(not self.failed, "one full failure pair only")
        self.failed = True
        if original_input is not None:
            exact(original_input, sizes(self.ordinal)[0], "bounded failure input")
            self.store.put("fallback/%03d.input.wire" % self.ordinal, original_input)
            self.counters["full_failure_input_records"] += 1
        if original_output is not None:
            exact(original_output, sizes(self.ordinal)[1], "bounded failure output")
            self.store.put("fallback/%03d.output.bin" % self.ordinal, original_output)
            self.counters["full_failure_output_records"] += 1
        raise LosslessMismatch("full originals retained; stop: " + str(error))

    def put(self, name, original):
        need(not self.failed and self.ordinal < END, "open non-retriable byte chain")
        input_name = "native_inputs/%03d.wire" % self.ordinal
        output_name = "native_outputs/%03d.bin" % self.ordinal
        if name == input_name:
            need(self.pending_input is None, "one input before actual return")
            try:
                record = encode_input(original, self.ordinal, self.v, self.x,
                                      self.lambdas, self.matrix)
            except LosslessMismatch as error:
                self._full_failure(original, None, error)
            storage = self.store.put("compact/" + name + ".rec", record)
            self.pending_input = original
            self.counters["compact_input_records"] += 1
            self.counters["input_whole_byte_roundtrips"] += 1
        elif name == output_name:
            need(self.pending_input is not None, "return has its retained input")
            try:
                record = encode_output(original, self.ordinal, self.lambdas)
            except LosslessMismatch as error:
                self._full_failure(self.pending_input, original, error)
            storage = self.store.put("compact/" + name + ".rec", record)
            self.x = original[HEAD:HEAD + D * WORD]
            self.lambdas = original[HEAD + D * WORD:HEAD + (D + M) * WORD]
            self.pending_input = None
            self.ordinal += 1
            self.counters["compact_output_records"] += 1
            self.counters["output_whole_byte_roundtrips"] += 1
        else:
            raise LosslessMismatch("unexpected fixed native object")
        return {"path": name, "bytes": len(original), "sha256": digest(original).hex(),
                "storage": storage, "encoding": "HQ147C01-explicit-scratch-v1",
                "whole_byte_roundtrip_passed": True}

    def finished(self):
        return (not self.failed and self.ordinal == END and self.pending_input is None
                and self.counters["compact_input_records"] == CALLS
                and self.counters["compact_output_records"] == CALLS)

def decode_output(record, ordinal, previous_lambda):
    payload, original_sha = unframe(record, OUTPUT, ordinal)
    exact(previous_lambda, M * WORD, "complete actual pre-call lambda")
    _, first, n = position(ordinal)
    xe = HEAD + D * WORD
    ae = xe + n * WORD
    se = ae + D * WORD
    header, x = payload[:HEAD], payload[HEAD:xe]
    active = payload[xe:ae]
    scratch, trace = payload[ae:se], payload[se:]
    before, after = first * WORD, (first + n) * WORD
    lambdas = previous_lambda[:before] + active + previous_lambda[after:]
    original = header + x + lambdas + scratch + trace
    exact(original, sizes(ordinal)[1], "complete reconstructed output")
    need(digest(original) == original_sha, "reconstructed output SHA")
    return original

def encode_output(original, ordinal, previous_lambda):
    exact(original, sizes(ordinal)[1], "complete actual output")
    exact(previous_lambda, M * WORD, "complete actual pre-call lambda")
    _, first, n = position(ordinal)
    xe, le = HEAD + D * WORD, HEAD + (D + M) * WORD
    se = le + D * WORD
    actual_lambda = original[xe:le]
    before, after = first * WORD, (first + n) * WORD
    need(actual_lambda[:before] == previous_lambda[:before]
         and actual_lambda[after:] == previous_lambda[after:],
         "every omitted outside-block lambda byte unchanged")
    payload = (original[:xe] + actual_lambda[before:after]
               + original[le:se] + original[se:])
    record = framed(OUTPUT, ordinal, original, payload)
    need(decode_output(record, ordinal, previous_lambda) == original,
         "output whole-byte roundtrip")
    return record
