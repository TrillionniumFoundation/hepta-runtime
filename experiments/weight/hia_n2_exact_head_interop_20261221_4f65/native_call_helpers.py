"""Qualified native105 FENV/output helpers copied unchanged; no entrypoint."""
import ctypes,struct
from io_support import need
from head_layout import *
COUNTERS=None

class FloatEnvironment:
    def __init__(self, cap):
        self.cap = cap; COUNTERS['process_global_handle_acquisitions'] += 1
        self.handle = ctypes.CDLL(None)
        self.get_function = self.handle.fegetenv
        self.set_function = self.handle.fesetenv
        self.get_function.argtypes = self.set_function.argtypes = [ctypes.c_void_p]
        self.get_function.restype = self.set_function.restype = ctypes.c_int

    def get(self):
        need(COUNTERS['fegetenv_call_intents'] < 3 * self.cap, 'bounded fenv reads')
        raw = (ctypes.c_ubyte * 32)(); COUNTERS['fegetenv_call_intents'] += 1
        status = self.get_function(ctypes.addressof(raw)); COUNTERS['fegetenv_calls_returned'] += 1
        need(status == 0, 'fegetenv success')
        return bytes(raw)

    def restore(self, raw):
        need(len(raw) == 32 and COUNTERS['fesetenv_call_intents'] < self.cap, 'bounded restore')
        value = (ctypes.c_ubyte * 32).from_buffer_copy(raw); COUNTERS['fesetenv_call_intents'] += 1
        status = self.set_function(ctypes.addressof(value)); COUNTERS['fesetenv_calls_returned'] += 1
        need(status == 0, 'fesetenv success')


def complete_output(raw, wire, binding, n):
    if len(raw) != output_bytes(n):
        return False, None
    fields = struct.unpack_from('<16Q', raw)
    fixed = {0: DONE, 1: VERSION, 2: n, 3: SCALE, 4: LIMBS, 5: OUTPUT_ROW_BYTES,
             7: n, 8: Q_WORDS, 9: n*H_WORDS, 10: n*2, 11: n*Q_WORDS,
             12: n*Q_WORDS*2, 15: n}
    if (not all(fields[k] == v for k, v in fixed.items()) or fields[6] not in (0, 1)
        or raw[128:256] != bytes(128) or raw[256:512] != binding
        or raw[scratch_at(n):] != bytes(SCRATCH_BYTES)):
        return False, None
    safe_values = []; comparisons = 0
    for index in range(n):
        meta = struct.unpack_from('<8Q', raw, OUTPUT_HEADER_BYTES+index*OUTPUT_ROW_BYTES)
        source_meta = struct.unpack_from('<4Q', wire, INPUT_ROWS_AT+index*INPUT_ROW_BYTES)
        if (meta[:4] != source_meta or meta[4] >= ACTIONS or meta[5] not in (0, 1)
            or not (meta[2] & (1 << meta[4])) or meta[5] != int(bool(meta[3] & (1 << meta[4])))
            or meta[6] != meta[2].bit_count()-1 or meta[7] != 0):
            return False, None
        safe_values.append(meta[5]); comparisons += meta[6]
    if fields[6] != int(all(safe_values)) or fields[13] != comparisons or fields[14] != n-sum(safe_values):
        return False, None
    return True, {'rows': n, 'all_safe': fields[6], 'unsafe_rows': fields[14],
                  'legal_comparisons': comparisons, 'Q49_scores': n*3}

