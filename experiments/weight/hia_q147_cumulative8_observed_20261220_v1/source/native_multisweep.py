"""Seven new native sweeps after the retained first 939b Q147 sweep.
Only called by a separately frozen, create-only worker after complete data,
ELF, source, host and fixed-gate admission. No work occurs at module import.
"""
import ctypes
import hashlib
import mmap
import os
import stat
import struct
import time

D = 147
M = 13459
NMAX = 512
FIRST_ORDINAL, END_ORDINAL = 27, 216
NEW_SWEEPS, CUMULATIVE_SWEEPS = 7, 8
CALLS = 189
SEED_BYTES = 129224
SEED_SHA = "9860c4605d92e37e019dc6ca9142b685e4e166ac5fb9deca9011852c81ccc822"
OLD_PROTOCOL_SHA = "0aff4ca5c2b894f5a6348831599481843db0843f8ecde69517019c1af9f64375"
BUFFER_CAP = 1 << 20
TARGET = "hia_dual_coordinate_block_v1"
ELF_BYTES = 75352
ELF_SHA = "47f4415cf7a44cf34f2a255f756f1c805c3f281c76178e453983f5ff9d950f28"
PREFIX = b"\xd3" * 32
SUFFIX = b"\x7b" * 32
EXP = 0x7ff0000000000000
MAG = (1 << 63) - 1
SIGN = 1 << 63
U64_MAX = (1 << 64) - 1

def need(ok, message):
    if not ok:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def finite(word):
    return (word & EXP) != EXP

def nonnegative(word):
    return not (word & SIGN) or (word & MAG) == 0

class Host:
    def __init__(self, counters):
        self.c = counters
        self.c["process_global_handle_acquisitions"] += 1
        self.handle = ctypes.CDLL(None)
        self.get_fn = self.handle.fegetenv
        self.set_fn = self.handle.fesetenv
        for f in (self.get_fn, self.set_fn):
            f.argtypes = [ctypes.c_void_p]
            f.restype = ctypes.c_int
        self.protect_fn = self.handle.mprotect
        self.protect_fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        self.protect_fn.restype = ctypes.c_int
    def get(self):
        need(self.c["fegetenv_intents"] < 3 * CALLS, "567 fenv read cap")
        self.c["fegetenv_intents"] += 1
        value = (ctypes.c_ubyte * 32)()
        rc = self.get_fn(ctypes.addressof(value))
        self.c["fegetenv_returns"] += 1
        need(rc == 0, "fegetenv succeeded")
        raw = bytes(value)
        return raw, struct.unpack_from("<I", raw, 28)[0]
    def restore(self, raw):
        need(len(raw) == 32 and self.c["fesetenv_intents"] < CALLS, "189 fenv restore cap")
        value = (ctypes.c_ubyte * 32).from_buffer_copy(raw)
        self.c["fesetenv_intents"] += 1
        rc = self.set_fn(ctypes.addressof(value))
        self.c["fesetenv_returns"] += 1
        need(rc == 0, "fesetenv succeeded")
    def readonly(self, address, size):
        need(self.c["mprotect_intents"] < 2 * CALLS, "378 readonly map cap")
        self.c["mprotect_intents"] += 1
        rc = self.protect_fn(address, size, mmap.PROT_READ)
        self.c["mprotect_returns"] += 1
        need(rc == 0, "mprotect PROT_READ succeeded")

class Guarded:
    def __init__(self, raw, host, readonly, counters):
        need(type(raw) is bytes and 0 < len(raw) <= BUFFER_CAP, "bounded native buffer")
        need(counters["mmap_creations"] < 3 * CALLS, "567 mapping cap")
        self.length = len(raw)
        self.initial = PREFIX + raw + SUFFIX
        page = os.sysconf("SC_PAGE_SIZE")
        self.extent = ((len(self.initial) + page - 1) // page) * page
        self.mapping = mmap.mmap(-1, self.extent, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
                                 prot=mmap.PROT_READ | mmap.PROT_WRITE)
        counters["mmap_creations"] += 1
        self.mapping[:len(self.initial)] = self.initial
        self.array = (ctypes.c_ubyte * self.extent).from_buffer(self.mapping)
        self.address = ctypes.addressof(self.array)
        self.pointer = self.address + len(PREFIX)
        if readonly:
            host.readonly(self.address, self.extent)
    def full(self):
        return bytes(self.array[:len(self.initial)])
    def data(self):
        raw = self.full()
        return raw[len(PREFIX):len(PREFIX) + self.length]
    def intact_canaries(self):
        raw = self.full()
        return raw[:len(PREFIX)] == PREFIX and raw[-len(SUFFIX):] == SUFFIX
    def close(self):
        self.array = None
        self.mapping.close()

def invoke_block(function, host, wire, expected_header, output_bytes,
                 ordinal, counters, emit_event, emit_blob):
    """Save every actual return before semantic admission; no oracle run."""
    buffers = []
    started = time.monotonic()
    try:
        buffers.append(Guarded(wire, host, True, counters))
        buffers.append(Guarded(expected_header, host, True, counters))
        buffers.append(Guarded(b"\xa5" * output_bytes, host, False, counters))
        ranges = [(g.address, g.address + g.extent) for g in buffers]
        need(all(a1 <= b0 or b1 <= a0 for i, (a0, a1) in enumerate(ranges)
                 for b0, b1 in ranges[i + 1:]), "three disjoint real mmap ranges")
        original_raw, before_mxcsr = host.get()
        try:
            need(counters["target_call_intents"] < CALLS, "189 target call cap")
            emit_event("before_target_call", {
                "ordinal": ordinal, "next_target_call": counters["target_call_intents"] + 1,
                "wire_bytes": len(wire), "wire_sha256": sha(wire),
                "expected_header_sha256": sha(expected_header), "output_bytes": output_bytes,
                "intent_without_return_is_possible_call_and_not_retriable": True,
            })
            counters["target_call_intents"] += 1
            args = []
            for g in buffers:
                args.extend((g.pointer, g.length))
            returned = int(function(*args))
            counters["target_calls_returned"] += 1
            emit_event("after_target_return", {
                "ordinal": ordinal, "full_u64_return": returned,
                "ABI_status_high32": returned >> 32,
                "Core_status_low32": returned & 0xffffffff,
                "target_calls_returned": counters["target_calls_returned"],
            })
            raw_output = buffers[2].data()
            output_pin = emit_blob("native_outputs/%03d.bin" % ordinal, raw_output)
            need(output_pin["bytes"] == len(raw_output) and output_pin["sha256"] == sha(raw_output),
                 "complete actual output retention before admission")
            after_raw, after_mxcsr = host.get()
            readonly_unchanged = buffers[0].full() == buffers[0].initial
            readonly_unchanged &= buffers[1].full() == buffers[1].initial
            canaries = all(g.intact_canaries() for g in buffers)
            need(readonly_unchanged, "both full readonly input mappings unchanged")
            need(canaries, "all six full canaries unchanged")
            need(before_mxcsr == after_mxcsr, "caller MXCSR preserved by target")
        finally:
            host.restore(original_raw)
            restored_raw, restored_mxcsr = host.get()
            need(restored_mxcsr == before_mxcsr, "original MXCSR restored after call")
        need(returned >> 32 == 0, "full u64 wrapper status zero")
        need((returned & 0xffffffff) == 0, "block completed; refusal stops original run")
        receipt = {
            "ordinal": ordinal, "full_u64_return": returned,
            "ABI_status_high32": returned >> 32, "Core_status_low32": returned & 0xffffffff,
            "wire_sha256": sha(wire), "expected_header_hex": expected_header.hex(),
            "readonly_inputs_unchanged": bool(readonly_unchanged), "all_canaries_unchanged": canaries,
            "output": output_pin, "MXCSR_before": before_mxcsr,
            "MXCSR_after": after_mxcsr, "MXCSR_restored": restored_mxcsr,
            "fenv_before_hex": original_raw.hex(), "fenv_after_hex": after_raw.hex(),
            "fenv_restored_hex": restored_raw.hex(), "fenv_scope": "MXCSR equality only",
            "wall_seconds": time.monotonic() - started,
        }
        return raw_output, receipt
    finally:
        for g in reversed(buffers):
            g.close()

def run_fixed_continuation(kernel_path, codec, matrix, v_bytes, bindings, seed_output,
                  counters, emit_event, emit_blob, stable_read):
    """Fixed seven-sweep continuation; no selection, repairs or retries."""
    need(counters == {}, "one source entry with fresh visible counters")
    counters.update({
        "native_proposer_sweeps_started": 0, "native_proposer_sweeps_completed": 0,
        "cumulative_sweeps_before": 1, "cumulative_sweeps_after": 1,
        "old_target_calls_repeated": 0,
        "target_ELF_load_intents": 0, "target_ELF_loads_returned": 0,
        "target_call_intents": 0, "target_calls_returned": 0,
        "make_input_calls": 0, "codec_preflight_calls": 0, "parse_output_calls": 0,
        "fegetenv_intents": 0, "fegetenv_returns": 0,
        "fesetenv_intents": 0, "fesetenv_returns": 0,
        "mprotect_intents": 0, "mprotect_returns": 0, "mmap_creations": 0,
        "process_global_handle_acquisitions": 0,
        "verified_row_attempts": 0, "verified_row_commits": 0,
        "continuous_parameter_proposals_returned": 0,
        "compiler_or_original_QP_calls": 0, "reference_oracle_calls": 0,
        "model_Actor_argmax_DP_training_calls": 0,
        "whole_model_candidates_created": 0, "MCP_or_owner_publications": 0,
    })
    need(type(matrix) is bytes and len(matrix) == M * (D + 1) * 8, "all 13459 rows")
    need(type(v_bytes) is bytes and len(v_bytes) == D * 8, "all original R3 Q words")
    need(set(bindings) == set(codec.BINDING_ROLES), "all eight named bindings")
    need(bindings["projected_ordered_rows_sha256"] == sha(matrix), "full ordered matrix identity")
    need(bindings["objective_v_sha256"] == sha(v_bytes), "fixed objective identity")
    v = codec.words(v_bytes)
    need(all(finite(w) for w in v), "finite original R3 initializer")
    need(type(seed_output) is bytes and len(seed_output) == SEED_BYTES
         and sha(seed_output) == SEED_SHA, "original actual first-round seed")
    old_header = [codec.OUT_MAGIC, 1, 0, 0, D, M, 147, 13312, 0, 1,
                  13312, 147, 147, 0, 1, U64_MAX]
    need(seed_output[:128] == codec.encode_words(old_header), "old complete sweep header")
    for offset, key in ((128, "exact_problem_sha256"),
                        (192, "projected_ordered_rows_sha256"), (224, "objective_v_sha256")):
        need(seed_output[offset:offset+32] == bytes.fromhex(bindings[key]),
             "old/new unchanged domain matrix and objective")
    need(seed_output[160:192].hex() == OLD_PROTOCOL_SHA,
         "actual old run-contract, explicitly different from new run-contract")
    need(seed_output[256:288].hex() == sha(v_bytes + v_bytes + bytes(8*M)),
         "old first-round original initializer binding")
    seed_x = seed_output[384:384+8*D]
    seed_lambda = seed_output[384+8*D:384+8*(D+M)]
    x, lambdas = codec.words(seed_x), codec.words(seed_lambda)
    need(all(finite(w) for w in x)
         and all(finite(w) and nonnegative(w) for w in lambdas),
         "complete actual finite inherited x and nonnegative lambda")
    need(bindings["initial_state_sha256"] == sha(v_bytes + seed_x + seed_lambda),
         "new continuation initial state, no zero restart")

    kernel_raw = stable_read(kernel_path, ELF_BYTES)
    need(len(kernel_raw) == ELF_BYTES and sha(kernel_raw) == ELF_SHA, "qualified ELF bytes")
    emit_event("before_unique_ELF_load", {
        "kernel_path": str(kernel_path), "bytes": ELF_BYTES, "sha256": ELF_SHA,
        "no_compilation": True, "original_functional_gate_not_repeated": True,
    })
    counters["target_ELF_load_intents"] += 1
    library = ctypes.CDLL(str(kernel_path), mode=os.RTLD_LOCAL | os.RTLD_NOW)
    counters["target_ELF_loads_returned"] += 1
    function = getattr(library, TARGET)
    function.argtypes = [ctypes.c_void_p, ctypes.c_uint64,
                         ctypes.c_void_p, ctypes.c_uint64,
                         ctypes.c_void_p, ctypes.c_uint64]
    function.restype = ctypes.c_uint64
    host = Host(counters)
    previous = seed_output
    receipts = []
    endpoints = [{"cumulative_sweep": 1, "inherited": True, "bytes": SEED_BYTES,
                  "output_sha256": SEED_SHA, "point_x_sha256": sha(seed_x),
                  "lambda_sha256": sha(seed_lambda)}]
    row_size = (D + 1) * 8
    row_struct = struct.Struct("<" + "Q" * (D + 1))
    for ordinal in range(FIRST_ORDINAL, END_ORDINAL):
        sweep, block = divmod(ordinal, 27)
        first = block * NMAX
        n = min(NMAX, M - first)
        if first == 0:
            counters["native_proposer_sweeps_started"] += 1
            emit_event("continuation_sweep_started", {
                "cumulative_sweep": sweep + 1, "first_global_ordinal": ordinal,
                "preceding_actual_output_sha256": sha(previous)})
        chunk = matrix[first * row_size:(first + n) * row_size]
        rows = list(row_struct.iter_unpack(chunk))
        current = dict(bindings)
        current["preceding_output_sha256"] = "0" * 64 if previous is None else sha(previous)
        current["current_block_rows_sha256"] = sha(chunk)
        counters["make_input_calls"] += 1
        wire, header, out_len = codec.make_input(
            d=D, m=M, first=first, sweep=sweep, sweeps=CUMULATIVE_SWEEPS,
            v=v, x=x, lambdas=lambdas, rows=rows, bindings=current)
        need(len(wire) <= BUFFER_CAP and out_len <= BUFFER_CAP, "1MiB cap unchanged")
        counters["codec_preflight_calls"] += 1
        status, decoded_input = codec.preflight(wire, header, out_len)
        need(status == 0 and decoded_input is not None, "exact wire admission")
        input_pin = emit_blob("native_inputs/%03d.wire" % ordinal, wire)
        need(input_pin["bytes"] == len(wire) and input_pin["sha256"] == sha(wire),
             "complete pre-call wire retention")
        native, receipt = invoke_block(function, host, wire, header, out_len,
                                       ordinal, counters, emit_event, emit_blob)

        next_first = 0 if first + n == M else first + n
        next_sweep = sweep + int(first + n == M)
        expected_words = [codec.OUT_MAGIC, 1, 0, 0, D, M, n, first, sweep, CUMULATIVE_SWEEPS,
                          sweep * M + first, n, n, next_first, next_sweep, U64_MAX]
        need(native[:128] == codec.encode_words(expected_words),
             "complete original output metadata, cursor and failure sentinel")
        need(native[128:384] == header[128:384], "all eight unchanged bindings")
        counters["parse_output_calls"] += 1
        state = codec.parse_output(native)
        need(all(finite(w) for w in state["x"]), "complete finite x")
        need(all(finite(w) and nonnegative(w) for w in state["lambda"]),
             "all M finite nonnegative lambda")
        for index, (before, after) in enumerate(zip(lambdas, state["lambda"])):
            if not first <= index < first + n:
                need(before == after, "all lambda outside block unchanged")
        for j, trace in enumerate(state["trace"]):
            need(trace["global_row"] == first + j and trace["ordinal_in_call"] == j,
                 "original complete trace row order")
            need(trace["status"] == 1 and trace["stage"] == 0,
                 "all admitted nonzero rows committed")
            need(trace["lambda_before_word"] == lambdas[first + j]
                 and trace["lambda_after_word"] == state["lambda"][first + j],
                 "trace matches complete before/after lambda words")
            need(trace["reserved0"] == trace["reserved1"] == 0, "trace reserved words")
        receipt.update({
            "input": input_pin, "global_first_row": first, "block_rows": n,
            "cumulative_sweep": sweep + 1,
            "new_call_ordinal": ordinal - FIRST_ORDINAL,
            "previous_actual_output_sha256": current["preceding_output_sha256"],
            "current_block_rows_sha256": current["current_block_rows_sha256"],
            "actual_state_and_complete_lambda_admitted": True,
            "attempted_rows": n, "committed_rows": n,
            "next_first_row": next_first, "next_sweep": next_sweep,
        })
        emit_event("block_state_admitted", receipt)
        receipts.append(receipt)
        counters["verified_row_attempts"] += n
        counters["verified_row_commits"] += n
        # Only the actual, fully admitted output becomes the next input.
        x, lambdas = state["x"], state["lambda"]
        previous = native
        if next_first == 0:
            counters["native_proposer_sweeps_completed"] += 1
            counters["cumulative_sweeps_after"] = next_sweep
            endpoint = {
                "cumulative_sweep": next_sweep, "inherited": False,
                "global_last_ordinal": ordinal, "output": receipt["output"],
                "point_x_sha256": sha(native[384:384+8*D]),
                "lambda_sha256": sha(native[384+8*D:384+8*(D+M)]),
                "intermediate_candidate_selection_or_postcheck": False,
            }
            endpoints.append(endpoint)
            emit_event("continuation_sweep_finished", endpoint)

    need(len(receipts) == CALLS and counters["target_calls_returned"] == CALLS,
         "one complete 189-call continuation")
    need(counters["verified_row_attempts"] == counters["verified_row_commits"] == 7*M,
         "all 13459 rows visited seven new times")
    need(counters["make_input_calls"] == counters["codec_preflight_calls"]
         == counters["parse_output_calls"] == CALLS, "fixed codec counts")
    need(counters["fegetenv_intents"] == counters["fegetenv_returns"] == 3*CALLS
         and counters["fesetenv_intents"] == counters["fesetenv_returns"] == CALLS,
         "complete fenv intent/return accounting")
    need(counters["mmap_creations"] == 3*CALLS
         and counters["mprotect_intents"] == counters["mprotect_returns"] == 2*CALLS,
         "complete mapping intent/return accounting")
    need(stable_read(kernel_path, ELF_BYTES) == kernel_raw, "kernel original bytes preserved")
    need(counters["native_proposer_sweeps_started"]
         == counters["native_proposer_sweeps_completed"] == NEW_SWEEPS
         and counters["cumulative_sweeps_after"] == CUMULATIVE_SWEEPS
         and len(endpoints) == CUMULATIVE_SWEEPS,
         "one inherited plus seven complete new sweep endpoints")
    counters["continuous_parameter_proposals_returned"] += 1
    return {
        "x_words": codec.encode_words(x),
        "lambda_words": codec.encode_words(lambdas),
        "last_actual_output": previous,
        "calls": receipts, "counters": dict(counters), "round_endpoints": endpoints,
        "all_rows_visited_seven_new_times": True,
        "old_first_sweep_inherited_without_reexecution": True,
        "exact_primal_or_quality_admission": False,
        "whole_model_candidate_created": False,
        "pending_one_exact_postcheck": True,
    }

