"""One fixed original failure state; never regenerates a graph or chooses a row."""
import ctypes
import hashlib
import importlib
import importlib.util
import io
import json
import math
import os
from pathlib import Path
import signal
import struct
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
OLD = HERE.parent / "renewal_native_parity_20261129"
START = time.monotonic()
STATE_SHA = "1ce5f4e410815c00bfe020783cbc9deee015b4c5bebcd6784a71c34316747e49"
OLD_NATIVE_SHA = "5748334fa0b66c8a4db79712ad030d72698a9019a784d04ae44d8247704630ea"
digest = lambda raw: hashlib.sha256(raw).hexdigest()


def fixed_read(path, expected, cap=32 << 20):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("regular authenticated source required")
    with path.open("rb") as stream:
        raw = stream.read(cap + 1)
    if len(raw) > cap or digest(raw) != expected:
        raise ValueError("fixed complete source SHA: " + path.name)
    return raw


def modules(protocol):
    for relative, expected in protocol["source_sha256"].items():
        path = Path(relative)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("fixed source closure path")
        fixed_read(REPO / path, expected)
    sys.path[:0] = [str(HERE / "reference"), str(OLD), str(OLD / "reference")]
    planned = {}
    for name, relative in protocol["python_modules"].items():
        target = (REPO / relative).resolve()
        if name in sys.modules:
            raise ValueError("fresh module namespace: " + name)
        spec = importlib.util.find_spec(name)
        if spec is None or spec.origin is None or Path(spec.origin).resolve() != target:
            raise ValueError("module origin before execution: " + name)
        planned[name] = target
    loaded = {}
    for name, target in planned.items():
        item = importlib.import_module(name)
        if Path(item.__file__).resolve() != target:
            raise ValueError("executed module origin")
        fixed_read(target, protocol["source_sha256"][str(target.relative_to(REPO))])
        loaded[name] = item
    return loaded


def hex_words(np, values):
    raw = np.ascontiguousarray(values, dtype="<f8").tobytes()
    return [raw[i:i+8].hex() for i in range(0, len(raw), 8)]


def capture_hidden(np, graph_code, base, inputs):
    """Observe locals on the original function's return; never replace tanh."""
    if sys.getprofile() is not None or inputs.shape != (1, 85):
        raise ValueError("one row and no existing profiler")
    captured = []

    def observe(frame, event, _result):
        if event == "return" and frame.f_code is graph_code.strict_hidden.__code__:
            if "z" in frame.f_locals:
                captured.append(np.array(frame.f_locals["z"], copy=True))

    sys.setprofile(observe)
    try:
        hidden = graph_code.strict_hidden(base, inputs)
    finally:
        sys.setprofile(None)
    if len(captured) != 1 or captured[0].shape != (1, 48) or hidden.shape != (1, 49):
        raise ValueError("exact original one-chunk hidden trace")
    return hidden, captured[0]


def execute(config, protocol_sha256):
    protocol = json.loads(fixed_read(HERE / "PROTOCOL.json", protocol_sha256))
    if protocol["status"] != "FROZEN_FOR_ONE_FIXED_STATE_ONCE" or not protocol["native_elf_sha256"]:
        raise ValueError("single-state source/ELF/owner seal still DRAFT")
    if type(config) is not dict or set(config) != {"data", "native", "old_native", "output"}:
        raise ValueError("fixed one-state configuration")
    loaded = modules(protocol)
    files, compare = loaded["native_parity_io"], loaded["native_parity_compare"]
    contract, graph_code = loaded["data_contract"], loaded["value_graph"]
    own = loaded["own_context"]
    np = importlib.import_module("numpy")
    output = Path(config["output"])
    output.mkdir(mode=0o700, exist_ok=False)
    owned = (output.stat().st_dev, output.stat().st_ino)
    files.save(output / "CLAIM_BEFORE_WORK.json", dict(
        schema="hepta.renewal.fixed-state-attempt.v1", protocol_sha256=protocol_sha256,
        original_fit=11, gen_list_index=0, world_index=62, state_sha256=STATE_SHA,
        no_automatic_retry=True, old_five_parent_gate="STRICT_FAILURE_0_OF_5"))
    work, pins, numerical = {}, {}, {}
    complete, cleanup_certain, error, stage = False, True, None, "ADMISSION"
    process, report, python_trace = None, {}, {}
    arithmetic_audit, python_trace_pin = None, None
    check_mode = lambda: None

    def budget():
        check_mode()
        if files.cpu() > 60 or time.monotonic() - START > 90:
            raise TimeoutError("whole one-state 60CPU/90wall budget")

    def source(relative, expected=None):
        row = manifest[relative]
        if expected is not None and row["sha256"] != expected:
            raise ValueError("original pin correspondence")
        raw = files.read(files.inside(config["data"], relative), row["sha256"], row["bytes"])
        pins[relative] = row
        work["authenticated_input_read_bytes"] = work.get("authenticated_input_read_bytes", 0) + len(raw)
        budget()
        return raw

    try:
        if np.__version__ != "2.3.5" or len(os.sched_getaffinity(0)) != 1 or not sys.dont_write_bytecode:
            raise ValueError("single-CPU NumPy2.3.5/no-bytecode profile")
        if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL or sys.getprofile() is not None:
            raise ValueError("single reaper and uninstrumented original entry")
        for name in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
            if os.environ.get(name) != "1":
                raise ValueError("single numerical thread")
        for name in ("LD_PRELOAD", "LD_AUDIT", "PYTHONOPTIMIZE", "NPY_DISABLE_CPU_FEATURES", "NPY_ENABLE_CPU_FEATURES"):
            if os.environ.get(name):
                raise ValueError("dispatcher/preload override")
        raw_manifest = fixed_read(OLD / "INPUT_MEMBERS.json", protocol["original_input_members_sha256"])
        manifest = {row["path"]: row for row in files.decode(raw_manifest)["files"]}
        if len(manifest) != 178:
            raise ValueError("original complete input inventory")
        source("numeric/mxcsr.so")
        control = ctypes.CDLL(str(files.inside(config["data"], "numeric/mxcsr.so")))
        control.hepta_read_mxcsr.argtypes = []
        control.hepta_read_mxcsr.restype = ctypes.c_uint

        def observe_mode():
            value = int(control.hepta_read_mxcsr())
            if value & 0xe040:
                raise ValueError("RN/gradual mode changed")
            return value

        check_mode = observe_mode
        numerical = dict(numpy_version=np.__version__, python_version=sys.version,
            python_executable_sha256=files.digest(files.read(Path(sys.executable).resolve())),
            numpy_extension_sha256=files.digest(files.read(Path(np._core._multiarray_umath.__file__).resolve())),
            dispatch=np.lib.introspect.opt_func_info(
                func_name="^(tanh|exp|add|subtract|multiply|divide)$", signature="float64"),
            mxcsr_before_hex=hex(observe_mode()), cpu_affinity=sorted(os.sched_getaffinity(0)),
            original_cpu7_hardware_attested=False)
        original = files.decode(source("ORIGINAL_PROTOCOL.json"))
        spec = original["fits"]["11"]
        chosen = spec["graphs"][0]
        if (tuple(original["fit_ids"]) != (11, 23, 37, 53, 71)
                or chosen["world_index"] != 62 or chosen["row_start"] != 27755
                or chosen["row_end"] != 28192):
            raise ValueError("fixed original first GEN identity")
        model_text = files.gunzip(source("inputs/" + spec["model"]["path"], spec["model"]["sha256"]), 1 << 20)
        base = files.decode(model_text)
        graph = files.decode(files.gunzip(source(
            "inputs/" + chosen["graph"]["path"], chosen["graph"]["sha256"])))
        if (base["fit"] != 11 or len(graph["states"]) != 437
                or len(graph["keys"]) != 437
                or graph["state_order_sha256"] != chosen["state_order_sha256"]
                or files.digest(contract.canonical(graph["keys"]).encode()) != chosen["state_order_sha256"]):
            raise ValueError("original complete state-order binding")
        indices = [i for i, state in enumerate(graph["states"])
                   if files.digest(compare.state_bytes(state)) == STATE_SHA]
        if len(indices) != 1:
            raise ValueError("fixed complete eleven-field state is not unique")
        index = indices[0]
        state = graph["states"][index]
        with np.load(io.BytesIO(source("inputs/" + spec["hidden"]["path"], spec["hidden"]["sha256"])),
                     allow_pickle=False) as archive:
            full_h = archive["H"]
            if full_h.dtype != np.dtype("<f8") or full_h.ndim != 2 or full_h.shape[1] != 49:
                raise ValueError("original hidden archive dtype/shape")
            if len(full_h) < chosen["row_end"]:
                raise ValueError("original hidden slice")
            cached_h = full_h[chosen["row_start"] + index].copy()
        if not np.isfinite(cached_h).all() or cached_h[48] != 1:
            raise ValueError("finite cached hidden row")
        old_raw = files.read(config["old_native"], OLD_NATIVE_SHA, cap=4 << 20)
        old_dump = files.decode(old_raw)
        matches = [row for row in old_dump["graph"]["nodes"] if row["state_bits_sha256"] == STATE_SHA]
        if len(matches) != 1 or compare.state_bytes(matches[0]["state"]) != compare.state_bytes(state):
            raise ValueError("original native dump matches exact original Python state")
        old_h = np.asarray(matches[0]["hidden"], dtype="<f8")
        if old_h.shape != (49,) or not np.isfinite(old_h).all():
            raise ValueError("original native hidden words")
        public_text = files.canonical(graph["public"])
        identity = old_dump["graph"]["identity"]
        if (identity["fit"] != 11 or identity["checkpoint_sha256"] != files.digest(model_text)
                or identity["public_sha256"] != files.digest(public_text)
                or identity["source_sha256"] != protocol["old_graph_source_sha256"]):
            raise ValueError("original native source binding")
        semantic = {}
        for name, pin in protocol["semantic_sources"].items():
            if {k: pin[k] for k in ("path", "bytes", "sha256")} != original["semantic_sources"][name]:
                raise ValueError("unchanged original AST source semantics")
            location = HERE / "reference" / pin["path"]
            fixed_read(location, pin["sha256"])
            semantic[name] = dict(pin, path=str(location))
        ctx = own.load(semantic)
        arithmetic_audit = ctx.arithmetic_audit
        policy = ctx.NumpyPolicy(base)
        native = Path(config["native"]).resolve()
        files.read(native, protocol["native_elf_sha256"], cap=128 << 20)
        budget()
        stage = "ONE_PYTHON_SEMANTIC_AND_HIDDEN"
        work["python_semantic_calls_attempted"] = 1
        X, feature_counts = graph_code.semantic_inputs(ctx, graph["public"], policy, [state], budget)
        work["python_semantic_calls_completed"] = 1
        work["python_strict_hidden_calls_attempted"] = 1
        H, z = capture_hidden(np, graph_code, base, X)
        work["python_strict_hidden_calls_completed"] = 1
        if not np.isfinite(z).all():
            raise ValueError("finite original pre-tanh")
        work["extra_numpy_same_z_vector_calls_attempted"] = 1
        numpy_same_z = np.tanh(z)
        work["extra_numpy_same_z_vector_calls_completed"] = 1
        work["extra_numpy_same_z_words"] = 48
        libc_same_z = []
        for value in z[0]:
            libc_same_z.append(math.tanh(float(value)))
            work["extra_python_math_tanh_words_completed"] = len(libc_same_z)
        python_trace = dict(
            input_f64_le_hex=hex_words(np, X), pre_tanh_f64_le_hex=hex_words(np, z),
            hidden_f64_le_hex=hex_words(np, H), original_cached_hidden_f64_le_hex=hex_words(np, cached_h),
            original_native_hidden_f64_le_hex=hex_words(np, old_h),
            same_z_numpy_f64_le_hex=hex_words(np, numpy_same_z),
            same_z_python_math_f64_le_hex=hex_words(np, libc_same_z),
            original_row_index=index, archive_row_index=chosen["row_start"]+index,
            feature_counts=feature_counts, actual_numpy_shape=list(z.shape),
            actual_numpy_strides=list(z.strides), actual_numpy_c_contiguous=bool(z.flags.c_contiguous))
        python_trace_pin = files.save(output / "PYTHON_TRACE.json", python_trace)
        budget()
        if files.cpu() > 15 or time.monotonic() - START > 65:
            raise TimeoutError("no remaining 45CPU/25wall native reserve")
        stage = "ONE_NATIVE_STATE"
        request = dict(profile=protocol["native_profile"], checkpoint_json=model_text.decode(),
            public_json=public_text.decode(), original_native_json=old_raw.decode())
        work["native_child_launches_attempted"] = 1
        cleanup_certain = False  # No return/receipt means cleanup remains UNKNOWN.
        process = files.native_once(native, request, output / "native",
            dict(protocol_sha256=protocol_sha256, state_sha256=STATE_SHA,
                native_elf_sha256=protocol["native_elf_sha256"]), wall_seconds=15)
        if not process["child_reaped"] or not process["cleanup_certain"]:
            cleanup_certain = False
            raise RuntimeError("unknown native child stops diagnostic")
        cleanup_certain = True
        if not process["complete"]:
            raise RuntimeError("known native child failure; no automatic retry")
        response = files.decode(files.read(output / "native" / "NATIVE.json", cap=64 << 10))
        if (response["schema"] != "hepta.renewal.fixed-state-native-trace.v1"
                or response["mxcsr_before"] & 0xe040 or response["mxcsr_after"] & 0xe040
                or response["source_authority_granted"] is not False
                or response["weight_writes"] != 0 or response["production_promotions"] != 0):
            raise ValueError("native response profile")
        diagnostic = response["diagnostic"]
        if (diagnostic["state_bits_sha256"] != STATE_SHA
                or diagnostic["old_native_sha256"] != OLD_NATIVE_SHA
                or diagnostic["checkpoint_sha256"] != files.digest(model_text)
                or diagnostic["public_sha256"] != files.digest(public_text)):
            raise ValueError("native fixed source identity")
        trace = diagnostic["trace"]
        equal = lambda a, b: a == b
        gates = dict(
            python_X85_equals_native_X85=equal(python_trace["input_f64_le_hex"], trace["input_f64_le_hex"]),
            python_z48_equals_native_z48=equal(python_trace["pre_tanh_f64_le_hex"], trace["pre_tanh_f64_le_hex"]),
            original_python_hidden_equals_original_cache=equal(python_trace["hidden_f64_le_hex"], python_trace["original_cached_hidden_f64_le_hex"]),
            new_native_hidden_equals_original_native_dump=equal(trace["hidden_f64_le_hex"], python_trace["original_native_hidden_f64_le_hex"]),
            python_same_z_numpy_equals_original_hidden=equal(python_trace["same_z_numpy_f64_le_hex"], python_trace["hidden_f64_le_hex"][:48]),
            python_same_z_libc_equals_native_hidden=equal(python_trace["same_z_python_math_f64_le_hex"], trace["hidden_f64_le_hex"][:48]),
            native_same_z_tanh_equals_native_hidden=equal(trace["same_z_host_tanh_f64_le_hex"], trace["hidden_f64_le_hex"][:48]),
            original_native_replay_flag=diagnostic["new_native_hidden_equals_original_native_dump"] is True,
            native_trace_flag=trace["readout_hidden_equals_same_z_tanh"] is True)
        old_differences = [i for i, (a, b) in enumerate(zip(python_trace["original_cached_hidden_f64_le_hex"],
            python_trace["original_native_hidden_f64_le_hex"])) if a != b]
        if len(trace["input_f64_le_hex"]) != 85 or len(trace["pre_tanh_f64_le_hex"]) != 48:
            raise ValueError("native trace complete extent")
        report = dict(gates=gates, old_mismatch_columns=old_differences,
            causal_chain_confirmed_for_this_state=all(gates.values()) and 0 in old_differences,
            explanatory_scope="Only this fixed original fit11 state and hidden words; not all five parents or later head drift",
            original_five_parent_strict_gate="UNCHANGED_0_OF_5", native_work=diagnostic["work"])
        for relative, pin in pins.items():
            files.read(files.inside(config["data"], relative), pin["sha256"], pin["bytes"])
        fixed_read(config["old_native"], OLD_NATIVE_SHA, cap=4 << 20)
        for relative, expected in protocol["source_sha256"].items():
            fixed_read(REPO / relative, expected)
        files.read(native, protocol["native_elf_sha256"], cap=128 << 20)
        numerical["mxcsr_after_hex"] = hex(observe_mode())
        numerical["dispatch_after"] = np.lib.introspect.opt_func_info(
            func_name="^(tanh|exp|add|subtract|multiply|divide)$", signature="float64")
        if numerical["dispatch_after"] != numerical["dispatch"]:
            raise ValueError("same execution dispatcher changed")
        budget()
        complete, stage = True, "COMPLETE_DIAGNOSTIC"
    except BaseException:
        error = traceback.format_exc()
    current = output.stat()
    if (current.st_dev, current.st_ino) != owned:
        raise RuntimeError("owned diagnostic directory changed")
    result = dict(schema="hepta.renewal.fixed-state-localization.v1", protocol_sha256=protocol_sha256,
        complete=complete, cleanup_certain=cleanup_certain, stage=stage, error=error,
        fixed_fit=11, fixed_gen_index=0, fixed_world_index=62, fixed_state_sha256=STATE_SHA,
        process=process, report=report, work=work, original_work_counters=dict(graph_code.WORK),
        original_checked_mm_audit=None if arithmetic_audit is None else dict(arithmetic_audit),
        numerical=numerical, authenticated_input_members=list(pins.values()),
        python_trace_pin=python_trace_pin,
        cpu_seconds_before_final_receipt=files.cpu(), wall_seconds_before_final_receipt=time.monotonic()-START,
        cost_scope="Cumulative science driver plus waited child; stdlib-entry wall, external owner completes process accounting",
        failed_native_work_unknown=work.get("native_child_launches_attempted", 0) > 0 and (process is None or not process.get("complete", False)),
        graph_constructions=0, dynamic_programs=0, gradients=0, optimizers=0, edits=0,
        original_gate_relaxed=False, causal_claim_for_other_states=False, production_promotions=0)
    files.save(output / "RESULT.json", result)
    budget()
    return result
