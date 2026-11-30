# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One original full-vector terminal-operator diagnostic; no model operations."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time

HERE = Path(__file__).resolve().parent
SOURCE_NAMES = {"operator_trace.py", "operator_inputs.py", "operator_io.py",
                "run_operator.py", "vendor/state_compare.py", "vendor/numeric.py"}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def bounded(path, expected, cap=131072):
    with Path(path).open("rb") as stream:
        raw = stream.read(cap + 1)
    if len(raw) > cap or digest(raw) != expected:
        raise ValueError("complete operator source identity")
    return raw


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    if Path(module.__file__).resolve() != Path(path).resolve():
        raise ValueError("operator module origin")
    return module


def save_bytes(path, raw):
    if type(raw) is not bytes or len(raw) > 1 << 20:
        raise ValueError("bounded private operator bytes")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    directory = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def process_wall():
    fields = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()
    ticks = os.sysconf("SC_CLK_TCK")
    return time.clock_gettime(time.CLOCK_BOOTTIME) - int(fields[19]) / ticks + 1 / ticks


def execute(config, protocol_sha):
    protocol_raw = bounded(HERE / "STUDY_PROTOCOL.json", protocol_sha, 65536)
    protocol = json.loads(protocol_raw)
    if protocol["status"] != "SEALED_FOR_ONE_ORIGINAL_OPERATOR":
        raise ValueError("draft operator study cannot execute")
    if set(protocol["source_sha256"]) != SOURCE_NAMES:
        raise ValueError("complete fixed research source closure")
    for name, expected in protocol["source_sha256"].items():
        bounded(HERE / name, expected)
    # Every research source is authenticated before any of it is imported.
    modules = {name: load(HERE / name, "_sigmoid_" + name.replace("/", "_").replace(".", "_"))
               for name in SOURCE_NAMES if name != "run_operator.py"}
    trace, inputs, files = [modules[name] for name in ("operator_trace.py", "operator_inputs.py", "operator_io.py")]
    states, numeric = modules["vendor/state_compare.py"], modules["vendor/numeric.py"]
    root = Path(config["output"])
    root.mkdir(mode=0o700, exist_ok=False)
    files.save(root / "CLAIM_BEFORE_OPERATORS.json", dict(
        protocol_sha256=protocol_sha, semantic_identity=protocol["semantic_identity"],
        fixed_fit=11, gen_list_index=0, planned_rows=437, data_scope=protocol["scope"], no_automatic_retry=True,
        original_model_forwards=0, planned_numpy_exp_calls=1, planned_native_children=1))
    work = {}
    result = dict(schema="hepta.renewal.original-sigmoid-operator.v1", protocol_sha256=protocol_sha,
        semantic_identity=protocol["semantic_identity"], scope=protocol["scope"], complete_diagnostic=False,
        causal_arithmetic_gates_passed=False, source_and_numeric_gates={}, causal_gates={},
        phase="READ_ONLY_SOURCE_ADMISSION", work=work, native_child_launch_attempts=0,
        hidden_forwards=0, head_forwards=0, graph_constructions=0, dp_calls=0,
        gradients=0, optimizers=0, weight_edits=0, quality_claim=False,
        source_to_verified_plan_granted=False, production_promotion=False,
        original_five_parent_strict_gate="0/5_UNCHANGED", cleanup_certain=True,
        original_owner_qualification_required=True)
    native_process = None

    def budget():
        own, child = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
        cpu = own.ru_utime + own.ru_stime + child.ru_utime + child.ru_stime
        if cpu > 20 or process_wall() > 35:
            raise TimeoutError("operator child compute budget; no new execution")
        return dict(cpu_seconds=cpu, process_wall_seconds_upper=process_wall())

    def maps():
        with Path("/proc/self/maps").open("rb") as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError("bounded parent mapping snapshot")
        return raw

    def same_libs(left, right):
        fields = ("bytes", "sha256", "device", "inode")
        return all({k:left[name][k] for k in fields} == {k:right[name][k] for k in fields}
                   for name in ("libm", "libc"))

    def interrupted(signum, frame):
        raise TimeoutError("owned operator interruption; preserve observed prefix")

    previous = signal.signal(signal.SIGTERM, interrupted)
    try:
        for key in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
            if os.environ.get(key) != "1":
                raise ValueError("one numeric worker required")
        if any(key.startswith("LD_") and value for key, value in os.environ.items()):
            raise ValueError("loader interposition is outside the fixed study")
        if any(os.environ.get(key) for key in ("NPY_DISABLE_CPU_FEATURES", "NPY_ENABLE_CPU_FEATURES", "NPY_CPU_DISPATCH")):
            raise ValueError("NumPy dispatch override prohibited")
        spec = protocol["input_commitments"]
        profile_raw = inputs.read(config["profile"], protocol["profile"], 65536, work)
        profile = inputs.decode(profile_raw)
        if Path("/proc/sys/kernel/random/boot_id").read_text().strip() != profile["boot_id"]:
            raise ValueError("original numerical boot differs")
        observed = numeric.runtime_record(config["numeric_reader"], protocol["numeric_reader"]["sha256"])
        result["numerical_before"] = observed
        without_sticky = lambda row: {k:v for k,v in row.items() if k != "mxcsr_hex"}
        if without_sticky(observed) != without_sticky(profile["numeric_capsule"]):
            raise ValueError("original complete numerical capsule differs")
        import numpy as np
        import math
        if np.__version__ != "2.3.5" or sys.byteorder != "little":
            raise ValueError("fixed NumPy and little-endian host")
        extension = inputs.read(np._core._multiarray_umath.__file__, spec["numpy_extension"], 16 << 20, work)
        math_file = getattr(math, "__file__", None)
        result["math_extension"] = (dict(kind="extension", sha256=digest(inputs.read(math_file, None, 4 << 20, work)))
            if math_file else dict(kind="builtin", python_executable_sha256=observed["python_executable_sha256"]))
        graph, selected, graph_pin = inputs.graph_source(config["original_root"], spec, work)
        old_native, comparison = inputs.original_archive(config["fma_archive"], spec, work)
        if comparison["graph_sha256"] != graph_pin["sha256"] or comparison["world_index"] != selected["world_index"]:
            raise ValueError("old complete graph and original GEN0 identity")
        raw, old_six, keys = trace.ordered_raw(np, graph, old_native, comparison, states.state_bytes)
        if len(raw) != 437 or spec["rows"] != 437:
            raise ValueError("fixed original whole-vector count")
        result["original_graph"] = graph_pin
        result["full_state_order_sha256"] = digest(b"".join(keys))
        result["raw4_sha256"] = digest(trace.words(np, raw))
        result["old_native_six_sha256"] = digest(trace.words(np, old_six))
        native_pin = protocol["native_elf"]
        inputs.read(config["native"], native_pin, 2 << 20, work)
        sym = inputs.read(config["native_dynsym"], protocol["native_dynsym"], 131072, work)
        dep = inputs.read(config["native_dynamic"], protocol["native_dynamic"], 131072, work)
        if b" exp@" not in sym or b"libm.so" not in dep:
            raise ValueError("same CI worker must import scalar exp and libm")
        parent_before_maps = maps()
        parent_before = inputs.libraries(parent_before_maps, work)
        save_bytes(root / "PARENT_MAPS_BEFORE.txt", parent_before_maps)
        save_bytes(root / "RAW4.f64", trace.words(np, raw))
        save_bytes(root / "OLD_NATIVE_SIX.f64", trace.words(np, old_six))
        files.save(root / "ADMISSION_BEFORE_EXP.json", dict(protocol_sha256=protocol_sha,
            numerical=observed, graph=graph_pin, full_state_order_sha256=result["full_state_order_sha256"],
            raw4_sha256=result["raw4_sha256"], rows=437, raw4_strides=list(raw.strides),
            parent_libraries=parent_before, native_elf=native_pin,
            source_ownership_or_model_adoption_granted=False))
        if process_wall() > 20:
            raise TimeoutError("no original operator and native cleanup reserve")
        budget()
        result["phase"] = "ONE_ORIGINAL_NUMPY_VECTOR"
        reference = trace.numpy_trace(np, raw, work)
        save_bytes(root / "NUMPY_TRACE.f64", trace.words(np, np.column_stack([reference[k] for k in trace.STAGES])))
        reference_six = trace.six_scores(np, raw, reference)
        save_bytes(root / "NUMPY_SIX.f64", trace.words(np, reference_six))
        reference_sha = digest(trace.words(np, reference_six))
        result["observed_reference_six_sha256"] = reference_sha
        if reference_sha != spec["original_python_six_sha256"] or reference_sha != spec["bank_six_sha256"]:
            raise ValueError("old complete Python/Bank anchor failed; no math/native follow-up or retry")
        result["phase"] = "SCALAR_MATH_AND_ONE_NATIVE_TRACE"
        scalar = trace.math_trace(np, raw, work)
        save_bytes(root / "MATH_TRACE.f64", trace.words(np, np.column_stack([scalar[k] for k in trace.STAGES])))
        request = trace.request(np, reference)
        budget()
        result["native_child_launch_attempts"] = 1
        native_process = files.native_once(config["native"], request, root / "native",
            dict(protocol_sha256=protocol_sha, expected_native_elf=native_pin,
                 observed_numpy_exp_sha256=digest(trace.words(np, reference["exp"])), planned_exp_words=437))
        result["native_process"] = native_process
        if native_process["child_reaped"] is not True or native_process["cleanup_certain"] is not True:
            result["cleanup_certain"] = False
            raise RuntimeError("uncertain native writer; stop entire original study")
        if native_process["complete"] is not True:
            raise RuntimeError("native failure is retained without another launch")
        response_raw = inputs.read(root / "native/NATIVE.bin", None, files.RESPONSE_CAP, work)
        native, injected, mapping_pair, mode = trace.response(np, response_raw, reference)
        work["native_exp_completed_words"] = 437
        work["native_downstream_cross_intervention_completed_words"] = 6 * 437
        result["native_mxcsr"] = mode
        result["phase"] = "CROSS_INTERVENTIONS_AND_OLD_ANCHORS"
        causal, summary = trace.causal_gates(np, raw, old_six, keys, comparison,
                                           reference, native, injected, scalar, work)
        result["causal_gates"], result["comparison"] = causal, summary
        native_before = inputs.libraries(mapping_pair[0], work)
        native_after = inputs.libraries(mapping_pair[1], work)
        save_bytes(root / "NATIVE_MAPS_BEFORE.txt", mapping_pair[0])
        save_bytes(root / "NATIVE_MAPS_AFTER.txt", mapping_pair[1])
        parent_after_maps = maps()
        parent_after = inputs.libraries(parent_after_maps, work)
        save_bytes(root / "PARENT_MAPS_AFTER.txt", parent_after_maps)
        final_numeric = numeric.runtime_record(config["numeric_reader"], protocol["numeric_reader"]["sha256"])
        result["numerical_after"] = final_numeric
        result["loaded_libraries"] = dict(parent_before=parent_before, parent_after=parent_after,
            native_before=native_before, native_after=native_after)
        environment = dict(
            complete_original_source_admitted=True,
            whole_original_vector_and_state_order=True,
            original_numeric_capsule_unchanged=without_sticky(observed) == without_sticky(final_numeric),
            actual_numpy_extension_bound=digest(extension) == spec["numpy_extension"]["sha256"],
            native_scalar_exp_dynamic_import_bound=True,
            actual_parent_library_files_unchanged=same_libs(parent_before, parent_after),
            actual_native_library_files_equal_parent=same_libs(parent_before, native_before) and same_libs(parent_before, native_after),
        )
        for name, expected in protocol["source_sha256"].items():
            bounded(HERE / name, expected)
        inputs.read(config["native"], native_pin, 2 << 20, work)
        inputs.read(config["fma_archive"], spec["fma_archive"], 3 << 20, work)
        budget()
        result["source_and_numeric_gates"] = environment
        result["complete_diagnostic"] = True
        result["causal_arithmetic_gates_passed"] = (
            len(causal) == 12 and all(value is True for value in causal.values())
            and all(value is True for value in environment.values()))
        result["phase"] = "FINISHED"
    except BaseException as exc:
        result["error"] = dict(type=type(exc).__name__, message_sha256=digest(str(exc).encode()))
        result["causal_arithmetic_gates_passed"] = False
        if result["native_child_launch_attempts"] and (native_process is None or not native_process.get("complete")):
            result["native_exp_work_incomplete_or_unknown"] = True
            if native_process is None:
                result["cleanup_certain"] = False
    finally:
        own, child = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
        result["actual_cpu_seconds_before_receipt"] = own.ru_utime + own.ru_stime + child.ru_utime + child.ru_stime
        result["process_wall_seconds_upper_before_receipt"] = process_wall()
        result["cost_scope"] = "Complete scientific process prefix including imports and actual waited native child; outer owner adds packaging, teardown and parent readback."
        result["svml_invocation_proved"] = False
        result["causality_scope"] = "Exact retained vector, current source/numerics and both downstream exp interventions; not a generic kernel proof or an adopted model."
        files.save(root / "RESULT.json", result)
        signal.signal(signal.SIGTERM, previous)
    return result
