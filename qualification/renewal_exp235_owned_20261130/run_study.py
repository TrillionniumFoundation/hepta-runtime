# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One new retained-raw4 comparison. No H, head, graph, DP or candidate computation."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import sys
import time


def execute(config, study_protocol_sha256):
    here = Path(config["source_root"])
    protocol_raw = Path(config["study_protocol"]).read_bytes()
    if len(protocol_raw) > 65536 or hashlib.sha256(protocol_raw).hexdigest() != study_protocol_sha256:
        raise ValueError("whole study protocol")
    protocol = json.loads(protocol_raw)
    if protocol["scope"] != "ORIGINAL_RETAINED2157_NEW_PROFILE" or protocol["status"] != "SEALED_FOR_ONE_RETAINED2157_DIAGNOSTIC":
        raise ValueError("original study remains sealed or refuses")
    def authenticate_sources():
        for name, expected in protocol["source_files"].items():
            path = here / name
            if path.is_symlink():
                raise ValueError("source symlink")
            with path.open("rb") as stream:
                raw = stream.read(131073)
            if dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()) != expected:
                raise ValueError("whole executable source changed")
    authenticate_sources()
    def module(name, relative):
        if name in sys.modules:
            raise ValueError("foreign scientific module preload")
        path = here / relative
        spec = importlib.util.spec_from_file_location(name, path)
        result = importlib.util.module_from_spec(spec); sys.modules[name] = result
        spec.loader.exec_module(result)
        if Path(result.__file__).resolve() != path.resolve():
            raise ValueError("scientific module origin")
        return result
    A = module("_exp235_science_archive", "artifacts.py")
    I = module("_exp235_retained_inputs", "vendor/retained_inputs.py")
    C = module("_exp235_numeric_compare", "vendor/numeric_compare.py")
    S = module("_exp235_state_compare", "vendor/state_compare.py")
    N = module("_exp235_native_once", "vendor/native_once.py")
    Q = module("_exp235_numeric_capsule", "vendor/numeric.py")
    root = Path(config["output"]); root.mkdir(mode=0o700, exist_ok=False); A.sync_dir(root.parent)
    started, cpu_started = time.monotonic(), N.cpu()
    work, process, comparisons = {}, None, []
    launches = 0
    capsule_before = capsule_after = None
    error = None
    complete = all_words = source_numeric = False
    def journal(phase):
        A.event(root / "EVENTS.jsonl", dict(phase=phase, work=dict(work),
            native_child_launch_attempts=launches, body_cpu_prefix=N.cpu() - cpu_started,
            body_wall_prefix=time.monotonic() - started))
    def budget():
        if N.cpu() > 20 or time.monotonic() - started > 30:
            raise TimeoutError("whole scientific prefix20CPU/body30wall")
    def same_capsule(observed, expected):
        if type(observed) is not dict or type(expected) is not dict:
            raise ValueError("complete observed numeric capsule")
        keys = set(observed) - {"mxcsr_hex"}
        if keys != set(expected) - {"mxcsr_hex"} or any(observed[k] != expected[k] for k in keys):
            raise ValueError("separately frozen current numeric identity")
        if observed["numpy_version"] != "2.3.5" or int(observed["mxcsr_hex"], 16) & 0x1f80 != 0x1f80:
            raise ValueError("current NumPy2.3.5 and masked exceptions")
    A.put(root / "CLAIM_BEFORE_BASELINES.json", A.encoded(dict(study_protocol_sha256=study_protocol_sha256,
        source_files=protocol["source_files"], scope=protocol["scope"],
        expected_numpy_vectors=5, expected_native_frames=1, expected_rows=2157,
        no_automatic_retry=True, old_242="UNKNOWN_UNCHANGED", old_kaggle437="UNKNOWN_UNCHANGED")))
    journal("BEFORE_INPUT_AND_NUMERIC_ADMISSION")
    try:
        budget()
        profile_raw = I.read(config["profile"]["path"], protocol["pins"]["profile"], 65536, work)
        profile = I.decode(profile_raw)
        A.put(root / "PROFILE.json", profile_raw)
        capsule_before = Q.runtime_record(config["numeric_reader"]["path"], protocol["pins"]["numeric_reader"]["sha256"])
        A.put(root / "NUMERIC_BEFORE.json", A.encoded(capsule_before))
        same_capsule(capsule_before, profile["numeric_capsule"])
        import numpy as np
        cases = I.admitted_cases(np, config["original_root"], config["fma_archive"],
            protocol["commitments"], S.state_bytes, work, budget)
        for case in cases:
            directory = root / str(case["fit"]); directory.mkdir(mode=0o700)
            A.sync_dir(root)
            A.put(directory / "RAW4.f64", C.raw_bytes(np, case["raw"]))
            A.put(directory / "OLD_SIX.f64", C.raw_bytes(np, case["old_six"]))
            A.put(directory / "STATE_KEYS.json", A.encoded([key.hex() for key in case["keys"]]))
            meta = {k:case[k] for k in ("fit", "baseline_sha256", "bank_sha256", "original_comparison",
                                       "graph_pin", "selected", "native_member", "comparison_member")}
            A.put(directory / "ADMISSION.json", A.encoded(meta))
        journal("ALL_FIVE_BYTE_AND_STATE_GATES_COMPLETE")
        baselines = []
        for case in cases:
            def emit_array(name, value):
                directory = root / str(case["fit"])
                # Each returned stage is retained BEFORE shape/finite/baseline admission.
                body = np.ascontiguousarray(value).tobytes()
                saved = A.put(directory / (name + ".bin"), body)
                A.put(directory / (name + ".json"), A.encoded(dict(saved,
                    shape=list(value.shape), strides=list(value.strides), dtype=value.dtype.str)))
                journal("RETURNED_" + str(case["fit"]) + "_" + name)
            baselines.append(C.numpy_baseline(np, case, emit_array, work, budget))
        journal("ALL_FIVE_COMPLETE_OLD_PYTHON_AND_BANK_BASELINES")
        payload = C.request(np, cases, baselines)
        if time.monotonic() - started >= 20:
            raise TimeoutError("no native5s plus cleanup5s reserve")
        I.read(config["native"]["path"], protocol["pins"]["native"], 1 << 20, work)
        launches += 1
        journal("BEFORE_ONLY_NATIVE_FRAME")
        process = N.native_once(config["native"]["path"], payload, root / "native",
            dict(study_protocol_sha256=study_protocol_sha256, native_elf=protocol["pins"]["native"],
                 all_five_old_baselines_accepted=True), wall_seconds=5)
        if process.get("complete") is not True:
            raise RuntimeError("native incomplete; outer owner must finish cleanup, no retry")
        body = N.read(root / "native/NATIVE.bin", cap=N.RESPONSE_CAP)
        observed, native_csr = C.response(np, body, cases)
        work.update(native_frames_complete=1, native_exp_words=2157,
                    native_source_rn_fma_operations=19413, native_downstream_rn_operations=12942)
        A.put(root / "NATIVE_MODE.json", A.encoded(native_csr))
        comparisons = C.compare(np, cases, baselines, observed, work, budget)
        A.put(root / "COMPARISONS.json", A.encoded(comparisons))
        capsule_after = Q.runtime_record(config["numeric_reader"]["path"], protocol["pins"]["numeric_reader"]["sha256"])
        A.put(root / "NUMERIC_AFTER.json", A.encoded(capsule_after))
        same_capsule(capsule_after, profile["numeric_capsule"])
        authenticate_sources()
        I.read(config["native"]["path"], protocol["pins"]["native"], 1 << 20, work)
        source_numeric = True
        all_words = all(row["all_stage_words_equal"] and row["six_words_equal"] for row in comparisons)
        budget(); complete = True
    except BaseException as exc:
        error = dict(type=type(exc).__name__, message_sha256=hashlib.sha256(str(exc).encode()).hexdigest())
    cleanup = launches == 0 or (process is not None and process.get("cleanup_certain") is True and process.get("child_reaped") is True)
    result = dict(schema="hepta.exp235.retained2157-result.v1", study_protocol_sha256=study_protocol_sha256,
        scope=protocol["scope"], complete_diagnostic=complete, all_word_parity=all_words,
        source_and_numeric_gates=source_numeric, cleanup_certain=cleanup,
        native_child_launch_attempts=launches, native_process=process, comparisons=comparisons,
        work=work, error=error, body_cpu_prefix=N.cpu() - cpu_started,
        body_wall_prefix=time.monotonic() - started, hidden_forwards=0, head_forwards=0,
        graph_constructions=0, dp_calls=0, optimizers=0, gradients=0, edits=0,
        old_strict_five_graph_passes=0, quality=False, promotion=False,
        failed_native_work_unknown=bool(launches and not (process and process.get("complete"))),
        cost_scope="Science CPU includes this process and already waited native child; external owner independently accounts the complete tree. Body clock excludes interpreter/imports before execute. Final writes remain in external whole cost.")
    journal("FINAL_RETURNED_PREFIX")
    A.put(root / "RESULT.json", A.encoded(result))
    budget()
    return result
