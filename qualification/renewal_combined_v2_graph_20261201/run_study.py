# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Five new native source graphs; Python only authenticates and compares bytes."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import time


def execute(config, study_protocol_sha256):
    here = Path(config["source_root"])
    protocol_raw = Path(config["study_protocol"]).read_bytes()
    if len(protocol_raw) > 65536 or hashlib.sha256(protocol_raw).hexdigest() != study_protocol_sha256:
        raise ValueError("whole study protocol")
    protocol = json.loads(protocol_raw)
    if protocol["scope"] != "ORIGINAL_FIVE_GEN0_V2" or protocol["status"] != "SEALED_FOR_ONE_COMBINED_V2_FIVE_GRAPH_DIAGNOSTIC":
        raise ValueError("DRAFT cannot execute originals")

    def authenticate_sources():
        for name, expected in protocol["source_files"].items():
            path = here / name
            if path.is_symlink():
                raise ValueError("source symlink")
            with path.open("rb") as stream:
                raw = stream.read(131073)
            if dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()) != expected:
                raise ValueError("whole source closure changed")
    authenticate_sources()

    def module(name, relative):
        if name in sys.modules:
            raise ValueError("foreign study module preload")
        path = here / relative
        spec = importlib.util.spec_from_file_location(name, path)
        result = importlib.util.module_from_spec(spec)
        sys.modules[name] = result
        spec.loader.exec_module(result)
        if Path(result.__file__).resolve() != path.resolve():
            raise ValueError("study module origin")
        return result

    A = module("_combined_v2_science_archive", "artifacts.py")
    I = module("_combined_v2_inputs", "inputs.py")
    C = module("_combined_v2_compare", "compare.py")
    S = module("_combined_v2_state_words", "vendor/state_compare.py")
    N = module("_combined_v2_native_once", "native_once.py")
    Q = module("_combined_v2_capsule", "vendor/numeric.py")
    root = Path(config["output"])
    root.mkdir(mode=0o700, exist_ok=False)
    A.sync_dir(root.parent)
    started, cpu_started = time.monotonic(), N.cpu()
    work, comparisons = {}, []
    launches = 0
    process = error = None
    complete = all_words = source_numeric = False
    reported_prefix = native_completion = None

    def budget():
        if N.cpu() > 60 or time.monotonic()-started > 80:
            raise TimeoutError("science cumulative60CPU/body80wall")

    def event(phase):
        A.event(root / "EVENTS.jsonl", dict(phase=phase, work=dict(work),
            native_launch_attempts=launches, body_cpu_prefix=N.cpu()-cpu_started,
            body_wall_prefix=time.monotonic()-started))

    def same_capsule(observed, expected):
        if type(observed) is not dict or type(expected) is not dict:
            raise ValueError("complete current capsule")
        keys = set(observed)-{"mxcsr_hex"}
        if keys != set(expected)-{"mxcsr_hex"} or any(observed[k] != expected[k] for k in keys):
            raise ValueError("current independently frozen host capsule")
        if observed["numpy_version"] != "2.3.5" or not C.mode(int(observed["mxcsr_hex"],16)):
            raise ValueError("source numeric RN/gradual/masked context")

    def binary_and_compiled_source():
        I.read(config["native"]["path"], protocol["pins"]["native"], 32 << 20, work)
        build_raw = I.read(config["build"]["path"], protocol["pins"]["build"], 65536, work)
        build = I.decode(build_raw)
        I.need(build["native"] == protocol["pins"]["native"]
               and build["description"] == protocol["binary_binding"]
               and build["source_files"] == protocol["compiled_sources"], "complete original build/source artifact")
        for name, expected in build["source_files"].items():
            budget()
            I.read(I.relative(config["build_source_root"],name),expected,1 << 20,work)
        return build

    A.put(root / "CLAIM_BEFORE_INPUT_ADMISSION.json", A.encoded(dict(
        study_protocol_sha256=study_protocol_sha256, source_files=protocol["source_files"],
        scope=protocol["scope"], expected_graph_calls=5, expected_nodes=2157,
        python_hidden_forwards=0, python_head_forwards=0, python_dp_calls=0,
        no_automatic_retry=True, old_242="UNKNOWN_UNCHANGED", old_kaggle437="UNKNOWN_UNCHANGED")))
    event("BEFORE_ALL_INPUT_AND_SOURCE_ADMISSION")
    try:
        budget()
        profile_raw = I.read(config["profile"]["path"], protocol["pins"]["profile"], 65536, work)
        profile = I.decode(profile_raw)
        A.put(root / "PROFILE.json",profile_raw)
        observed = Q.runtime_record(config["numeric_reader"]["path"], protocol["pins"]["numeric_reader"]["sha256"])
        A.put(root / "NUMERIC_BEFORE.json",A.encoded(observed))
        same_capsule(observed,profile["numeric_capsule"])
        build = binary_and_compiled_source()
        A.put(root / "BUILD_BINDING.json",A.encoded(build))
        cases = I.admit(config,protocol["commitments"],S.state_bytes,work,budget)
        input_raw = I.canonical(protocol["commitments"])
        input_sha = hashlib.sha256(input_raw).hexdigest()
        A.put(root / "ALL_FIVE_INPUT_BARRIER.json",A.encoded(dict(
            input_commitment_sha256=input_sha, commitments=protocol["commitments"],
            original_gzip_and_decoded_json_bound=True,
            prior_reference_words_only=True, all_five_before_first_generate=True,
            H49_words=105693,raw4_words=8628,six_words=12942,trace19_words=40983)))
        event("ALL_FIVE_SOURCE_AND_REFERENCE_BARRIER_COMPLETE")
        description = protocol["binary_binding"]
        payload = I.canonical(dict(schema="hepta.combined-v2-five-graph-request.v1",scope=protocol["scope"],
            input_commitment_sha256=input_sha,
            expected_probe_source_sha256=description["probe_source_sha256"],
            expected_math_source_sha256=description["math_source_sha256"],
            cases=[dict(fit=c["fit"],world_index=c["world_index"],expected_rows=c["rows"],params=c["params"]) for c in cases]))
        I.need(len(payload) <= N.REQUEST_CAP,"complete five-source request extent")
        if time.monotonic()-started >= 30:
            raise TimeoutError("native40s and cleanup5s reserve before sole launch")
        launches += 1
        event("BEFORE_ONLY_NATIVE_FIVE_GRAPH_PROCESS")
        process = N.native_once(config["native"]["path"],payload,root/"native",
            dict(study_protocol_sha256=study_protocol_sha256, native_elf=protocol["pins"]["native"],
                input_commitment_sha256=input_sha, all_five_sources_and_references_admitted=True),wall_seconds=40)
        if process.get("cleanup_certain") is not True or process.get("child_reaped") is not True:
            raise RuntimeError("unknown native writer: no prefix traversal; outer owner completes cleanup")
        raw = N.read(root/"native/NATIVE.bin",cap=N.RESPONSE_CAP)
        records, parsing = C.frames(raw,I.decode)
        reported_prefix = C.prefix_record(records,parsing)
        A.put(root / "NATIVE_RETURNED_PREFIX.json",A.encoded(reported_prefix))
        event("NATIVE_RETURNED_BYTES_RETAINED")
        if process.get("complete") is not True:
            raise RuntimeError("native incomplete: retain current prefix, no retry")
        graphs,native_completion = C.completed(records,parsing,hashlib.sha256(payload).hexdigest(),input_sha,
            description["probe_source_sha256"],description["math_source_sha256"],cases)
        A.put(root / "NATIVE_COMPLETION.json",A.encoded(native_completion))
        work["native_graph_calls_returned"] = len(graphs)
        for name in ("hidden_forwards","head_forwards","law_terminal_evaluations","compatible_tanh_calls_attempted",
                     "compatible_tanh_calls_returned","compatible_tanh_fused_fma_returned","compatible_tanh_unfused_mul_add_returned"):
            work["native_"+name] = sum(g["work"][name] for g in graphs)
        for case, graph in zip(cases,graphs):
            budget()
            report = C.one(case,graph,S.state_bytes,description["math_source_sha256"],work,budget)
            comparisons.append(report)
            A.put(root / (str(case["fit"])+"_COMPARISON.json"),A.encoded(report))
            for source,key in (("hidden","hidden_words_compared"),("raw4","raw4_words_compared"),("six","six_words_compared")):
                I.bump(work,key,report[source]["compared_words"])
            event("COMPARED_"+str(case["fit"]))
        observed_after = Q.runtime_record(config["numeric_reader"]["path"],protocol["pins"]["numeric_reader"]["sha256"])
        A.put(root / "NUMERIC_AFTER.json",A.encoded(observed_after))
        same_capsule(observed_after,profile["numeric_capsule"])
        authenticate_sources()
        binary_and_compiled_source()
        source_numeric = True
        all_words = len(comparisons) == 5 and all(row["all_gates"] for row in comparisons)
        budget()
        complete = True
    except BaseException as exc:
        error = dict(type=type(exc).__name__,message_sha256=hashlib.sha256(str(exc).encode()).hexdigest())
    cleanup = launches == 0 or (process is not None and process.get("cleanup_certain") is True and process.get("child_reaped") is True)
    result = dict(schema="hepta.combined-v2-five-graph-result.v1",scope=protocol["scope"],
        study_protocol_sha256=study_protocol_sha256,complete_diagnostic=complete,all_word_parity=all_words,
        source_and_numeric_gates=source_numeric,cleanup_certain=cleanup,
        native_child_launch_attempts=launches,native_process=process,
        reported_native_prefix=reported_prefix,native_completion=native_completion,
        comparisons=comparisons,work=work,error=error,
        body_cpu_prefix=N.cpu()-cpu_started,body_wall_prefix=time.monotonic()-started,
        python_hidden_forwards=0,python_head_forwards=0,python_dp_calls=0,
        dp_calls=0,optimizer_calls=0,gradients=0,weight_writes=0,
        failed_native_work_unknown=bool(launches and not (native_completion and process and process.get("complete"))),
        old_strict_five_graph_passes=0,old_242="UNKNOWN_UNCHANGED",old_kaggle437="UNKNOWN_UNCHANGED",
        quality=False,registered_transaction_executed=False,promotion=False,
        cost_scope="Science CPU includes this process and its waited native child. The outer owner independently includes all input/reference authentication, five new native source graphs, comparison, packaging/readback, and final writes. No Python H/head/DP.")
    event("FINAL_RETAINED_PREFIX")
    A.put(root / "RESULT.json",A.encoded(result))
    budget()
    return result
