"""One retained-ELF pass over the original18117 inverse-add dependency chain.

No target, decoder or numerical reference runs at import. All source and input
identities, whole previous actual outcomes and the fixed protocol are required.
"""
from __future__ import annotations
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time
import traceback

KEY = "wsp601614-hia-inverse-add64-real18117-20261221-v1"
ELF_SHA = "ec92e22245338bfbed1837743bebb6ea8ab7b412e11458a252d9bdfcf20d4fa4"
TARGET = "wsp_inverse_add64"
PROFILE = "hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1"

def need(ok, message):
    if not ok:
        raise ValueError(message)

def imported(name, pin):
    path = Path(pin["path"])
    raw = path.read_bytes()
    need(len(raw) == pin["bytes"] and hashlib.sha256(raw).hexdigest() == pin["sha256"],
         "source bytes before import")
    need(name not in sys.modules, "single exact source import")
    spec = importlib.util.spec_from_file_location(name, path)
    need(spec is not None and spec.loader is not None, "source loader")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

def main():
    need(len(sys.argv) == 3, "one immutable protocol and SHA")
    path = Path(sys.argv[1])
    protocol_raw = path.read_bytes()
    need(hashlib.sha256(protocol_raw).hexdigest() == sys.argv[2], "whole protocol SHA")
    protocol = json.loads(protocol_raw)
    need(protocol["scientific_key"] == KEY and str(path.resolve()) == protocol["protocol_path"] and
         protocol["execution_state"] == "FROZEN_READY_FOR_ROOT_ADMISSION",
         "new fixed identity; a source draft cannot execute")
    io = imported("inverse18117_io", protocol["drivers"]["io"])
    protocol = io.decode(protocol_raw)
    limits = protocol["limits"]
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (limits["cpu_soft_seconds"], limits["cpu_hard_seconds"]))
    resource.setrlimit(resource.RLIMIT_AS, (limits["address_space_bytes"],) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (limits["file_bytes"],) * 2)
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    signal.alarm(limits["worker_alarm_seconds"])
    start_cpu, start_wall = time.process_time_ns(), time.monotonic_ns()
    out = Path(protocol["execution_root"]) / "scientific"
    meta = io.Evidence(out, limits["worker_output_bytes"], protocol["output_limits"])
    counts = {
        "input_pin_reads":0, "input_pin_bytes":0,
        "retained_qualification_checks":0, "original_controller_checks":0,
        "complete_dataset_bind_intents":0, "complete_dataset_bind_returns":0,
        "complete_catalog_decode_intents":0, "complete_catalog_decode_returns":0,
        "original_states_decoded":0, "original_family_records_decoded":0,
        "exact_parent_bias_storage_lifts":0,
        "target_library_load_intents":0, "target_libraries_loaded":0,
        "batch_intents_durable":0, "target_intents":0, "target_invocation_attempts":0,
        "target_returns":0, "suffix_returns":0, "prefix_returns":0,
        "complete_page_roundtrips_retained":0, "saved_thresholds_matched":0,
        "actual_suffix_dependency_inputs":0, "raw_readback_records":0,
        "rejected_subprocess_attempts":0,
        "new_inverse_reference_or_midpoint_calls":0, "new_F32_projection_calls":0,
        "new_compiler_verify_emit_link_calls":0, "private_helper_calls":0,
        "repeated_old48_old56_real9093_all147_calls":0,
        "new_model_body_head_actor_dp_bfs_training_calls":0, "new_candidate_selection":0,
    }
    names = ("input_preflight", "retained_outcome_binding", "dataset_binding",
             "state_decode", "native", "complete_page_capture", "encode_retain_compare",
             "raw_full_readback", "ending_input_and_source_readback")
    times = {n + suffix:0 for n in names for suffix in ("_cpu_ns", "_wall_ns")}
    def begin():
        return time.process_time_ns(), time.monotonic_ns()
    def end(name, t):
        times[name + "_cpu_ns"] += time.process_time_ns() - t[0]
        times[name + "_wall_ns"] += time.monotonic_ns() - t[1]
    def read(pin):
        raw = io.read_pin(pin)
        counts["input_pin_reads"] += 1
        counts["input_pin_bytes"] += len(raw)
        return raw
    raw_sink = buffers = chain = None
    raw_receipt = chain_receipt = None
    decoded_states = ()
    passed = False
    error = None
    final_errors = []
    binding = None
    try:
        need(not any(n.startswith("HEPTA_HIA_") for n in os.environ), "no external HIA selectors")
        need({k:os.environ[k] for k in protocol["frozen_environment_keys"] if k in os.environ} ==
             protocol["frozen_environment"], "unchanged frozen loader/Python environment")
        need(sys.implementation.name == "cpython" and tuple(sys.version_info[:3]) == (3,12,16) and
             sys.byteorder == "little" and os.uname().sysname == "Linux" and
             os.uname().machine == "x86_64" and
             os.confstr("CS_GNU_LIBC_VERSION") == "glibc 2.41" and
             str(Path(sys.executable).resolve()) == protocol["python"]["resolved"] and
             sorted(os.sched_getaffinity(0)) == protocol["affinity"],
             "same isolated qualified interpreter and native Linux LP64 profile")
        forbidden = {"hepta", "numpy", "scipy", "torch", "pandas",
                     "inverse_add_reference", "shared147_inverse", "exact_rounding",
                     "f32_direct_projection"}
        need(not any(n.split(".")[0] in forbidden for n in sys.modules),
             "no scientific compiler or oracle imported before preflight")
        t = begin()
        checks = []
        for pin in protocol["all_input_pins"]:
            raw = read(pin)
            checks.append({"path":pin["path"], "bytes":len(raw), "sha256":io.digest(raw)})
        meta.json("PREFLIGHT.json", {"protocol_sha256":sys.argv[2], "pins":checks,
            "limits":limits, "source_target_imports_before_preflight":0,
            "parent_uid_is_not_assumed_for_platform_files":True,
            "profile":{"python":sys.version, "byteorder":sys.byteorder, "system":"Linux",
                "machine":"x86_64", "glibc":os.confstr("CS_GNU_LIBC_VERSION"),
                "affinity":sorted(os.sched_getaffinity(0)), "native_profile":PROFILE,
                "integer_only_target":True, "fenv_calls":0,
                "host_float_used_for_model_numerics":False}})
        end("input_preflight", t)

        def audit(event, args):
            if event == "subprocess.Popen":
                counts["rejected_subprocess_attempts"] += 1
                raise PermissionError("the no-build scientific child creates no subprocess")
        sys.addaudithook(audit)
        binder = imported("retained_inputs_binding", protocol["drivers"]["binding"])
        imported("saved_projection_adapter", protocol["drivers"]["geometry"])
        imported("retained_dataset", protocol["drivers"]["dataset"])
        adapter = imported("saved_inverse_adapter", protocol["drivers"]["adapter"])
        codec = imported("compact_page_codec", protocol["drivers"]["codec"])
        chain_module = imported("native_chain_contract", protocol["drivers"]["chain"])
        sink_module = imported("evidence_parts", protocol["drivers"]["parts"])
        host = imported("inverse18117_host_buffers", protocol["drivers"]["host_buffers"])
        import ctypes
        need(ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_size_t) ==
             ctypes.sizeof(ctypes.c_long) == ctypes.sizeof(ctypes.c_uint64) == 8 and
             host.PAGE == codec.PAGE == 4096 and host.OFFSET == codec.OFFSET == 32 and
             host.FRAME_BYTES == codec.FRAME_BYTES == 12352 and sink_module.TOTAL == 18117,
             "three disjoint page ABI and complete u64 return")

        t = begin()
        image = read(protocol["elf"])
        qraw = {role:read(pin) for role,pin in protocol["qualification_pins"].items()}
        qfiles = {name:read(pin) for name,pin in protocol["qualification_files"].items()}
        qualified = binder.inspect_qualification(qraw, qfiles, image, io)
        counts["retained_qualification_checks"] += 1
        controls = {role:read(pin) for role,pin in protocol["upstream_controller_pins"].items()}
        original = binder.inspect_controller(controls, protocol["data_pins"],
                                             protocol["upstream_physical_pins"])
        counts["original_controller_checks"] += 1
        end("retained_outcome_binding", t)

        raw_data = {role:read(pin) for role,pin in protocol["data_pins"].items()}
        t = begin()
        counts["complete_dataset_bind_intents"] += 1
        dataset = adapter.bind_inverse_dataset(raw_data, protocol["data_pins"])
        counts["complete_dataset_bind_returns"] += 1
        end("dataset_binding", t)
        t = begin()
        counts["complete_catalog_decode_intents"] += 1
        calls, decoded_states, extraction = adapter.extract_complete_catalog(dataset)
        counts["complete_catalog_decode_returns"] += 1
        counts["original_states_decoded"] = len(decoded_states)
        counts["original_family_records_decoded"] = sum(sum(s.kind_counts) for s in decoded_states)
        counts["exact_parent_bias_storage_lifts"] = extraction["exact_parent_bias_storage_lifts"]
        need(len(calls) == 18117 and len(decoded_states) == 319 and
             counts["original_family_records_decoded"] == 30305 and
             counts["exact_parent_bias_storage_lifts"] == 3,
             "complete fixed original call/state axes before any ELF load")
        for state in decoded_states:
            meta.lines("STATE_DECODING.jsonl", {
                "state":state.state, "source_state_sha256":state.source_sha256,
                "first_ordinal":None if not state.requests else state.requests[0].ordinal,
                "request_count":len(state.requests), "suffix":state.suffix_count,
                "prefix":state.prefix_count, "suffix_rows":state.suffix_rows,
                "family_kind_counts":list(state.kind_counts)})
        end("state_decode", t)
        binding = {"fixed48_qualification":qualified, "original_all147_controller":original,
            "original_data_pins":protocol["data_pins"],
            "original_controller_pins":protocol["upstream_controller_pins"],
            "original_archive":protocol["upstream_archive"],
            "extraction":extraction, "new_numeric_reference_calls":0,
            "actual_success_required_before_claiming_real18117":True}
        meta.json("INPUT_BINDING.json", binding)
        meta.put("INVERSE_ADD64.so", image)
        raw_sink = sink_module.Evidence(out, calls)
        chain = chain_module.ChainProgress(calls)
        buffers = host.HostBuffers(need)
        counts["target_library_load_intents"] += 1
        need(io.digest(io.read_file(out/"INVERSE_ADD64.so", 46952, private=True)) == ELF_SHA,
             "retained complete ELF immediately before loading")
        library = ctypes.CDLL(str(out/"INVERSE_ADD64.so"), mode=os.RTLD_NOW | os.RTLD_LOCAL)
        counts["target_libraries_loaded"] += 1
        target = getattr(library, TARGET)
        target.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
        target.restype = ctypes.c_uint64

        for first in range(0, len(calls), sink_module.BATCH):
            batch_count = min(sink_module.BATCH, len(calls)-first)
            raw_sink.begin_batch(first, batch_count)
            counts["batch_intents_durable"] += 1
            for ordinal in range(first, first + batch_count):
                need(ordinal == counts["target_returns"] == chain.cursor,
                     "exact next original invocation; no retries or skipped records")
                call, wire, dependency = chain.next_input()
                if dependency is not None:
                    counts["actual_suffix_dependency_inputs"] += 1
                with buffers.case(ordinal, wire, 64, 832) as live:
                    before = live.original_frame()
                    counts["target_intents"] += 1
                    counts["target_invocation_attempts"] += 1
                    t = begin()
                    returned = int(target(*live.argv))
                    end("native", t)
                    counts["target_returns"] += 1
                    if call.phase == adapter.PREFIX:
                        counts["prefix_returns"] += 1
                    else:
                        counts["suffix_returns"] += 1
                    t = begin()
                    after = live.actual_frame()
                    end("complete_page_capture", t)
                    t = begin()
                    observed = raw_sink.append(call, returned, before, after)
                    counts["complete_page_roundtrips_retained"] += 1
                    need(observed["passed"] is True, "complete actual return and saved threshold")
                    counts["saved_thresholds_matched"] += 1
                    output_start = 64 + codec.PAGE + codec.OFFSET
                    chain.accept_saved_return(call, returned, after[output_start:output_start+64])
                    end("encode_retain_compare", t)
                need(not buffers.close_errors, "normal cleanup of this invocation's own mappings")
        chain_receipt = chain.complete()
        need(all(counts[k] == 18117 for k in
                 ("target_intents", "target_invocation_attempts", "target_returns",
                  "complete_page_roundtrips_retained", "saved_thresholds_matched")) and
             counts["suffix_returns"] == 9216 and counts["prefix_returns"] == 8901 and
             counts["actual_suffix_dependency_inputs"] == 17925 and
             counts["batch_intents_durable"] == 567 and
             counts["target_library_load_intents"] == counts["target_libraries_loaded"] == 1,
             "fixed complete original18117 target and real dependency counts")
        need(buffers.counts() == {"allocations":54351, "readonly_intents":18117,
             "readonly_returns":18117, "closed_mappings":54351, "close_errors":[]},
             "every actual independent input/output/work page closed")
        t = begin()
        raw_receipt = raw_sink.finish_readback()
        counts["raw_readback_records"] = raw_receipt["records_readback"]
        end("raw_full_readback", t)
        need(raw_receipt["all_raw_objects_complete"] is True and
             raw_receipt["records_written"] == raw_receipt["records_fsynced"] ==
             raw_receipt["records_readback"] == 18117 and
             raw_receipt["observed_bytes"] == 18624768,
             "all five raw parts plus complete event stream and empty fallback")
        t = begin()
        for pin in protocol["all_input_pins"]:
            read(pin)
        source_closure = []
        for name,pin in protocol["executing_module_pins"].items():
            need(name in sys.modules and
                 str(Path(sys.modules[name].__file__).resolve()) == pin["resolved"],
                 "exact loaded local source closure")
            read(pin)
            source_closure.append({"module":name,"path":pin["resolved"],
                                   "bytes":pin["bytes"],"sha256":pin["sha256"]})
        need(not any(n.split(".")[0] in forbidden for n in sys.modules) and
             not any(k.startswith("HEPTA_HIA_") for k in os.environ) and
             counts["rejected_subprocess_attempts"] == 0,
             "no hidden oracle/compiler/model import or subprocess")
        meta.json("IMPORTED_SOURCE_CLOSURE.json", source_closure)
        end("ending_input_and_source_readback", t)
        passed = True
    except BaseException as exc:
        error = {"type":type(exc).__name__, "message":str(exc)[:4000],
                 "traceback":traceback.format_exc()[-16000:]}
    finally:
        # No numerical or native operation follows a failure. Readback retains
        # complete original records and any partial tail, without retrying writes.
        if raw_sink is not None and raw_receipt is None:
            try:
                t = begin()
                raw_receipt = raw_sink.finish_readback()
                counts["raw_readback_records"] = raw_receipt["records_readback"]
                end("raw_full_readback", t)
            except BaseException as exc:
                final_errors.append({"stage":"raw_prefix_readback", "type":type(exc).__name__,
                                     "message":str(exc)[:2000]})
                passed = False
                raw_sink.close()
        try:
            for name in ["CALLS_%02d.bin" % i for i in range(5)] + ["EVENTS.bin", "FALLBACK.bin"]:
                if (out/name).exists() and name not in meta.objects:
                    meta.adopt(name)
            meta.json("PACK_MANIFEST.json", {
                "schema":"hepta.wsp.inverse18117.raw-pages.v1",
                "scientific_key":KEY, "protocol_sha256":sys.argv[2],
                "raw_receipt":raw_receipt, "chain_receipt":chain_receipt,
                "complete_success_requires_outer_terminal":True,
                "raw_retained_compact_part_bytes_if_complete":18552128,
                "logical_original_input_and_native_frame_bytes_if_complete":447562368,
                "compression_ratio_used":False, "full_workspace_independent_reference":False,
                "objects_before_manifest":dict(meta.objects)})
        except BaseException as exc:
            final_errors.append({"stage":"raw_adoption_or_pack_manifest",
                                 "type":type(exc).__name__,"message":str(exc)[:2000]})
            passed = False
        passed = passed and not final_errors and not meta.poisoned
        try:
            meta.json("COUNTS.json", counts)
        except BaseException as exc:
            final_errors.append({"stage":"counts", "type":type(exc).__name__,
                                 "message":str(exc)[:2000]})
            passed = False
        result = {"schema":"hepta.wsp.inverse18117.actual.v1", "scientific_key":KEY,
            "protocol_sha256":sys.argv[2], "passed":passed, "error":error,
            "final_evidence_errors":final_errors, "counts":counts,
            "timing":dict(times, worker_cpu_ns=time.process_time_ns()-start_cpu,
                          worker_wall_ns=time.monotonic_ns()-start_wall),
            "timing_scope":"instrumented phases overlap worker lifetime; local zero CPU readings may reflect clock granularity; parent wait4 retains full child cost",
            "raw_evidence_receipt":raw_receipt, "chain_receipt":chain_receipt,
            "host_buffer_counts":None if buffers is None else buffers.counts(),
            "pending_actual_dependency":None if chain is None or chain.pending is None else
                {"ordinal":chain.pending[0], "actual_previous_native_ordinal":chain.pending[1]},
            "original_saved_thresholds_used_as_expected_words":True,
            "native_workspace_all_bytes_retained":True,
            "independent_workspace_numeric_reference":False,
            "all147_planner_fully_native":False, "all_domain_machine_refinement_proved":False,
            "live_provider_activated":False, "production_eligible":False,
            "new_quality_or_ndu_improvement_claimed":False,
            "ordinary_failure_prefix_only_no_fault_injection":True,
            "automatic_retry":False, "evidence_before_result":dict(meta.objects),
            "poisoned_outputs":sorted(meta.poisoned)}
        try:
            meta.json("RESULT.json", result)
            meta.recheck()
        except BaseException as exc:
            passed = False
            sys.stderr.write("terminal evidence failure: " + type(exc).__name__ + "\n")
        signal.alarm(0)
    print(json.dumps({"scientific_key":KEY, "passed":passed,
                      "target_returns":counts["target_returns"]}, sort_keys=True))
    return 0 if passed else 1

if __name__ == "__main__":
    raise SystemExit(main())

