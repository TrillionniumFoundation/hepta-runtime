"""Exactly one no-build H26 pass over the retained real9093 cuts.

No scientific work runs at import. The root-reviewed immutable protocol is
required. A failed or unknown prefix is never replayed by this program.
"""
from __future__ import annotations
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import signal
import struct
import sys
import time
import traceback

KEY = "wsp601614-hia26-real147-projections-20261221-v1"
OLD_KEY = "wsp601614-hia-project26-56-20261221-v1"
OLD_PROTOCOL = "47853e70d9e05bb2f10ed70c923bb0835bd091c3c75d64e28d705f02a941afd2"
ELF_SHA = "2df0373df30cf3a77daf711ff43aec0b25f4f2445455f8a7a9743a4e1caf613d"
TARGET = "wsp_f32_project26"
PROFILE = "hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1"
EXPORTS = ["ip_bitlen64", "ip_pack_positive_grid", TARGET]

def need(ok, why):
    if not ok:
        raise ValueError(why)

def imported(name, pin):
    p = Path(pin["path"])
    raw = p.read_bytes()
    need(len(raw) == pin["bytes"] and hashlib.sha256(raw).hexdigest() == pin["sha256"],
         "exact source before import")
    need(name not in sys.modules, "one source-module import")
    spec = importlib.util.spec_from_file_location(name, p)
    need(spec is not None and spec.loader is not None, "module loader")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

def pin_of(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def same_pin(raw, pin):
    need(pin_of(raw) == {"bytes": pin["bytes"], "sha256": pin["sha256"]},
         "complete source/receipt byte identity")

def inspect_qualification(qraw, image):
    result, build, launch, completion = (
        json.loads(qraw[k]) for k in ("result", "build", "launch", "completion"))
    need(result["scientific_key"] == OLD_KEY and result["passed"] is True and
         result["bounded_26_limb_finite_cases_qualified"] is True and
         result["error"] is None and result["poisoned_outputs"] == [] and
         result["counts"]["target_returns"] == result["counts"]["reference_returns"] == 56 and
         result["counts"]["private_helper_calls"] == 0,
         "retained complete 56-case qualification, not rerun")
    need(build["ok"] is True and build["artifact_bytes"] == 51136 and
         build["artifact_sha256"] == ELF_SHA and build["profile"] == PROFILE and
         build["exports"] == EXPORTS and build["foreign_buffer_exports"] == [[TARGET, 1040]] and
         build["binary_inventory"]["dynamic_exports"] == EXPORTS and
         build["binary_inventory"]["unresolved_imports"] == ["abort", "memset"],
         "same qualified image, full exports and original borrowed-buffer ABI")
    same_pin(image, {"bytes": 51136, "sha256": ELF_SHA})
    same_pin(image, result["evidence_before_result"]["PROJECT26.so"])
    same_pin(qraw["build"], result["evidence_before_result"]["BUILD_RESULT.json"])
    need(launch["scientific_key"] == OLD_KEY and launch["protocol_sha256"] == OLD_PROTOCOL and
         launch["passed"] is True and launch["exit_code"] == 0 and
         launch["raw_wait_status"] == 0 and launch["error"] is None and
         launch["collection_error"] is None and launch["ordinary_cleanup_signals"] == [] and
         launch["unknown_execution_prefix"] is False and
         launch["saved_case_review"]["complete_saved_cases"] == 56 and
         launch["saved_case_review"]["passed"] is True,
         "actual qualified old parent terminal")
    need(completion["scientific_key"] == OLD_KEY and completion["passed"] is True and
         completion["collection_complete"] is True, "retained qualified completion")
    same_pin(qraw["launch"], completion["launch_result"])
    need(hashlib.sha256(qraw["protocol"]).hexdigest() == OLD_PROTOCOL,
         "original qualification protocol bytes")
    return {"prior_target_and_reference_calls": 56, "repeated_prior_calls": 0,
            "image": pin_of(image), "public_exports": EXPORTS, "profile": PROFILE,
            "universal_machine_refinement_claimed": False}

def inspect_controller(raw, data_pins, physical_pins):
    # These are authentic frozen tool records, never booleans fabricated by a caller.
    tool = json.loads(raw["outer_tool"])
    need(tool["initial"]["chunk_id"] == "90ed58" and tool["initial"]["session_id"] == 7030 and
         tool["terminal"]["chunk_id"] == "e6f17b" and tool["terminal"]["exit_code"] == 0,
         "exact completed original normal local tool identity")
    out = json.loads(tool["terminal"]["output"])
    need(out["overall_passed"] is True and out["child_returncode"] == 0 and
         out["new_child_launch_attempts"] == 1 and out["parent_direct_target_calls"] == 0 and
         out["unknown_launch_or_terminal_outcome"] is False and
         out["outer_execution_key"] == "wsp601614-all147-local-fallback-20261221-v1" and
         out["retained_files"] == 36 and out["physical_raw_bytes"] == 19619955,
         "original external terminal and complete physical collection")
    same_pin(raw["physical_manifest"], out["manifest"])
    manifest = json.loads(raw["physical_manifest"])
    need(manifest["schema"] == "hepta.shared147.local-physical-evidence-manifest.v1" and
         manifest["new_scientific_calls_by_retention"] == 0 and
         manifest["total_bytes"] == 19619955, "original whole-collection manifest")
    rows = manifest["files"]
    need(len(rows) == len(physical_pins) == 36 and
         len({r["path"] for r in rows}) == 36, "all original physical members")
    for row in rows:
        p = physical_pins[row["path"]]
        need((p["bytes"], p["sha256"]) == (row["bytes"], row["sha256"]),
             "frozen restored physical member equals original terminal manifest")
    index = json.loads(raw["collection_index"])
    need(index["schema"] == "hepta.shared147.complete-four-part-raw-retention.v1" and
         index["raw_bytes"] == 9786531 and len(index["files"]) == 23 and
         len(index["parts"]) == 4 and index["no_raw_data_discarded_or_recomputed"] is True,
         "original complete four-part collection")
    for row in index["files"] + index["parts"]:
        p = physical_pins[row["path"]]
        need((p["bytes"], p["sha256"]) == (row["bytes"], row["sha256"]),
             "all original archive/member mappings")
    role_path = {
        "result":"scientific/RESULT.json", "process":"PROCESS_RECEIPT.json",
        "compatibility_completion":"CLOUD_SOURCE_RESULT.json",
        "entry":"entry/ENTRY_RECEIPT.json", "entry_collection":"ENTRY_COLLECTION_RECEIPT.json",
        "geometry":"scientific/GEOMETRY_DOMAINS.json",
        "state_index":"scientific/STATE_PAGE_INDEX.json", "events":"scientific/EVENTS.bin",
        "admission":"scientific/ADMISSION.json", "evidence_manifest":"scientific/EVIDENCE_MANIFEST.json",
        **{"state_%02d" % i:"scientific/STATE_%02d.bin" % i for i in range(10)}}
    need(set(role_path) == set(data_pins), "exact twenty direct data roles")
    for role, original in role_path.items():
        p, q = data_pins[role], physical_pins[original]
        need((p["bytes"], p["sha256"]) == (q["bytes"], q["sha256"]),
             "actual data roles belong to exact original outer collection")
    need(hashlib.sha256(raw["protocol"]).hexdigest() ==
         "a798958e46a4b4e0c3bbfdbb51c8279a933e4fffa6733d3007a445e45d7eb2d7" and
         hashlib.sha256(raw["envelope"]).hexdigest() ==
         "33ecc5f1ed6100e939129e51a3b2f50a6ddd2b762c984bdf73251f6811eef9c0",
         "original source/venue contracts")
    return {"original_external_tool_exit": 0, "physical_members_bound": 36,
            "archive_members_bound": 23, "archive_parts_bound": 4,
            "is_cloud_attestation": False, "original_cloud_UNKNOWN_unchanged": True,
            "new_original_producer_calls": 0}

def main():
    need(len(sys.argv) == 3, "one frozen protocol and SHA")
    path = Path(sys.argv[1])
    protocol_raw = path.read_bytes()
    need(hashlib.sha256(protocol_raw).hexdigest() == sys.argv[2], "exact frozen protocol")
    protocol = json.loads(protocol_raw)
    need(protocol["scientific_key"] == KEY and str(path.resolve()) == protocol["protocol_path"],
         "exact new scientific identity")
    io = imported("real26_io", protocol["drivers"]["io"])
    protocol = io.decode(protocol_raw)
    limits = protocol["limits"]
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    resource.setrlimit(resource.RLIMIT_CPU, (limits["cpu_soft_seconds"], limits["cpu_hard_seconds"]))
    resource.setrlimit(resource.RLIMIT_AS, (limits["address_space_bytes"],) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (limits["file_bytes"],) * 2)
    resource.setrlimit(resource.RLIMIT_NOFILE, (128,128))
    signal.alarm(limits["worker_alarm_seconds"])
    start_wall, start_cpu = time.monotonic_ns(), time.process_time_ns()
    sink_module = imported("real26_stream", protocol["drivers"]["stream"])
    evidence = sink_module.Evidence(Path(protocol["execution_root"])/"scientific",
                                   protocol["output_limits"], limits["worker_output_bytes"], io.read_file)
    counts = {
        "input_pin_reads":0, "input_pin_read_bytes":0,
        "complete_dataset_binds":0, "complete_catalog_decode_intents":0,
        "complete_catalog_decode_returns":0, "original_states_decoded":0,
        "original_family_records_decoded":0, "product_denominator_decodes":0,
        "bias_denominator_decodes":0, "constant_records_checked":0,
        "target_library_load_intents":0, "target_libraries_loaded":0,
        "target_intents":0, "target_invocation_attempts":0, "target_returns":0,
        "actual_frame_roundtrips":0, "actual_frames_retained":0,
        "saved_intervals_matched":0, "rejected_subprocess_attempts":0,
        "new_reference_or_projection_oracle_calls":0, "new_inverse_calls":0,
        "new_compiler_or_linker_calls":0, "private_helper_calls":0,
        "old56_or_all147_reexecutions":0, "new_model_head_actor_dp_bfs_training_calls":0,
        "new_candidates":0,
    }
    times = {"preflight_cpu_ns":0,"preflight_wall_ns":0,"decode_cpu_ns":0,"decode_wall_ns":0,
             "native_cpu_ns":0,"native_wall_ns":0,"retention_and_comparison_cpu_ns":0,
             "retention_and_comparison_wall_ns":0}
    def read(pin):
        value = io.read_pin(pin)
        counts["input_pin_reads"] += 1
        counts["input_pin_read_bytes"] += len(value)
        return value
    buffers = None
    passed = False
    error = None
    ending_error = None
    try:
        need(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "no external HIA selector")
        need({k:os.environ[k] for k in protocol["frozen_environment_keys"] if k in os.environ} ==
             protocol["frozen_environment"], "frozen loader/Python environment")
        need(sys.implementation.name == "cpython" and tuple(sys.version_info[:3]) == (3,12,16) and
             sys.byteorder == "little" and os.uname().sysname == "Linux" and
             os.uname().machine == "x86_64" and os.confstr("CS_GNU_LIBC_VERSION") == "glibc 2.41",
             "exact isolated qualified Linux LP64 host profile")
        need(Path(sys.executable).resolve() == Path(protocol["python"]["resolved"]) and
             sorted(os.sched_getaffinity(0)) == protocol["affinity"], "frozen interpreter and CPU set")
        need(not any(n.split(".")[0] in {"hepta","numpy","scipy","torch","pandas"} for n in sys.modules),
             "no prior compiler/model numerical library import")
        w0, c0 = time.monotonic_ns(), time.process_time_ns()
        checked = []
        for pin in protocol["all_input_pins"]:
            value = read(pin)
            checked.append({"path":pin["path"], **pin_of(value)})
        evidence.json("PREFLIGHT.json", {"protocol_sha256":sys.argv[2], "pins":checked,
            "native_libraries_loaded":0, "state_records_decoded":0,
            "prior_key_replayed":False, "limits":limits})
        times["preflight_cpu_ns"] = time.process_time_ns()-c0
        times["preflight_wall_ns"] = time.monotonic_ns()-w0

        def audit(event, args):
            if event == "subprocess.Popen":
                counts["rejected_subprocess_attempts"] += 1
                raise PermissionError("this no-build worker does not create subprocesses")
        sys.addaudithook(audit)
        mapper = imported("saved_projection_adapter", protocol["drivers"]["mapper"])
        dataset_module = imported("retained_dataset", protocol["drivers"]["dataset"])
        output_module = imported("projection_output_contract", protocol["drivers"]["output_contract"])
        host_module = imported("real26_host_buffers", protocol["drivers"]["host_buffers"])
        import ctypes
        need(ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_size_t) ==
             ctypes.sizeof(ctypes.c_long) == ctypes.sizeof(ctypes.c_uint64) == 8,
             "six LP64 arguments and complete u64 return")
        evidence.json("PROFILE.json", {"python":sys.version, "byteorder":sys.byteorder,
            "system":os.uname().sysname, "machine":os.uname().machine,
            "glibc":os.confstr("CS_GNU_LIBC_VERSION"), "affinity":sorted(os.sched_getaffinity(0)),
            "integer_only_target":True, "native_profile":PROFILE,
            "fenv_calls":0, "host_float_used_for_model_numerics":False})

        image = read(protocol["elf"])
        qraw = {k:read(pin) for k,pin in protocol["qualification_pins"].items()}
        qualification = inspect_qualification(qraw, image)
        controllers = {k:read(pin) for k,pin in protocol["upstream_controller_pins"].items()}
        controller = inspect_controller(controllers, protocol["data_pins"],
                                        protocol["upstream_physical_pins"])
        data = {role:read(pin) for role,pin in protocol["data_pins"].items()}
        w0, c0 = time.monotonic_ns(), time.process_time_ns()
        dataset = dataset_module.bind_retained_dataset(data, protocol["data_pins"])
        counts["complete_dataset_binds"] += 1
        counts["complete_catalog_decode_intents"] += 1
        requests, states = dataset_module.extract_complete_catalog(dataset)
        counts["complete_catalog_decode_returns"] += 1
        counts["original_states_decoded"] = len(states)
        counts["original_family_records_decoded"] = sum(s.family_records_checked for s in states)
        counts["product_denominator_decodes"] = sum(r.kind == 1 for r in requests)
        counts["bias_denominator_decodes"] = sum(r.kind == 3 for r in requests)
        counts["constant_records_checked"] = sum(len(s.constant_records) for s in states)
        times["decode_cpu_ns"] = time.process_time_ns()-c0
        times["decode_wall_ns"] = time.monotonic_ns()-w0
        evidence.catalog(requests, dataset_module.RESULT_SHA)
        evidence.json("DECODE_COUNTS.json", {
            "states":319, "family_records":30305, "product_denominators":8901,
            "bias_denominators":192, "constant_records":21212,
            "projection_requests":9093, "complete_before_ELF_load":True,
            "new_inverse_or_projection_reference_calls":0})
        evidence.json("BINDING.json", {"qualification":qualification,"upstream_controller":controller,
            "data_pins":protocol["data_pins"],"upstream_controller_pins":protocol["upstream_controller_pins"],
            "source_archive":protocol["source_archive"],"upstream_archive":protocol["upstream_archive"],
            "state_catalog_decoded_once":True,"candidate_selected":False})
        evidence.start_events(sys.argv[2])
        evidence.event(5)
        buffers = host_module.HostBuffers(need)
        evidence.event(1)
        counts["target_library_load_intents"] += 1
        same_pin(read(protocol["elf"]), {"bytes":51136,"sha256":ELF_SHA})
        library = ctypes.CDLL(protocol["elf"]["resolved"], mode=os.RTLD_NOW | os.RTLD_LOCAL)
        counts["target_libraries_loaded"] += 1
        target = getattr(library, TARGET)
        target.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
        target.restype = ctypes.c_uint64
        evidence.event(2)
        for ordinal, request in enumerate(requests):
            with buffers.case(ordinal, request.wire, 64, 1040) as live:
                evidence.event(3, ordinal, request.state, request.coordinate)
                counts["target_intents"] += 1
                counts["target_invocation_attempts"] += 1
                w0, c0 = time.monotonic_ns(), time.process_time_ns()
                returned = int(target(*live.argv))
                times["native_cpu_ns"] += time.process_time_ns()-c0
                times["native_wall_ns"] += time.monotonic_ns()-w0
                counts["target_returns"] += 1
                w0, c0 = time.monotonic_ns(), time.process_time_ns()
                pages = tuple(mm[:] for mm in live.maps)
                try:
                    frame = output_module.compact_actual_frame(ordinal, request, returned, *pages)
                    decoded = output_module.decode_actual_frame(frame)
                    need(decoded["pages"] == pages and decoded["ordinal"] == ordinal and
                         decoded["returned_u64"] == returned and
                         decoded["source_state_sha256"] == request.source_state_sha256,
                         "full actual-page byte roundtrip before adopting compact representation")
                    counts["actual_frame_roundtrips"] += 1
                except BaseException as exc:
                    evidence.full_failure(ordinal, request, returned, pages, exc)
                    raise
                evidence.frame(ordinal, frame)
                counts["actual_frames_retained"] += 1
                evidence.event(4, ordinal, request.state, request.coordinate)
                output_module.inspect_saved_interval(request, returned, *pages)
                counts["saved_intervals_matched"] += 1
                times["retention_and_comparison_cpu_ns"] += time.process_time_ns()-c0
                times["retention_and_comparison_wall_ns"] += time.monotonic_ns()-w0
        need(all(counts[k] == 9093 for k in ("target_intents","target_invocation_attempts",
             "target_returns","actual_frame_roundtrips","actual_frames_retained","saved_intervals_matched")),
             "one fixed complete9093 target sequence")
        bc = buffers.counts()
        need(bc["allocations"] == bc["closed_mappings"] == 27279 and
             bc["readonly_intents"] == bc["readonly_returns"] == 9093 and bc["close_errors"] == [],
             "every same-call mapping and protection accounted")
        need(evidence.event_count == 18189 and evidence.frame_count == 9093 and
             counts["rejected_subprocess_attempts"] == 0, "complete events and no process attempt")
        passed = True
    except BaseException as exc:
        error = {"type":type(exc).__name__,"message":str(exc)[:4000],
                 "traceback":traceback.format_exc()[-12000:]}
    finally:
        try:
            checked = []
            for pin in protocol["all_input_pins"]:
                checked.append({"path":pin["path"], **pin_of(read(pin))})
            evidence.json("FINAL_INPUT_READBACK.json", {"pins":checked,"all_unchanged":True})
            imports = []
            source_root = Path(protocol["source_root"])
            expected = {str(Path(p["resolved"])):p for p in protocol["drivers"].values()}
            for name,module in sorted(sys.modules.items()):
                filename = getattr(module, "__file__", None)
                if filename is None:
                    continue
                p = Path(filename).resolve()
                if p.parent == source_root:
                    need(str(p) in expected, "every imported task source declared")
                    b = read(expected[str(p)])
                    imports.append({"module":name,"path":str(p), **pin_of(b)})
            need(not any(n.split(".")[0] in {"hepta","numpy","scipy","torch","pandas"} for n in sys.modules),
                 "no compiler/model numeric module in ending closure")
            evidence.json("IMPORTED_SOURCE_CLOSURE.json", {"task_modules":imports,
                "new_hepta_or_model_library_imports":0,"subprocess_attempts":counts["rejected_subprocess_attempts"]})
        except BaseException as exc:
            ending_error = {"type":type(exc).__name__,"message":str(exc)[:4000],
                            "traceback":traceback.format_exc()[-12000:]}
            passed = False
        prefix = evidence.close_prefixes()
        if prefix["poisoned_streams"] or prefix["open_failures"] or prefix["close_errors"]:
            passed = False
        times["worker_phase_cpu_ns"] = time.process_time_ns()-start_cpu
        times["worker_phase_wall_ns"] = time.monotonic_ns()-start_wall
        result = {
            "schema":"hepta.wsp.h26-real147.projection-result.v1","scientific_key":KEY,
            "protocol_sha256":sys.argv[2],"passed":passed,"error":error,"ending_error":ending_error,
            "counts":counts,"timing":times,
            "host_buffers":None if buffers is None else buffers.counts(),
            "evidence_before_result":prefix,
            "all9093_saved_intervals_match":passed,
            "new_reference_or_projection_oracle_calls":0,
            "entire147_planner_native":False,"universal_machine_refinement_proved":False,
            "new_model_quality_or_NDU_claim":False,"production_eligible":False,
            "original_cloud_UNKNOWN_unchanged":True,"automatic_retry":False,
            "intent_without_complete_return_is_unknown_not_a_proven_call_count":True,
            "timing_scope":"instrumented phases overlap worker; parent wait4 covers bootstrap and all final writes",
            "zero_resolution_CPU_samples_do_not_mean_zero_cost":True,
        }
        try:
            evidence.json("RESULT.json", result, terminal=True)
            evidence.json("EVIDENCE_MANIFEST.json", evidence.manifest(), terminal=True)
        except BaseException as exc:
            passed = False
            sys.stderr.write("terminal evidence failure: "+type(exc).__name__+"\n")
        signal.alarm(0)
    return 0 if passed else 1

if __name__ == "__main__":
    raise SystemExit(main())

