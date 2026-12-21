"""Metadata-only freeze; no HIA/compiler, fixture, reference, or target imports."""
from pathlib import Path
import ast
import hashlib
import json
import os
import shlex
import stat
import difflib

ROOT = Path("/tmp/wsp601614-hia-project26-qualification-preparation-20261221-v1")
SOURCE = Path("/tmp/wsp601614-hia-project26-source-20261221-v1")
OLD = Path("/tmp/wsp601614-hia-integer-projection-qualification-preparation-20261221-v1")
KEY = "wsp601614-hia-project26-56-20261221-v1"


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def write(name, value):
    raw = encoded(value)
    path = ROOT / name
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o600)
    assert path.read_bytes() == raw
    return {"path":str(path), "bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest()}


def pin(path, private=True):
    path = Path(path)
    resolved = path.resolve(strict=True)
    before = resolved.stat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
    if private:
        assert before.st_uid == os.getuid() and stat.S_IMODE(before.st_mode) == 0o600
    raw = resolved.read_bytes()
    after = resolved.stat()
    assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns) == \
           (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
    return {"path":str(path),"resolved":str(resolved),"bytes":len(raw),
            "sha256":hashlib.sha256(raw).hexdigest(),"private":private}


def main():
    closure = json.loads((ROOT/"COMPILER_CLOSURE_MANIFEST.json").read_text())
    compiler = []
    for row in closure["files"]:
        entry = pin(row["absolute_path"])
        assert entry["bytes"] == row["bytes"] and entry["sha256"] == row["sha256"]
        compiler.append(entry)
    assert len(compiler) == 99
    drivers = {p.name:pin(p) for p in sorted((ROOT/"source").iterdir())}
    target = {p.name:pin(p) for p in sorted((SOURCE/"source").iterdir()) if p.is_file()}
    assert len(drivers) == 5 and len(target) == 10
    for group in (drivers, target):
        for name, record in group.items():
            if name.endswith(".py"):
                ast.parse(Path(record["path"]).read_text(), filename=record["path"])
    assert target["project26.hepta"]["sha256"] == "eaf05138130ac656ba2b4b8e760afffd774dcdc00f8c96eb235aa45b9e91e4b4"
    # These are syntax checks, not fixture construction or numerical evaluation.
    matrix = ast.parse(Path(target["literal_cases.py"]["path"]).read_text())
    factory = next(n for n in matrix.body if isinstance(n,ast.FunctionDef) and n.name == "cases")
    calls = [n for n in ast.walk(factory) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name)]
    assert sum(n.func.id == "good" for n in calls) == 25
    assert sum(n.func.id == "bad" for n in calls) == 11
    host_doc = json.loads((ROOT/"HOST_LINKER_RUNTIME_FILES.json").read_text())
    host = [pin(row["path"],False) for row in host_doc["files"]]
    for entry, old in zip(host,host_doc["files"]):
        assert entry["bytes"] == old["bytes"] and entry["sha256"] == old["sha256"]
    profile = json.loads((ROOT/"HOST_PROFILE_FINAL.json").read_text())
    assert profile["version_info"] == [3,12,16] and profile["page_size"] == 4096
    assert profile["selected_hia_environment"] == {}
    by_host = {p["resolved"]:p for p in host}
    support_names = ("COMPILER_CLOSURE_MANIFEST.json","COMPILER_GIT_SOURCE_PINS.json",
        "STATIC_IMPORT_FRONTIER_R4.json","HOST_PROFILE_FINAL.json","HOST_LINKER_RUNTIME_FILES.json",
        "COMPILER_AND_HOST_SCOPE_ZH.md","EXECUTION_METHOD_ZH.md",
        "LAUNCHER_FROM_QUALIFIED52.diff","WORKER_FROM_QUALIFIED52.diff")
    support = [pin(ROOT/name) for name in support_names]
    support += [pin(p) for p in sorted((ROOT/"provenance").iterdir())]
    source_support_names = ("ABI_FOR_REVIEW.md","METHOD_FOR_REVIEW_ZH.md","FUNCTIONAL_GATE_PLAN.json",
        "SOURCE_READY.json","SOURCE_TEXT_EMISSION.json","SOURCE_LIBRARY_RETENTION.json",
        "SOURCE_TEXT_LIBRARY_RETENTION.json")
    support += [pin(SOURCE/name) for name in source_support_names]
    all_pins = compiler + list(drivers.values()) + list(target.values()) + host + support
    assert len({p["path"] for p in all_pins}) == len(all_pins)
    output_limits = {
        "INPUT_FRAMES.bin":691712,"REFERENCE_FRAMES.bin":691712,"NATIVE_FRAMES.bin":691712,
        "EVENTS.jsonl":196608,"PREFLIGHT.json":262144,"PROGRAM_CORE.json":262144,
        "MACHINE_TEXT.bin":262144,"MACHINE_OBJECT.o":262144,"PROJECT26.so":524288,
        "BUILD_RESULT.json":131072,"LINK_COMMANDS.json":2097152,"CASE_INPUTS.json":131072,
        "REFERENCE_RESULTS.jsonl":262144,"CALL_RESULTS.jsonl":131072,
        "IMPORTED_SOURCE_CLOSURE.json":65536,"RESULT.json":131072}
    assert sum(output_limits.values()) == 6793728 < 7*1048576
    directory_bound = sum(output_limits.values()) + 2*131072 + 65536 + 3*262144
    assert directory_bound == 7907840 and directory_bound + 65536 == 7973376 < 8*1048576
    protocol = {
        "schema":"hepta.wsp.project26-56.execution.v1","scientific_key":KEY,
        "preparation_root":str(ROOT),"source_root":str(SOURCE),"compiler_root":str(OLD/"compiler_repo"),
        "execution_root":str(ROOT/"execution_v1"),"claim_path":str(ROOT/"CLAIM.json"),
        "protocol_path":str(ROOT/"PROTOCOL_FROZEN.json"),
        "repository":"TrillionniumFoundation/Hepta",
        "compiler_commit":"a2bc7dd6d479ca667098b83bc4c9fcce87e92580",
        "old52_actual_runtime_commit":"78fe5588462a0b60dc6ff6a8dcf56404f834f920",
        "drivers":{"io":drivers["io_support.py"],"worker":drivers["qualify_project26.py"],
            "launcher":drivers["launch_once.py"],"host_buffers":drivers["host_buffers.py"],
            "saved_frame_check":drivers["saved_frame_check.py"]},
        "target_source":target["project26.hepta"],"layout_source":target["layout.py"],
        "reference_source":target["independent_reference.py"],"case_source":target["literal_cases.py"],
        "compiler_pins":compiler,"host_pins":host,"all_input_pins":all_pins,
        "python":by_host[profile["sys_executable"]],"linker":by_host[profile["linker"]],
        "affinity":profile["affinity"],"frozen_environment":profile["loader_and_python_environment"],
        "frozen_environment_keys":["LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH","LD_BIND_NOW",
            "PYTHONHOME","PYTHONPATH","PYTHONSTARTUP"],
        "limits":{"cpu_soft_seconds":45,"cpu_hard_seconds":46,"address_space_bytes":1<<30,
            "file_bytes":4<<20,"worker_output_bytes":7<<20,"all_output_bytes":8<<20,
            "stream_bytes":131072,"worker_alarm_seconds":55,"parent_wall_seconds":60,
            "minimum_free_bytes":64<<20},
        "output_limits":output_limits,"static_max_execution_directory_bytes":directory_bound,
        "static_max_complete_retained_bytes_including_claim":directory_bound+65536,
        "operations":{"assembly":1,"primitive_core_verify":3,"machine_emit":2,"shared_link":1,
            "linker_version_query":1,"guarded_linker_subprocesses":2,"fixture_factory":1,
            "reference":56,"target":56,"direct_scalar_helper_calls":0,
            "reference_bisection_comparisons_max":1280,"reference_workspace_bigint_divmod_max":40,
            "anonymous_mappings":168,"readonly_mprotect_calls":56,"normal_mapping_closes":168,
            "model_calls":0,"dp_calls":0,"training_steps":0,"old52_replay":0},
        "case_groups":{"cross_limb_borrow_ratios":16,"wide_endpoint_cases":24,"preflight_refusals":16},
        "core_shape":{"schema":"hepta.hia.program.v9","functions":11,"blocks":103,"typed_ops":504},
        "profile":"hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1",
        "foreign_buffer_exports":[["wsp_f32_project26",1040]],
        "expected_public_exports":["ip_bitlen64","ip_pack_positive_grid","wsp_f32_project26"],
        "expected_unresolved_imports":["abort","memset"],
        "target_ffi":{"arguments":["void*","u64","void*","u64","void*","u64"],
                      "returns":"u64","high32":"wrapper_status","low32":"Core_u32_if_wrapper_zero"},
        "raw_framing":{"header_bytes":64,"page_bytes":4096,"body_offset":32,"pages_per_frame":3,
            "frame_bytes":12352,"frames_per_stream":56,"streams":3,"total_stream_bytes":2075136,
            "before_target_input_page_readonly":True,"all_surrounding_page_bytes_retained":True},
        "separate_scopes":{"ordinary_hosted_compiler":True,"installed_live_service_modified":False,
            "existing64op_acyclic_machine_proof_applied":False,"all_input_refinement_claimed":False,
            "deliberate_fault_or_crash_test":False,"automatic_retry":False,
            "source_provenance_is_not_model_or_NDU_admission":True},
        "failure_semantics":"intent without return is unknown; preserve the same key/files; no reference or target retry",
        "source_execution_state_at_freeze":{"text_generator_previously_completed":1,"case_factory":0,
            "compiler_imports":0,"parse":0,"emit":0,"link":0,"reference":0,"target":0},
        "source_library":{"id":"libfile_fde3_f-e949af7f72b88191ac946360611856c4_8da960a3c0b48191a74898256d846263",
            "zip_sha256":"2a1bf7d3f7dd115a6cff7cab2a23cc0672fbfc1b979f792a2e2de916c6c3b222"},
        "generated_text_library":{"id":"libfile_fde3_f-4eb9aaeef50c819192d01a7b792d84b3_8da960a3c0b48191a74898256d846263",
            "zip_sha256":"6d53bdeb7c605f332e2e691a3b3e9f632841fe3de5f5b7816e8754609c1cd9ae"}}
    assert not Path(protocol["execution_root"]).exists() and not Path(protocol["claim_path"]).exists()
    protocol_pin = write("PROTOCOL_FROZEN.json",protocol)
    argv = [protocol["python"]["resolved"],"-I","-B",drivers["launch_once.py"]["path"],
            protocol_pin["path"],protocol_pin["sha256"]]
    request = {"scientific_key":KEY,"protocol":protocol_pin,"argv":argv,
        "tool_request":{"cmd":shlex.join(argv),"workdir":"/","shell":"/bin/bash","login":False,
                        "yield_time_ms":1000,"max_output_tokens":2500},
        "execution_authorized_by_this_file":False,"root_final_review_required":True,
        "on_unknown":"read the original session/key only; do not rerun"}
    request_pin = write("REQUEST_FROZEN.json",request)
    ready = {"status":"FROZEN_AWAITING_ROOT_EXECUTION_ADMISSION","protocol":protocol_pin,
        "request":request_pin,"drivers":drivers,"target_source":target["project26.hepta"],
        "compiler_files":len(compiler),"compiler_bytes":sum(x["bytes"] for x in compiler),
        "all_input_files":len(all_pins),"all_input_bytes":sum(x["bytes"] for x in all_pins),
        "limits":protocol["limits"],"operations":protocol["operations"],
        "claim_and_execution_root_absent_at_freeze":True,"target_imports_or_execution":0,
        "preparation_archive_library_retention":"pending; must be complete before execution"}
    write("READY.json",ready)
    print(json.dumps(ready,indent=2))


if __name__ == "__main__":
    main()
