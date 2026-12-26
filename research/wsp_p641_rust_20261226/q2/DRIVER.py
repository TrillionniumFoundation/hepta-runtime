"""One fixed original-E6 P641 transaction through actual Rust MCP authority.

Known-failed q1 completed admission but never started Rust, an owner or a lease.
This phase verifies and reuses that exact private service/slot/image, with zero
new Core/admission and at most two owned calls. Native replaces u64 encodings;
gzip/science remain host work. Frozen q1 evidence files are never overwritten.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time
import traceback


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def fixed(desc):
    path = Path(desc["path"])
    assert path.is_absolute() and path.resolve(strict=True) == path and path.is_file()
    before = path.stat()
    assert before.st_nlink == 1
    raw = path.read_bytes()
    after = path.stat()
    assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    assert pin(raw) == {k: desc[k] for k in ("bytes", "sha256")}, str(path)
    return raw


def save(path, value):
    raw = value if type(value) is bytes else (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    with Path(path).open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return {"path": str(path), **pin(raw)}


def source_closure(protocol):
    from weight_runtime.native_factory import hepta_source_identity
    bindings = json.loads(fixed(protocol["source_bindings"]))
    assert bindings["hepta_package_sha256"] == protocol["source_pin"]
    assert hepta_source_identity(Path(protocol["hepta_source"])) == protocol["source_pin"]
    watched = {}
    assert len(bindings["support_files"]) == 203 and len(bindings["dependencies"]) == 121
    for name, identity in bindings["support_files"].items():
        desc = {"path": str(Path(protocol["hepta_source"]) / name), **identity}
        fixed(desc); watched[desc["path"]] = identity
    root = Path(protocol["dependencies"])
    names = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())
    assert names == sorted(bindings["dependencies"])
    for name, identity in bindings["dependencies"].items():
        desc = {"path": str(root / name), **identity}
        fixed(desc); watched[desc["path"]] = identity
    for desc in list(protocol["implementation_files"].values()) + [protocol["runtime_binary"]]:
        fixed(desc); watched[desc["path"]] = {k: desc[k] for k in ("bytes", "sha256")}
    return {"hepta_package_sha256": protocol["source_pin"], "support_files": watched}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--protocol", type=Path, required=True)
    parser.add_argument("--protocol-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    assert __debug__ and sys.flags.isolated and sys.flags.no_site and sys.version_info[:3] == (3, 14, 4)
    sys.dont_write_bytecode = True
    raw = args.protocol.read_bytes()
    assert pin(raw)["sha256"] == args.protocol_sha256
    p = json.loads(raw)
    assert p["schema"] == "hepta.weight.original-e6-p641-rust-continuation.v2"
    assert (p["max_admission_Core_calls"], p["max_admission_native_calls"], p["max_owned_calls"],
            p["max_new_owners"], p["wall_alarm_seconds"]) == (0, 0, 2, 1, 240)
    assert fixed(p["driver"]) == Path(__file__).read_bytes()
    for desc in p["implementation_files"].values():
        fixed(desc)
    output = Path(p["output"])
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    save(output / "PROTOCOL.json", raw)
    for key in list(os.environ):
        if key.startswith("HEPTA_"):
            del os.environ[key]
    sys.path[:0] = [str(Path(__file__).parent), p["worker_source"], p["hepta_source"], p["dependencies"]]
    from weight_runtime import p641_words as words
    from weight_runtime import native_p641_science as science
    from weight_runtime.native_p641 import PROFILE_SCHEMA, CONTRACT_SCHEMA, candidate_key
    from weight_runtime.native_p641_transaction import PROFILE
    from weight_runtime.errors import canonical, digest
    from weight_runtime.transport import package_identity
    from rust_route import run as rust_route, official_snapshot
    from reuse_admission import admit as admit_prior

    wall, cpu = time.monotonic(), time.process_time()
    result = {"passed": False, "phase": "source_and_checkpoint_admission", "protocol": pin(raw),
        "Rust_MCP_route_qualified": False, "new_Actor_calls": 0, "new_quality_evaluations": 0,
        "new_fit_calls": 0, "production_adopt": False, "native_math_scope": "u64 replacement of actual F64 words",
        "host_math_scope": "exact saved-word radius, complete gzip, prior Python-Actor result identity"}
    def expired(*_):
        raise TimeoutError("fixed 240-second original P641 Rust qualification deadline")
    signal.signal(signal.SIGALRM, expired); signal.alarm(p["wall_alarm_seconds"])
    try:
        before_sources = source_closure(p)
        reused, database_before = admit_prior(p)
        save(output / "REUSED_ADMISSION.json", reused)
        save(output / "REUSED_STATE_BEFORE.sqlite3", database_before)
        save(output / "SOURCE_CLOSURE_BEFORE.json", before_sources)
        files = {name: fixed(desc) for name, desc in p["science_files"].items()}
        binding = science.check(files)
        assert binding == p["science_binding"] and binding["decision"] == "REJECT"
        before = files["before"]
        old, stage = fixed(p["before_network"]), fixed(p["stage_network"])
        assert words.network_bytes(words.decode(before)) == old
        assert words.network_bytes(words.decode(files["candidate"])) == stage
        assert len(words.records(old, stage)) == 147
        prospective, bridge = words.materialize(before, stage, p["radius"])
        assert prospective == files["candidate"] and bridge["actual_norm_squared"] == binding["actual_norm_squared"]
        save(output / "PREFLIGHT_MATERIALIZATION.json", bridge)
        # Only after original identities are admitted are copies made available to the worker.
        admin = output / "admin_inputs"; admin.mkdir(mode=0o700)
        copies = {name: save(admin / Path(p["science_files"][name]["path"]).name, value)
                  for name, value in files.items()}
        old_desc = save(admin / "BEFORE.f64le", old)
        stage_desc = save(admin / "STAGE.f64le", stage)
        kernel_desc = save(admin / "patch_head147_f64.hia", fixed(p["kernel_source"]))
        result["phase"] = "reused_exact_completed_admission"
        image_pin = reused["native_image"]
        calls = reused["prior_admission_calls"]
        word_profile = {"schema": PROFILE, "owner": p["owner"], "source_files": p["worker_files"],
            "before_checkpoint": copies["before"], "before_network": old_desc, "stage_network": stage_desc,
            "radius": p["radius"], "kernel_source": kernel_desc, "native_artifact": reused["native_artifact"],
            "native_image": image_pin, "native_metadata_sha256": reused["native_metadata_sha256"], "target_slot": p["slot"],
            "generation": "1", "service_identity": reused["service_identity"], "max_native_calls": 2}
        contract = {"schema": CONTRACT_SCHEMA, "service": "patch", "word_profile": word_profile,
                    "science_files": copies, "science_binding": binding, "candidate_key": candidate_key(word_profile, binding)}
        descriptor = save(admin / "P641_CONTRACT.private.json", contract)
        profile = {"schema": PROFILE_SCHEMA, "worker_package_sha256": package_identity(Path(p["worker_entry"]["path"]))["package_sha256"],
            "services": {"patch": {"state_root": p["reused_service_root"], "implementation": reused["service_identity"]}},
            "contract_sha256": descriptor["sha256"], "parameter_sha256": words.BASE_CHECKPOINT["sha256"],
            "quality_result_sha256": science.RESULT, "max_native_invocations": 2, "max_new_owners": 1}
        save(output / "WORD_PROFILE.json", word_profile); save(output / "AUTHORITY_PROFILE.json", profile)
        again, repeated_database = admit_prior(p)
        assert again == reused and repeated_database == database_before
        result["phase"] = "actual_rust_mcp_p641_transaction"
        route = rust_route(output, p, profile, contract, descriptor, before, old, stage, files["candidate"])
        assert route["passed"]
        after_sources = source_closure(p)
        save(output / "SOURCE_CLOSURE_AFTER.json", after_sources)
        assert before_sources == after_sources
        for name, desc in p["science_files"].items():
            assert fixed(desc) == files[name]
        result.update(passed=True, phase="complete", Rust_MCP_route_qualified=True,
            admission_calls=calls, prior_admission_calls=calls, new_Core_calls=0, new_admission_native_calls=0,
            owned_native_calls=2, new_native_calls=2, total_native_calls=4, original_q1_job=reused["prior_job"],
            native_image=image_pin, native_source_package_sha256=p["source_pin"],
            source_before_after_equal=True, prior_science_binding=binding,
            complete_candidate=pin(files["candidate"]), complete_original_restored=pin(before),
            complete_network_restored=pin(old), real_parameter_words_changed=147, protected_network_words=4177,
            non_network_fields_preserved=True, actual_stage_consumed_by_inverse=True,
            session_id=route["session_id"], p641_journal=route["native_root"],
            released_leases=1, active_leases=0, pending_calls=0, closed_owners=1,
            worker_terminal=route["worker_terminal"], worker_resource_readback=route["worker_resource_readback"],
            cold_controller_replay_additional_native_calls=0)
    except BaseException as error:
        result.update(error_type=type(error).__name__, error=str(error))
        save(output / "FAILURE.txt", traceback.format_exc().encode())
    finally:
        signal.alarm(0)
        try:
            state = official_snapshot(Path(p["reused_service_root"]))
            result["observed_owned_states"] = {name: sum(row["state"] == name for row in state["owned_calls"])
                for name in ("pending", "complete")}
        except Exception as error:
            result["readonly_final_observation_error"] = str(error)
        result.update(wall_seconds=time.monotonic()-wall, coordinator_CPU_seconds=time.process_time()-cpu,
            direct_child_user_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime,
            direct_child_system_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime)
        save(output / "RESULT.json", result)
        print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
