# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One direct build OR fixed66 new-image qualification. No automatic chaining/replay."""
import argparse
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import subprocess
import sys
import time
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from common import (bounded_identity, check, child_environment, directory_sync,
    end_child, new_directory, pin, profile, read_regular, require, strict_json,
    verify_compiler_files, write_json)

def digest(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "qualify"))
    parser.add_argument("--publication-commit", required=True)
    parser.add_argument("--control-protocol-sha256", required=True)
    parser.add_argument("--stage-result-sha256", required=True)
    parser.add_argument("--build-binding-sha256")
    parser.add_argument("--build-owner-sha256")
    args = parser.parse_args()
    require(len(args.publication_commit) == 40 and
            all(c in "0123456789abcdef" for c in args.publication_commit), "publication format")
    require(digest(args.control_protocol_sha256) and digest(args.stage_result_sha256),
            "root-approved control/stage identities")
    protocol_raw = read_regular(HERE/"CONTROL_PROTOCOL.json", 1 << 20)
    require(pin(protocol_raw)["sha256"] == args.control_protocol_sha256, "control protocol")
    p = strict_json(protocol_raw)
    root = HERE.parent
    require(str(root) == p["task_root"] and root.resolve(strict=True) == root, "owner namespace")
    actual_profile = profile(p)
    for name, identity in p["staged_files"].items():
        check(root/name, identity)
    stage_raw = read_regular(root/"stage_attempt_v1/RESULTS.json", 65536)
    require(pin(stage_raw)["sha256"] == args.stage_result_sha256, "exact stage RESULT")
    stage = strict_json(stage_raw)
    require(stage["status"] == "STAGED_NOT_BUILT" and stage["task_root"] == str(root)
            and stage["compiler_commit"] == p["compiler"]["commit"]
            and stage["compiler_tree"] == p["compiler"]["tree"]
            and stage["control_protocol"] == pin(protocol_raw)
            and stage["source_seal"] == p["source_seal"]
            and stage["git_launch_attempts"] == stage["git_returns"] == 10
            and stage["native_calls"] == stage["build_calls"] == 0,
            "original successful stage relation")
    complete = strict_json(read_regular(root/"stage_attempt_v1/COMPLETE.json", 4096))
    require(complete == {"status": stage["status"], "result": pin(stage_raw)}, "stage COMPLETE")
    for name in ("git", "cc"):
        resolved = Path(shutil.which(name) or "").resolve(strict=True)
        old = stage["tools"][name]
        require(str(resolved) == old["path"]
                and bounded_identity(resolved, 64 << 20) == old["image"],
                "same observed Git/linker tool required")
    compiler = root/"Hepta"
    tree = strict_json(read_regular(HERE/"COMPILER_TREE.json", 1 << 20))
    verify_compiler_files(compiler, tree)
    if args.action == "qualify":
        require(digest(args.build_binding_sha256) and digest(args.build_owner_sha256),
                "separate root-reviewed actual build identities required")
        build_root = root/"build_attempt_v1"
        binding_raw = read_regular(build_root/"output/BUILD_BINDING.json", 65536)
        require(pin(binding_raw)["sha256"] == args.build_binding_sha256, "exact BUILD_BINDING")
        owner_raw = read_regular(build_root/"OWNER_RESULT.json", 65536)
        require(pin(owner_raw)["sha256"] == args.build_owner_sha256, "exact original build owner")
        owner = strict_json(owner_raw)
        require(owner["status"] == "COMPLETED" and owner["action"] == "build"
                and owner["key"] == p["keys"]["build"]
                and owner["control_protocol"] == pin(protocol_raw)
                and owner["stage_result"] == pin(stage_raw)
                and owner["child_returncode"] == 0 and owner["direct_child_reaped"] is True
                and owner["child_started"] == owner["launch_attempt_upper_bound"] == 1
                and owner["result_identity"] == pin(binding_raw) and owner["error"] is None,
                "successful original build owner chain")
    else:
        require(args.build_binding_sha256 is None and args.build_owner_sha256 is None,
                "build does not consume an earlier image")
    os.umask(0o077)
    lim = p["limits"][args.action]
    resource.setrlimit(resource.RLIMIT_AS, (lim["address_space_bytes"],)*2)
    resource.setrlimit(resource.RLIMIT_CPU, (lim["cpu_seconds"],)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20,)*2)
    attempt = new_directory(root/(args.action+"_attempt_v1"))
    output = attempt/"output"  # Original frozen children create this directory themselves.
    started = time.monotonic()
    child = None
    logs = []
    launched = actual_started = 0
    result_identity = None
    error = None
    source = root/"source"
    argv = [p["runtime"]["python"], "-I", "-S", "-B", "-u",
            str(source/("build.py" if args.action == "build" else "qualify_native.py"))]
    if args.action == "build":
        argv += ["--compiler-root", str(compiler), "--support-root", str(root/"support"),
                 "--out", str(output)]
    else:
        argv += ["--target", str(root/"build_attempt_v1/output"),
                 "--build-binding-sha256", args.build_binding_sha256, "--out", str(output)]
    write_json(attempt/"CLAIM.json", {"key": p["keys"][args.action], "action": args.action,
        "publication_commit": args.publication_commit, "control_protocol": pin(protocol_raw),
        "stage_result": pin(stage_raw), "build_binding_sha256": args.build_binding_sha256,
        "build_owner_sha256": args.build_owner_sha256, "argv": argv, "limits": lim, "no_retry": True})
    def interrupt(signum, frame):
        raise TimeoutError("owner termination signal; retain and reap direct child")
    old_term = signal.signal(signal.SIGTERM, interrupt)
    old_int = signal.signal(signal.SIGINT, interrupt)
    try:
        write_json(attempt/"CHILD_INTENT.json", {"launch_attempt_upper_bound": 1,
            "new_native_calls_possible_upper_bound": 66 if args.action == "qualify" else 0,
            "build_calls_possible_upper_bound": 1 if args.action == "build" else 0})
        launched = 1
        for name in ("stdout.log", "stderr.log"):
            logs.append((attempt/name).open("xb"))
        child = subprocess.Popen(argv, cwd=source, env=child_environment(), stdin=subprocess.DEVNULL,
            stdout=logs[0], stderr=logs[1], start_new_session=True, close_fds=True)
        actual_started = 1
        write_json(attempt/"CHILD_STARTED.json", {"pid": child.pid, "started": 1})
        code = child.wait(timeout=max(.001, lim["child_wait_seconds"]-(time.monotonic()-started)))
        require(code == 0, "original child nonzero")
        role = "BUILD_BINDING.json" if args.action == "build" else "COMPLETE.json"
        raw = read_regular(output/role, 65536)
        result_identity = pin(raw)
        if args.action == "build":
            result = strict_json(read_regular(output/"BUILD.json", 1 << 20))
            require(result["status"] == "BUILT_NOT_QUALIFIED"
                    and result["shared_build_attempts"] == result["shared_build_returns"] == 1
                    and result["native_calls"] == result["old_kernel_calls"] == 0
                    and result["source_seal"] == p["source_seal"]
                    and result["compiler_commit"] == p["compiler"]["commit"],
                    "one new build result")
            binding = strict_json(raw)
            require(binding["build_result"] == pin(read_regular(output/"BUILD.json", 1 << 20))
                    and binding["image"] == pin(read_regular(output/"bias_plan.so", 4 << 20))
                    and binding["core"] == pin(read_regular(output/"bias_plan.hepta", 4 << 20)),
                    "complete image/core/build chain")
        else:
            result_raw = read_regular(output/"RESULTS.json", 1 << 20)
            result = strict_json(result_raw)
            require(strict_json(raw) == {"status": "PASS_SYNTHETIC_ONLY",
                        "result": pin(result_raw), "native_calls": 66}
                    and result["status"] == "PASS_SYNTHETIC_ONLY"
                    and result["native_calls_attempted"] == result["native_calls_returned"] == 66
                    and result["kernel_successes"] == 28 and result["kernel_refusals"] == 36
                    and result["wrapper_alias_refusals"] == 2 and len(result["records"]) == 66
                    and result["source_seal"] == p["source_seal"]
                    and result["old_kernel_calls"] == result["model_calls"] == result["DP_calls"] == 0,
                    "fixed66 full result relation")
        for name, identity in p["staged_files"].items():
            check(root/name, identity)
        verify_compiler_files(compiler, tree)
        require(time.monotonic()-started <= lim["owner_acceptance_seconds"],
                "owner acceptance deadline")
    except BaseException as exception:
        error = {"type": type(exception).__name__, "message": str(exception)[:4096]}
    finally:
        try:
            end_child(child)
        except BaseException as exception:
            error = error or {"type": type(exception).__name__, "message": str(exception)[:4096]}
        for stream in logs:
            try:
                stream.flush(); os.fsync(stream.fileno())
            except BaseException as exception:
                error = error or {"type": type(exception).__name__, "message": str(exception)[:4096]}
            finally:
                try:
                    stream.close()
                except BaseException as exception:
                    error = error or {"type": type(exception).__name__, "message": str(exception)[:4096]}
        signal.signal(signal.SIGTERM, old_term)
        signal.signal(signal.SIGINT, old_int)
        directory_sync(attempt)
    record = {"schema": "wsp-f64-ai395-owner-result-v1",
        "status": "COMPLETED" if error is None else "FAILURE_OR_UNRESOLVED_RETAINED",
        "action": args.action, "key": p["keys"][args.action],
        "control_protocol": pin(protocol_raw), "stage_result": pin(stage_raw),
        "source_seal": p["source_seal"], "runtime": actual_profile,
        "publication_commit": args.publication_commit,
        "launch_attempt_upper_bound": launched, "child_started": actual_started,
        "child_returncode": child.returncode if child is not None else None,
        "direct_child_reaped": child is not None and child.poll() is not None,
        "all_descendant_quiescence_claimed": False,
        "new_native_call_possible_upper_bound": 66*launched if args.action == "qualify" else 0,
        "build_possible_upper_bound": launched if args.action == "build" else 0,
        "result_identity": result_identity, "error": error,
        "wall_seconds": time.monotonic()-started, "no_retry": True,
        "old_kernel_calls": 0, "model_calls": 0, "DP_calls": 0, "solver_calls": 0,
        "scope": "owner result deadline excludes final fsync/receipt; H deadline separate"}
    write_json(attempt/"OWNER_RESULT.json", record)
    print(json.dumps(record, sort_keys=True), flush=True)
    if error is not None:
        raise SystemExit(1)

if __name__ == "__main__":
    main()
