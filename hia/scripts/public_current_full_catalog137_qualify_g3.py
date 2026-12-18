# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Construct under the original 180-second bound, then run the six catalog tests plus the explicit retired-profile refusal.

One child retains the actual compiler and admitted physical outputs throughout.
Its pipe marks construction completion; the parent enforces the original build
deadline before allowing a successful overall result. The additional behavior
limit is 600 seconds. No original native test, assertion or case is selected out.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
import public_current_full_catalog137_g3 as catalog

SELF = "scripts/public_current_full_catalog137_qualify_g3.py"
SOURCE_BYTES = catalog.read(Path(__file__).absolute())
READY = b"HIA_CURRENT137_CATALOG_COMPLETE_CONSTRUCTION_V1\n"
BUILD_SECONDS = 180
CONTROL_SECONDS = 600


def receipt_path(args, name):
    return args.output.parent / (args.output.name + ".current-" + name + ".json")


def candidate(args):
    catalog.require(type(args.progress_fd) is int and args.progress_fd > 2
                    and stat.S_ISFIFO(os.fstat(args.progress_fd).st_mode),
                    "qualification requires its owned progress pipe")
    admission = catalog.construct(args)
    catalog.require(admission.captured[SELF] == SOURCE_BYTES,
                    "complete catalog qualification author is not source-bound")
    record = admission.recheck()
    catalog.current.write(receipt_path(args, "construction"), catalog.encode(record))
    admission.recheck()
    catalog.require(os.write(args.progress_fd, READY) == len(READY), "short construction progress record")
    os.close(args.progress_fd)
    controls = catalog.captured_module(admission.compiler, catalog.CONTROLS,
                                       admission.captured[catalog.CONTROLS])
    result, retained = controls.qualify(admission, args.evidence)
    retained.recheck()
    admission.recheck()
    result.update(runtime_source=admission.compiler.runtime_tuple,
                  source_binding=catalog.pin(admission.compiler.binding_raw),
                  compiler_dependency=admission.compiler.identity,
                  construction_receipt=catalog.pin(catalog.read(receipt_path(args, "construction"))))
    catalog.current.write(receipt_path(args, "controls"), catalog.encode(result))
    retained.recheck()
    admission.recheck()
    catalog.require(catalog.read(Path(__file__).absolute()) == SOURCE_BYTES,
                    "catalog qualification author changed")
    return result


def construction_progress(descriptor, started):
    """Read one exact completion marker within the original construction limit."""
    data = b""
    while data != READY:
        remaining = BUILD_SECONDS - (time.monotonic() - started)
        if remaining <= 0 or not select.select([descriptor], [], [], remaining)[0]:
            raise TimeoutError("catalog construction exceeded its original 180-second limit")
        chunk = os.read(descriptor, len(READY) + 1 - len(data))
        catalog.require(chunk, "catalog child ended before complete construction")
        data += chunk
        catalog.require(READY.startswith(data), "catalog construction progress record differs")
    elapsed = time.monotonic() - started
    catalog.require(elapsed <= BUILD_SECONDS, "catalog construction progress arrived after the original deadline")
    return elapsed


def stop_owned_group(child):
    """Best-effort own-group cleanup; no escaped-descendant qualification claim."""
    sent = False
    if child.returncode is None:
        try:
            os.killpg(child.pid, signal.SIGKILL)
            sent = True
        except ProcessLookupError:
            pass
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
    return {"direct_child_exit": child.returncode, "owned_process_group_kill_sent": sent,
            "escaped_descendant_absence_qualified": False}


def supervise(args):
    catalog.require(not args.output.exists() and not args.evidence.exists()
                    and args.output.parent.resolve(strict=True) == args.output.parent
                    and args.evidence.parent.resolve(strict=True) == args.evidence.parent,
                    "fresh canonical catalog construction and evidence outputs required")
    read_fd, write_fd = os.pipe()
    command = [sys.executable, "-I", "-B", str(args.source / SELF), "--stage", "candidate",
               "--progress-fd", str(write_fd), "--evidence", str(args.evidence), *catalog.options(args)]
    prefix = args.output.parent / (args.output.name + ".current-qualification")
    report = {"schema": "hepta.runtime.current137-catalog-native-qualification-process.v1",
              "status": "INCOMPLETE", "command": command, "construction_limit_seconds": BUILD_SECONDS,
              "additional_controls_limit_seconds": CONTROL_SECONDS, "exit_code": None,
              "whole_runtime_replaced": False, "public_dispatch_qualified": False,
              "new_137_tool_catalog_qualified": False}
    child = None
    started = time.monotonic()
    try:
        with Path(str(prefix) + ".stdout").open("xb") as out, Path(str(prefix) + ".stderr").open("xb") as err:
            child = subprocess.Popen(command, cwd=args.source, stdin=subprocess.DEVNULL,
                stdout=out, stderr=err, pass_fds=(write_fd,), start_new_session=True)
            os.close(write_fd)
            write_fd = None
            report["construction_seconds"] = construction_progress(read_fd, started)
            controls_started = time.monotonic()
            report["exit_code"] = child.wait(timeout=CONTROL_SECONDS)
            report["controls_seconds"] = time.monotonic() - controls_started
            catalog.require(child.returncode == 0, "complete catalog native controls child failed")
        construction = catalog.read(receipt_path(args, "construction"))
        control_raw = catalog.read(receipt_path(args, "controls"))
        result = json.loads(control_raw, object_pairs_hook=catalog.current.unique)
        catalog.require(result["status"] == "SIX_ORIGINAL_AND_ONE_CURRENT137_CATALOG_CONTROLS_PASS"
                        and result["tests_run"] == 7
                        and result["original_test_count"] == 6
                        and result["new_retired_full_profile_tests"] == 1
                        and result["raw_readback"]["calls"] == 493
                        and result["raw_readback"]["original_calls"] == 492
                        and result["raw_readback"]["retired_full_profile_calls"] == 1
                        and result["raw_readback"]["buffers"] == 1479
                        and result["construction_receipt"] == catalog.pin(construction),
                        "complete original catalog native result differs")
        catalog.require(catalog.read(Path(__file__).absolute()) == SOURCE_BYTES,
                        "catalog qualification supervisor source changed")
        report.update(status="CURRENT137_CATALOG_NATIVE_CONTROLS_PASS", construction=catalog.pin(construction),
                      controls=catalog.pin(control_raw), original_native_calls=492, additional_current137_calls=1,
                      current137_composite_metadata_behavior_qualified=True, all_137_tool_bodies_qualified=False)
        return report
    except BaseException as error:
        report.update(status="FAIL", error=type(error).__name__ + ": " + str(error))
        if child is not None:
            report["cleanup"] = stop_owned_group(child)
        raise
    finally:
        os.close(read_fd)
        if write_fd is not None:
            os.close(write_fd)
        report["elapsed_seconds"] = time.monotonic() - started
        for stream in ("stdout", "stderr"):
            path = Path(str(prefix) + "." + stream)
            if path.exists():
                report[stream] = catalog.pin(catalog.read(path))
        catalog.current.write(receipt_path(args, "qualification-process"), catalog.encode(report))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", choices=("supervise", "candidate"), default="supervise")
    parser.add_argument("--progress-fd", type=int)
    for name in ("source", "hepta", "cold", "output", "evidence", "g3-baseline", "g3-generations"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("compiler-profile", "expected-runtime-commit", "expected-runtime-tree",
                 "expected-hepta-commit", "expected-hepta-tree"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    args.source = args.source.resolve(strict=True)
    args.output, args.evidence = args.output.absolute(), args.evidence.absolute()
    catalog.require(sys.flags.optimize == 0, "all original catalog assertions must execute")
    result = candidate(args) if args.stage == "candidate" else supervise(args)
    print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
