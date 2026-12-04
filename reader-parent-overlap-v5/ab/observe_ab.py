"""Compare explicit serial/parallel readers on the complete fixed R8 output.

Each arm is a fresh Python process with the prior 600-second diagnostic bound.
The unchanged 900-second collector is not rerun or certified by this observer.
"""
from __future__ import annotations
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import sys
import time
import traceback
import types

FIXED = {
    "original-native-report.json": {"bytes": 41497696, "sha256": "24d1699fdb108aeead7154fa4bf4e6a6156ea258dbb49a27e7b0cdec6340b0cc"},
    "original-native.json": {"bytes": 18365831, "sha256": "f40d452dadeb15deac6030f2c7dc912ecb4d058e9b82d2ed73446537b5a92fe1"},
}
FILES = {"parallel_reader.py", "reader_profile.py", "phase_probe.py", "plan.json", "observe_ab.py"}
SECONDS = 600


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def bounded_raw(path, bound):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= bound,
                "bounded ordinary bootstrap input required")
        with os.fdopen(os.dup(descriptor), "rb") as stream:
            raw = stream.read(bound + 1)
        after = os.fstat(descriptor)
        fields = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink,
                            s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        require(fields(before) == fields(after) and len(raw) == before.st_size
                and fields(path.lstat()) == fields(before),
                "bootstrap input changed during complete read")
        return raw
    finally:
        os.close(descriptor)


def load(raw, path, name):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec", dont_inherit=True, optimize=0), module.__dict__)
    return module


def reset_generated_seals(readers, output_fd, serial, previous, expected_seals):
    """Remove only fully retained, unchanged seal objects produced by this probe."""
    for name, expected in expected_seals.items():
        descriptor = os.open(name, os.O_RDONLY | os.O_CLOEXEC
                             | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=output_fd.fd)
        try:
            before = os.fstat(descriptor)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and before.st_size == expected["bytes"]
                    and list(readers.identity(before)) == previous["new_seal_stamps"][name],
                    "reset refuses a changed or aliased generated seal")
            chunks, size = [], 0
            while block := os.read(descriptor, min(1 << 20, expected["bytes"] + 1 - size)):
                size += len(block)
                require(size <= expected["bytes"], "generated seal grew during reset read")
                chunks.append(block)
            raw = b"".join(chunks)
            require({k: pin(raw)[k] for k in ("bytes", "sha256")} == expected
                    and gzip.decompress(serial.read(name + ".gz", limit=64 << 20)) == raw,
                    "only this observer's fully retained, exact two seals may be reset")
            require(readers.identity(os.fstat(descriptor)) == readers.identity(before)
                    and readers.identity(os.stat(name, dir_fd=output_fd.fd, follow_symlinks=False))
                        == readers.identity(before), "generated seal was replaced before reset")
            os.unlink(name, dir_fd=output_fd.fd)
            require(os.fstat(descriptor).st_nlink == 0,
                    "reset did not unlink the exact held generated seal")
            output_fd.verify()
        finally:
            os.close(descriptor)
    os.fsync(output_fd.fd)


def main():
    started = time.monotonic()
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("serial", "parallel"), required=True)
    parser.add_argument("--parent-overlap", action="store_true")
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--serial-evidence", type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    require(not args.parent_overlap or args.mode == "parallel",
            "parent overlap requires the explicit parallel diagnostic arm")
    root = Path(__file__).resolve().parent
    manifest_raw = bounded_raw(root / "ab-manifest.json", 1 << 20)
    require(hashlib.sha256(manifest_raw).hexdigest() == args.manifest_sha256,
            "workflow-frozen full observer manifest differs")
    manifest = json.loads(manifest_raw)
    require(manifest["schema"] == "runtime.r8-complete-corpus-reader-ab.v1"
            and set(manifest["files"]) == FILES, "complete explicit observer closure required")
    helper_raw = bounded_raw(root / "parallel_reader.py", 1 << 20)
    require(pin(helper_raw) == manifest["files"]["parallel_reader.py"], "actual helper source differs")
    readers = load(helper_raw, root / "parallel_reader.py", "parallel_reader")
    raws = {}
    for name in sorted(FILES):
        raws[name] = readers.read_regular(root / name, limit=1 << 20)
        require(pin(raws[name]) == manifest["files"][name], "complete observer closure differs: " + name)
    phase = load(raws["phase_probe.py"], root / "phase_probe.py", "fixed_original_phase_helpers")
    profile = load(raws["reader_profile.py"], root / "reader_profile.py", "explicit_reader_profile")
    require(pin(raws["phase_probe.py"])["git_blob"] == "ccf0a65cdd56adec2bd260a33d115bc54a0b5185",
            "unchanged original observer helper dependency differs")
    evidence = readers.Directory(args.evidence.absolute(), create=True)
    deadline = started + SECONDS
    complete = False
    report = {"schema": "runtime.r8-complete-original-corpus-reader-ab-arm.v1", "status": "HOLD",
              "mode": args.mode, "parent_materialization_overlap": args.parent_overlap,
              "diagnostic_seconds": SECONDS, "cleanup_seconds": 3,
              "original_collector_whole_job_seconds": 900,
              "original_collector_qualified": False, "native_programs_reexecuted": False,
              "runtime": phase.HEAD, "tree": phase.TREE, "invocation": "47239181793-1",
              "observer_manifest": pin(manifest_raw), "observer_sources_before": manifest["files"],
              "same_original_artifact_corpus": True, "same_cache_state_claimed": False,
              "original_failure_or_cancelled_classification_unchanged": True}
    old_argv, old_path = sys.argv[:], sys.path[:]
    old_signal, old_timer = signal.getsignal(signal.SIGALRM), signal.getitimer(signal.ITIMER_REAL)
    require(old_timer == (0.0, 0.0), "fresh diagnostic process must not own an earlier timer")
    def expired(signum, frame):
        raise TimeoutError("same 600-second arm deadline expired")
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, readers.remaining(deadline))
    try:
        workspace = Path(os.environ["GITHUB_WORKSPACE"]).absolute()
        temporary = Path(os.environ["RUNNER_TEMP"]).absolute()
        require(str(workspace) == "/home/runner/work/hepta-runtime/hepta-runtime"
                and str(temporary) == "/home/runner/work/_temp",
                "the original absolute workspace and temporary roots are required")
        require(sys.version_info[:2] == (3, 12)
                and sys.executable == str(temporary / "hia-native-python/bin/python3")
                and sys.flags.isolated == 1 and sys.dont_write_bytecode and Path.cwd() == workspace,
                "original interpreter, flags and working directory differ")
        source, output = temporary / "hia-historical-public58", temporary / "hia-runtime-native"
        original = phase.arguments(workspace, temporary, Path(os.environ["GITHUB_OUTPUT"]))
        report.update(arguments=original, cwd=str(Path.cwd()), python=sys.executable, python_version=sys.version,
                      launcher_argv0_normalized_absolute=True, dispatcher_resets_actual_original_inner_argv=True)

        if args.mode == "parallel":
            require(args.serial_evidence is not None, "complete successful serial arm is required first")
            serial = readers.Directory(args.serial_evidence.absolute())
            output_fd = readers.Directory(output)
            try:
                previous_raw = serial.read("profile.json", limit=64 << 20)
                previous = json.loads(previous_raw)
                require(previous["status"] == "COMPLETE_FIXED_CORPUS_READER_ARM"
                        and previous["mode"] == "serial" and previous["selected_entry_returncode"] == 0
                        and previous["parent_materialization_overlap"] is False
                        and previous["observer_manifest"] == pin(manifest_raw)
                        and previous["all_original_seals_equal_fixed_baseline"] is True,
                        "prior exact serial arm did not actually complete")
                require("terminal-hold.json" not in os.listdir(serial.fd),
                        "late serial observer failure forbids a subsequent arm")
                # This immediately refuses a late terminal HOLD, extra namespace,
                # nonzero direct exit or incomplete original owner cleanup.
                readers.semantic_results(serial.path / "reader-execution")
                reset_generated_seals(readers, output_fd, serial, previous, FIXED)
                report["exact_owned_seal_reset"] = {"files": FIXED, "prior_profile": pin(previous_raw),
                                                    "original_archive_or_input_file_removed": False}
            finally:
                output_fd.close()
                serial.close()
        else:
            require(args.serial_evidence is None, "serial control cannot consume a previous arm")

        ci_raw = readers.read_regular(workspace / "runtime/.github/scripts/hia_current_native_ci.py", limit=1 << 20)
        require(phase.pin(ci_raw) == phase.CI_PIN, "original complete source reader differs")
        ci = load(ci_raw, workspace / "runtime/.github/scripts/hia_current_native_ci.py", "fixed_current_ci")
        descriptor, rows = ci.complete_source(workspace / "runtime", phase.HEAD)
        require(descriptor["tree"] == phase.TREE and descriptor["files"] == 29901
                and descriptor["bytes"] == 1186144215 and descriptor["inventory_sha256"] == phase.INVENTORY_SHA,
                "actual complete R8 source differs")
        current_before = phase.stamps(workspace / "runtime", rows)
        source_names, source_dirs = phase.all_names(source)
        source_before = phase.stamps(source, source_names)
        output_names, output_dirs = phase.all_names(output)
        output_before = phase.stamps(output, output_names)
        require(set(FIXED).isdisjoint(output_names)
                and phase.pin(readers.read_regular(output / "result.json", limit=64 << 20))
                    == FIXED["original-native-report.json"],
                "the complete fixed cancelled corpus before seal is required")
        before = {"runtime": descriptor, "runtime_inventory": rows, "runtime_stamps": current_before,
                  "source_namespace": [source_names, source_dirs], "source_stamps": source_before,
                  "output_namespace": [output_names, output_dirs], "output_stamps": output_before}
        before_raw = readers.encoded(before)
        evidence.save("complete-before.json.gz", gzip.compress(before_raw, compresslevel=6, mtime=0))
        report["complete_before"] = pin(before_raw)
        report["preflight_seconds"] = time.monotonic() - started
        dispatcher_raw = readers.read_regular(Path(original[0]), limit=1 << 20)
        require(phase.pin(dispatcher_raw) == phase.DISPATCHER_PIN, "actual complete original dispatcher differs")
        dispatcher = load(dispatcher_raw, Path(original[0]), "actual_original_r8_dispatcher")
        selected, transformation, bindings = profile.selected_main(
            dispatcher, dispatcher_raw, raws["plan.json"], evidence,
            evidence.path / "reader-execution", deadline, args.mode,
            parent_overlap=args.parent_overlap)
        report["explicit_dispatcher_successor"] = transformation
        stage_start = time.monotonic()
        try:
            sys.argv = original
            result = selected()
            require(type(result) is int and result == 0, "actual selected original entry did not exit zero")
            report["selected_entry_returncode"] = result
        finally:
            report["entry_seconds"] = time.monotonic() - stage_start
        # Original entry.main wrote the original report and performed the
        # original complete inventory/seal publication. No direct report write
        # or accelerated inventory substitutes for it in this observer.
        require(len(bindings) == 1 and bindings[0].receipt["status"] == "COMPLETE_ORIGINAL_READER_STATEMENTS",
                "actual original reader helper did not complete")
        semantics = readers.semantic_results(evidence.path / "reader-execution")
        semantics_raw = readers.encoded(semantics)
        evidence.save("complete-semantic-values.json.gz", gzip.compress(semantics_raw, compresslevel=6, mtime=0))
        report["complete_semantic_values"] = pin(semantics_raw)
        require(phase.all_names(source) == (source_names, source_dirs)
                and phase.stamps(source, source_names) == source_before, "entire prepared source changed")
        after_names, after_dirs = phase.all_names(output)
        require(after_dirs == output_dirs and set(after_names) == set(output_names) | set(FIXED)
                and phase.stamps(output, output_names) == output_before,
                "original output changed outside its two original seal publications")
        require(phase.stamps(workspace / "runtime", rows) == current_before,
                "complete current Runtime identity changed")
        after, after_rows = ci.complete_source(workspace / "runtime", phase.HEAD)
        require(after == descriptor and after_rows == rows, "complete current Runtime physical bytes changed")
        after_full = {"runtime": after, "runtime_inventory": after_rows,
                      "runtime_stamps": phase.stamps(workspace / "runtime", after_rows),
                      "source_namespace": list(phase.all_names(source)),
                      "source_stamps": phase.stamps(source, source_names),
                      "output_namespace": [output_names, after_dirs],
                      "output_stamps": phase.stamps(output, output_names)}
        after_raw = readers.encoded(after_full)
        require(after_raw == before_raw, "complete raw before/after input identity differs")
        evidence.save("complete-after.json.gz", gzip.compress(after_raw, compresslevel=6, mtime=0))
        report["complete_after"] = pin(after_raw)
        for name, expected in FIXED.items():
            raw = readers.read_regular(output / name, limit=expected["bytes"])
            require(phase.pin(raw) == expected, "actual complete original seal differs from unchanged baseline")
            evidence.save(name + ".gz", gzip.compress(raw, compresslevel=6, mtime=0))
        report["new_seal_stamps"] = phase.stamps(output, sorted(FIXED))
        report["all_original_seals_equal_fixed_baseline"] = True
        if args.mode == "parallel":
            previous_values = readers.semantic_results(args.serial_evidence.absolute() / "reader-execution")
            require(semantics == previous_values
                    and semantics_raw == readers.encoded(previous_values),
                    "complete actual serial/parallel reader results differ")
            report["full_serial_parallel_values_equal"] = True
            report["comparison"] = {"serial_full_values": pin(readers.encoded(previous_values)),
                                    "parallel_full_values": pin(semantics_raw),
                                    "all_144_statements": semantics["completed_statements"],
                                    "complete_reader_values": len(semantics["complete_reader_values"])}
        for name, expected in manifest["files"].items():
            require(pin(readers.read_regular(root / name, limit=1 << 20)) == expected,
                    "actual observer source changed")
        report["observer_sources_after"] = manifest["files"]
        readers.remaining(deadline)
        report["status"] = "COMPLETE_FIXED_CORPUS_READER_ARM"
    except BaseException as error:
        report["status"] = "HOLD"
        report["error"] = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
    finally:
        sys.argv[:], sys.path[:] = old_argv, old_path
        report["elapsed_before_save"] = time.monotonic() - started
        raw = readers.encoded(report)
        try:
            evidence.save("profile.json", raw)
            readers.remaining(deadline)
            print("R8_READER_ARM " + json.dumps({"mode": args.mode, "status": report["status"],
                    "report": pin(raw), "entry_seconds": report.get("entry_seconds"),
                    "full_values_equal": report.get("full_serial_parallel_values_equal"),
                    "original_900_qualified": False}, sort_keys=True), flush=True)
            readers.remaining(deadline)
            evidence.close()
            readers.remaining(deadline)
            complete = report["status"] == "COMPLETE_FIXED_CORPUS_READER_ARM"
        except BaseException as error:
            complete = False
            signal.setitimer(signal.ITIMER_REAL, 0)
            try:
                if evidence.closed:
                    evidence = readers.Directory(args.evidence.absolute())
                evidence.save("terminal-hold.json", readers.encoded({
                    "status": "HOLD", "first_profile": pin(raw),
                    "error": {"type": type(error).__name__, "message": str(error)}}))
            finally:
                evidence.close(verify=False)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old_signal)
    return 0 if complete else 1


if __name__ == "__main__":
    raise SystemExit(main())
