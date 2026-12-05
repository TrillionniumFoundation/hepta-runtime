"""Run the explicit current collector phases within one original Actions job clock.

The frozen Runtime checkout supplies the complete implementation and original
Owner. Inputs, seal, transport and final publication share one absolute 900-second
deadline. The original native compiler scope remains historical public58 d3e2.
No current Hepta or installed qualification is inherited from this observer.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time
import traceback
import types

PROFILE = "hepta.runtime.original-reader-pair.current-job900.v1"
COMPILER = "d3e2c90173cf733e42b299d0c4274df4b593a12f"
IMPLEMENTATION = ".github/scripts/hia_native_reader_pair"
FILES = ("gate.py", "gate_contract.py", "parallel_reader.py", "reader_profile.py", "plan.json",
         "inputs.py", "artifact_transport.py")
SOURCE_PAIR_GIT = "92479ea9cf1ba2763644d2873892698fdfab5e13"
RUNTIME_NAMES = (
    ".github/scripts/hia_native_prepare.py",
    ".github/scripts/hia_native_observer_pipeline.py",
    ".github/scripts/hia_shell_process_observer_profile.py",
    ".github/scripts/hia_shell_process_observer_pipeline.py",
    ".github/scripts/hia_native_filesystem_hex_profile.py",
    ".github/scripts/hia_native_view_fixture_profile.py",
    ".github/scripts/hia_native_shell_real_os_profile.py",
    ".github/scripts/hia_native_shell_real_os_pipeline.py",
    ".github/scripts/hia_native_collector_transport.py",
    ".github/scripts/hia_native_batch_fixture_copy_profile.py",
    ".github/scripts/hia_native_view_public_pipeline_profile.py",
    ".github/scripts/hia_native_view_public_original_profile.py",
    ".github/scripts/hia_native_aggregate_mutation_profile.py",
    ".github/scripts/hia_native_prepare_source_pair.py",
    ".github/scripts/hia_native_prepare_transport.py",
)
MANIFEST_SCHEMA = "hepta.runtime.current-original-reader-job900.implementation.v1"
SEALS = ("original-native-report.json", "original-native.json")


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False) + "\n").encode()


def boot_identity():
    value = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    require(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value),
            "one actual kernel boot identity is required")
    return value


def bootstrap_read(path, limit):
    """Read the bootstrap closure through held, named, no-follow ancestors."""
    path = Path(os.path.abspath(path))
    require(path.name not in ("", ".", ".."), "ordinary bootstrap leaf required")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    chain, leaf = [], None
    directory_stamp = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid)
    stamp = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink,
                       s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    def verify():
        for parent, name, fd, wanted in chain:
            named = os.stat("/", follow_symlinks=False) if parent is None else os.stat(
                name, dir_fd=parent, follow_symlinks=False)
            require(directory_stamp(os.fstat(fd)) == wanted == directory_stamp(named),
                    "bootstrap ancestor identity changed")
    try:
        fd = os.open("/", flags)
        chain.append((None, "/", fd, directory_stamp(os.fstat(fd))))
        for name in path.parts[1:-1]:
            parent = chain[-1][2]
            before = os.stat(name, dir_fd=parent, follow_symlinks=False)
            require(stat.S_ISDIR(before.st_mode), "ordinary bootstrap ancestor required")
            fd = os.open(name, flags, dir_fd=parent)
            chain.append((parent, name, fd, directory_stamp(os.fstat(fd))))
            require(chain[-1][3] == directory_stamp(before), "bootstrap ancestor changed at open")
        verify()
        parent = chain[-1][2]
        leaf = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                       dir_fd=parent)
        before = os.fstat(leaf)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and 0 <= before.st_size <= limit, "bounded ordinary bootstrap file required")
        parts, total = [], 0
        while block := os.read(leaf, min(1 << 20, limit + 1 - total)):
            total += len(block)
            require(total <= limit, "bootstrap source exceeded its full bound")
            parts.append(block)
        require(total == before.st_size and stamp(os.fstat(leaf)) == stamp(before)
                == stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
                "complete bootstrap bytes changed during held read")
        verify()
        return b"".join(parts)
    finally:
        active, errors = sys.exc_info()[1], []
        for descriptor in ([leaf] if leaf is not None else []) + [row[2] for row in reversed(chain)]:
            try:
                os.close(descriptor)
            except BaseException as error:
                errors.append(error)
        if active is None and errors:
            raise errors[0]


def load(raw, path, name):
    require(name not in sys.modules, "unexpected implementation module collision: " + name)
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True, optimize=0), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


class WholeJobExpired(BaseException):
    """The original job boundary must not become a retryable I/O error."""


class WholeJobCancelled(BaseException):
    """Preserve external cancellation through original cleanup and reports."""


@contextmanager
def job_budget(deadline):
    require(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0),
            "an earlier watchdog cannot be replaced")
    require(signal.SIGALRM not in signal.pthread_sigmask(signal.SIG_BLOCK, set())
            and signal.SIGALRM not in signal.sigpending(), "an inherited alarm cannot be replaced")
    saved = {s: signal.getsignal(s) for s in (signal.SIGALRM, signal.SIGINT, signal.SIGTERM)}
    def check():
        require(time.monotonic() < deadline, "original whole-job absolute deadline exhausted")
    def expired(signum, frame):
        if signum in (signal.SIGINT, signal.SIGTERM):
            raise WholeJobCancelled("the original collector was externally cancelled")
        raise WholeJobExpired("the original collector whole-job deadline expired")
    check()
    try:
        for signum in saved:
            signal.signal(signum, expired)
        signal.setitimer(signal.ITIMER_REAL, deadline - time.monotonic())
        yield check
        check()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        for signum, handler in saved.items():
            signal.signal(signum, handler)


def require_environment(environment, phase="seal"):
    workspace = Path(environment["GITHUB_WORKSPACE"])
    temporary = Path(environment["RUNNER_TEMP"])
    require(str(workspace) == "/home/runner/work/hepta-runtime/hepta-runtime"
            and str(temporary) == "/home/runner/work/_temp"
            and Path.cwd() == workspace, "the actual original absolute workspace differs")
    executable = "/usr/bin/python3" if phase == "inputs" else str(temporary / "hia-native-python/bin/python3")
    require(sys.version_info[:2] == (3, 12)
            and sys.executable == executable
            and sys.flags.isolated == 1 and sys.dont_write_bytecode,
            "the original interpreter, isolated flags or bytecode policy differs")
    if phase != "inputs":
        require(environment.get("HIA_QUALIFICATION_SOURCE") == str(temporary / "hia-historical-public58"),
                "the original admitted historical source is required")
    require(Path(environment["GITHUB_OUTPUT"]).is_absolute(), "actual Actions output file required")
    return workspace, temporary


def workflow_scope(environment):
    runtime = environment.get("HIA_READER_RUNTIME_SOURCE")
    prepared = environment.get("HIA_READER_PREPARED_SHA256")
    invocation = environment.get("HIA_READER_INVOCATION")
    require(type(runtime) is str and re.fullmatch("[0-9a-f]{40}", runtime) and set(runtime) != {"0"},
            "the workflow-admitted complete Runtime source is required")
    require(type(prepared) is str and re.fullmatch("[0-9a-f]{64}", prepared) and set(prepared) != {"0"},
            "the actual current preparation seal pin is required")
    run, attempt = environment.get("GITHUB_RUN_ID"), environment.get("GITHUB_RUN_ATTEMPT")
    require(type(run) is str and re.fullmatch("[1-9][0-9]*", run)
            and type(attempt) is str and re.fullmatch("[1-9][0-9]*", attempt)
            and invocation == run + "-" + attempt,
            "normal collector invocation must equal its actual current run and attempt")
    return {"runtime": runtime, "compiler": COMPILER, "invocation": invocation, "prepared_sha256": prepared}


def original_arguments(phase, environment, supplied):
    scope = workflow_scope(environment)
    workspace, temporary = require_environment(environment, phase)
    source, output = temporary / "hia-historical-public58", temporary / "hia-runtime-native"
    if phase == "inputs":
        expected = []
    elif phase == "seal":
        expected = ["runtime/.github/scripts/hia_native_observer_pipeline.py",
                    "--profile", "hepta.runtime.current-source-observers.v2",
                    "--shell-real-os-profile", "hepta.runtime.shell-real-os-esrch.v1",
                    "--batch-fixture-profile", "hepta.runtime.batch-fixture-copy.v1",
                    "--view-public-profile", "hepta.runtime.view-public-pipeline-fixture.v1",
                    "--source", str(source), "--entry", "original", "--",
                    str(source / "scripts/hia_native_rust_pipeline.py"), "prepare",
                    "--hepta", str(workspace / "compiler"), "--output", str(output),
                    "--invocation", scope["invocation"], "--github-output", environment["GITHUB_OUTPUT"]]
    elif phase == "transport":
        native = environment.get("ORIGINAL_NATIVE_SHA256", "")
        require(re.fullmatch("[0-9a-f]{64}", native), "the actual original seal output is required")
        expected = ["runtime/.github/scripts/hia_native_collector_transport.py", "pack",
                    "--runtime-source", scope["runtime"], "--invocation", scope["invocation"],
                    "--prepared-sha256", scope["prepared_sha256"], "--native-sha256", native,
                    "--source", str(output), "--output", str(temporary / "hia-native-complete-transport"),
                    "--report", str(temporary / "hia-native-complete-transport-observation.json"),
                    "--github-output", environment["GITHUB_OUTPUT"]]
    else:
        require(phase == "final", "unknown collector phase")
        expected = []
    require(supplied == expected, "every original command argument and ordering must remain exact")
    return expected, workspace, temporary


def append_outputs(readers, path, pairs):
    path = Path(path)
    directory = readers.Directory(path.parent)
    fd = None
    try:
        old = directory.read(path.name, limit=1 << 20)
        require(all(re.fullmatch("reader_[a-z_]+_sha256", key)
                    and re.fullmatch("[0-9a-f]{64}", value) for key, value in pairs.items()),
                "only explicit complete observer pins may be appended")
        require(all(not any(line.startswith((key + "=").encode()) for line in old.splitlines())
                    for key in pairs), "duplicate observer output pin")
        extra = b"".join((key + "=" + value + "\n").encode() for key, value in pairs.items())
        fd = os.open(path.name, os.O_WRONLY | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW,
                     dir_fd=directory.fd)
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_size == len(old), "actual Actions output changed before append")
        view = memoryview(extra)
        while view:
            count = os.write(fd, view)
            require(count > 0, "short observer output append")
            view = view[count:]
        os.fsync(fd)
        after = os.fstat(fd)
        require((before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_nlink)
                == (after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_nlink)
                and readers.identity(os.stat(path.name, dir_fd=directory.fd, follow_symlinks=False))
                    == readers.identity(after), "Actions output identity changed during append")
        directory.verify()
        require(directory.read(path.name, limit=1 << 20) == old + extra,
                "complete actual Actions output append differs")
    finally:
        if fd is not None:
            os.close(fd)
        directory.close()


def resume_clock(contract, root, environment, expected_pin, phase):
    scope = workflow_scope(environment)
    expected_names = {"clock.json", "actions-jobs.json", "inputs"}
    if phase in ("transport", "final"):
        expected_names.add("seal")
    if phase == "final":
        expected_names.add("transport")
    require(phase in ("seal", "transport", "final") and set(os.listdir(root.fd)) == expected_names,
            "late HOLD or extra job namespace refuses continuation")
    require(re.fullmatch("[0-9a-f]{64}", expected_pin or ""), "the prior successful step clock pin is required")
    raw = root.read("clock.json", limit=2 << 20)
    require(pin(raw)["sha256"] == expected_pin, "the original saved whole-job clock differs")
    record = contract.strict_json(raw)
    require(record["schema"] == "hepta.runtime.current-original-reader-job-clock.v1"
            and record["profile"] == PROFILE and record["runtime"] == scope["runtime"]
            and record["prepared_sha256"] == scope["prepared_sha256"] and record["compiler"] == COMPILER
            and record["invocation"] == scope["invocation"] and record["boot_id"] == boot_identity(),
            "the saved clock belongs to another scope, invocation or kernel")
    clock = record["clock"]
    expected = contract.context(environment)
    require(clock["context"] == expected, "the job, attempt, source or actual runner changed")
    jobs_raw = root.read("actions-jobs.json", limit=2 << 20)
    rebuilt = contract.derive_clock(jobs_raw, clock["http_date"], clock["http_age"], expected,
                                    clock["request_sent_monotonic"], clock["response_received_monotonic"])
    require(rebuilt == clock and 0 <= time.monotonic() - clock["request_sent_monotonic"] < 900
            and time.monotonic() < clock["absolute_deadline_monotonic"],
            "same-clock derivation failed or the whole-job deadline is exhausted")
    return record, raw


def completed_phase(readers, root, phase, expected_pin, environment):
    scope = workflow_scope(environment)
    require(re.fullmatch("[0-9a-f]{64}", expected_pin or ""), "the prior phase result pin is required")
    directory = readers.Directory(root.path / phase)
    try:
        raw = directory.read("report.json", limit=(64 << 20) if phase == "inputs" else (2 << 20))
        require(pin(raw)["sha256"] == expected_pin, "complete prior phase report differs")
        result = json.loads(raw)
        require(result["status"] == "COMPLETE_ORIGINAL_COLLECTOR_PHASE"
                and result["profile"] == PROFILE and result["phase"] == phase
                and result["original_returncode"] == 0 and result["runtime"] == scope["runtime"]
                and result["invocation"] == scope["invocation"]
                and result["prepared_sha256"] == scope["prepared_sha256"], "original phase did not actually complete")
        required = {"report.json"}
        if phase == "inputs":
            inputs = result["input_result"]
            require(inputs["status"] == "COMPLETE_CURRENT_INPUTS" and inputs["error"] is None
                    and inputs["absolute_deadline_monotonic"] == result["absolute_deadline_monotonic"]
                    and inputs["cleanup"]["complete"] and inputs["cleanup"]["observed_echild"]
                    and inputs["cleanup"]["remaining_children"] == [] and inputs["cleanup"]["errors"] == []
                    and len(inputs["artifacts"]) == 16
                    and inputs["restore"]["returncode"] == 0
                    and all(row["returncode"] == 0 for row in inputs["children"])
                    and inputs["implementation_before"] == inputs["implementation_after"],
                    "current full input transport or original restore did not complete")
            require(all(re.fullmatch("[a-z0-9_-]+\\.(stdout|stderr)", name)
                        for name in inputs["streams"]), "unexpected raw input stream name")
            required.update(inputs["streams"])
        if phase == "seal":
            required |= {"selected-dispatcher-main.py", "dispatcher-transformation.json",
                         "reader-execution", "complete-semantic-values.json.gz"}
        require(set(os.listdir(directory.fd)) == required,
                "late failure or unexpected prior-phase evidence refuses continuation")
        return result
    finally:
        directory.close()


def run_seal(readers, profile, runtime, arguments, plan_raw, stage, deadline):
    raw = runtime.raws[".github/scripts/hia_native_observer_pipeline.py"]
    dispatcher = load(raw, runtime.root / ".github/scripts/hia_native_observer_pipeline.py",
                      "_actual_r8_original_dispatcher")
    require(Path(dispatcher.preparation.__file__).absolute()
            == runtime.root / ".github/scripts/hia_native_prepare.py",
            "the actual Owner module must come from the admitted R8 checkout")
    owner_raw = runtime.raws[".github/scripts/hia_native_prepare.py"]
    owner = readers.original_owner(dispatcher.preparation.Owner, owner_raw, expected_owner=pin(owner_raw))
    selected, transformation, bindings = profile.selected_main(
        dispatcher, raw, plan_raw, stage, stage.path / "reader-execution", deadline,
        "parallel", dispatcher_pin=pin(raw), owner_pin=pin(owner_raw), parent_overlap=True)
    sys.argv = arguments
    result = selected()
    require(type(result) is int and result == 0 and len(bindings) == 1
            and bindings[0].calls == 1 and bindings[0].receipt is not None,
            "the actual original entry or complete reader binding failed")
    semantics = readers.semantic_results(stage.path / "reader-execution")
    require(semantics["completed_statements"] == list(range(144))
            and len(semantics["complete_reader_values"]) == 84,
            "all 144 original statements and 84 complete values are required")
    semantic_raw = readers.encoded(semantics)
    stage.save("complete-semantic-values.json.gz", gzip.compress(semantic_raw, compresslevel=6, mtime=0))
    output = Path(os.environ["RUNNER_TEMP"]) / "hia-runtime-native"
    seals = {name: readers.pin(readers.read_regular(output / name, limit=64 << 20)) for name in SEALS}
    return result, {"original_owner": owner, "dispatcher_transformation": transformation,
                    "complete_semantic_values": pin(semantic_raw), "seals": seals,
                    "statements": len(semantics["completed_statements"]),
                    "reader_values": len(semantics["complete_reader_values"]),
                    "reader_deadline": bindings[0].receipt["absolute_deadline_monotonic"],
                    "cleanup": bindings[0].receipt["cleanup"]}


def run_transport(readers, runtime, arguments, root, environment):
    seal = completed_phase(readers, root, "seal", environment.get("READER_SEAL_REPORT_SHA256"), environment)
    require(seal["seals"]["original-native.json"]["sha256"] == environment["ORIGINAL_NATIVE_SHA256"],
            "transport must consume this actual successful original seal")
    raw = runtime.raws[".github/scripts/hia_native_collector_transport.py"]
    module = load(raw, runtime.root / ".github/scripts/hia_native_collector_transport.py",
                  "_actual_r8_original_collector_transport")
    sys.argv = arguments
    result = module.main()
    require(type(result) is int and result == 0, "the unchanged complete original transport failed")
    path = Path(environment["RUNNER_TEMP"]) / "hia-native-complete-transport-observation.json"
    observation_raw = readers.read_regular(path, limit=2 << 20)
    observation = json.loads(observation_raw)
    require(observation["status"] == "TRANSPORT_PACK_COMPLETE",
            "the original transport did not report complete admission")
    return result, {"actual_seal_report": environment["READER_SEAL_REPORT_SHA256"],
                    "original_transport_source": pin(raw), "original_transport_report": pin(observation_raw),
                    "original_transport_result": observation}


def run_final(readers, root, environment):
    inputs = completed_phase(readers, root, "inputs", environment.get("READER_INPUTS_REPORT_SHA256"), environment)
    seal = completed_phase(readers, root, "seal", environment.get("READER_SEAL_REPORT_SHA256"), environment)
    transport = completed_phase(readers, root, "transport", environment.get("READER_TRANSPORT_REPORT_SHA256"), environment)
    require(inputs["clock_sha256"] == seal["clock_sha256"] == transport["clock_sha256"] == environment["READER_CLOCK_SHA256"],
            "seal and transport did not consume the same original job clock")
    semantics = readers.semantic_results(root.path / "seal/reader-execution")
    require(pin(readers.encoded(semantics)) == seal["complete_semantic_values"],
            "complete actual reader transport changed after packaging")
    return 0, {"seal_report_sha256": environment["READER_SEAL_REPORT_SHA256"],
               "transport_report_sha256": environment["READER_TRANSPORT_REPORT_SHA256"],
               "original_job_uploads_precede_this_check": True}


def main():
    started = time.monotonic()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=(PROFILE,), required=True)
    parser.add_argument("--phase", choices=("inputs", "seal", "transport", "final"), required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    supplied = args.arguments[1:] if args.arguments[:1] == ["--"] else args.arguments
    environment = dict(os.environ)
    scope = workflow_scope(environment)
    arguments, workspace, temporary = original_arguments(args.phase, environment, supplied)
    source = Path(__file__).absolute().parent
    require(source == workspace / "runtime" / IMPLEMENTATION, "the admitted Runtime implementation path differs")
    manifest_raw = bootstrap_read(source / "manifest.json", 1 << 20)
    require(pin(manifest_raw)["sha256"] == args.manifest_sha256,
            "the complete workflow-frozen observer manifest differs")
    manifest = json.loads(manifest_raw)
    require(set(manifest) == {"schema", "profile", "compiler", "files"}
            and manifest["schema"] == MANIFEST_SCHEMA and set(manifest["files"]) == set(FILES)
            and manifest["profile"] == PROFILE and manifest["compiler"] == COMPILER,
            "the explicit implementation scope differs")
    raws = {name: bootstrap_read(source / name, 1 << 20) for name in FILES}
    require(all(pin(raws[name]) == manifest["files"][name] for name in FILES),
            "a complete actual observer source differs")
    readers = load(raws["parallel_reader.py"], source / "parallel_reader.py", "parallel_reader")
    contract = load(raws["gate_contract.py"], source / "gate_contract.py", "_r8_original_job_contract")
    profile = load(raws["reader_profile.py"], source / "reader_profile.py", "_r8_explicit_reader_profile")
    root_path = temporary / "hia-original-reader-job"
    root = readers.Directory(root_path, create=args.phase == "inputs")
    root_identity = [[name, list(stamp)] for _, name, _, stamp in root.chain]
    stage, runtime, observer, first = None, None, None, None
    original_argv, original_path = sys.argv[:], sys.path[:]
    report = {"schema": "hepta.runtime.original-collector-explicit-phase.v1", "status": "HOLD",
              "profile": PROFILE, "phase": args.phase, **scope, "original_whole_job_seconds": 900,
              "cleanup_seconds": 3, "fresh_stage_budget_created": False,
              "original_run_qualified_retroactively": False, "qualification_scope": "historical-public58-d3e2-original-runtime",
              "arguments": arguments, "cwd": str(Path.cwd()), "python": sys.executable,
              "manifest": pin(manifest_raw)}
    def note(error, boundary):
        nonlocal first
        row = {"boundary": boundary, "type": type(error).__name__, "message": str(error),
               "traceback": "".join(traceback.format_exception(type(error), error, error.__traceback__))}
        if first is None:
            first, report["error"] = error, row
        else:
            report.setdefault("additional_errors", []).append(row)
    deadline = None
    original_umask = None
    try:
        if args.phase == "inputs":
            original_umask = os.umask(0o022)
        if args.phase == "inputs":
            clock, jobs_raw = contract.capture_job_clock(environment)
            record = {"schema": "hepta.runtime.current-original-reader-job-clock.v1", "profile": PROFILE,
                      **scope, "boot_id": boot_identity(), "clock": clock}
            clock_raw = encoded(record)
        else:
            record, clock_raw = resume_clock(contract, root, environment,
                                             environment.get("READER_CLOCK_SHA256"), args.phase)
        deadline = record["clock"]["absolute_deadline_monotonic"]
        report["clock_sha256"] = pin(clock_raw)["sha256"]
        report["absolute_deadline_monotonic"] = deadline
        report["actual_job"] = record["clock"]["actual_job"]
        with job_budget(deadline) as check:
            if args.phase == "inputs":
                root.save("actions-jobs.json", jobs_raw)
                root.save("clock.json", clock_raw)
            stage = root.mkdir(args.phase)
            observer_names = tuple(IMPLEMENTATION + "/" + name for name in (*FILES, "manifest.json"))
            if args.phase == "inputs":
                input_module = load(raws["inputs.py"], source / "inputs.py", "_current_collector_input_overlap")
                transport_module = load(raws["artifact_transport.py"], source / "artifact_transport.py",
                                        "_current_original_artifact_transport")
                pair_path = workspace / "runtime/.github/scripts/hia_native_prepare_source_pair.py"
                pair_raw = bootstrap_read(pair_path, 1 << 20)
                require(pin(pair_raw)["git_blob"] == SOURCE_PAIR_GIT,
                        "complete original source-pair Owner loader differs")
                source_pair = load(pair_raw, pair_path, "_current_collector_input_owner_loader")
                implementation = {IMPLEMENTATION + "/" + name: raw for name, raw in raws.items()}
                implementation[IMPLEMENTATION + "/manifest.json"] = manifest_raw
                implementation[".github/scripts/hia_native_prepare_source_pair.py"] = pair_raw
                result, details = input_module.run(
                    contract, readers, transport_module, source_pair, stage, deadline, workspace, temporary,
                    scope, environment, (*RUNTIME_NAMES, *observer_names), implementation)
                report["input_result"] = details
                require(result == 0, "current inputs failed; the complete first error remains in input_result")
                report["runtime_tree"] = details["runtime_tree"]
                report["runtime_implementation_before"] = details["implementation_before"]
                report["runtime_implementation_after"] = details["implementation_after"]
            else:
                inputs = completed_phase(readers, root, "inputs", environment.get("READER_INPUTS_REPORT_SHA256"), environment)
                require(inputs["clock_sha256"] == report["clock_sha256"],
                        "inputs and later original phases must share the exact same clock")
                report["actual_input_report"] = environment["READER_INPUTS_REPORT_SHA256"]
                runtime = contract.GitAuthority(workspace / "runtime", scope["runtime"],
                                               (*RUNTIME_NAMES, *observer_names), deadline, readers.read_regular)
                # Both closures belong to one frozen product commit. This union
                # still opens and hashes every complete physical file independently.
                observer = runtime
                report["runtime_tree"] = runtime.tree
                require(all(runtime.raws[IMPLEMENTATION + "/" + name] == raw for name, raw in raws.items())
                        and runtime.raws[IMPLEMENTATION + "/manifest.json"] == manifest_raw,
                        "actual compiled observer closure differs from its exact Git authority")
                contract.owner_segments(runtime.raws[contract.OWNER_PATH])
                report["runtime_implementation_before"] = runtime.rows
                report["observer_implementation_before"] = observer.rows
                if args.phase == "seal":
                    result, details = run_seal(readers, profile, runtime, arguments, raws["plan.json"], stage, deadline)
                elif args.phase == "transport":
                    result, details = run_transport(readers, runtime, arguments, root, environment)
                else:
                    result, details = run_final(readers, root, environment)
                report.update(details)
                runtime.verify()
                report["runtime_implementation_after"] = runtime.rows
                report["observer_implementation_after"] = observer.rows
            report["original_returncode"] = result
            check()
            report["phase_seconds_before_save"] = time.monotonic() - started
            report["remaining_original_job_seconds_before_save"] = deadline - time.monotonic()
            report["status"] = "COMPLETE_ORIGINAL_COLLECTOR_PHASE"
            report_raw = encoded(report)
            stage.save("report.json", report_raw)
            if args.phase == "inputs":
                append_outputs(readers, environment["GITHUB_OUTPUT"], {
                    "reader_clock_sha256": pin(clock_raw)["sha256"],
                    "reader_inputs_report_sha256": pin(report_raw)["sha256"]})
            elif args.phase == "seal":
                append_outputs(readers, environment["GITHUB_OUTPUT"], {
                    "reader_seal_report_sha256": pin(report_raw)["sha256"]})
            elif args.phase == "transport":
                append_outputs(readers, environment["GITHUB_OUTPUT"], {
                    "reader_transport_report_sha256": pin(report_raw)["sha256"]})
            check()
            # The final report is also kept in the complete original Actions log;
            # this check occurs after all original and observer artifact uploads.
            print(json.dumps(report if args.phase == "final" else {
                "profile": PROFILE, "phase": args.phase, "report": pin(report_raw),
                "status": report["status"], "original_whole_job_seconds": 900}, sort_keys=True), flush=True)
            check()
            stage.close()
            stage = None
            root.close()
            check()
    except BaseException as error:
        note(error, "original_phase_or_same_job_deadline")
    finally:
        if original_umask is not None:
            os.umask(original_umask)
        sys.argv[:], sys.path[:] = original_argv, original_path
        for directory in (stage, root):
            if directory is not None:
                try:
                    directory.close()
                except BaseException as error:
                    note(error, "final_owned_directory_close")
    if deadline is not None and time.monotonic() >= deadline:
        note(WholeJobExpired("the phase closed after its original whole-job deadline"), "after_close_deadline")
    if first is not None:
        report["status"] = "HOLD"
        # Preserve any already-written success-shaped report and the first error.
        # A later phase refuses this additional namespace; the actual exit is 1.
        try:
            held = readers.Directory(root_path)
            try:
                require([[name, list(stamp)] for _, name, _, stamp in held.chain] == root_identity,
                        "failure-record path no longer identifies the same owned job directory")
                held.save(args.phase + "-terminal-hold.json", encoded(report))
            finally:
                held.close()
        except BaseException as error:
            note(error, "failure_record_save")
        print(json.dumps(report, sort_keys=True), file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
