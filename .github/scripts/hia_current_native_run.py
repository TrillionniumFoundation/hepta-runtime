"""Run the original current installed consumers on one admitted host and SSH owner.

This wrapper does not supply installation files or native success receipts. Each
unchanged consumer owns its original cold, stage, Worker and RPC deadlines. The
GitHub job's separate six-hour ceiling can still leave a retained HOLD outcome.
"""
from __future__ import annotations

import argparse
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import traceback
import types


def load_admission():
    path = Path(__file__).absolute().with_name("hia_current_native_ci.py")
    spec = importlib.util.spec_from_file_location("hia_current_native_ci", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ci = load_admission()
DEPENDENCIES = {"setuptools": "78.1.1", "wheel": "0.46.3", "z3-solver": "4.15.4.0", "jsonschema": "4.26.0"}
OBSERVATION_SECONDS = 330 * 60


def original_outputs(args):
    result = {name: getattr(args, name) for name in
              ("invocation", "prepared_sha256", "prepared_source_sha256", "toolchain_sha256", "native_sha256")}
    ci.require(result["invocation"] == os.environ["GITHUB_RUN_ID"] + "-" + os.environ["GITHUB_RUN_ATTEMPT"],
               "original Runtime outputs are not from this actual workflow invocation")
    ci.require(all(ci.hex_value(value, 64) for name, value in result.items() if name != "invocation"),
               "original Runtime successful producer outputs are incomplete")
    return {**result, "source": args.expected_runtime_source, "compiler_scope": ci.ORIGINAL_COMPILER,
            "transport": "same-run successful reusable workflow outputs",
            "independent_archive_read_by_this_wrapper": False}


def execute(argv, cwd, environment, output, name, report, publish, deadline):
    """Retain complete child streams; interruption never fabricates cleanup."""
    row = {"argv": [str(item) for item in argv], "cwd": str(cwd), "status": "RUNNING",
           "started_unix_ns": time.time_ns(), "returncode": None,
           "original_consumer_deadlines_unchanged": True, "cleanup_signals": [], "leader_reaped": False}
    report["commands"].append(row)
    publish()
    process, handle, started = None, None, time.monotonic_ns()
    try:
        with (output / (name + ".stdout")).open("xb") as stdout, (output / (name + ".stderr")).open("xb") as stderr:
            process = subprocess.Popen(row["argv"], cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
                                       stdout=stdout, stderr=stderr, start_new_session=True)
            handle = os.pidfd_open(process.pid)
            row["pid"] = process.pid
            row["pidfd_opened"] = True
            publish()
            while process.poll() is None:
                remaining = (deadline - time.monotonic_ns()) / 1_000_000_000
                if remaining <= 0:
                    raise TimeoutError("current CI aggregate observation ended; original stage deadlines were not extended")
                try:
                    process.wait(timeout=min(1, remaining))
                except subprocess.TimeoutExpired:
                    pass
            row["returncode"] = process.returncode
            ci.require(time.monotonic_ns() < deadline, "current consumer returned after aggregate observation deadline")
            row["leader_reaped"] = True
            stdout.flush()
            stderr.flush()
            os.fsync(stdout.fileno())
            os.fsync(stderr.fileno())
        row["status"] = "PASS" if row["returncode"] == 0 else "FAILED"
    except BaseException as error:
        row["status"] = "HOLD"
        row["error"] = {"type": type(error).__name__, "message": str(error)}
        if process is not None and process.poll() is None and handle is not None:
            # These signals address only the held child identity. The original
            # native owners remain responsible for their descendant custody.
            try:
                signal.pidfd_send_signal(handle, signal.SIGTERM)
                row["cleanup_signals"].append("SIGTERM_held_child_pidfd")
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                signal.pidfd_send_signal(handle, signal.SIGKILL)
                row["cleanup_signals"].append("SIGKILL_held_child_pidfd")
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    row["cleanup_unknown"] = True
            except BaseException as cleanup_error:
                row["cleanup_error"] = repr(cleanup_error)
            row["returncode"] = process.poll()
            row["leader_reaped"] = process.returncode is not None
        row["descendant_cleanup_qualified_by_wrapper"] = False
        raise
    finally:
        if handle is not None:
            os.close(handle)
        row["elapsed_ns"] = time.monotonic_ns() - started
        row["finished_unix_ns"] = time.time_ns()
        for stream in ("stdout", "stderr"):
            path = output / (name + "." + stream)
            if path.exists():
                row[stream] = {"path": str(path), **ci.read_file(path, keep=False)[0]}
        publish()
    ci.require(row["returncode"] == 0, "original current consumer failed: " + name)
    return row


def read_pass(path, schema):
    pin, raw = ci.read_file(path, 64 << 20)
    value = ci.strict_json(raw)
    ci.require(value.get("schema") == schema and value.get("status") == "PASS"
               and value.get("worker_install_result_profile") == ci.PROFILE
               and value.get("cleanup_errors") == [], "consumer did not retain its complete original PASS scope")
    return value, {"path": str(path), **pin}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("control-source", "runtime-source", "hepta", "selection", "admission", "output", "ssh-private"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-runtime-source", "invocation", "prepared-sha256", "prepared-source-sha256", "toolchain-sha256", "native-sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--allow-disposable-sshd", action="store_true", required=True)
    args = parser.parse_args(argv)
    ci.require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
               "installed current execution requires Python -I -B with assertions enabled")
    ci.require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.getuid() != 0,
               "installed current execution requires a non-root Linux x86-64 runner")
    ci.require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
               "this disposable SSH orchestration is restricted to a GitHub-hosted runner")
    os.umask(0o077)
    for name in ("control_source", "runtime_source", "hepta", "selection", "admission"):
        path = getattr(args, name).absolute()
        ci.require(path.resolve(strict=True) == path, "all admitted inputs must be canonical")
        setattr(args, name, path)
    output, private = args.output.absolute(), args.ssh_private.absolute()
    ci.require(not output.exists() and not private.exists() and output.parent.resolve(strict=True) == output.parent
               and private.parent.resolve(strict=True) == private.parent, "retain each current execution and private SSH owner separately")
    for selected in (output, private):
        ci.require(all(not selected.is_relative_to(root) for root in
                       (args.control_source, args.runtime_source, args.hepta)), "execution output would modify source")
    ci.require(not private.is_relative_to(output) and not output.is_relative_to(private),
               "temporary SSH key material must stay outside the retained execution archive")
    output.mkdir(mode=0o700)
    private.mkdir(mode=0o700)
    started = time.monotonic_ns()
    deadline = started + OBSERVATION_SECONDS * 1_000_000_000
    report = {"schema": "hepta.runtime.current-native-ci-execution.v1", "status": "HOLD", "commands": [],
              "stages": {"installed14_mode8": "NOT_RUN", "installed16_jobs": "NOT_RUN"}, "cleanup_errors": [],
              "aggregate_observation_seconds": OBSERVATION_SECONDS,
              "original_consumer_deadlines_unchanged": True,
              "whole_release_qualified": False, "production_activated": False, "historical_protocol_qualified": False}
    publish = lambda: ci.save(output / "report.json", report)
    ssh = None
    previous_handlers = {}
    try:
        for number in (signal.SIGINT, signal.SIGTERM):
            previous_handlers[number] = signal.signal(number, lambda signum, frame:
                (_ for _ in ()).throw(InterruptedError("workflow interrupted by signal " + str(signum))))
        publish()
        selection_pin, raw = ci.read_file(args.selection, 1 << 20)
        selection = ci.strict_json(raw)
        admission_pin, raw = ci.read_file(args.admission, 64 << 20)
        admitted = ci.strict_json(raw)
        ci.require(ci.encoded(ci.admit(args.control_source, args.runtime_source, args.hepta, selection)) == ci.encoded(admitted),
                   "complete source admission changed before actual current execution")
        value = selection["tuple"]
        ci.require(value["runtime_source"] == args.expected_runtime_source, "selected Runtime differs from original native gate source")
        report.update(selection=selection, selection_pin=selection_pin, admission_pin=admission_pin,
                      original_runtime_outputs=original_outputs(args), sources=admitted["sources"])
        ci.require(sys.version_info[:2] == (3, 14), "retain the current consumer's original Python 3.14 profile")
        dependencies = {name: importlib.metadata.version(name) for name in DEPENDENCIES}
        ci.require(dependencies == DEPENDENCIES, "current qualification package pins differ")
        report["environment"] = {"python": sys.version, "python_executable": sys.executable,
                                 "packages": dependencies, "host": list(os.uname()), "uid": os.getuid()}
        helper_name = "tests/hia_native_helper_mcp_integration.py"
        helper_pin, helper_raw = ci.read_file(args.runtime_source / helper_name, 1 << 20)
        ci.require(helper_pin == admitted["runtime_consumers"][helper_name], "original SSH owner source changed")
        helper = types.ModuleType("current_native_original_ssh_owner")
        helper.__file__ = str(args.runtime_source / helper_name)
        exec(compile(helper_raw, helper.__file__, "exec"), helper.__dict__)
        environment = helper.clean_environment()
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        ssh_logs = output / "ssh-owner"
        ssh_logs.mkdir(mode=0o700)
        ssh = helper.DisposableSSH(private, ssh_logs, environment)
        ssh.start()
        report["ssh_owner"] = {"source": helper_pin, "target": ssh.target,
                               "shared_by_both_consumers": True, "keys_retained_in_execution_archive": False}
        parent_output, jobs_output = output / "installed14", output / "installed16"
        common = ["--runtime-source", str(args.runtime_source), "--hepta", str(args.hepta),
                  "--expected-runtime-source", value["runtime_source"],
                  "--expected-hepta-source", value["hepta_distribution"],
                  "--worker-install-result-profile", ci.PROFILE]
        report["stages"]["installed14_mode8"] = "RUNNING"
        execute([sys.executable, "-I", "-B", args.runtime_source / ci.CONSUMERS[0], *common,
                 "--ssh-target", ssh.target, "--output", parent_output], args.runtime_source,
                ssh.env, output, "installed14", report, publish, deadline)
        _, parent_pin = read_pass(parent_output / "report.json", "hepta.runtime.current-native-installed-consumer.v1")
        report["installed14"] = parent_pin
        report["stages"]["installed14_mode8"] = "PASS"
        report["stages"]["installed16_jobs"] = "RUNNING"
        execute([sys.executable, "-I", "-B", args.runtime_source / ci.CONSUMERS[1], *common,
                 "--parent-report", parent_output / "report.json", "--parent-report-sha256", parent_pin["sha256"],
                 "--output", jobs_output], args.runtime_source, ssh.env, output, "installed16", report, publish, deadline)
        _, jobs_pin = read_pass(jobs_output / "report.json", "hepta.runtime.current-native-installed-job-control.v1")
        report["installed16"] = jobs_pin
        report["stages"]["installed16_jobs"] = "PASS"
        ci.require(ci.read_file(parent_output / "report.json", 64 << 20)[0] == {key: parent_pin[key] for key in
                   ("bytes", "sha256", "git_blob", "mode")}, "original complete parent report changed during installed16 execution")
        ci.require(ci.encoded(ci.admit(args.control_source, args.runtime_source, args.hepta, selection)) == ci.encoded(admitted),
                   "complete selected source changed during actual execution")
        report["status"] = "PASS"
    except BaseException as error:
        report.update(error={"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()})
        for stage, status in report["stages"].items():
            if status == "RUNNING":
                report["stages"][stage] = "HOLD"
    finally:
        if ssh is not None:
            try:
                report["cleanup_errors"].extend(ssh.close())
            except BaseException as error:
                report["cleanup_errors"].append(repr(error))
        for number, previous in previous_handlers.items():
            signal.signal(number, previous)
        if report["cleanup_errors"]:
            report["status"] = "HOLD"
        report["elapsed_ns"] = time.monotonic_ns() - started
        if time.monotonic_ns() >= deadline:
            report.update(status="HOLD", aggregate_deadline_exceeded=True)
        final_pin = publish()
        if report["status"] == "PASS" and time.monotonic_ns() >= deadline:
            report.update(status="HOLD", aggregate_deadline_exceeded_during_final_readback=True)
            final_pin = publish()
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"), **final_pin}, sort_keys=True), flush=True)
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
