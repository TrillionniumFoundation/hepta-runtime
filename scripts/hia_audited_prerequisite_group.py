#!/usr/bin/env python3
"""Collect four independent original prerequisite processes and admit each result.

The existing 60-minute workflow job remains authoritative. Original shell
bodies, environment fields, selectors, private evidence roots and inner limits
are unchanged. The first original step joins all four processes. Each original
step then admits only its own original exit status from the pinned receipt.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

SCHEMA = "hepta.runtime.audited-prerequisite-processes.v1"
CLEANUP_SECONDS = 3
SUITES = (
    ("complete_pipeline_api", "tests.test_hia_complete_pipeline_source.CompletePipelineNativeTests",
     "HEPTA_HIA_CORE_MODULE_GRAPH_COLD_REPORT", "HEPTA_HIA_COMPLETE_PIPELINE_SOURCE_EVIDENCE",
     "hia-complete-pipeline-api", "complete-pipeline-api.log"),
    ("complete_pipeline_agent", "tests.test_hia_complete_pipeline_agent.CompletePipelineAgentNativeTests",
     "HEPTA_HIA_CORE_MODULE_GRAPH_COLD_REPORT", "HEPTA_HIA_COMPLETE_PIPELINE_AGENT_EVIDENCE",
     "hia-complete-pipeline-agent", "complete-pipeline-agent.log"),
    ("typed_installed", "tests.test_hia_typed_workspace_installed_pipeline.TypedWorkspaceInstalledNativeTests",
     "HEPTA_HIA_TYPED_WORKSPACE_INSTALLED_COLD_REPORT", "HEPTA_HIA_TYPED_WORKSPACE_INSTALLED_FIXTURE_EVIDENCE",
     "hia-typed-workspace-installed", "typed-installed-tests.log"),
    ("typed_agent", "tests.test_hia_typed_workspace_agent.TypedWorkspaceAgentNativeTests",
     "HEPTA_HIA_TYPED_WORKSPACE_AGENT_COLD_REPORT", "HEPTA_HIA_TYPED_WORKSPACE_AGENT_FIXTURE_EVIDENCE",
     "hia-typed-workspace-agent", "typed-agent-tests.log"),
)


def require(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def identity(value):
    return [getattr(value, name) for name in (
        "st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
        "st_size", "st_mtime_ns", "st_ctime_ns")]


def file_record(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "canonical captured file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                "single-link captured ordinary file")
        digest, total = hashlib.sha256(), 0
        while True:
            block = os.read(fd, 1 << 20)
            if not block:
                break
            digest.update(block)
            total += len(block)
        after = os.fstat(fd)
        require(identity(before) == identity(after) == identity(path.lstat())
                and total == before.st_size, "captured file changed during complete read")
        return {"path": str(path), "bytes": total, "sha256": digest.hexdigest(),
                "native9": identity(after)}
    finally:
        os.close(fd)


def write_new(path, raw):
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    result = file_record(path)
    require(result["bytes"] == len(raw)
            and result["sha256"] == hashlib.sha256(raw).hexdigest(), "complete new-file readback")
    return result


def job_identity(environment):
    result = {key: environment[key] for key in (
        "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA", "HEPTA_SOURCE_SHA")}
    require(all(re.fullmatch(r"[1-9][0-9]*", result[key]) for key in (
        "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT")), "actual run and attempt")
    require(all(re.fullmatch(r"[0-9a-f]{40}", result[key]) for key in (
        "GITHUB_SHA", "HEPTA_SOURCE_SHA")), "actual immutable source identities")
    return result


def plans(core, temporary):
    core, temporary = Path(core), Path(temporary)
    require(core.is_absolute() and core.resolve(strict=True) == core
            and temporary.is_absolute() and temporary.resolve(strict=True) == temporary,
            "canonical original working and temporary directories")
    return [{"label": label, "cwd": str(core), "declared_environment": {
                cold: str(temporary / "hia-common-cold.json"),
                evidence: str(temporary / evidence_name)},
             "body": "set -euo pipefail\numask 077\n"
                     + "python -I -B tools/run_hia_unittest_gate.py " + selector
                     + ' 2>&1 | tee "$RUNNER_TEMP/hia-common-stage/' + log + '"\n',
             "original_log": str(temporary / "hia-common-stage" / log)}
            for label, selector, cold, evidence, evidence_name, log in SUITES]


def group_exists(pgid):
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False


def execute_group(specifications, output, environment):
    """Join every original direct child under one shared three-second cleanup.

    waitid(WNOWAIT) keeps each observed terminal leader PID reserved until its
    original group has received cleanup. No signal is sent after reaping a
    leader. Inner owners retain custody of descendants in their own sessions;
    this receipt covers these four direct leaders and their original groups.
    """
    output = Path(output)
    output.mkdir(mode=0o700, exist_ok=False)
    started = time.monotonic()
    notices, errors, processes, rows = [], [], [], []
    previous = {}
    for number in (signal.SIGINT, signal.SIGTERM):
        previous[number] = signal.getsignal(number)
        signal.signal(number, lambda signum, frame: notices.append(signum))
    local_keys = {key for suite in SUITES for key in (suite[2], suite[3])}
    try:
        for spec in specifications:
            row = {"plan": spec, "pid": None, "pgid": None, "terminal": None,
                   "returncode": None, "errors": [], "leader_reaped": False,
                   "group_absent": False, "leader_owned": False}
            rows.append(row)
            row_directory = output / spec["label"]
            row_directory.mkdir(mode=0o700)
            row["script"] = write_new(row_directory / "original.sh", spec["body"].encode())
            row["argv"] = ["/usr/bin/bash", "--noprofile", "--norc", "-e", "-o", "pipefail",
                           str(row_directory / "original.sh")]
            stdout = (row_directory / "stdout").open("xb")
            stderr = (row_directory / "stderr").open("xb")
            try:
                if notices:
                    row["errors"].append("cancelled before launch")
                    continue
                child_environment = dict(environment)
                for key in local_keys:
                    child_environment.pop(key, None)
                child_environment.update(spec["declared_environment"])
                row["started_monotonic"] = time.monotonic()
                try:
                    child = subprocess.Popen(row["argv"], cwd=spec["cwd"], env=child_environment,
                                             stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                             start_new_session=True)
                except BaseException as error:
                    row["errors"].append(type(error).__name__ + ": " + str(error))
                    continue
                row["pid"] = row["pgid"] = child.pid
                row["leader_owned"] = True
                processes.append((child, row))
            finally:
                stdout.close()
                stderr.close()
        while not notices:
            pending = False
            for child, row in processes:
                if row["terminal"] is not None or row["errors"]:
                    continue
                try:
                    observed = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    if observed is None:
                        pending = True
                    else:
                        row["terminal"] = {"si_pid": observed.si_pid, "si_code": observed.si_code,
                                           "si_status": observed.si_status,
                                           "observed_monotonic": time.monotonic()}
                except ChildProcessError as error:
                    row["leader_owned"] = False
                    row["errors"].append(type(error).__name__ + ": " + str(error))
                except BaseException as error:
                    row["errors"].append(type(error).__name__ + ": " + str(error))
            if not pending:
                break
            time.sleep(0.01)
    except BaseException as error:
        errors.append(type(error).__name__ + ": " + str(error))
    finally:
        cleanup_started = time.monotonic()
        cleanup_deadline = cleanup_started + CLEANUP_SECONDS
        for child, row in processes:
            try:
                if not row["leader_owned"]:
                    raise RuntimeError("direct leader ownership was lost")
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except BaseException as error:
                row["errors"].append("cleanup signal: " + type(error).__name__ + ": " + str(error))
        for child, row in processes:
            try:
                remaining = cleanup_deadline - time.monotonic()
                require(remaining > 0, "one shared cleanup deadline expired")
                row["returncode"] = child.wait(timeout=remaining)
                row["leader_reaped"] = True
                row["leader_owned"] = False
            except BaseException as error:
                row["errors"].append("cleanup wait: " + type(error).__name__ + ": " + str(error))
        while time.monotonic() < cleanup_deadline:
            pending = False
            for child, row in processes:
                try:
                    row["group_absent"] = not group_exists(child.pid)
                except BaseException as error:
                    row["errors"].append("group observation: " + type(error).__name__ + ": " + str(error))
                pending |= not row["group_absent"]
            if not pending:
                break
            time.sleep(min(0.01, max(0, cleanup_deadline - time.monotonic())))
        cleanup_elapsed = time.monotonic() - cleanup_started
        echild = False
        try:
            os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            echild = True
        except BaseException as error:
            errors.append("final child observation: " + type(error).__name__ + ": " + str(error))
        if not echild:
            errors.append("direct child ownership did not close with ECHILD")
        if cleanup_elapsed >= CLEANUP_SECONDS:
            errors.append("shared cleanup deadline exceeded")
        for row in rows:
            for stream in ("stdout", "stderr"):
                try:
                    row[stream] = file_record(output / row["plan"]["label"] / stream)
                except BaseException as error:
                    row["errors"].append(stream + " capture: " + type(error).__name__ + ": " + str(error))
            try:
                require(file_record(row["script"]["path"]) == row["script"], "original script changed")
            except BaseException as error:
                row["errors"].append("script closure: " + type(error).__name__ + ": " + str(error))
        for number, handler in previous.items():
            signal.signal(number, handler)
    return {"schema": SCHEMA, "signals": notices, "errors": errors, "rows": rows,
            "cleanup_seconds": CLEANUP_SECONDS, "cleanup_elapsed": cleanup_elapsed,
            "echild": echild, "elapsed": time.monotonic() - started,
            "historical_descendant_inventory_complete": False}


def admit_result(report, specifications, label):
    require(report["schema"] == SCHEMA and report["signals"] == [] and report["errors"] == []
            and report["cleanup_seconds"] == CLEANUP_SECONDS
            and report["cleanup_elapsed"] < CLEANUP_SECONDS and report["echild"] is True,
            "complete original group collection and cleanup")
    require([row["plan"] for row in report["rows"]] == specifications,
            "exact four original commands and independent environments")
    for row in report["rows"]:
        require(row["pid"] is None or (
                    row["leader_reaped"] is True and row["leader_owned"] is False
                    and row["group_absent"] is True), "every launched original group closed")
        for key in ("script", "stdout", "stderr"):
            require(file_record(row[key]["path"]) == row[key], "retained original " + key + " changed")
    selected = [row for row in report["rows"] if row["plan"]["label"] == label]
    require(len(selected) == 1, "one exact original suite result")
    row = selected[0]
    require(row["errors"] == [] and row["leader_reaped"] is True and row["group_absent"] is True
            and type(row["returncode"]) is int and row["terminal"] is not None
            and row["terminal"]["si_pid"] == row["pid"] == row["pgid"]
            and row["terminal"]["si_code"] == os.CLD_EXITED
            and row["terminal"]["si_status"] == row["returncode"],
            "original suite has no independently completed exit")
    return row["returncode"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("run", "result"))
    parser.add_argument("--suite", choices=tuple(row[0] for row in SUITES), required=True)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--temporary", type=Path, required=True)
    parser.add_argument("--expected-report-sha256")
    args = parser.parse_args(argv)
    os.umask(0o077)
    require(sys.platform == "linux", "original Linux qualification runner")
    environment = dict(os.environ)
    identity_before = job_identity(environment)
    source_before = file_record(Path(__file__).resolve())
    specifications = plans(args.core, args.temporary)
    output = args.temporary / "hia-common-stage" / "prerequisite-processes"
    report_path = output / "REPORT.json"
    if args.operation == "run":
        require(args.suite == "complete_pipeline_api" and args.expected_report_sha256 is None,
                "only the first original prerequisite starts the four processes")
        report = execute_group(specifications, output, environment)
        report["job_identity"] = identity_before
        report["source_before"] = source_before
        report["source_after"] = file_record(Path(__file__).resolve())
        require(report["source_after"] == source_before, "dispatcher source changed")
        receipt = write_new(report_path, encoded(report))
        with open(environment["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            stream.write("prerequisites_sha256=" + receipt["sha256"] + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        expected = receipt["sha256"]
    else:
        require(args.suite != "complete_pipeline_api" and args.expected_report_sha256 is not None
                and re.fullmatch(r"[0-9a-f]{64}", args.expected_report_sha256),
                "later original steps require the first step's complete receipt pin")
        expected = args.expected_report_sha256
    receipt = file_record(report_path)
    require(receipt["sha256"] == expected, "published complete prerequisite receipt differs")
    report = json.loads(report_path.read_bytes())
    require(report["job_identity"] == identity_before
            and report["source_before"] == report["source_after"] == source_before,
            "same source and original workflow run/attempt")
    result = admit_result(report, specifications, args.suite)
    selected = next(row for row in report["rows"] if row["plan"]["label"] == args.suite)
    for key, destination in (("stdout", sys.stdout.buffer), ("stderr", sys.stderr.buffer)):
        with open(selected[key]["path"], "rb") as stream:
            while True:
                block = stream.read(1 << 20)
                if not block:
                    break
                destination.write(block)
        destination.flush()
    require(admit_result(report, specifications, args.suite) == result,
            "complete retained original streams final readback")
    require(file_record(report_path) == receipt
            and file_record(Path(__file__).resolve()) == source_before,
            "complete receipt and dispatcher final readback")
    return result


if __name__ == "__main__":
    raise SystemExit(main())
