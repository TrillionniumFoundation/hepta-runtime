#!/usr/bin/env python3
"""Retain failed CI output without following or changing owned fixture links.

Diagnostics are copied before attempting the complete tar archive. Archive
failure remains a nonzero result, with its real receipt and partial bytes kept
beside the diagnostics. This helper does not qualify a failed test as passing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time


SCHEMA = "hepta.runtime.native-failure-evidence.v1"
EXCERPT_BYTES = 4096
ARCHIVE_TIMEOUT_SECONDS = 120
TAR_TOOL = Path("/usr/bin/tar")
COMPRESSION_TOOL = Path("/usr/bin/zstd")


def encode(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2,
                       allow_nan=False) + "\n").encode()


def save(path, value):
    with path.open("xb") as stream:
        stream.write(encode(value))


def error_record(error):
    return {"type": type(error).__name__, "message": str(error)}


def metadata(value):
    return {"dev": value.st_dev, "inode": value.st_ino,
            "mode": value.st_mode, "nlink": value.st_nlink,
            "size": value.st_size, "mtime_ns": value.st_mtime_ns,
            "ctime_ns": value.st_ctime_ns}


def pin(path, *, deadline=None):
    value = path.lstat()
    if not stat.S_ISREG(value.st_mode):
        raise ValueError("expected an ordinary retained file: " + str(path))
    digest, size = hashlib.sha256(), 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            if deadline is not None:
                remaining(deadline)
            digest.update(chunk)
            size += len(chunk)
    if metadata(path.lstat()) != metadata(value) or size != value.st_size:
        raise ValueError("retained file changed while hashing: " + str(path))
    return {"bytes": size, "sha256": digest.hexdigest()}


def copy_diagnostic(source, destination):
    result = {"source": str(source), "destination": "diagnostics/" + source.name,
              "complete": False, "error": None, "copy": None}
    try:
        before = source.lstat()
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("selected diagnostic is not a regular file")
        result["source_before"] = metadata(before)
        descriptor = os.open(source, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as reader:
            if metadata(os.fstat(reader.fileno())) != metadata(before):
                raise ValueError("diagnostic changed before opening")
            with destination.open("xb") as writer:
                for chunk in iter(lambda: reader.read(1 << 20), b""):
                    writer.write(chunk)
            after = os.fstat(reader.fileno())
        result["source_after"] = metadata(source.lstat())
        result["copy"] = pin(destination)
        if (metadata(after) != metadata(before)
                or result["source_after"] != metadata(before)
                or result["copy"]["bytes"] != before.st_size):
            raise ValueError("diagnostic changed while copying")
        result["complete"] = True
    except (OSError, ValueError) as error:
        result["error"] = error_record(error)
        if destination.is_file() and not destination.is_symlink():
            result["copy"] = pin(destination)
    return result


def excerpt(path):
    size = path.stat().st_size
    with path.open("rb") as stream:
        head = stream.read(EXCERPT_BYTES)
        tail_offset = max(len(head), size - EXCERPT_BYTES)
        stream.seek(tail_offset)
        tail = stream.read(EXCERPT_BYTES)
    return {"encoding": "UTF-8 with backslash replacement; JSON escaped",
            "head_offset": 0, "head_bytes": len(head),
            "head": head.decode("utf-8", "backslashreplace"),
            "tail_offset": tail_offset, "tail_bytes": len(tail),
            "tail": tail.decode("utf-8", "backslashreplace"),
            "truncated": len(head) + len(tail) < size,
            "omitted_bytes": max(0, tail_offset - len(head))}


def print_failure_checks(diagnostics, output):
    summaries = []
    for name, item in diagnostics.items():
        if not name.endswith(".json") or not item["complete"]:
            continue
        try:
            report = json.loads((output / item["destination"]).read_bytes())
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(report, dict) or not isinstance(report.get("checks"), list):
            continue
        for check in report["checks"]:
            if not isinstance(check, dict):
                continue
            failed = (bool(check.get("start_error")) or check.get("timed_out") is True
                      or (type(check.get("exit_code")) is int and check["exit_code"] != 0))
            if not failed:
                continue
            summary = {"source_report": name, "check": check.get("name"),
                       "exit_code": check.get("exit_code"), "timed_out": check.get("timed_out"),
                       "start_error": check.get("start_error"), "streams": {}}
            check_name = check.get("name")
            for stream in ("stdout", "stderr"):
                stream_name = str(check_name) + "." + stream
                retained = diagnostics.get(stream_name)
                if retained is None or not retained["complete"]:
                    summary["streams"][stream] = {"complete": False, "retained": retained}
                    continue
                actual = retained["copy"]
                summary["streams"][stream] = {
                    "complete": True, "retained_path": retained["destination"], **actual,
                    "recorded_hash_matches": actual["sha256"] == check.get(stream + "_sha256"),
                    "recorded_size_matches": actual["bytes"] == check.get(stream + "_bytes"),
                    "excerpt": excerpt(output / retained["destination"])}
            summaries.append(summary)
            # A single escaped JSON line cannot inject a GitHub workflow command.
            print("HIA_FAILED_CHECK " + json.dumps(summary, ensure_ascii=True, sort_keys=True), flush=True)
    return summaries


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise subprocess.TimeoutExpired("complete evidence archive", ARCHIVE_TIMEOUT_SECONDS)
    return seconds


def reap(process):
    if process is None:
        return
    if process.poll() is None:
        process.kill()
    process.wait()


def inspect_archive(target, output, environment, deadline, *, input_stream=None):
    """Consume every member through EOF and require the complete frame checksum."""
    argv = [str(COMPRESSION_TOOL), "--quiet", "--decompress", "--stdout"]
    if input_stream is None:
        argv.extend(["--", str(target)])
    reader_argv = [str(TAR_TOOL), "--list", "--verbose", "--numeric-owner", "--full-time",
                   "--quoting-style=c", "--ignore-zeros", "--file=-"]
    result = {"argv": argv, "reader_argv": reader_argv, "pid": None, "reader_pid": None,
              "exit_code": None, "reader_exit_code": None, "complete": False,
              "timed_out": False, "error": None,
              "input": "retained compressed stream" if input_stream is not None else target.name}
    process = reader = None
    started = time.monotonic_ns()
    try:
        with (output / "archive-readback.stderr").open("xb") as stderr, \
                (output / "archive-members.stdout").open("xb") as listing, \
                (output / "archive-members.stderr").open("xb") as reader_stderr:
            try:
                process = subprocess.Popen(argv, cwd=output, env=environment,
                                           stdin=input_stream if input_stream is not None else subprocess.DEVNULL,
                                           stdout=subprocess.PIPE, stderr=stderr, start_new_session=True)
                result["pid"] = process.pid
            finally:
                if input_stream is not None:
                    input_stream.close()
            try:
                # --ignore-zeros keeps reading after tar end markers, through
                # decoder EOF. A truncated frame cannot hide after a valid tar.
                # C quoting keeps each original Unix name on one listing line.
                reader = subprocess.Popen(reader_argv, cwd=output, env=environment,
                                          stdin=process.stdout, stdout=listing, stderr=reader_stderr,
                                          start_new_session=True)
                result["reader_pid"] = reader.pid
            finally:
                process.stdout.close()
            reader.wait(timeout=remaining(deadline))
            process.wait(timeout=remaining(deadline))
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        result["error"] = error_record(error)
        result["timed_out"] = isinstance(error, subprocess.TimeoutExpired)
    finally:
        for child in (reader, process):
            if child is not None and child.poll() is None:
                child.kill()
        for child in (reader, process):
            reap(child)
        if process is not None:
            if process.stdout is not None:
                process.stdout.close()
            result["exit_code"] = process.returncode
        if reader is not None:
            result["reader_exit_code"] = reader.returncode
    result["duration_ns"] = time.monotonic_ns() - started
    for key, filename in (("stderr", "archive-readback.stderr"),
                          ("reader_stderr", "archive-members.stderr"),
                          ("member_listing", "archive-members.stdout")):
        path = output / filename
        if not path.exists():
            path.write_bytes(b"")
        result[key] = {"path": path.name, **pin(path)}
    result["complete"] = (result["exit_code"] == 0 and result["reader_exit_code"] == 0
                          and result["error"] is None and not result["timed_out"]
                          and result["stderr"]["bytes"] == 0 and result["reader_stderr"]["bytes"] == 0)
    if result["complete"]:
        members = symlinks = fifos = hardlinks = regulars = logical_bytes = 0
        with (output / "archive-members.stdout").open("rb") as listing:
            for line in listing:
                remaining(deadline)
                members += 1
                symlinks += line.startswith(b"l")
                fifos += line.startswith(b"p")
                hardlinks += line.startswith(b"h")
                if line.startswith(b"-"):
                    fields = line.split(None, 3)
                    if len(fields) != 4 or not fields[2].isdigit():
                        raise ValueError("complete regular archive member extent is missing")
                    regulars += 1
                    logical_bytes += int(fields[2])
        result.update(tar_members=members, symlink_members=symlinks, fifo_members=fifos,
                      hardlink_members=hardlinks, regular_members=regulars,
                      regular_logical_bytes=logical_bytes)
    return result


def copy_archive_stream(output):
    """Retain and hash exactly the compressed bytes forwarded to the decoder."""
    output = Path(output).absolute()
    if output.resolve(strict=True) != output or not output.is_dir():
        raise ValueError("ordinary archive output directory required")
    target = output / "failure-evidence.tar.zst"
    result = {"schema": "hepta.runtime.archive-stream-copy.v1", "pid": os.getpid(),
              "archive": target.name, "complete": False, "bytes": 0, "sha256": None, "error": None}
    digest = hashlib.sha256()
    try:
        with target.open("xb", buffering=0) as writer:
            while True:
                chunk = sys.stdin.buffer.read1(1 << 20)
                if not chunk:
                    break
                view = memoryview(chunk)
                while view:
                    written = writer.write(view)
                    if not written:
                        raise OSError("archive write made no progress")
                    view = view[written:]
                sys.stdout.buffer.write(chunk)
                digest.update(chunk)
                result["bytes"] += len(chunk)
            sys.stdout.buffer.flush()
        result["complete"] = True
    except (OSError, ValueError) as error:
        result["error"] = error_record(error)
        print("HIA_ARCHIVE_STREAM_ERROR " + json.dumps(result["error"], sort_keys=True),
              file=sys.stderr, flush=True)
    result["sha256"] = digest.hexdigest()
    save(output / "archive-stream-copy.json", result)
    return 0 if result["complete"] else 1


def verify_stream_copy(target, output, deadline, writer_pid):
    receipt = output / "archive-stream-copy.json"
    raw = receipt.read_bytes()
    row = json.loads(raw)
    if (not isinstance(row, dict)
            or set(row) != {"schema", "pid", "archive", "complete", "bytes", "sha256", "error"}
            or row["schema"] != "hepta.runtime.archive-stream-copy.v1"
            or row["pid"] != writer_pid or row["archive"] != target.name
            or row["complete"] is not True or row["error"] is not None):
        raise ValueError("complete owned archive stream copy is missing")
    actual = pin(target, deadline=deadline)
    if actual != {key: row[key] for key in ("bytes", "sha256")}:
        raise ValueError("retained archive differs from the fully decoded compressed stream")
    receipt_pin = pin(receipt, deadline=deadline)
    if receipt_pin != {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}:
        raise ValueError("archive stream copy receipt changed during verification")
    return {"path": target.name, **actual}, {
        "receipt": {"path": receipt.name, **receipt_pin}, "record": row}


def archive(source, output):
    target = output / "failure-evidence.tar.zst"
    argv = [str(TAR_TOOL), "--format=pax", "--blocking-factor=2048", "--create", "--file", "-",
            "--directory", str(source), "--", "."]
    compression_argv = [str(COMPRESSION_TOOL), "--quiet", "--compress", "--stdout",
                        "--threads=2", "--fast=1", "--check"]
    python = Path(sys.executable).resolve(strict=True)
    script = Path(__file__).resolve(strict=True)
    copy_argv = [str(python), "-I", "-B", str(script), "--copy-archive-stream", "--output", str(output)]
    environment = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"}
    result = {"argv": argv, "compressor_argv": compression_argv, "stream_copy_argv": copy_argv,
              "cwd": str(output), "environment": environment,
              "archive_format": "pax tar in a lossless zstd frame",
              "deadline_seconds": ARCHIVE_TIMEOUT_SECONDS, "pid": None,
              "compressor_pid": None, "stream_copy_pid": None, "exit_code": None,
              "compressor_exit_code": None, "stream_copy_exit_code": None,
              "timed_out": False, "error": None, "interrupted_signal": None,
              "source_links_dereferenced": False, "fixture_permissions_changed": False,
              "stdout": {"kind": "pipe", "consumer": "compressor", "retained_path": target.name},
              "complete": False, "archive": None, "readback": None, "stream_copy": None,
              "retained_archive_matches_decoded_stream": False}
    started = time.monotonic_ns()
    deadline = time.monotonic() + ARCHIVE_TIMEOUT_SECONDS
    result["started_unix_ns"] = time.time_ns()
    process = compressor = writer = None
    handlers = {}

    def interrupted(signum, _frame):
        result["interrupted_signal"] = signum
        raise InterruptedError("complete evidence archive interrupted by signal " + str(signum))

    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            handlers[signum] = signal.signal(signum, interrupted)
        if source.resolve(strict=True) != source or not stat.S_ISDIR(source.lstat().st_mode):
            raise ValueError("archive source must be an existing canonical directory")
        result["tool"] = {"path": str(TAR_TOOL), **pin(TAR_TOOL, deadline=deadline)}
        result["compressor_tool"] = {"path": str(COMPRESSION_TOOL),
                                     **pin(COMPRESSION_TOOL, deadline=deadline)}
        result["stream_copy_tool"] = {
            "python": {"path": str(python), **pin(python, deadline=deadline)},
            "script": {"path": str(script), **pin(script, deadline=deadline)}}
        with (output / "tar.stderr").open("xb") as stderr, \
                (output / "compression.stderr").open("xb") as compression_stderr, \
                (output / "archive-stream-copy.stderr").open("xb") as copy_stderr:
            process = subprocess.Popen(argv, cwd=output, env=environment, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=stderr, start_new_session=True)
            result["pid"] = process.pid
            try:
                compressor = subprocess.Popen(compression_argv, cwd=output, env=environment,
                                              stdin=process.stdout, stdout=subprocess.PIPE,
                                              stderr=compression_stderr, start_new_session=True)
                result["compressor_pid"] = compressor.pid
            finally:
                process.stdout.close()
            try:
                writer = subprocess.Popen(copy_argv, cwd=output, env=environment,
                                          stdin=compressor.stdout, stdout=subprocess.PIPE,
                                          stderr=copy_stderr, start_new_session=True)
                result["stream_copy_pid"] = writer.pid
            finally:
                compressor.stdout.close()
            # Decode the very stream being retained, while its producer still
            # runs. The writer independently hashes that stream; below we read
            # and hash the complete actual file and require an exact match.
            result["readback"] = inspect_archive(target, output, environment, deadline,
                                                input_stream=writer.stdout)
            if result["interrupted_signal"] is not None:
                raise InterruptedError("complete evidence archive interrupted by signal "
                                       + str(result["interrupted_signal"]))
            for child in (process, compressor, writer):
                child.wait(timeout=remaining(deadline))
        result["pipeline_duration_ns"] = time.monotonic_ns() - started
        if result["readback"]["timed_out"]:
            result["timed_out"] = True
        if result["readback"]["complete"]:
            for key in ("tar_members", "symlink_members", "fifo_members",
                        "hardlink_members", "regular_members", "regular_logical_bytes"):
                result[key] = result["readback"][key]
        else:
            result["archive_read_error"] = result["readback"]["error"] or {
                "type": "ArchiveReadbackFailure", "message": "decoder did not complete cleanly"}
        result["archive"], result["stream_copy"] = verify_stream_copy(
            target, output, deadline, writer.pid)
        result["retained_archive_matches_decoded_stream"] = True
        result["tool_after"] = {"path": str(TAR_TOOL), **pin(TAR_TOOL, deadline=deadline)}
        result["compressor_tool_after"] = {"path": str(COMPRESSION_TOOL),
                                           **pin(COMPRESSION_TOOL, deadline=deadline)}
        result["stream_copy_tool_after"] = {
            "python": {"path": str(python), **pin(python, deadline=deadline)},
            "script": {"path": str(script), **pin(script, deadline=deadline)}}
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        result["error"] = error_record(error)
        result["timed_out"] = result["timed_out"] or isinstance(error, subprocess.TimeoutExpired)
    finally:
        # Every stage is a direct owned child. The decoder is reaped inside
        # inspect_archive; always close and reap the three remaining stages.
        for child in (process, compressor, writer):
            if child is not None and child.poll() is None:
                child.kill()
        for child in (process, compressor, writer):
            if child is not None and child.stdout is not None:
                child.stdout.close()
            reap(child)
        if process is not None:
            result["exit_code"] = process.returncode
        if compressor is not None:
            result["compressor_exit_code"] = compressor.returncode
        if writer is not None:
            result["stream_copy_exit_code"] = writer.returncode
        for signum, handler in handlers.items():
            signal.signal(signum, handler)
    result["finished_unix_ns"] = time.time_ns()
    result["duration_ns"] = time.monotonic_ns() - started
    for name, filename in (("stderr", "tar.stderr"), ("compressor_stderr", "compression.stderr"),
                           ("stream_copy_stderr", "archive-stream-copy.stderr")):
        path = output / filename
        if not path.exists():
            path.write_bytes(b"")
        result[name] = {"path": path.name, **pin(path)}
    # Failure retention may hash a partial frame after the qualification
    # deadline. These bytes remain explicitly incomplete evidence.
    if target.exists() and result["archive"] is None:
        result["archive"] = {"path": target.name, **pin(target)}
    # GNU tar can warn about an omitted socket while returning zero. Such a
    # package is incomplete too; no warning, failed stage or checksum is ignored.
    result["complete"] = (result["exit_code"] == 0 and result["compressor_exit_code"] == 0
                          and result["stream_copy_exit_code"] == 0
                          and not result["timed_out"] and result["error"] is None
                          and result["interrupted_signal"] is None
                          and result["archive"] is not None
                          and result["readback"] is not None and result["readback"]["complete"]
                          and result["retained_archive_matches_decoded_stream"]
                          and "archive_read_error" not in result
                          and result["stderr"]["bytes"] == 0
                          and result["compressor_stderr"]["bytes"] == 0
                          and result["stream_copy_stderr"]["bytes"] == 0
                          and result.get("tool_after") == result.get("tool")
                          and result.get("compressor_tool_after") == result.get("compressor_tool")
                          and result.get("stream_copy_tool_after") == result.get("stream_copy_tool"))
    save(output / "tar.process.json", result)
    return result


def retain(source, output):
    source, output = Path(source).absolute(), Path(output).absolute()
    if output.is_relative_to(source) or source.is_relative_to(output):
        raise ValueError("failure package and source must be separate directories")
    if output.resolve(strict=False) != output:
        raise ValueError("failure package path has a symlink ancestor")
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    if output.resolve(strict=True) != output:
        raise ValueError("failure package path has a symlink ancestor")
    (output / "diagnostics").mkdir(mode=0o700)
    report = {"schema": SCHEMA, "status": "INCOMPLETE", "source": str(source),
              "output": str(output), "diagnostics": {}, "diagnostic_scan_error": None,
              "archive": None, "failed_checks": [], "source_snapshot_guaranteed": False,
              "fixture_permissions_changed": False, "source_links_dereferenced": False,
              "original_failure_reclassified_as_pass": False}
    save(output / "initial.json", report)
    try:
        if source.resolve(strict=True) != source or not stat.S_ISDIR(source.lstat().st_mode):
            raise ValueError("failure source must be an existing canonical directory")
        for path in sorted(source.iterdir()):
            selected = path.name.endswith((".json", ".stdout", ".stderr", "-failure.txt"))
            if selected:
                report["diagnostics"][path.name] = copy_diagnostic(path, output / "diagnostics" / path.name)
    except (OSError, ValueError) as error:
        report["diagnostic_scan_error"] = error_record(error)
    save(output / "diagnostics.json", {"files": report["diagnostics"],
                                       "scan_error": report["diagnostic_scan_error"]})
    report["failed_checks"] = print_failure_checks(report["diagnostics"], output)
    report["archive"] = archive(source, output)
    diagnostics_complete = (report["diagnostic_scan_error"] is None
                            and all(row["complete"] for row in report["diagnostics"].values()))
    report["diagnostics_complete"] = diagnostics_complete
    if diagnostics_complete and report["archive"]["complete"]:
        report["status"] = "COMPLETE"
    save(output / "manifest.json", report)
    print("HIA_FAILURE_EVIDENCE " + json.dumps({
        "status": report["status"], "manifest": str(output / "manifest.json"),
        "diagnostics_complete": diagnostics_complete, "archive_complete": report["archive"]["complete"],
        "tar_exit_code": report["archive"]["exit_code"],
        "original_failure_reclassified_as_pass": False}, sort_keys=True), flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--copy-archive-stream", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    os.umask(0o077)
    if args.copy_archive_stream:
        if args.source is not None:
            parser.error("stream copying does not accept a source directory")
        return copy_archive_stream(args.output)
    if args.source is None:
        parser.error("--source is required")
    report = retain(args.source, args.output)
    return 0 if report["status"] == "COMPLETE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
