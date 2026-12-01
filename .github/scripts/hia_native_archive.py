"""Stream complete Unix evidence through zstd under the original tar deadline.

The retained historical diagnostic copier is reused by exact source hash. Its
archive writer and historical receipts are unchanged. This current packager
keeps every member and verifies the resulting compressed tar in a separate
bounded reader; archive completeness never changes a qualification outcome.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import time
import types

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_prepare as preparation

LEGACY_SHA256 = "02b015f79de0f7ef258546e40a9153c98f26642d6b025056593e17d788c9f57f"
ENVIRONMENT = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"}
ARCHIVE_SECONDS = 120
READBACK_SECONDS = 120
ZSTD = Path("/usr/bin/zstd")
TAR = Path("/usr/bin/tar")
SELF = Path(__file__).resolve()


def require(condition, reason):
    preparation.require(condition, reason)


def load_retention(root):
    path = root / "scripts/hia_native_failure_evidence.py"
    raw, _ = preparation.regular(root, "scripts/hia_native_failure_evidence.py")
    require(hashlib.sha256(raw).hexdigest() == LEGACY_SHA256,
            "historical diagnostic copier differs from its full source pin")
    module = types.ModuleType("hia_retained_diagnostic_copier")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def execute(name, command, output, deadline, legacy):
    started = time.monotonic_ns()
    report = {"argv": command, "cwd": str(output), "environment": ENVIRONMENT,
              "deadline_seconds": deadline, "exit_code": None, "pid": None,
              "timed_out": False, "interrupted_signal": None, "error": None,
              "cleanup": None, "complete": False, "started_unix_ns": time.time_ns()}
    owner, child = None, None
    try:
        owner = preparation.Owner()
        child = owner.launch(name, command, output, cwd=output, env=ENVIRONMENT)
        report["pid"] = child.pid
        while child.returncode is None and owner.interrupted is None:
            owner.tick()
            if time.monotonic_ns() - started >= deadline * 1_000_000_000:
                report["timed_out"] = True
                break
            time.sleep(.02)
        owner.tick()
        report["quiescent_before_cleanup"] = owner.observed_echild
    except BaseException as error:
        report["error"] = legacy.error_record(error)
    finally:
        if owner is not None:
            try:
                report["cleanup"] = owner.cleanup()
                report["interrupted_signal"] = owner.interrupted
                if child is not None:
                    report["exit_code"] = child.returncode
            except BaseException as error:
                report["cleanup"] = {"complete": False, "error": legacy.error_record(error)}
            finally:
                report["events"] = owner.events
                owner.close()
    report["finished_unix_ns"] = time.time_ns()
    report["duration_ns"] = time.monotonic_ns() - started
    for stream in ("stdout", "stderr"):
        path = output / (name + "." + stream)
        if not path.exists():
            path.write_bytes(b"")
        report[stream] = {"path": path.name, **legacy.pin(path)}
    report["complete"] = (report["exit_code"] == 0 and not report["timed_out"]
                          and report["interrupted_signal"] is None and report["error"] is None
                          and report.get("quiescent_before_cleanup") is True
                          and report["cleanup"] is not None and report["cleanup"].get("complete") is True
                          and report["stderr"]["bytes"] == 0)
    legacy.save(output / (name + ".process.json"), report)
    return report


def read_compressed(path):
    """Read all decoded tar bytes without extracting or following any member."""
    command = [str(ZSTD), "--decompress", "--stdout", "--quiet", "--", str(path)]
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=sys.stderr, env=ENVIRONMENT)
    counts = {"tar_members": 0, "regular_members": 0, "regular_logical_bytes": 0,
              "symlink_members": 0, "fifo_members": 0, "hardlink_members": 0}
    try:
        with process.stdout as stream:
            with tarfile.open(fileobj=stream, mode="r|") as archive:
                for member in archive:
                    counts["tar_members"] += 1
                    if member.isfile():
                        counts["regular_members"] += 1
                        counts["regular_logical_bytes"] += member.size
                    counts["symlink_members"] += int(member.issym())
                    counts["fifo_members"] += int(member.isfifo())
                    counts["hardlink_members"] += int(member.islnk())
            # Require the decoder to consume and validate the complete frame,
            # including bytes after tar's logical end marker.
            while stream.read(1 << 20):
                pass
    finally:
        process.wait()
    require(process.returncode == 0, "complete compressed archive decoder failed")
    print(json.dumps({"schema": "hepta.runtime.zstd-tar-readback.v1",
                      "status": "COMPLETE", "member_payloads_extracted": False, **counts},
                     sort_keys=True), flush=True)


def archive(source, output, legacy):
    target = output / "failure-evidence.tar.zst"
    paths = (SELF, Path(preparation.__file__).resolve(), Path(legacy.__file__), TAR, ZSTD)
    source_identity = {str(path): legacy.pin(path) for path in paths}
    command = [str(TAR), "--format=pax", "--create",
               "--use-compress-program=/usr/bin/zstd -1 -T2 --quiet --check",
               "--file", str(target), "--directory", str(source), "--", "."]
    report = {"encoding": "zstd", "compression_threads": 2, "compression_level": 1,
              "source_links_dereferenced": False, "fixture_permissions_changed": False,
              "complete": False, "archive": None, "source_identity": source_identity}
    require(source.resolve(strict=True) == source and stat.S_ISDIR(source.lstat().st_mode),
            "archive source must be an ordinary canonical directory")
    report["creation"] = execute("tar", command, output, ARCHIVE_SECONDS, legacy)
    if target.exists():
        report["archive"] = {"path": target.name, **legacy.pin(target)}
    if report["creation"]["complete"] and report["archive"] is not None:
        report["readback"] = execute("readback", [sys.executable, "-I", "-B", str(SELF),
                                      "--read-zstd", str(target)], output, READBACK_SECONDS, legacy)
        if report["readback"]["complete"]:
            raw = (output / "readback.stdout").read_bytes()
            summary = json.loads(raw)
            fields = {"tar_members", "regular_members", "regular_logical_bytes", "symlink_members",
                      "fifo_members", "hardlink_members"}
            require(set(summary) == fields | {"schema", "status", "member_payloads_extracted"}
                    and summary["schema"] == "hepta.runtime.zstd-tar-readback.v1"
                    and summary["status"] == "COMPLETE" and summary["member_payloads_extracted"] is False
                    and all(type(summary[key]) is int and summary[key] >= 0 for key in fields),
                    "complete archive readback result differs")
            report["member_readback"] = summary
            report["archive_after_readback"] = {"path": target.name, **legacy.pin(target)}
            report["complete"] = report["archive_after_readback"] == report["archive"]
    report["terminal_source_identity"] = {str(path): legacy.pin(path) for path in paths}
    report["complete"] = report["complete"] and report["terminal_source_identity"] == source_identity
    return report


def retain(source, output, retention_source):
    source, output = Path(source).absolute(), Path(output).absolute()
    retention_source = Path(retention_source).absolute()
    legacy = load_retention(retention_source)
    require(not output.is_relative_to(source) and not source.is_relative_to(output),
            "archive source and output must be separate directories")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink(), "fresh ordinary archive output required")
    output.mkdir(mode=0o700)
    (output / "diagnostics").mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.native-evidence-zstd.v1", "status": "INCOMPLETE",
              "source": str(source), "output": str(output), "diagnostics": {},
              "diagnostic_scan_error": None, "archive": None,
              "historical_diagnostic_copier_sha256": LEGACY_SHA256,
              "source_snapshot_guaranteed": False, "fixture_permissions_changed": False,
              "source_links_dereferenced": False, "original_failure_reclassified_as_pass": False}
    legacy.save(output / "initial.json", report)
    try:
        require(source.resolve(strict=True) == source and stat.S_ISDIR(source.lstat().st_mode),
                "archive source must be an ordinary canonical directory")
        for path in sorted(source.iterdir()):
            if path.name.endswith((".json", ".stdout", ".stderr", "-failure.txt")):
                report["diagnostics"][path.name] = legacy.copy_diagnostic(path, output / "diagnostics" / path.name)
    except (OSError, ValueError) as error:
        report["diagnostic_scan_error"] = legacy.error_record(error)
    legacy.save(output / "diagnostics.json", {"files": report["diagnostics"], "scan_error": report["diagnostic_scan_error"]})
    report["failed_checks"] = legacy.print_failure_checks(report["diagnostics"], output)
    try:
        report["archive"] = archive(source, output, legacy)
    except BaseException as error:
        report["archive_error"] = legacy.error_record(error)
    report["diagnostics_complete"] = (report["diagnostic_scan_error"] is None
                                      and all(row["complete"] for row in report["diagnostics"].values()))
    if report["diagnostics_complete"] and report["archive"] is not None and report["archive"]["complete"]:
        report["status"] = "COMPLETE"
    legacy.save(output / "manifest.json", report)
    print("HIA_ZSTD_EVIDENCE " + json.dumps(
        {"status": report["status"], "manifest": str(output / "manifest.json"),
         "diagnostics_complete": report["diagnostics_complete"],
         "archive_complete": bool(report["archive"] and report["archive"]["complete"]),
         "original_failure_reclassified_as_pass": False}, sort_keys=True), flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--retention-source", type=Path)
    parser.add_argument("--read-zstd", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if args.read_zstd is not None:
        require(args.source is None and args.output is None and args.retention_source is None,
                "readback cannot also create an archive")
        read_compressed(args.read_zstd.absolute())
        return 0
    if any(value is None for value in (args.source, args.output, args.retention_source)):
        parser.error("archive creation requires --source, --output and --retention-source")
    report = retain(args.source, args.output, args.retention_source)
    return 0 if report["status"] == "COMPLETE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
