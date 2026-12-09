"""Own the one complete compressed archive pipeline within its original bound.

The canonical writer retains every Unix member and streams tar, zstd, an
exclusive file/hash copier, independent decoder and complete tar reader inside
one 120 second deadline. This outer pidfd/subreaper owns its separate sessions.
The historical copier and current writer are admitted by distinct full source
identities; no historical receipt is relabelled.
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
ZSTD = Path("/usr/bin/zstd")
TAR = Path("/usr/bin/tar")
SELF = Path(__file__).resolve()
ROOT = SELF.parents[2]
CURRENT_ARCHIVE = "scripts/hia_native_failure_evidence.py"
CURRENT_ARCHIVE_PIN = {'bytes': 26367, 'sha256': '1c5b3dfc7d434008e9472f427de0ae3b0e8b488980ba7d5528b4d502d6ba437a'}


def load_current(root=None):
    root = ROOT if root is None else Path(root).absolute()
    raw, _ = preparation.regular(root, CURRENT_ARCHIVE)
    require({"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} == CURRENT_ARCHIVE_PIN,
            "canonical complete archive source differs from its fixed input")
    module = types.ModuleType("hia_current_complete_archive")
    module.__file__ = str(root / CURRENT_ARCHIVE)
    exec(compile(raw, module.__file__, "exec"), module.__dict__)
    require(module.ARCHIVE_TIMEOUT_SECONDS == ARCHIVE_SECONDS,
            "canonical archive deadline changed")
    return module


def require(condition, reason):
    preparation.require(condition, reason)


def load_retention(root):
    path = root / "scripts/hia_native_failure_evidence.py"
    raw, _ = preparation.regular(root, "scripts/hia_native_failure_evidence.py")
    actual = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    require(actual["sha256"] == LEGACY_SHA256 or actual == CURRENT_ARCHIVE_PIN,
            "diagnostic copier differs from its complete historical or reviewed current input")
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
    """Use the canonical writer once; its decoder shares the same 120 seconds."""
    began = time.monotonic()
    deadline = began + ARCHIVE_SECONDS
    canonical = load_current()
    paths = (SELF, Path(preparation.__file__).resolve(), Path(legacy.__file__),
             Path(canonical.__file__), TAR, ZSTD)
    source_identity = {str(path): legacy.pin(path) for path in paths}
    report = {"encoding": "zstd", "compression_threads": 2, "compression_fast_level": 1,
              "source_links_dereferenced": False, "fixture_permissions_changed": False,
              "complete": False, "archive": None, "source_identity": source_identity,
              "shared_creation_and_readback_deadline_seconds": ARCHIVE_SECONDS}
    require(source.resolve(strict=True) == source and stat.S_ISDIR(source.lstat().st_mode),
            "archive source must be an ordinary canonical directory")
    allowance = deadline - time.monotonic()
    require(allowance > 0, "archive source admission exhausted the original deadline")
    command = [sys.executable, "-I", "-B", str(SELF), "--archive-worker",
               "--source", str(source), "--output", str(output)]
    report["ownership"] = execute("archive-owner", command, output, allowance, legacy)
    report["creation"] = report["ownership"]
    target = output / "failure-evidence.tar.zst"
    physical = output / "tar.process.json"
    if physical.is_file():
        row = json.loads(physical.read_bytes())
        report["canonical_pipeline"] = row
        report["creation"] = row
        report["archive"] = row.get("archive")
        report["readback"] = row.get("readback")
        if report["ownership"]["complete"]:
            worker = json.loads((output / "archive-owner.stdout").read_bytes())
            require(worker == {"status": "COMPLETE" if row["complete"] else "INCOMPLETE",
                                "canonical_process": legacy.pin(physical)},
                    "actual archive worker output names another complete process receipt")
            require(row["deadline_seconds"] == ARCHIVE_SECONDS
                    and row["retained_archive_matches_decoded_stream"] is True,
                    "canonical archive did not bind its complete independently decoded file")
            if row["complete"]:
                fields = ("tar_members", "regular_members", "regular_logical_bytes",
                          "symlink_members", "fifo_members", "hardlink_members")
                report["member_readback"] = {"schema": "hepta.runtime.zstd-tar-readback.v1",
                    "status": "COMPLETE", "member_payloads_extracted": False,
                    **{name: row["readback"][name] for name in fields}}
                report["complete"] = True
    elif target.exists():
        # Keep partial bytes when cancellation prevents a complete receipt.
        report["partial_archive"] = {"path": target.name, "bytes": target.stat().st_size,
                                     "sha256": None, "complete": False}
    report["terminal_source_identity"] = {str(path): legacy.pin(path) for path in paths}
    report["duration_seconds"] = time.monotonic() - began
    report["within_shared_archive_deadline"] = report["duration_seconds"] <= ARCHIVE_SECONDS
    report["complete"] = (report["complete"] and report["ownership"]["complete"]
                          and report["terminal_source_identity"] == source_identity
                          and report["within_shared_archive_deadline"])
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
               "historical_diagnostic_copier_sha256": LEGACY_SHA256
                  if legacy.pin(Path(legacy.__file__))["sha256"] == LEGACY_SHA256 else None,
              "actual_diagnostic_copier_source": legacy.pin(Path(legacy.__file__)),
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
    parser.add_argument("--archive-worker", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    if args.archive_worker:
        require(args.source is not None and args.output is not None
                and args.retention_source is None and args.read_zstd is None,
                "complete canonical archive worker arguments required")
        canonical = load_current()
        row = canonical.archive(args.source.absolute(), args.output.absolute())
        print(json.dumps({"status": "COMPLETE" if row["complete"] else "INCOMPLETE",
                          "canonical_process": canonical.pin(args.output / "tar.process.json")},
                         sort_keys=True), flush=True)
        return 0 if row["complete"] else 1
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
