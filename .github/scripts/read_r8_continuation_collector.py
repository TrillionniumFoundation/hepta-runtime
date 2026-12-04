"""Read the exact R8 continuation collector cancellation; execute no product or original gate.

Copyright (c) 2026 Muvon Un Limited.
The frozen complete ZIP and Unix scanners retain their original byte limits.
This independent profile records actual seal presence without inferring a
particular interrupted Python function from elapsed time alone.
"""
from __future__ import annotations
import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import types
import zipfile
import zlib

REPOSITORY = "TrillionniumFoundation/hepta-runtime"
REPOSITORY_ID = 1400900949
ORIGINAL_RUN = 47250918343
ORIGINAL_JOB = 144768560732
ORIGINAL_HEAD = "855cae987c8d8938091a353a11d08e9dd827341f"
ORIGINAL_TREE = "f38a82328d85382104360463582097eb79b38e3a"
ORIGINAL_WORKFLOW = ".github/workflows/r8-original-artifact-continuation.yml"
PROFILE = "r8-continuation-collector-cancelled-complete-readback.v1"
OBSERVER_SECONDS = 1200
DOWNLOAD_SECONDS = 900
ARTIFACTS = (
    {"role": "failure", "id": 15802082770, "bytes": 640942695,
     "sha256": "49b41518e8242e85874f0d7af9e7a32beb0058c528b1d252534ae3c82418dc43",
     "name": "hia-native-diagnostics-6f91f697f1025281f428267b1a871d46bc71fdec-1-native-collect"},
    {"role": "owners", "id": 15801852773, "bytes": 14371,
     "sha256": "20e7517bf23df7227e1a955c9dee405bae8b911365032fe73c4629bc27337dde",
     "name": "hia-native-partition-owner-admission-6f91f697f1025281f428267b1a871d46bc71fdec-47239181793-1"},
)
FROZEN = {
    "read_hia_filesystem_failure_artifact.py": {
        "bytes": 51406, "sha256": "1df3f15e71d7d5289b16ed4c924eb2fdfdcad0f2884d67d6e9bf81f64a079674",
        "git_blob": "57c889e6cd9b1980248c48ba1d3d93e0a1c727b7"},
    "read_hia_native_artifact.py": {
        "bytes": 28599, "sha256": "92507df915f6da06e689c2f2a9e35ab887fb58ef3f756a49ad047853d15c25ce",
        "git_blob": "d670afc6342f91af1d4a0fe4b7c55e8ee232c257"},
    "test_read_hia_native_artifact.py": {
        "bytes": 19153, "sha256": "63a2ecc1d690bc5b8d655b21394dbedfef93498fb9964fdb78a396f395582b44",
        "git_blob": "2222073e26d550a8b95caed9918f1d3b45f75223"},
}
ROOT_REPORTS = frozenset({
    "result.json", "original-native-report.json", "original-native.json",
    "native-build.json", "native-shards.json", "historical-public-source.json",
    "prepared-report.json", "prepared.json",
})
PROFILE_REPORTS = frozenset({
    "filesystem-profile.json", "shell-observer-profile.json",
    "view-fixture-profile.json", "observer-profile.json",
})
SEAL_PHASE_FILES = ("original-native-report.json", "original-native.json")

def require(condition, reason):
    if not condition:
        raise ValueError(reason)

def remaining(deadline):
    left = deadline - time.monotonic()
    require(left > 0, "same absolute read-only observer deadline exhausted")
    return left

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def load_frozen():
    root = Path(__file__).absolute().parent
    raw = (root / "read_hia_filesystem_failure_artifact.py").read_bytes()
    expected = FROZEN["read_hia_filesystem_failure_artifact.py"]
    require(pin(raw) == {k: expected[k] for k in ("bytes", "sha256")}
            and hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            == expected["git_blob"], "whole frozen Unix scanner source differs")
    core = types.ModuleType("frozen_complete_failure_scanner")
    core.__file__ = str(root / "read_hia_filesystem_failure_artifact.py")
    exec(compile(raw, core.__file__, "exec", dont_inherit=True, optimize=0), core.__dict__)
    core.exact_source(Path(core.__file__), expected)
    reader = core.load_original()
    core.exact_source(root / "test_read_hia_native_artifact.py",
                      FROZEN["test_read_hia_native_artifact.py"])
    return core, reader

def verify_api(artifact, run, job, expected):
    require(type(artifact) is dict and type(artifact.get("id")) is int
            and artifact["id"] == expected["id"] and artifact.get("name") == expected["name"]
            and type(artifact.get("size_in_bytes")) is int
            and artifact["size_in_bytes"] == expected["bytes"]
            and artifact.get("digest") == "sha256:" + expected["sha256"]
            and artifact.get("expired") is False, "fixed original artifact identity differs")
    bound = artifact.get("workflow_run", {})
    require(bound.get("id") == ORIGINAL_RUN and bound.get("head_sha") == ORIGINAL_HEAD
            and bound.get("repository_id") == bound.get("head_repository_id") == REPOSITORY_ID,
            "fixed artifact source/run differs")
    require(run.get("id") == ORIGINAL_RUN and run.get("head_sha") == ORIGINAL_HEAD
            and run.get("head_commit", {}).get("tree_id") == ORIGINAL_TREE
            and run.get("repository", {}).get("id") == run.get("head_repository", {}).get("id")
            == REPOSITORY_ID and type(run.get("run_attempt")) is int and run["run_attempt"] == 1
            and run.get("path") == ORIGINAL_WORKFLOW and run.get("status") == "completed"
            and run.get("conclusion") == "cancelled", "fixed cancelled run differs")
    require(job.get("id") == ORIGINAL_JOB and job.get("run_id") == ORIGINAL_RUN
            and job.get("head_sha") == ORIGINAL_HEAD and type(job.get("run_attempt")) is int
            and job["run_attempt"] == 1 and job.get("status") == "completed"
            and job.get("conclusion") == "cancelled", "fixed cancelled collector differs")
    steps = {row["number"]: row for row in job.get("steps", [])}
    require(len(steps) == len(job.get("steps", [])), "duplicate original step")
    expected_steps = {
        14: ("Admit current scheduling and actual wait before historical collection", "success"),
        15: ("Verify complete source-bound native evidence", "success"),
        16: ("Seal unchanged full native evidence for original groups", "cancelled"),
        17: ("Package every admitted byte using its retained original artifact backing", "skipped"),
        18: ("Retain current owner admission separately from historical evidence", "success"),
        21: ("Capture native collection failure diagnostics", "success"),
        22: ("Retain native collection failure diagnostics", "success"),
    }
    for number, (name, outcome) in expected_steps.items():
        row = steps.get(number, {})
        require(row.get("name") == name and row.get("status") == "completed"
                and row.get("conclusion") == outcome, "fixed original stage outcome differs")
    return {str(number): steps[number] for number in sorted(expected_steps)}

def selected_report(name):
    return name in ROOT_REPORTS or name.rsplit("/", 1)[-1] in PROFILE_REPORTS

def selected_scanner(core):
    # Same frozen full scanner code; only its explicit export predicate changes.
    # No filesystem extraction or link traversal is introduced.
    scope = dict(core.scan_tar.__globals__)
    scope["selected_report"] = selected_report
    result = types.FunctionType(core.scan_tar.__code__, scope,
                                core.scan_tar.__name__, core.scan_tar.__defaults__,
                                core.scan_tar.__closure__)
    result.__kwdefaults__ = dict(core.scan_tar.__kwdefaults__ or {})
    require(result.__code__ is core.scan_tar.__code__
            and result.__globals__["selected_report"] is selected_report,
            "frozen full scanner selection differs")
    return result

def original_reports(core, reader, archive, output, expected):
    try:
        reader.read_archive(archive, output, expected)
    except ValueError as error:
        require(str(error) == core.EXPECTED_REFUSAL,
                "original success reader refused before exact failure-schema boundary")
    else:
        raise ValueError("failure profile cannot be relabelled original success profile")
    inventory, inventory_pin = core.held_json(reader, output / "all-member-readback.json")
    require(inventory.get("schema") == "hepta.runtime.all-member-readback.v2"
            and inventory.get("zip") == expected
            and inventory.get("all_zip_members_read") is True
            and inventory.get("all_zip_member_crc_verified") is True
            and inventory.get("all_zip_member_sha256_recorded") is True
            and inventory.get("export_failures") == []
            and inventory.get("encoded_report_limit") == reader.REPORT_LIMIT
            and inventory.get("encoded_bundle_limit") == reader.BUNDLE_LIMIT,
            "complete original ZIP readback differs")
    rows = inventory.get("entries")
    require(type(rows) is list and 0 < len(rows) <= 100000, "complete ZIP inventory missing")
    members = {row["member"]: row for row in rows}
    require(len(members) == len(rows), "duplicate complete member")
    selected = {name: row for name, row in members.items()
                if name in reader.EXPORTED_REPORTS and row.get("directory") is False}
    require(reader.REQUIRED_REPORTS <= set(selected), "complete original reports absent")
    for name, row in selected.items():
        transport = row.get("transport", {})
        require(row.get("retained_complete") is True and transport.get("complete") is True
                and transport.get("encoding") == "gzip"
                and transport.get("path") == "files/" + name + ".gz",
                "original lossless report transport differs")
        require(reader.gzip_roundtrip(output / transport["path"], core.pin_of(row),
                                      transport["retained"])
                == transport["retained"] == transport["whole_encoded_output"],
                "complete original report roundtrip differs")
    def report(name):
        row = selected[name]
        return reader.small_gzip_json(output / row["transport"]["path"],
                                      row["transport"]["retained"])
    manifest, diagnostics = report("manifest.json"), report("diagnostics.json")
    original_archive = core.validate_complete_failure(manifest, diagnostics, members)
    result_row = selected["diagnostics/result.json"]
    with reader.pinned_file(output / result_row["transport"]["path"],
                            result_row["transport"]["retained"], "full original result gzip") as fd, \
            gzip.GzipFile(fileobj=fd, mode="rb") as stream:
        result = reader.result_summary(stream)
    require(result == {"schema": "hepta.runtime.hia-native-qualification.v1",
                       "status": "NATIVE_COMPONENTS_PASS"},
            "original completed native-phase result differs")
    if "tar.process.json" in selected:
        require(report("tar.process.json") == original_archive,
                "original archive process and manifest differ")
    if "archive-stream-copy.json" in selected:
        require(report("archive-stream-copy.json") == original_archive["stream_copy"]["record"],
                "original stream-copy receipt and manifest differ")
    source = report("diagnostics/historical-public-source.json")
    require(type(source) is dict, "complete original source binding absent")
    require(reader.pin_file(output / "all-member-readback.json") == inventory_pin,
            "whole member inventory changed")
    return {
        "zip": expected, "zip_members": len(rows), "zip_logical_bytes": inventory["logical_bytes"],
        "all_zip_member_crc_sha256_readback": True,
        "original_reader_refusal": core.EXPECTED_REFUSAL,
        "original_failure_schema": manifest["schema"], "archive_complete": True,
        "result_complete_json_validated": True, "result_summary": result,
        "payload": core.pin_of(members[reader.PAYLOAD]),
        "archive_counts": {key: original_archive[key] for key in (
            "tar_members", "symlink_members", "fifo_members", "hardlink_members",
            "regular_members", "regular_logical_bytes")},
        "retained_encoded_bytes": inventory["retained_encoded_bytes"],
        "all_member_inventory": inventory_pin,
        "original_failed_checks_preserved": manifest.get("failed_checks"),
        "source_binding": core.pin_of(selected["diagnostics/historical-public-source.json"]),
    }

def decode_current(core, reader, payload, expected, output, retained, expected_counts, deadline):
    started, process = time.monotonic(), None
    cleanup = {"deadline": None}
    receipt = {"status": "HOLD", "argv": [str(core.ZSTD), "--quiet", "--decompress", "--stdout"],
               "input": "same fully admitted payload descriptor", "payload": expected,
               "owned_pid": None, "exit_code": None, "owned_child_reaped": False,
               "owned_child_killed": False, "stderr": None, "readback": None}
    stderr_path = output / "zstd.stderr"
    tool_before = reader.pin_file(core.ZSTD)
    receipt["tool"] = tool_before
    scanner = selected_scanner(core)
    try:
        with reader.pinned_file(payload, expected, "complete Unix payload") as admitted, \
                stderr_path.open("xb") as stderr:
            process = subprocess.Popen(receipt["argv"], stdin=admitted, stdout=subprocess.PIPE,
                                       stderr=stderr, close_fds=True, start_new_session=True,
                                       env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"})
            receipt["owned_pid"] = process.pid
            try:
                receipt["readback"] = scanner(reader, core.PipeInput(process.stdout, deadline),
                                               output, retained, deadline)
                process.wait(timeout=remaining(deadline))
            finally:
                core.reap_owned_decoder(process, receipt, cleanup)
            stderr.flush()
            os.fsync(stderr.fileno())
        receipt["exit_code"] = process.returncode
        receipt["stderr"] = reader.pin_file(stderr_path)
        receipt["tool_after"] = reader.pin_file(core.ZSTD)
        require(process.returncode == 0 and not receipt["owned_child_killed"]
                and receipt["owned_child_reaped"], "original bounded decoder did not exit zero")
        require(receipt["stderr"] == {"bytes": 0, "sha256": core.EMPTY_SHA256}
                and receipt["tool_after"] == tool_before, "decoder stream or image differs")
        require(receipt["readback"]["counts"] == expected_counts,
                "complete Unix member counts differ from original archive")
        for row in receipt["readback"]["selected_reports"]:
            with reader.pinned_file(output / row["path"], row["retained"], "selected Unix report") as fd, \
                    gzip.GzipFile(fileobj=fd, mode="rb") as stream:
                row["json_summary"] = reader.result_summary(stream)
        remaining(deadline)
        receipt["status"] = "COMPLETE_UNIX_READBACK"
    except BaseException as error:
        receipt["error"] = {"type": type(error).__name__,
                            "reason": str(error) if isinstance(error, ValueError)
                            else "owned complete Unix readback failed"}
        raise
    finally:
        core.reap_owned_decoder(process, receipt, cleanup)
        if stderr_path.exists():
            receipt["stderr"] = reader.pin_file(stderr_path)
        receipt["elapsed_seconds"] = time.monotonic() - started
        saved = core.durable_new(output / "zstd-readback.json", receipt)
        if time.monotonic() >= deadline:
            core.durable_new(output / "zstd-readback-late.json", {
                "status": "HOLD", "same_absolute_deadline": deadline,
                "first_report_retained": saved, "error": "same decoder deadline exhausted"})
    remaining(deadline)
    return receipt

def read_owners(core, reader, archive, expected, output, retained, deadline):
    directory = output / "owners"
    directory.mkdir(mode=0o700)
    entries, names, total = [], set(), 0
    with reader.pinned_file(archive, expected, "complete owner ZIP") as fd, zipfile.ZipFile(fd) as z:
        infos = z.infolist()
        require(0 < len(infos) <= 100, "bounded exact owner artifact member count")
        for info in infos:
            remaining(deadline)
            name = reader.safe_member(info)
            require(name not in names, "duplicate owner member")
            names.add(name)
            total += info.file_size
            require(total <= reader.REPORT_LIMIT, "owner ZIP logical cap")
            target = directory / (str(len(entries)).zfill(3) + ".gz")
            writer = reader.EncodedReport(target, retained, reader.REPORT_LIMIT, reader.BUNDLE_LIMIT)
            digest, size, crc = hashlib.sha256(), 0, 0
            try:
                with gzip.GzipFile(filename="", mode="wb", fileobj=writer,
                                   compresslevel=6, mtime=0) as encoder, z.open(info) as source:
                    for chunk in iter(lambda: source.read(reader.CHUNK), b""):
                        remaining(deadline)
                        size += len(chunk)
                        require(size <= info.file_size, "owner member size exceeded")
                        digest.update(chunk)
                        crc = zlib.crc32(chunk, crc)
                        encoder.write(chunk)
            finally:
                writer.close()
            actual = {"bytes": size, "sha256": digest.hexdigest()}
            require(size == info.file_size and crc & 0xffffffff == info.CRC,
                    "complete owner member CRC or length differs")
            encoded = reader.pin_file(target)
            require(writer.failure is None and encoded == {"bytes": writer.bytes,
                    "sha256": writer.sha256.hexdigest()}, "complete owner transport exceeds cap")
            reader.gzip_roundtrip(target, actual, encoded)
            entries.append({"member": name, "directory": info.is_dir(), **actual,
                "crc32": format(crc & 0xffffffff, "08x"), "mode": info.external_attr >> 16,
                "path": target.relative_to(output).as_posix(), "retained": encoded})
    admission = [row for row in entries if row["member"] == "hia-native-partition-owner-admission.json"]
    require(len(admission) == 1 and not admission[0]["directory"], "exact original owner admission missing")
    core.durable_new(output / "owner-complete-readback.json", {"zip": expected, "entries": entries,
        "all_members_read": True, "all_member_crc_sha256_verified": True, "logical_bytes": total})
    return {"zip": expected, "member_count": len(entries), "logical_bytes": total,
            "all_member_crc_sha256_verified": True, "entries": entries,
            "admission_complete_raw_pin": {k: admission[0][k] for k in ("bytes", "sha256")},
            "original_owner_predicates_not_reinterpreted": True}

def phase_presence(readback):
    rows = {row["member"]: row for row in readback["selected_reports"]}
    nonregular = {row["member"]: row for row in readback["selected_nonregular_members"]}
    return {name: ({"present": True, "regular": True, "raw": rows[name]["raw"]}
                   if name in rows else {"present": True, "regular": False,
                       "raw": None, "link_followed": False} if name in nonregular
                   else {"present": False})
            for name in SEAL_PHASE_FILES}

def emit_packet(core, reader, reports, receipt, first_report_pin, deadline):
    # Only this explicit bounded subset is printed; all inventories and reports
    # remain complete files in the observer artifact.
    with reader.pinned_file(reports / "collector-readback.json", first_report_pin,
                            "new complete observer report") as stream:
        raw_report = stream.read((2 << 20) + 1)
    require(pin(raw_report) == first_report_pin, "new observer packet complete bytes differ")
    files = {"collector-readback.json": raw_report}
    cap = 2 << 20
    total = len(raw_report)
    require(total <= cap, "observer packet receipt exceeds bounded packet")
    for row in receipt["owners"]["entries"]:
        if row["bytes"] > 128 << 10:
            continue
        path = reports / row["path"]
        with reader.pinned_file(path, row["retained"], "owner packet gzip") as fd, \
                gzip.GzipFile(fileobj=fd, mode="rb") as stream:
            raw = stream.read((128 << 10) + 1)
        require(pin(raw) == {k: row[k] for k in ("bytes", "sha256")}, "whole owner packet differs")
        if total + len(raw) <= cap:
            files["owners/" + row["member"]] = raw
            total += len(raw)
    for name, raw in files.items():
        remaining(deadline)
        encoded = base64.b64encode(raw).decode("ascii")
        metadata = {"path": name, **pin(raw), "base64_bytes": len(encoded)}
        for offset in range(0, len(encoded), 24000):
            print("R8_CONTINUATION_COLLECTOR_FILE " + json.dumps({**metadata, "base64_offset": offset,
                "data_base64": encoded[offset:offset + 24000]}, sort_keys=True), flush=True)
        if not encoded:
            print("R8_CONTINUATION_COLLECTOR_FILE " + json.dumps({**metadata, "base64_offset": 0,
                "data_base64": ""}, sort_keys=True), flush=True)
    remaining(deadline)


def verify_checkout(reader, deadline):
    root = Path(__file__).absolute().parents[2]
    command = ["git", "--no-replace-objects"]
    head = subprocess.check_output(command + ["rev-parse", "HEAD"], cwd=root,
                                   timeout=min(30, remaining(deadline))).decode().strip()
    tree = subprocess.check_output(command + ["rev-parse", "HEAD^{tree}"], cwd=root,
                                   timeout=min(30, remaining(deadline))).decode().strip()
    require(head == os.environ["GITHUB_SHA"] and os.environ["GITHUB_REPOSITORY"] == REPOSITORY,
            "observer checkout source identity differs")
    require(not subprocess.check_output(command + ["status", "--porcelain=v1",
            "--untracked-files=no"], cwd=root, timeout=min(30, remaining(deadline))),
            "observer tracked source differs")
    return {"head": head, "tree": tree, "source": reader.pin_file(Path(__file__).absolute()),
            "run": os.environ["GITHUB_RUN_ID"], "attempt": os.environ["GITHUB_RUN_ATTEMPT"]}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and sys.flags.optimize == 0,
            "isolated unoptimized Python with no bytecode required")
    core, reader = load_frozen()
    reader.fresh_directory(args.output)
    reports = args.output / "reports"
    reports.mkdir(mode=0o700)
    started = time.monotonic()
    deadline = started + OBSERVER_SECONDS
    receipt = {"schema": "hia.runtime.r8-continuation.collector.complete-failure-readback.v1", "status": "HOLD",
        "profile": PROFILE, "original_run": ORIGINAL_RUN, "original_job": ORIGINAL_JOB,
        "original_head": ORIGINAL_HEAD, "original_tree": ORIGINAL_TREE,
        "artifacts": list(ARTIFACTS), "observer_seconds": OBSERVER_SECONDS,
        "download_seconds": DOWNLOAD_SECONDS, "report_limit": reader.REPORT_LIMIT,
        "bundle_limit": reader.BUNDLE_LIMIT, "logical_limit": reader.ZIP_LOGICAL_LIMIT,
        "original_collector_status": "cancelled", "original_whole_job_budget_seconds": 900,
        "original_gate_reexecuted": False, "product_executed": False,
        "qualification_transferred": False, "production_activated": False,
        "qualification_requires_successful_exit_and_no_terminal_hold": True}
    success, first_pin, phase = False, None, "fixed observer source"
    before = reader.pin_file(Path(__file__).absolute())
    try:
        with core.whole_observer_deadline(deadline):
            receipt["observer_source"] = verify_checkout(reader, deadline)
            token = os.environ["GITHUB_TOKEN"]
            run = reader.api_json("/actions/runs/" + str(ORIGINAL_RUN), token)
            job = reader.api_json("/actions/jobs/" + str(ORIGINAL_JOB), token)
            core.durable_new(reports / "original-run-api.json", run)
            core.durable_new(reports / "original-job-api.json", job)
            downloaded = {}
            for target in ARTIFACTS:
                phase = "complete " + target["role"] + " ZIP transport"
                meta = reader.api_json("/actions/artifacts/" + str(target["id"]), token)
                receipt["original_steps"] = verify_api(meta, run, job, target)
                core.durable_new(reports / ("original-" + target["role"] + "-artifact-api.json"), meta)
                reader.ARTIFACT_ID = target["id"]
                reader.ARTIFACT_SIZE = target["bytes"]
                reader.ARTIFACT_SHA256 = target["sha256"]
                path = args.output / (target["role"] + ".zip")
                download_started = time.monotonic()
                expected = reader.download_archive(path, token)
                require(time.monotonic() - download_started < DOWNLOAD_SECONDS,
                        "unchanged original download deadline exhausted after final flush")
                downloaded[target["role"]] = (path, expected)
            phase = "original full ZIP reader and explicit COMPLETE failure schema"
            archive, expected = downloaded["failure"]
            receipt["zip_readback"] = original_reports(core, reader, archive, reports, expected)
            retained = [receipt["zip_readback"]["retained_encoded_bytes"]]
            phase = "complete current owner ZIP"
            receipt["owners"] = read_owners(core, reader, *downloaded["owners"], reports, retained, deadline)
            phase = "fully pinned Unix payload"
            payload = args.output / reader.PAYLOAD
            expected_payload = core.copy_complete_payload(reader, archive, expected, payload,
                receipt["zip_readback"]["payload"], deadline)
            phase = "complete Unix headers, payloads, and original seal presence"
            receipt["unix_readback"] = decode_current(core, reader, payload, expected_payload,
                reports, retained, receipt["zip_readback"]["archive_counts"], deadline)
            receipt["seal_presence"] = phase_presence(receipt["unix_readback"]["readback"])
            receipt["interrupted_python_function_not_established"] = True
            require(reader.pin_file(Path(__file__).absolute()) == before, "observer source changed")
            for name, expected_source in FROZEN.items():
                core.exact_source(Path(__file__).absolute().with_name(name), expected_source)
            remaining(deadline)
            receipt["status"] = "COMPLETE_CANCELLED_COLLECTOR_CUSTODY"
            receipt["elapsed_seconds_before_final_save"] = time.monotonic() - started
            first_pin = core.durable_new(reports / "collector-readback.json", receipt)
            remaining(deadline)
            emit_packet(core, reader, reports, receipt, first_pin, deadline)
            remaining(deadline)
            success = True
    except BaseException as error:
        success = False
        hold = {"schema": "hia.runtime.r8-continuation.collector.readback.terminal-hold.v1", "status": "HOLD",
                "phase": phase, "elapsed_seconds": time.monotonic() - started,
                "same_absolute_budget_seconds": OBSERVER_SECONDS,
                "original_collector_status": "cancelled", "original_gate_reexecuted": False,
                "first_report_retained": first_pin,
                "error": {"type": type(error).__name__,
                          "reason": str(error) if isinstance(error, ValueError)
                          else "read-only observer operation failed"}}
        if first_pin is None:
            receipt["error"] = hold["error"]
            receipt["failure_phase"] = phase
            first_pin = core.durable_new(reports / "collector-readback.json", receipt)
            hold["first_report_retained"] = first_pin
        core.durable_new(reports / "collector-terminal-hold.json", hold)
        print("R8_CONTINUATION_COLLECTOR_HOLD " + json.dumps(hold, sort_keys=True), flush=True)
    return 0 if success else 1

if __name__ == "__main__":
    raise SystemExit(main())
