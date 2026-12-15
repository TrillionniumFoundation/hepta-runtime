"""Freeze a bounded inventory or emit one whole-body part of Source44 evidence."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
from pathlib import Path
import stat
import sys
import time

PREFIX = "HIA_EVIDENCE_LOG_V1"
RAW_UNIQUE_CAP = 8 << 20
BLOCK_CHARS = 4096
READ_SECONDS = 30.0
PART_COUNT = 3
PART_RAW_CAP = 2_950_000
FRAME_BYTES_CAP = 4_400_000
MANIFEST_CAP = 128 << 10
BINDING_STATUS = "FROZEN_ACTUAL_FORMATTED_COMMIT"
SOURCE_COMMIT = "53083f5ff4f8df996006ba74e970d9976d12e604"
SOURCE_TREE = "727013b48943e57f4a5078cc97cd5c46939d613a"
REPOSITORY = "TrillionniumFoundation/hepta-runtime"
BRANCH = "refs/heads/audit/hia-rea-source-projection44-a6095"
LABELS = ("round1", "round2", "source44")
MAP_NAMES = (
    "source-before-map.json", "round1-full-map.json", "round2-full-map.json",
    "source-after-controls-map.json", "source-final-map.json",
)
METHOD_PIN = (51084, "b302a101acdd1bd6f478d707aa8848219b39d740f77545deaddaceb2c7706edd", "9784c9ffbc28da40fdc33bd8fa5892c3ccf7d273", 1 << 20)
PLAN_PIN = (12220, "0763ae395a8f3bccd6795a768c87fb74f5ab985dc3fb6e6e6df7eaac08c3ea7c", "a39fccc3482ae1539ff62f5499d7dc8ab30c44f6", 1 << 20)
MAP_PIN = (2077735, "98cad157989d1bde06f1ea4aa82faa8a15f788a318b8084382e0fee47981682f", "41bead3b01a0efadb0b1cbf20e1fc895bc36c457", 4 << 20)
CONTROL_PINS = {
    "control/method.py": METHOD_PIN,
    "control/plan.json": PLAN_PIN,
    "control/runtime-integration-map.json": MAP_PIN,
    "evidence/method.original.py": METHOD_PIN,
    "evidence/plan.original.json": PLAN_PIN,
    "evidence/input-map.original.json": MAP_PIN,
}
REQUIRED = (
    ("method.stdout", 4 << 20), ("method.stderr", 4 << 20),
    ("outer-terminal.json", 16 << 20), ("outer-returncode.txt", 16 << 20),
    ("tool-preparation.json", 16 << 20),
    *((f"evidence/{label}.{suffix}", 4 << 20 if suffix in ("stdout", "stderr") else 16 << 20)
      for label in LABELS for suffix in ("command.json", "stdout", "stderr")),
    *((f"evidence/{label}-result.json", 16 << 20) for label in LABELS),
    *((f"evidence/{name}", 16 << 20) for name in MAP_NAMES),
    ("evidence/request.original.json", 16 << 20),
    ("evidence/tools-before.json", 16 << 20), ("evidence/tools-after.json", 16 << 20),
    ("evidence/commands.json", 16 << 20), ("evidence/result.json", 16 << 20),
    ("evidence/ledger-before.json", 16 << 20),
    ("evidence/family-contract-before.json", 16 << 20),
    ("evidence/final-REA_6_8_0_LEDGER.json", 16 << 20),
    ("evidence/final-hepta-hia-agent-native-v1.json", 16 << 20),
    *((f"evidence/round{number}-{suffix}", 16 << 20)
      for number in (1, 2)
      for suffix in ("REA_6_8_0_LEDGER.json", "hepta-hia-agent-native-v1.json")),
)
OPTIONAL = ()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def check_deadline(deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError("evidence read deadline exhausted")


def open_directory(path, *, parent=None):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open(path, flags, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("evidence directory is not a directory")
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_file(parent, name, cap, deadline):
    check_deadline(deadline)
    if not name or "/" in name or name in (".", ".."):
        raise ValueError("only fixed evidence basenames are admitted")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                 dir_fd=parent)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_mode & 0o022 or not 0 <= before.st_size <= cap):
            raise ValueError("evidence must remain bounded regular single-link bytes")
        # Any one body over this cap cannot fit the complete unique-body log.
        if before.st_size > RAW_UNIQUE_CAP:
            raise OverflowError("complete body exceeds the independent log transport cap")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(cap + 1)
        after = os.fstat(fd)
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if len(raw) != before.st_size or identity(before) != identity(after) or identity(before) != identity(current):
            raise ValueError("evidence identity changed during the complete read")
        check_deadline(deadline)
        return raw, identity(before)
    finally:
        os.close(fd)


def collect(capture, deadline):
    if len(REQUIRED) != 35 or len({name for name, _ in REQUIRED + OPTIONAL}) != 35:
        raise ValueError("fixed evidence whitelist differs")
    rows, controls, missing, missing_optional, errors = [], [], [], [], []
    bodies, saved = {}, {}
    raw_total = 0
    body_log_enabled = True
    directories = {}
    root = None
    root_identity = None
    directory_identities = {}
    unprocessed = []
    try:
        check_deadline(deadline)
        if not capture.is_absolute() or capture.resolve(strict=True) != capture:
            raise ValueError("capture path must be its canonical absolute directory")
        root = open_directory(str(capture))
        root_identity = identity(os.fstat(root))
        directories[""] = root
        for directory in ("control", "evidence"):
            try:
                child = open_directory(directory, parent=root)
                directories[directory] = child
                directory_identities[directory] = identity(os.fstat(child))
            except FileNotFoundError:
                directories[directory] = None
        for path, expected in CONTROL_PINS.items():
            check_deadline(deadline)
            folder, name = path.split("/", 1)
            fd = directories[folder]
            if fd is None:
                missing.append(path)
                continue
            try:
                raw, file_identity = read_file(fd, name, expected[3], deadline)
                observed = pin(raw)
                if (observed["bytes"], observed["sha256"], observed["git_blob"]) != expected[:3]:
                    raise ValueError("fixed control pin differs")
                controls.append({"name": path, **observed, "body": "PIN_REFERENCE_ONLY"})
                saved[path] = (fd, name, file_identity)
            except FileNotFoundError:
                missing.append(path)
            except Exception as error:
                errors.append({"name": path, "kind": type(error).__name__, "code": "CONTROL_READ_OR_IDENTITY_FAILED"})
                body_log_enabled = False
        allowed = tuple((name, cap, True) for name, cap in REQUIRED) + tuple(
            (name, cap, False) for name, cap in OPTIONAL)
        for index, (path, cap, required) in enumerate(allowed):
            check_deadline(deadline)
            folder, name = path.split("/", 1) if "/" in path else ("", path)
            fd = directories[folder]
            if fd is None:
                (missing if required else missing_optional).append(path)
                continue
            try:
                raw, file_identity = read_file(fd, name, cap, deadline)
                observed = pin(raw)
                digest = observed["sha256"]
                prior = bodies.get(digest)
                if prior is not None and prior != raw:
                    raise ValueError("same SHA has different complete bytes")
                if prior is None and raw_total + len(raw) > RAW_UNIQUE_CAP:
                    errors.append({"name": path, "kind": "OverflowError", "code": "UNIQUE_RAW_CAP_EXCEEDED",
                                   "projected_unique_bytes": raw_total + len(raw)})
                    body_log_enabled = False
                    unprocessed.extend(item[0] for item in allowed[index + 1:])
                    break
                if prior is None:
                    bodies[digest] = raw
                    raw_total += len(raw)
                rows.append({"name": path, **observed})
                saved[path] = (fd, name, file_identity)
            except FileNotFoundError:
                (missing if required else missing_optional).append(path)
            except Exception as error:
                errors.append({"name": path, "kind": type(error).__name__, "code": "EVIDENCE_READ_OR_IDENTITY_FAILED"})
                body_log_enabled = False
                if isinstance(error, (OverflowError, TimeoutError)):
                    unprocessed.extend(item[0] for item in allowed[index + 1:])
                    break
        for path, (fd, name, expected_identity) in saved.items():
            check_deadline(deadline)
            if identity(os.stat(name, dir_fd=fd, follow_symlinks=False)) != expected_identity:
                errors.append({"name": path, "kind": "ValueError", "code": "FINAL_FILE_IDENTITY_CHANGED"})
                body_log_enabled = False
        for name, expected_identity in directory_identities.items():
            check_deadline(deadline)
            if (identity(os.fstat(directories[name])) != expected_identity
                    or identity(os.stat(name, dir_fd=root, follow_symlinks=False)) != expected_identity):
                errors.append({"name": name, "kind": "ValueError", "code": "FINAL_DIRECTORY_IDENTITY_CHANGED"})
                body_log_enabled = False
        if identity(os.fstat(root)) != root_identity or identity(capture.stat(follow_symlinks=False)) != root_identity:
            errors.append({"name": "capture", "kind": "ValueError", "code": "FINAL_CAPTURE_IDENTITY_CHANGED"})
            body_log_enabled = False
        check_deadline(deadline)
    except Exception as error:
        errors.append({"name": "capture", "kind": type(error).__name__, "code": "CAPTURE_COLLECTION_INCOMPLETE"})
        body_log_enabled = False
    finally:
        for fd in reversed(tuple(directories.values())):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
    complete = not errors and not missing and not unprocessed and len(controls) == 6
    emitted = bodies if body_log_enabled else {}
    manifest = {
        "schema": "hepta.audit.rea-source-projection-inventory.v2",
        "status": "INVENTORY_COMPLETE" if complete else "HOLD_EVIDENCE_INCOMPLETE",
        "required_file_count": 35, "optional_file_count": 0,
        "files": rows, "control_references": controls,
        "missing_required": missing, "missing_optional": missing_optional,
        "unprocessed": unprocessed, "errors": errors,
        "unique_raw_bytes_collected": raw_total, "unique_raw_cap": RAW_UNIQUE_CAP,
        "unique_body_count_collected": len(bodies), "unique_body_count_available": len(emitted),
        "body_log_enabled": body_log_enabled, "block_chars": BLOCK_CHARS,
        "evidence_read_seconds": READ_SECONDS,
        "qualification_result_unmodified": True,
        "read_only": True, "product_imports": False, "target_execution": False,
        "excluded": "All names outside the fixed whitelist, including dependency reports, environment dumps and arbitrary new files.",
        "completeness_scope": "Inventory availability only; complete recovery additionally requires every PART_COMPLETE part and Root union checks. No Source or Native qualification is inferred.",
    }
    return manifest, emitted


def emit_blocks(kind, raw, deadline, digest=None):
    info = pin(raw)
    encoded = base64.b64encode(raw).decode("ascii")
    count = (len(encoded) + BLOCK_CHARS - 1) // BLOCK_CHARS
    check_deadline(deadline)
    if kind == "MANIFEST":
        print(f"{PREFIX} MANIFEST_BEGIN {info['bytes']} {info['sha256']} {info['git_blob']} {count}")
    else:
        if digest != info["sha256"]:
            raise ValueError("deduplicated body identity differs")
        print(f"{PREFIX} BODY_BEGIN {digest} {info['bytes']} {info['git_blob']} {count}")
    for index in range(count):
        check_deadline(deadline)
        block = encoded[index * BLOCK_CHARS:(index + 1) * BLOCK_CHARS]
        if kind == "MANIFEST":
            print(f"{PREFIX} MANIFEST_CHUNK {index} {count} {block}")
        else:
            print(f"{PREFIX} BODY_CHUNK {digest} {index} {count} {block}")
    check_deadline(deadline)
    if kind == "MANIFEST":
        print(f"{PREFIX} MANIFEST_END {info['sha256']} {count}")
    else:
        print(f"{PREFIX} BODY_END {digest} {count}")
    return info


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii") + b"\n"


def run_context():
    value = {
        "repository": os.environ.get("GITHUB_REPOSITORY"),
        "ref": os.environ.get("GITHUB_REF"),
        "run_id": os.environ.get("GITHUB_RUN_ID"),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        "controller_commit": os.environ.get("GITHUB_SHA"),
        "author_commit": SOURCE_COMMIT,
        "author_tree": SOURCE_TREE,
    }
    if (value["repository"] != REPOSITORY or value["ref"] != BRANCH
            or value["run_attempt"] != "1"
            or re.fullmatch(r"[1-9][0-9]{0,19}", value["run_id"] or "") is None
            or re.fullmatch(r"[0-9a-f]{40}", value["controller_commit"] or "") is None):
        raise ValueError("the fixed same-run evidence context is required")
    return value


def inventory(capture, deadline):
    context = run_context()
    value, bodies = collect(capture, deadline)
    parts = [{"index": index, "sha256": [], "raw_bytes": 0}
             for index in range(PART_COUNT)]
    partition_errors = []
    # SHA order is fixed before first-fit whole-body allocation. No body is split.
    for digest in sorted(bodies):
        check_deadline(deadline)
        size = len(bodies[digest])
        selected = next((part for part in parts
                         if part["raw_bytes"] + size <= PART_RAW_CAP), None)
        if size > PART_RAW_CAP or selected is None:
            partition_errors.append({
                "sha256": digest, "bytes": size,
                "code": "WHOLE_BODY_PART_CAP_EXCEEDED" if size > PART_RAW_CAP
                        else "FIXED_PART_COUNT_INSUFFICIENT",
            })
            break
        selected["sha256"].append(digest)
        selected["raw_bytes"] += size
    partition_complete = not partition_errors and value["body_log_enabled"]
    if not partition_complete:
        value["status"] = "HOLD_EVIDENCE_INCOMPLETE"
        # No partial assignment is represented as a complete transport.
        parts = [{"index": index, "sha256": [], "raw_bytes": 0}
                 for index in range(PART_COUNT)]
    value["context"] = context
    value["part_plan"] = {
        "algorithm": "sha256-ascending-first-fit-whole-bodies-v1",
        "part_count": PART_COUNT, "part_raw_cap": PART_RAW_CAP,
        "frame_bytes_cap": FRAME_BYTES_CAP, "parts": parts,
        "partition_complete": partition_complete, "errors": partition_errors,
        "every_part_required": True,
        "global_complete_may_only_be_determined_by_receiver_union": True,
    }
    value["global_evidence_recovery_claimed"] = False
    check_deadline(deadline)
    return value, bodies


def frame_size(kind, size, digest, blob):
    encoded = 4 * ((size + 2) // 3)
    count = (encoded + BLOCK_CHARS - 1) // BLOCK_CHARS
    if kind == "MANIFEST":
        total = len(f"{PREFIX} MANIFEST_BEGIN {size} {digest} {blob} {count}\n")
        total += len(f"{PREFIX} MANIFEST_END {digest} {count}\n")
    else:
        total = len(f"{PREFIX} BODY_BEGIN {digest} {size} {blob} {count}\n")
        total += len(f"{PREFIX} BODY_END {digest} {count}\n")
    for index in range(count):
        width = min(BLOCK_CHARS, encoded - index * BLOCK_CHARS)
        if kind == "MANIFEST":
            total += len(f"{PREFIX} MANIFEST_CHUNK {index} {count} ") + width + 1
        else:
            total += len(f"{PREFIX} BODY_CHUNK {digest} {index} {count} ") + width + 1
    return total


def inventory_mode(capture, deadline):
    value, _ = inventory(capture, deadline)
    raw = canonical(value)
    if len(raw) > MANIFEST_CAP:
        raise ValueError("complete fixed inventory exceeds its bound")
    check_deadline(deadline)
    sys.stdout.buffer.write(raw)
    sys.stdout.flush()
    check_deadline(deadline)
    return 0 if value["status"] == "INVENTORY_COMPLETE" else 1


def part_mode(args, capture, deadline):
    if (args.part_index is None or not 0 <= args.part_index < PART_COUNT
            or re.fullmatch(r"[0-9a-f]{64}", args.inventory_sha256 or "") is None
            or re.fullmatch(r"[0-9a-f]{40}", args.inventory_git_blob or "") is None
            or args.inventory_bytes is None or not 0 < args.inventory_bytes <= MANIFEST_CAP
            or re.fullmatch(r"[1-9][0-9]{0,19}", args.artifact_id or "") is None
            or re.fullmatch(r"[0-9a-f]{64}", args.artifact_sha256 or "") is None):
        raise ValueError("the original inventory pin, artifact observation and fixed part are required")
    if not capture.is_absolute() or capture.resolve(strict=True) != capture:
        raise ValueError("canonical downloaded capture directory required")
    root = open_directory(str(capture))
    try:
        root_identity = identity(os.fstat(root))
        raw, original_identity = read_file(root, "transport-inventory.json", MANIFEST_CAP, deadline)
        expected = {"bytes": args.inventory_bytes, "sha256": args.inventory_sha256,
                    "git_blob": args.inventory_git_blob}
        if pin(raw) != expected:
            raise ValueError("downloaded inventory differs from original source-job output")
        recorded = json.loads(raw)
        observed, bodies = inventory(capture, deadline)
        if canonical(observed) != raw:
            raise ValueError("downloaded complete evidence differs from the original inventory")
        if (identity(os.stat("transport-inventory.json", dir_fd=root, follow_symlinks=False))
                != original_identity or identity(os.fstat(root)) != root_identity
                or identity(capture.stat(follow_symlinks=False)) != root_identity):
            raise ValueError("inventory or capture changed during the complete recheck")
    finally:
        os.close(root)
    plan = recorded["part_plan"]
    part = plan["parts"][args.part_index]
    selected = {digest: bodies[digest] for digest in part["sha256"]}
    complete = plan["partition_complete"]
    manifest = {
        "schema": "hepta.audit.rea-source-projection-evidence-part.v2",
        "status": "PART_COMPLETE" if complete else "PART_HOLD",
        "part_index": args.part_index, "part_count": PART_COUNT,
        "inventory_pin": expected, "inventory": recorded,
        "assigned_body_sha256": part["sha256"], "assigned_raw_bytes": part["raw_bytes"],
        "emitted_body_sha256": sorted(selected), "emitted_raw_bytes": sum(map(len, selected.values())),
        "part_raw_cap": PART_RAW_CAP, "framed_payload_cap": FRAME_BYTES_CAP,
        "block_chars": BLOCK_CHARS,
        "source_artifact": {"id": args.artifact_id, "expected_sha256": args.artifact_sha256,
                            "scope": "Original source-job upload outputs; this reader rechecks the original inventory pin and complete selected logical files, not the ZIP bytes."},
        "logger_python_version": sys.version,
        "all_parts_required": True, "global_evidence_complete": False,
        "qualification_result_unmodified": True, "read_only": True,
        "product_imports": False, "target_execution": False,
        "completeness_scope": "Only this part's assigned complete bodies. Receiver must verify all parts, the common original inventory, required names and original Source result.",
    }
    data = canonical(manifest)
    if len(data) > MANIFEST_CAP:
        raise ValueError("complete per-part manifest exceeds its bound")
    info = pin(data)
    size = frame_size("MANIFEST", len(data), info["sha256"], info["git_blob"])
    for digest in sorted(selected):
        body_pin = pin(selected[digest])
        size += frame_size("BODY", body_pin["bytes"], digest, body_pin["git_blob"])
    size += len(f"{PREFIX} END {info['sha256']} {len(selected)} "
                f"{sum(map(len, selected.values()))} {manifest['status']}\n")
    if sum(map(len, selected.values())) > PART_RAW_CAP or size > FRAME_BYTES_CAP:
        raise ValueError("complete part cannot fit the independent transport allowance")
    check_deadline(deadline)
    actual = emit_blocks("MANIFEST", data, deadline)
    for digest in sorted(selected):
        emit_blocks("BODY", selected[digest], deadline, digest)
    sys.stdout.flush()
    check_deadline(deadline)
    print(f"{PREFIX} END {actual['sha256']} {len(selected)} "
          f"{sum(map(len, selected.values()))} {manifest['status']}", flush=True)
    check_deadline(deadline)
    return 0 if manifest["status"] == "PART_COMPLETE" else 1


def main():
    if sys.flags.isolated != 1 or not sys.dont_write_bytecode:
        raise ValueError("isolated bytecode-free evidence transport required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("inventory", "part"))
    parser.add_argument("capture")
    parser.add_argument("--part-index", type=int)
    parser.add_argument("--inventory-sha256")
    parser.add_argument("--inventory-git-blob")
    parser.add_argument("--inventory-bytes", type=int)
    parser.add_argument("--artifact-id")
    parser.add_argument("--artifact-sha256")
    args = parser.parse_args()
    deadline = time.monotonic() + READ_SECONDS
    capture = Path(args.capture)
    if args.mode == "inventory":
        if any(value is not None for value in (
                args.part_index, args.inventory_sha256, args.inventory_git_blob,
                args.inventory_bytes, args.artifact_id, args.artifact_sha256)):
            raise ValueError("inventory producer accepts only its capture directory")
        return inventory_mode(capture, deadline)
    return part_mode(args, capture, deadline)


if __name__ == "__main__":
    try:
        status = main()
    except Exception as error:
        print(f"{PREFIX} HOLD_EVIDENCE_INCOMPLETE {type(error).__name__}", file=sys.stderr, flush=True)
        raise
    raise SystemExit(status)
