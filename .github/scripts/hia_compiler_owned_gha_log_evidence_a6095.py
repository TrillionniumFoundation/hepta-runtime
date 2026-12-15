"""Read-only whole-body evidence transport for the fixed compiler qualification.

No compiler, image, owner or product module is imported or invoked. Missing,
oversized and omitted records remain explicit; complete artifact retention is
independent. Source12 result bytes are its original stdout, not a synthesized
result. Transport status never grants a qualification result.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

PREFIX = "HIA_EVIDENCE_LOG_V1"
BLOCK_CHARS = 4096
RAW_UNIQUE_CAP = 3 << 20
FRAME_BYTES_CAP = 4_400_000
MANIFEST_CAP = 128 << 10
TOTAL_SECONDS = 30.0
OUTPUT_RESERVE_SECONDS = 5.0
REPOSITORY = "TrillionniumFoundation/hepta-runtime"
BRANCH = "refs/heads/audit/hia-compiler-owned-checked-data-gha-a6095"
SOURCE_COMMIT = "2f338f92064e5b67f2d3b77f15ab4469ab4a67b1"
SOURCE_TREE = "9c9c34ea948af14fa1ab79b5ea017403cf28fae8"
SMALL_RECORDS = (
    ("source-controls/stdout", 4 << 20),
    ("source-controls/stderr", 4 << 20),
    ("source-controls/outer-terminal.json", 4 << 20),
    ("source-controls/outer-returncode.txt", 4 << 20),
    ("controller.stdout", 4 << 20),
    ("controller.stderr", 4 << 20),
    ("outer-terminal.json", 4 << 20),
    ("outer-returncode.txt", 4 << 20),
    ("evidence/compile-gate.json", 4 << 20),
    ("evidence/product-task/owned-failure.json", 4 << 20),
    ("evidence/product-task/owned-result.json", 4 << 20),
    ("evidence/transport-failure.json", 4 << 20),
    ("evidence/transport-result.json", 4 << 20),
    ("evidence/product-task/compile-failure.json", 4 << 20),
    ("evidence/product-task/owned-start.json", 4 << 20),
    ("evidence/product-task/public-f0/owned-small-bytesum.request.json", 4 << 20),
    ("evidence/product-task/public-f0/small-bytesum.owner.json", 4 << 20),
    ("evidence/product-task/public-f0/small-bytesum.owner.json.request.json", 4 << 20),
    ("evidence/product-task/public-f0/small-bytesum.owner-return.json", 4 << 20),
    ("evidence/product-task/public-f0/small-bytesum.parent.json", 4 << 20),
    ("evidence/product-task/public-f0/small-bytesum.stdout", 4 << 20),
    ("evidence/product-task/public-f0/small-bytesum.stderr", 4 << 20),
    ("evidence/product-task/public-f0/small-bytesum.owner.json.stdout.log", 4 << 20),
    ("evidence/product-task/public-f0/small-bytesum.owner.json.stderr.log", 4 << 20),
    ("evidence/product-task/public-f0/owned-full-selfhost.request.json", 4 << 20),
    ("evidence/product-task/public-f0/full-selfhost.owner.json", 4 << 20),
    ("evidence/product-task/public-f0/full-selfhost.owner.json.request.json", 4 << 20),
    ("evidence/product-task/public-f0/full-selfhost.owner-return.json", 4 << 20),
    ("evidence/product-task/public-f0/full-selfhost.parent.json", 4 << 20),
    ("evidence/product-task/public-f0/full-selfhost.stdout", 4 << 20),
    ("evidence/product-task/public-f0/full-selfhost.stderr", 4 << 20),
    ("evidence/product-task/public-f0/full-selfhost.owner.json.stdout.log", 4 << 20),
    ("evidence/product-task/public-f0/full-selfhost.owner.json.stderr.log", 4 << 20),
    ("evidence/transport/compile/compile.owner.json", 4 << 20),
    ("evidence/transport/compile/compile.owner.json.request.json", 4 << 20),
    ("evidence/transport/compile/compile.stdout", 4 << 20),
    ("evidence/transport/compile/compile.stderr", 4 << 20),
    ("evidence/transport/compile/compile.owner.json.stdout.log", 4 << 20),
    ("evidence/transport/compile/compile.owner.json.stderr.log", 4 << 20),
    ("evidence/transport/compile/owner-return.json", 4 << 20),
    ("evidence/transport/owned/owned.owner.json", 4 << 20),
    ("evidence/transport/owned/owned.owner.json.request.json", 4 << 20),
    ("evidence/transport/owned/owned.stdout", 4 << 20),
    ("evidence/transport/owned/owned.stderr", 4 << 20),
    ("evidence/transport/owned/owned.owner.json.stdout.log", 4 << 20),
    ("evidence/transport/owned/owned.owner.json.stderr.log", 4 << 20),
    ("evidence/transport/owned/owner-return.json", 4 << 20),
    ("evidence/product-task/build.owner.json", 4 << 20),
    ("evidence/product-task/build.owner.json.request.json", 4 << 20),
    ("evidence/product-task/build.owner-return.json", 4 << 20),
    ("evidence/product-task/build.stdout", 4 << 20),
    ("evidence/product-task/build.stderr", 4 << 20),
    ("evidence/product-task/build.owner.json.stdout.log", 4 << 20),
    ("evidence/product-task/build.owner.json.stderr.log", 4 << 20),
    ("source-head.before", 4 << 20),
    ("source-tree.before", 4 << 20),
    ("source-status.before", 4 << 20),
    ("source-head.after", 4 << 20),
    ("source-tree.after", 4 << 20),
    ("source-status.after", 4 << 20),
)
PIN_ONLY_RECORDS = (
    ("evidence/product-task/compile-result.json", 4194304),
    ("evidence/product-task/build-child-result.json", 4194304),
    ("evidence/product-task/cold.json", 2097152),
)
DECLARED_CONTROL_PINS = {
    "method": {
        "bytes": 71861,
        "sha256": "29893d87632b6f1da5aa16fb4e2b81e066a59b2f469b7348fa485399cdd80fe7",
        "git_blob": "9b0c54c648e0255f5cb0f33dd1af12939fb4a969"
    },
    "owner": {
        "bytes": 23872,
        "sha256": "480351b27f6471e1bdfde59590aa0e09a6876a18529e02be868b6f86a661da1f",
        "git_blob": "a16be23de97dea19683b3a42b9b69e815b9a472f"
    },
    "controller": {
        "bytes": 31058,
        "sha256": "f04b4c6138a27eff0bb169a726f9cf32dad40faa5539ce364533019d5bd869d0",
        "git_blob": "12bf1ca35c0181e3d8fbd4d6a51a180f2ac761f8"
    },
    "plan": {
        "bytes": 19879,
        "sha256": "d1c42ee7364fa54c4e4ca3c14bd0046a881e27835d981bdfd3107b9af98f4aa0",
        "git_blob": "edf79550f9a56f10b9f0b0818fd89df388b5d48e"
    },
    "map": {
        "bytes": 937916,
        "sha256": "99c00edd8705235e8c1526fff5515f348a94a7f2161ee0c77c18b95384301bd2",
        "git_blob": "cacef7aac5d8f5d89d2f32438b62307308fc950a"
    },
    "tests": {
        "bytes": 29276,
        "sha256": "f98747a2fc05371d440cc225c42dac512f83ea273f388fcbbdd8c12212fa9467",
        "git_blob": "b4211b30397c3610b2a419b54b6bdc4bdbd90e8b"
    }
}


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


class EvidenceRefusal(ValueError):
    def __init__(self, code, observed_bytes=None):
        super().__init__(code)
        self.code = code
        self.observed_bytes = observed_bytes


def read_regular(parent, name, cap, deadline, *, retain):
    check_deadline(deadline)
    if not name or "/" in name or name in (".", ".."):
        raise ValueError("fixed evidence basename required")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                 dir_fd=parent)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_uid != os.geteuid() or before.st_mode & 0o022):
            raise EvidenceRefusal("REGULAR_SINGLE_LINK_OWNED_READ_REQUIRED", before.st_size)
        if not 0 <= before.st_size <= cap:
            raise EvidenceRefusal("DECLARED_RECORD_CAP_EXCEEDED", before.st_size)
        sha = hashlib.sha256()
        git = hashlib.sha1(b"blob " + str(before.st_size).encode("ascii") + b"\0")
        chunks = [] if retain and before.st_size <= RAW_UNIQUE_CAP else None
        count = 0
        with os.fdopen(fd, "rb", closefd=False) as stream:
            while count < before.st_size:
                check_deadline(deadline)
                block = stream.read(min(65536, before.st_size - count))
                if not block:
                    raise EvidenceRefusal("SHORT_COMPLETE_READ", before.st_size)
                count += len(block)
                sha.update(block)
                git.update(block)
                if chunks is not None:
                    chunks.append(block)
            if stream.read(1):
                raise EvidenceRefusal("FILE_GREW_DURING_READ", before.st_size)
        after = os.fstat(fd)
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (count != before.st_size or identity(before) != identity(after)
                or identity(before) != identity(current)):
            raise EvidenceRefusal("FILE_IDENTITY_CHANGED", before.st_size)
        check_deadline(deadline)
        observed = {"bytes": count, "sha256": sha.hexdigest(), "git_blob": git.hexdigest()}
        raw = None if chunks is None else b"".join(chunks)
        if raw is not None and pin(raw) != observed:
            raise EvidenceRefusal("WHOLE_BODY_PIN_CHANGED", before.st_size)
        return observed, raw, identity(before)
    finally:
        os.close(fd)


def run_context():
    repository = os.environ.get("GITHUB_REPOSITORY")
    ref = os.environ.get("GITHUB_REF")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT")
    commit = os.environ.get("GITHUB_SHA", "")
    if (repository != REPOSITORY or ref != BRANCH or attempt != "1"
            or re.fullmatch(r"[1-9][0-9]{0,19}", run_id) is None
            or re.fullmatch(r"[0-9a-f]{40}", commit) is None):
        raise ValueError("fixed read-only evidence context differs")
    return {"repository": repository, "ref": ref, "run_id": run_id,
            "run_attempt": attempt, "controller_commit": commit,
            "declared_product_commit": SOURCE_COMMIT, "declared_product_tree": SOURCE_TREE}


def collect(capture, deadline):
    specs = [(path, cap, True) for path, cap in SMALL_RECORDS]
    specs += [(path, cap, False) for path, cap in PIN_ONLY_RECORDS]
    if len(SMALL_RECORDS) != 60 or len(specs) != 63 or len({s[0] for s in specs}) != 63:
        raise ValueError("fixed evidence inventory differs")
    rows, errors, snapshots, selected_order = [], [], [], []
    directories, directory_snapshots = {}, []
    bodies = {}
    total = 0
    root = None
    custody_changed = False

    def directory(relative):
        if relative in directories:
            return directories[relative]
        parent, _, name = relative.rpartition("/")
        parent_fd = directory(parent)
        child_fd = open_directory(name, parent=parent_fd)
        directories[relative] = child_fd
        seen = identity(os.fstat(child_fd))
        directory_snapshots.append((parent_fd, name, child_fd, seen))
        return child_fd

    try:
        check_deadline(deadline)
        if not capture.is_absolute() or capture.resolve(strict=True) != capture:
            raise ValueError("canonical capture directory required")
        root = open_directory(str(capture))
        directories[""] = root
        root_before = identity(os.fstat(root))
        for position, (path, cap, retain) in enumerate(specs):
            row = {"name": path, "cap": cap, "body_requested": retain,
                   "read_complete": False, "body_emitted": False}
            rows.append(row)
            try:
                check_deadline(deadline)
                folder, _, name = path.rpartition("/")
                parent = directory(folder)
                observed, raw, before = read_regular(parent, name, cap, deadline, retain=retain)
                row.update(observed)
                row["read_complete"] = True
                snapshots.append((parent, name, before))
                if not retain:
                    row["status"] = "PIN_ONLY_FULL_BODY_IN_ARTIFACT"
                elif raw is None:
                    row["status"] = "UNEMITTED_SINGLE_BODY_RAW_LIMIT"
                elif observed["sha256"] in bodies:
                    if bodies[observed["sha256"]] != raw:
                        raise ValueError("distinct complete bytes share a digest")
                    row["status"] = "COMPLETE_BODY_AVAILABLE"
                elif total + len(raw) > RAW_UNIQUE_CAP:
                    row["status"] = "UNEMITTED_TOTAL_RAW_LIMIT"
                else:
                    bodies[observed["sha256"]] = raw
                    selected_order.append(observed["sha256"])
                    total += len(raw)
                    row["status"] = "COMPLETE_BODY_AVAILABLE"
            except FileNotFoundError:
                row["status"] = "MISSING_EXACT_MEMBER"
            except TimeoutError:
                row["status"] = "UNPROCESSED_READ_DEADLINE"
                errors.append({"name": path, "code": "READ_DEADLINE_EXHAUSTED"})
                for rest, rest_cap, rest_retain in specs[position + 1:]:
                    rows.append({"name": rest, "cap": rest_cap, "body_requested": rest_retain,
                                 "read_complete": False, "body_emitted": False,
                                 "status": "UNPROCESSED_READ_DEADLINE"})
                break
            except EvidenceRefusal as exc:
                row["status"] = "REFUSED"
                row["code"] = exc.code
                row["observed_bytes"] = exc.observed_bytes
                errors.append({"name": path, "code": exc.code})
            except Exception as exc:
                row["status"] = "REFUSED"
                row["code"] = type(exc).__name__
                errors.append({"name": path, "code": type(exc).__name__})
        try:
            check_deadline(deadline)
            for parent, name, before in snapshots:
                if identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != before:
                    raise ValueError("record changed after complete read")
            for parent, name, child, before in directory_snapshots:
                if (identity(os.fstat(child)) != before
                        or identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != before):
                    raise ValueError("directory changed after complete read")
            if (identity(os.fstat(root)) != root_before
                    or identity(os.stat(capture, follow_symlinks=False)) != root_before):
                raise ValueError("capture identity changed")
            check_deadline(deadline)
        except Exception as exc:
            custody_changed = True
            errors.append({"code": "FINAL_CUSTODY_CHECK_FAILED", "type": type(exc).__name__})
    except Exception as exc:
        custody_changed = True
        errors.append({"code": "CAPTURE_UNAVAILABLE", "type": type(exc).__name__})
        recorded = {row["name"] for row in rows}
        for path, cap, retain in specs:
            if path not in recorded:
                rows.append({"name": path, "cap": cap, "body_requested": retain,
                             "read_complete": False, "body_emitted": False,
                             "status": "UNPROCESSED_CAPTURE_UNAVAILABLE"})
    finally:
        for fd in reversed(list(directories.values())):
            try:
                os.close(fd)
            except OSError as exc:
                custody_changed = True
                errors.append({"code": "DIRECTORY_CLOSE_FAILED", "type": type(exc).__name__})
    if custody_changed:
        bodies.clear()
        selected_order.clear()
        for row in rows:
            if row["status"] == "COMPLETE_BODY_AVAILABLE":
                row["status"] = "UNEMITTED_CUSTODY_UNCONFIRMED"
    return rows, bodies, selected_order, errors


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


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                       allow_nan=False) + "\n").encode("ascii")


def frames(kind, raw, deadline, digest=None):
    observed = pin(raw)
    encoded = base64.b64encode(raw).decode("ascii")
    count = (len(encoded) + BLOCK_CHARS - 1) // BLOCK_CHARS
    check_deadline(deadline)
    if kind == "MANIFEST":
        result = [f"{PREFIX} MANIFEST_BEGIN {observed['bytes']} {observed['sha256']} {observed['git_blob']} {count}\n"]
    else:
        if digest != observed["sha256"]:
            raise ValueError("deduplicated complete body identity differs")
        result = [f"{PREFIX} BODY_BEGIN {digest} {observed['bytes']} {observed['git_blob']} {count}\n"]
    for index in range(count):
        check_deadline(deadline)
        block = encoded[index * BLOCK_CHARS:(index + 1) * BLOCK_CHARS]
        if kind == "MANIFEST":
            result.append(f"{PREFIX} MANIFEST_CHUNK {index} {count} {block}\n")
        else:
            result.append(f"{PREFIX} BODY_CHUNK {digest} {index} {count} {block}\n")
    if kind == "MANIFEST":
        result.append(f"{PREFIX} MANIFEST_END {observed['sha256']} {count}\n")
    else:
        result.append(f"{PREFIX} BODY_END {digest} {count}\n")
    check_deadline(deadline)
    return result


def prepare_payload(context, rows, bodies, selected_order, errors, deadline):
    while True:
        check_deadline(deadline)
        for row in rows:
            row["body_emitted"] = (row["body_requested"]
                and row.get("sha256") in bodies
                and row["status"] in ("COMPLETE_BODY_AVAILABLE", "COMPLETE_BODY_EMITTED"))
            if row["body_emitted"]:
                row["status"] = "COMPLETE_BODY_EMITTED"
        missing = [row["name"] for row in rows if row["status"] == "MISSING_EXACT_MEMBER"]
        omissions = [row["name"] for row in rows
                     if row["status"].startswith(("UNEMITTED", "UNPROCESSED", "REFUSED"))]
        status = "HOLD_EVIDENCE_INCOMPLETE" if errors or omissions else "PRESENT_SMALL_RECORDS_COMPLETE"
        manifest = {
            "schema": "hia.audit.compiler-owned-small-original-log.v1",
            "context": context, "status": status,
            "qualification_result": None, "complete_artifact_verified": False,
            "selection_scope": "60 fixed small-record names and 3 explicitly pin-only large records",
            "source12_result_representation": "Original source-controls/stdout; no synthesized result.json",
            "original_command_outcomes": "Only their retained raw terminal/result records; never rewritten here",
            "absent_alternatives_are_not_invented": True,
            "missing_records": missing, "unemitted_or_refused_records": omissions, "errors": errors,
            "all_named_records_present": not missing,
            "all_present_requested_bodies_emitted": not errors and not omissions,
            "files": rows, "declared_control_pins": DECLARED_CONTROL_PINS,
            "emitted_body_pins": [pin(bodies[key]) for key in sorted(bodies)],
            "unique_body_count": len(bodies), "unique_raw_bytes": sum(map(len, bodies.values())),
            "unique_raw_cap": RAW_UNIQUE_CAP, "frame_bytes_cap": FRAME_BYTES_CAP,
            "block_chars": BLOCK_CHARS, "logger_total_seconds": TOTAL_SECONDS,
            "logger_read_budget_seconds": TOTAL_SECONDS - OUTPUT_RESERVE_SECONDS,
            "reader_python_version": sys.version.split()[0],
            "no_native_or_compiler_invocation": True,
            "all_original_files_remain_for_always_artifact": True,
            "transport_cannot_override_original_exit_or_qualification": True,
        }
        raw = canonical(manifest)
        if len(raw) > MANIFEST_CAP:
            raise ValueError("complete bounded manifest exceeds its cap")
        observed = pin(raw)
        size = frame_size("MANIFEST", len(raw), observed["sha256"], observed["git_blob"])
        for digest in sorted(bodies):
            body_pin = pin(bodies[digest])
            size += frame_size("BODY", body_pin["bytes"], digest, body_pin["git_blob"])
        end = f"{PREFIX} END {observed['sha256']} {len(bodies)} {sum(map(len, bodies.values()))} {status}\n"
        size += len(end)
        if size <= FRAME_BYTES_CAP:
            break
        if not selected_order:
            raise ValueError("complete manifest framing exceeds the original transport cap")
        omitted = selected_order.pop()
        del bodies[omitted]
        for row in rows:
            if row["body_requested"] and row.get("sha256") == omitted:
                row["status"] = "UNEMITTED_FRAME_LIMIT"
                row["body_emitted"] = False
    result = frames("MANIFEST", raw, deadline)
    for digest in sorted(bodies):
        result.extend(frames("BODY", bodies[digest], deadline, digest))
    result.append(end)
    payload = "".join(result).encode("ascii")
    if len(payload) != size or len(payload) > FRAME_BYTES_CAP:
        raise ValueError("complete preassembled protocol size differs")
    check_deadline(deadline)
    return payload, status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    args = parser.parse_args()
    started = time.monotonic()
    deadline = started + TOTAL_SECONDS
    context = run_context()
    rows, bodies, order, errors = collect(args.capture, deadline - OUTPUT_RESERVE_SECONDS)
    payload, status = prepare_payload(context, rows, bodies, order, errors, deadline)
    # No frame is emitted before the complete bounded protocol is assembled.
    check_deadline(deadline)
    written = sys.stdout.buffer.write(payload)
    if written != len(payload):
        raise OSError("incomplete evidence stdout write")
    sys.stdout.buffer.flush()
    check_deadline(deadline)
    return 0 if status == "PRESENT_SMALL_RECORDS_COMPLETE" else 2


if __name__ == "__main__":
    raise SystemExit(main())
