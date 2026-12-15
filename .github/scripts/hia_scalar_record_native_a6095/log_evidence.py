"""Read selected complete original cold/Native1 records; no qualification execution."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time

PREFIX = "HIA_EVIDENCE_LOG_V1"
RAW_UNIQUE_CAP = 6 << 20
BLOCK_CHARS = 4096
READ_SECONDS = 30.0
LABELS = ()
MAP_NAMES = ()
CONTROL_PINS = {'control/prepare_source.py': (10118, '12b9f6e35c7b515d2f2c459320be56d288376b8c95f947da674df79ed0cbc5d4', '7ecc0b3e841c5111013b4bf9e1a00299f24878a4', 2097152), 'control/supervisor.py': (31249, '3bbd2e95a742c0882e0b9cb3e40abb06b5a7e2df2b579fa4437522f01f8206f7', 'edb13a84224a58f2d79bca5b95eba22dd8b19573', 2097152), 'control/plan.json': (3463, 'de8f26a3c20303493ec5062a8996dc90267ba627ddc5920f41590943d814ab2f', '8c9e302315d39ceefb3c22f8634afa65dcce413d', 2097152), 'control/source-map.json': (956284, '93953f8634fc127759807788fbac9bc55e126b205d6fb9425b9dfb898ae3a5bc', '2ecbc09b219fc0d6561a5562c36984e6437b5184', 2097152), 'control/capture.py': (25523, '2e6b3041377d27a8fd19ffe10f1603efa609629aedd5b5f87462381f9ed1d8c3', '04ec0712d3e5e099ee477620bc75db21c6faee95', 2097152)}
REQUIRED = (('stage-outcomes.json', 1048576), ('controller-commit.txt', 1048576), ('controller-ref.txt', 1048576), ('controller-tree.txt', 1048576), ('source-commit.txt', 1048576), ('source-tree.txt', 1048576), ('source-parent.txt', 1048576), ('run-id.txt', 1048576), ('run-attempt.txt', 1048576), ('toolchain-versions.stdout', 1048576), ('toolchain-versions.stderr', 1048576), ('transport-after.stdout', 1048576), ('transport-after.stderr', 1048576), ('evidence/source-before.json', 4194304), ('evidence/source-before.result.json', 4194304), ('evidence/source-before.stdout', 4194304), ('evidence/source-before.stderr', 4194304), ('evidence/source-before.terminal.json', 4194304), ('evidence/source-after-cold.json', 4194304), ('evidence/source-after-cold.result.json', 4194304), ('evidence/source-after-cold.stdout', 4194304), ('evidence/source-after-cold.stderr', 4194304), ('evidence/source-after-cold.terminal.json', 4194304), ('evidence/source-after-native1.json', 4194304), ('evidence/source-after-native1.result.json', 4194304), ('evidence/source-after-native1.stdout', 4194304), ('evidence/source-after-native1.stderr', 4194304), ('evidence/source-after-native1.terminal.json', 4194304), ('evidence/source-final.json', 4194304), ('evidence/source-final.result.json', 4194304), ('evidence/source-final.stdout', 4194304), ('evidence/source-final.stderr', 4194304), ('evidence/source-final.terminal.json', 4194304), ('evidence/cold.command.json', 4194304), ('evidence/cold.stdout', 4194304), ('evidence/cold.stderr', 4194304), ('evidence/cold.terminal.json', 4194304), ('evidence/native1.command.json', 4194304), ('evidence/native1.stdout', 4194304), ('evidence/native1.stderr', 4194304), ('evidence/native1.terminal.json', 4194304), ('evidence/tools-before.json', 4194304), ('evidence/tools-before.readback.json', 4194304), ('evidence/tools-before.stdout', 4194304), ('evidence/tools-before.stderr', 4194304), ('evidence/tools-after.json', 4194304), ('evidence/tools-after.readback.json', 4194304), ('evidence/tools-after.stdout', 4194304), ('evidence/tools-after.stderr', 4194304), ('evidence/originals.readback.json', 4194304), ('evidence/originals.stdout', 4194304), ('evidence/originals.stderr', 4194304), ('evidence/cold-report.json', 4194304), ('evidence/cold-request.json', 4194304), ('evidence/cold-owner.json', 4194304), ('evidence/cold-owner-request.json', 4194304), ('evidence/cold-owner.stdout', 4194304), ('evidence/cold-owner.stderr', 4194304), ('evidence/cold-qualification.stdout', 4194304), ('evidence/cold-qualification.stderr', 4194304), ('evidence/cold-phase-index.json', 4194304), ('evidence/record-native-result.json', 4194304), ('evidence/record-cold-report.json', 4194304), ('evidence/record-operator.json', 4194304), ('evidence/record-operator-inputs.json', 4194304), ('evidence/record-original-structured.json', 4194304), ('evidence/record-canonical-structured.json', 4194304), ('evidence/record-positive-lowering.capture.json', 4194304), ('evidence/record-positive-lowering.stdout', 4194304), ('evidence/record-positive-lowering.stderr', 4194304), ('evidence/record-positive-lowering.result.json', 4194304), ('evidence/record-positive-pipeline.capture.json', 4194304), ('evidence/record-positive-pipeline.stdout', 4194304), ('evidence/record-positive-pipeline.stderr', 4194304), ('evidence/record-native-lowered-primitive.json', 4194304), ('evidence/record-primitive-vm-oracle.json', 4194304), ('evidence/record-negative-original-structured.json', 4194304), ('evidence/record-negative-lowering.capture.json', 4194304), ('evidence/record-negative-lowering.stdout', 4194304), ('evidence/record-negative-lowering.stderr', 4194304), ('evidence/record-native-owner-builds--custody.json', 4194304), ('evidence/record-primitive-pipeline--build.json', 4194304), ('evidence/record-public-output--core.o', 4194304), ('evidence/record-public-output--workspace.receipt.json', 4194304))
OPTIONAL = (('evidence/record-failure-lowering.capture.json', 4194304), ('evidence/record-failure-lowering.stdout', 4194304), ('evidence/record-failure-lowering.stderr', 4194304), ('evidence/record-failure-original-structured.json', 4194304), ('evidence/record-failure-pipeline.capture.json', 4194304), ('evidence/record-native-owner-builds--failure-custody.json', 4194304))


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
    if len(REQUIRED) != 84 or len({name for name, _ in REQUIRED + OPTIONAL}) != 90:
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
    complete = not errors and not missing and not unprocessed and len(controls) == 5
    emitted = bodies if body_log_enabled else {}
    manifest = {
        "schema": "hepta.audit.scalar-record-native1-log-manifest.v1",
        "status": "EVIDENCE_COMPLETE" if complete else "HOLD_EVIDENCE_INCOMPLETE",
        "required_file_count": 84, "optional_file_count": 6,
        "files": rows, "control_references": controls,
        "missing_required": missing, "missing_optional": missing_optional,
        "unprocessed": unprocessed, "errors": errors,
        "unique_raw_bytes_collected": raw_total, "unique_raw_cap": RAW_UNIQUE_CAP,
        "unique_body_count_collected": len(bodies), "unique_body_count_emitted": len(emitted),
        "body_log_enabled": body_log_enabled, "block_chars": BLOCK_CHARS,
        "evidence_read_seconds": READ_SECONDS,
        "qualification_result_unmodified": True,
        "read_only": True, "product_imports": False, "target_execution": False,
        "logger_python_version": sys.version,
        "excluded": "All names outside the fixed whitelist, including full nested qualification, copied image bodies, unlisted raw phase records and arbitrary new files; these remain in the full artifact.",
        "completeness_scope": "This status describes retained evidence availability and transport, not successful Native qualification or full native artifact semantic review.",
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


def main():
    if sys.flags.isolated != 1 or not sys.dont_write_bytecode or len(sys.argv) != 2:
        raise ValueError("one isolated bytecode-free capture reader is required")
    deadline = time.monotonic() + READ_SECONDS
    manifest, bodies = collect(Path(sys.argv[1]), deadline)
    raw = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                     allow_nan=False).encode("ascii") + b"\n"
    if len(raw) > 128 << 10:
        raise ValueError("fixed evidence manifest exceeds its transport bound")
    manifest_pin = emit_blocks("MANIFEST", raw, deadline)
    for digest in sorted(bodies):
        emit_blocks("BODY", bodies[digest], deadline, digest)
    sys.stdout.flush()
    check_deadline(deadline)
    print(f"{PREFIX} END {manifest_pin['sha256']} {len(bodies)} "
          f"{sum(len(raw) for raw in bodies.values())} {manifest['status']}", flush=True)
    check_deadline(deadline)
    return 0 if manifest["status"] == "EVIDENCE_COMPLETE" else 1


if __name__ == "__main__":
    try:
        status = main()
    except Exception as error:
        print(f"{PREFIX} HOLD_EVIDENCE_INCOMPLETE {type(error).__name__}", file=sys.stderr, flush=True)
        raise
    raise SystemExit(status)
