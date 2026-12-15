"""Read the fixed Source2 originals; preassemble one bounded complete V1 transport."""
from __future__ import annotations

import base64
import hashlib
import io
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import stat
import sys
import time

PREFIX = "HIA_EVIDENCE_LOG_V1"
RAW_UNIQUE_CAP = 2950000
FRAME_BYTES_CAP = 4400000
BLOCK_CHARS = 4096
READ_SECONDS = 30.0
CONTROL_PINS = {
    "controls/source_method.py": (12887, "f0d92e6f42040f34f2027342e0cde934103fef3f44922c67a514dc123780390d", "60adede74b1f5435e1944823de57dd0bfd850587", 1048576),
    "controls/source_child.py": (10214, "926d444f1657daa54430d07cd3338a13148346fadddc9b72edaa618c2c9c270f", "59dc6c1bf14982f3d564385633c76ad2f890f66f", 1048576),
    "controls/source_supervisor.py": (31249, "3bbd2e95a742c0882e0b9cb3e40abb06b5a7e2df2b579fa4437522f01f8206f7", "edb13a84224a58f2d79bca5b95eba22dd8b19573", 1048576),
    "controls/source-map.json": (1629, "0895b506d0ce214832722daef5ef74232f62f2abcab203e5cd2763591ecf99b1", "4998f3e156a64541d53d893f130c61818272d183", 1048576),
    "controls/freeze_tools.py": (15385, "e58cf7091b4a797a16c435d4a16ba96497b026ba7e5efbfeb78518d7650e81c3", "804d4f970689885996e7c1aca085b43a7678930f", 1048576),
    "controls/plan.json": (3106, "3d7696f7f3614fb7598ee71b4d09047acf458346d6ac3127171eb01f21592a3a", "87515edb037c5930746f686cbd011cb3ed16bb6a", 1048576),
}
REQUIRED = (
    ("method.stdout", 4 << 20),
    ("method.stderr", 4 << 20),
    ("outer-terminal.json", 2 << 20),
    ("outer-returncode.txt", 2 << 20),
    ("evidence/tool-preparation.json", 2 << 20),
    ("evidence/page-source2.command.json", 2 << 20),
    ("evidence/page-source2.stdout", 4 << 20),
    ("evidence/page-source2.stderr", 4 << 20),
    ("evidence/source-before.json", 2 << 20),
    ("evidence/source-after.json", 2 << 20),
    ("evidence/tools-before.json", 2 << 20),
    ("evidence/tools-after.json", 2 << 20),
    ("evidence/controls-before.json", 2 << 20),
    ("evidence/controls-after.json", 2 << 20),
    ("evidence/child-loaded-before.json", 2 << 20),
    ("evidence/child-loaded-after.json", 2 << 20),
    ("evidence/child-result.json", 2 << 20),
    ("evidence/request.json", 2 << 20),
    ("evidence/parent-result.json", 2 << 20),
    ("controls/tool-map.json", 2 << 20),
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
    if len(REQUIRED) != 20 or len({name for name, _ in REQUIRED + OPTIONAL}) != 20:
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
        for directory in ("controls", "evidence"):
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
        "schema": "hia.audit.runtime-page64-source2-log-manifest.v1",
        "status": "EVIDENCE_COMPLETE" if complete else "HOLD_EVIDENCE_INCOMPLETE",
        "required_file_count": 20, "optional_file_count": 0,
        "files": rows, "control_references": controls,
        "missing_required": missing, "missing_optional": missing_optional,
        "unprocessed": unprocessed, "errors": errors,
        "unique_raw_bytes_collected": raw_total, "unique_raw_cap": RAW_UNIQUE_CAP,
        "unique_body_count_collected": len(bodies), "unique_body_count_emitted": len(emitted),
        "body_log_enabled": body_log_enabled, "block_chars": BLOCK_CHARS,
        "preassembled_frame_bytes_cap": FRAME_BYTES_CAP,
        "evidence_read_seconds": READ_SECONDS,
        "qualification_result_unmodified": True,
        "read_only": True, "product_imports": False, "target_execution": False,
        "logger_python_version": sys.version,
        "excluded": "All names outside the fixed whitelist, including original sealed source/control bodies (pin references only), arbitrary files and environment dumps. The request contains only the exact credential-free six-key child environment.",
        "completeness_scope": "This status describes retained evidence availability and transport; Source success additionally requires the original exact two-ID result and outer terminal. It grants no Native or MCP qualification.",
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
    # The original V1 block emitter writes into a bounded, complete in-memory
    # packet first. No prefix of an over-budget packet is published.
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        manifest_pin = emit_blocks("MANIFEST", raw, deadline)
        for digest in sorted(bodies):
            emit_blocks("BODY", bodies[digest], deadline, digest)
        print(f"{PREFIX} END {manifest_pin['sha256']} {len(bodies)} "
              f"{sum(len(raw) for raw in bodies.values())} {manifest['status']}")
    payload = buffer.getvalue()
    if len(payload.encode("ascii")) > FRAME_BYTES_CAP:
        raise ValueError("complete preassembled V1 packet exceeds fixed frame bound")
    check_deadline(deadline)
    sys.stdout.write(payload)
    sys.stdout.flush()
    check_deadline(deadline)
    return 0 if manifest["status"] == "EVIDENCE_COMPLETE" else 1


if __name__ == "__main__":
    try:
        status = main()
    except Exception as error:
        print(f"{PREFIX} HOLD_EVIDENCE_INCOMPLETE {type(error).__name__}", file=sys.stderr, flush=True)
        raise
    raise SystemExit(status)
