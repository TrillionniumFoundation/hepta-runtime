"""Read-only, whole-body parts of fixed-source official Rustfmt evidence.

The formatter runs once elsewhere. A PART_COMPLETE log never claims complete
global recovery or Rust semantic correctness; the original artifact is retained.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import time

PREFIX = "HIA_EVIDENCE_LOG_V1"
RAW_UNIQUE_CAP = 48 << 20
BLOCK_CHARS = 4096
READ_SECONDS = 30.0
MAX_PARTS = 20
PART_RAW_CAP = 2_950_000
FRAME_BYTES_CAP = 4_400_000
MANIFEST_CAP = 512 << 10
SOURCE_COMMIT = "8cad176519fa1a9ba9cfac8d799f6999fd985025"
SOURCE_TREE = "bf63331d2aaa32e05cd2f8ea48e6e6757b73dcf8"
REPOSITORY = "TrillionniumFoundation/hepta-runtime"
BRANCH = "refs/heads/audit/hia-runtime-rustfmt-a6095"
METHOD_PIN = (43002, "7de1be1e5dbdb5748fb2ffef0079bd4dc8a0b65515eb4738b531aea08548326c", "a716786bc8f66b4bd0360b7e900fe9a2d533094c", 108538)
PLAN_PIN = (3318, "a8fab81b5798bf9a1cd5af40cd69f810712457ecf0072b12f5788bb425b87369", "21b9d0882c37199f5c9bddaf5d757f2976a40d4b", 68854)
MAP_PIN = (2077756, "b90dd4199eeb3ac0ea0fb793c83fae5647901097fa8c122a3cd75f576231cb74", "454c53378ab53e3177b098515a77dda63a73621b", 2143292)
CONTROL_PINS = {
    "control/method.py": METHOD_PIN,
    "control/plan.json": PLAN_PIN,
    "control/source-map.json": MAP_PIN,
}
LABELS = (
    "git-source-before", "install-rust", "cargo-version", "rustc-version",
    "rustfmt-version", "cargo-fmt", "cargo-fmt-check", "git-format-patch",
    "git-source-after",
)
METHOD_NAMES = (
    "control-pins.json", "source-before.json", "source-controls.json",
    "bootstrap-tools-before.json", "tools-before.json",
    *(f"{label}.{suffix}" for label in LABELS
      for suffix in ("command.json", "stdout", "stderr")),
    "source-after-format.json", "changed-sources.json", "source-after-check.json",
    "source-final.json", "tools-after.json", "source-final-observed.json",
    "result.json", "inventory.json", "completion.json",
)
REQUIRED = (
    ("method.stdout", 4 << 20), ("method.stderr", 4 << 20),
    ("outer-terminal.json", 64 << 10), ("outer-returncode.txt", 64 << 10),
    ("outer-request.json", 64 << 10),
    ("tool-preparation.json", 64 << 10),
    ("transport-after.stdout", 4 << 20), ("transport-after.stderr", 4 << 20),
    ("controller-commit.txt", 4096), ("controller-ref.txt", 4096),
    ("run-id.txt", 4096), ("run-attempt.txt", 4096),
    ("author-commit.txt", 4096), ("author-tree.txt", 4096),
    ("author-parents.txt", 4096),
    *((f"evidence/{name}", 4 << 20) for name in METHOD_NAMES),
)
OPTIONAL = (
    ("evidence/finalization-failure.json", 64 << 10),
    ("evidence/failed-final-map.json", 4 << 20),
    ("evidence/failed-final-changed-sources.json", 4 << 20),
)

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


def relative(value):
    if (type(value) is not str or not value or "\\" in value or ":" in value
            or PurePosixPath(value).is_absolute() or ".." in PurePosixPath(value).parts
            or PurePosixPath(value).as_posix() != value):
        raise ValueError("ordinary fixed relative evidence name required")
    return value


def collect(capture, deadline):
    if len(REQUIRED) != 56 or len({name for name, _ in REQUIRED + OPTIONAL}) != 59:
        raise ValueError("fixed formatter evidence whitelist differs")
    rows, controls, missing, missing_optional, errors = [], [], [], [], []
    bodies, saved, cached, directories, directory_identities = {}, {}, {}, {}, {}
    raw_total, body_log_enabled = 0, True
    unprocessed, changed_names = [], []
    root = None
    root_identity = None
    allowed = []
    def directory(name):
        if name in directories:
            return directories[name]
        parent, leaf = name.rsplit("/", 1) if "/" in name else ("", name)
        parent_fd = directory(parent)
        if parent_fd is None:
            directories[name] = None
            return None
        if len(directories) >= 4096:
            raise ValueError("evidence directory count bound")
        try:
            fd = open_directory(leaf, parent=parent_fd)
        except FileNotFoundError:
            directories[name] = None
            return None
        directories[name] = fd
        directory_identities[name] = (identity(os.fstat(fd)), parent_fd, leaf)
        return fd
    def read_path(path, cap):
        relative(path)
        if path in cached:
            raw = cached[path]
            if len(raw) > cap:
                raise ValueError("cached evidence exceeds the exact read bound")
            return raw
        folder, name = path.rsplit("/", 1) if "/" in path else ("", path)
        fd = directory(folder)
        if fd is None:
            raise FileNotFoundError(path)
        raw, observed_identity = read_file(fd, name, cap, deadline)
        cached[path] = raw
        saved[path] = (fd, name, observed_identity)
        return raw
    try:
        check_deadline(deadline)
        if not capture.is_absolute() or capture.resolve(strict=True) != capture:
            raise ValueError("canonical capture directory required")
        root = open_directory(str(capture))
        root_identity = identity(os.fstat(root))
        directories[""] = root
        for path, expected in CONTROL_PINS.items():
            try:
                raw = read_path(path, expected[3])
                observed = pin(raw)
                if (observed["bytes"], observed["sha256"], observed["git_blob"]) != expected[:3]:
                    raise ValueError("fixed transport control differs")
                controls.append({"name": path, **observed, "body": "PIN_REFERENCE_ONLY"})
            except FileNotFoundError:
                missing.append(path)
            except Exception as error:
                errors.append({"name": path, "kind": type(error).__name__, "code": "CONTROL_IDENTITY_FAILED"})
                body_log_enabled = False
        # Dynamic names are allowed only for complete before/after versions of
        # the fixed source's existing Rust files, joined to both actual maps.
        for index_name, map_name, stem in (
            ("evidence/changed-sources.json", "evidence/source-after-format.json", ""),
            ("evidence/failed-final-changed-sources.json", "evidence/failed-final-map.json", "failed-final-"),
        ):
            try:
                original = json.loads(read_path("control/source-map.json", MAP_PIN[3]))
                original_rows = {row["path"]: row for row in original["files"]}
                if (original["candidate_tree"] != SOURCE_TREE
                        or len(original_rows) != 9758 or len(original["files"]) != 9758):
                    raise ValueError("fixed source map shape differs")
                changed = json.loads(read_path(index_name, 4 << 20))
                formatted = json.loads(read_path(map_name, 4 << 20))
                formatted_rows = {row["path"]: row for row in formatted["files"]}
                if (len(formatted_rows) != 9758 or set(formatted_rows) != set(original_rows)
                        or type(changed["files"]) is not int or not 0 <= changed["files"] <= 645
                        or changed["files"] != len(changed["changes"])
                        or changed["produced_by"] != ["cargo", "+1.95.0", "fmt", "--all"]
                        or changed["semantic_diff_review"] != "PENDING"
                        or changed["qualification"] is not False):
                    raise ValueError("changed-source declaration shape differs")
                seen, declared_bytes = set(), 0
                for item in changed["changes"]:
                    check_deadline(deadline)
                    name = relative(item["path"])
                    if name in seen or not name.endswith(".rs") or name not in original_rows:
                        raise ValueError("changed file is not one fixed existing Rust source")
                    seen.add(name)
                    before, after = item["before"], item["after"]
                    for candidate in (before, after):
                        if (set(candidate) != {"bytes", "sha256", "git_blob"}
                                or type(candidate["bytes"]) is not int
                                or not 0 <= candidate["bytes"] <= 1 << 20
                                or re.fullmatch("[0-9a-f]{64}", candidate["sha256"]) is None
                                or re.fullmatch("[0-9a-f]{40}", candidate["git_blob"]) is None):
                            raise ValueError("complete changed-source pin required")
                    if (any(before[key] != original_rows[name][key] for key in ("bytes", "git_blob"))
                            or any(after[key] != formatted_rows[name][key]
                                   for key in ("bytes", "sha256", "git_blob"))
                            or before == after):
                        raise ValueError("changed source does not join original/formatted map")
                    expected_before = stem + "changed-before/" + name
                    expected_after = stem + "changed-after/" + name
                    if item["before_record"] != expected_before or item["after_record"] != expected_after:
                        raise ValueError("changed original path differs")
                    for retained, expected in ((expected_before, before), (expected_after, after)):
                        changed_names.append(("evidence/" + retained, 1 << 20, expected))
                    declared_bytes += before["bytes"] + after["bytes"]
                actual_changes = {name for name, row in original_rows.items()
                                  if (not stem or name.endswith(".rs"))
                                  and any(row[key] != formatted_rows[name][key]
                                          for key in (("bytes", "git_blob") if stem else
                                                      ("mode", "bytes", "git_blob")))}
                if (actual_changes != seen or declared_bytes != changed["raw_bytes"]
                        or declared_bytes > 32 << 20):
                    raise ValueError("complete changed-source set differs")
            except FileNotFoundError:
                # Later fixed-name collection records the missing required files.
                pass
            except Exception as error:
                errors.append({"name": index_name, "kind": type(error).__name__,
                               "code": "CHANGED_SOURCE_ORIGINAL_JOIN_FAILED"})
                body_log_enabled = False
        allowed = ([(name, cap, True, None) for name, cap in REQUIRED]
                   + [(name, cap, True, expected) for name, cap, expected in changed_names]
                   + [(name, cap, False, None) for name, cap in OPTIONAL])
        if len({item[0] for item in allowed}) != len(allowed) or len(allowed) > 1349:
            raise ValueError("complete evidence name bound or duplicate")
        for index, (path, cap, required, expected) in enumerate(allowed):
            check_deadline(deadline)
            try:
                raw = read_path(path, cap)
                observed = pin(raw)
                if expected is not None and observed != expected:
                    raise ValueError("changed Rust original body differs")
                digest = observed["sha256"]
                prior = bodies.get(digest)
                if prior is not None and prior != raw:
                    raise ValueError("same SHA has different complete bytes")
                if prior is None and raw_total + len(raw) > RAW_UNIQUE_CAP:
                    errors.append({"name": path, "kind": "OverflowError", "code": "UNIQUE_RAW_CAP_EXCEEDED"})
                    body_log_enabled = False
                    unprocessed.extend(item[0] for item in allowed[index + 1:])
                    break
                if prior is None:
                    bodies[digest] = raw
                    raw_total += len(raw)
                rows.append({"name": path, **observed})
            except FileNotFoundError:
                (missing if required else missing_optional).append(path)
            except Exception as error:
                errors.append({"name": path, "kind": type(error).__name__, "code": "EVIDENCE_READ_OR_IDENTITY_FAILED"})
                body_log_enabled = False
                if isinstance(error, (OverflowError, TimeoutError)):
                    unprocessed.extend(item[0] for item in allowed[index + 1:])
                    break
        # Keep the method's own full inventory separate, and verify every one of
        # its retained records against the complete bytes just collected.
        try:
            original_inventory = json.loads(read_path("evidence/inventory.json", 4 << 20))
            full = {row["name"].removeprefix("evidence/"): row
                    for row in rows if row["name"].startswith("evidence/")}
            normal_names = set(METHOD_NAMES) - {"inventory.json", "completion.json"}
            known_names = normal_names | {"failed-final-map.json", "failed-final-changed-sources.json"}
            known_names.update(name.removeprefix("evidence/") for name, _, _ in changed_names)
            originals = original_inventory["files"]
            original_names = {row["name"] for row in originals}
            observed_names = set(full) - {"inventory.json", "completion.json", "finalization-failure.json"}
            method_result = json.loads(read_path("evidence/result.json", 4 << 20))
            if (type(original_inventory["count"]) is not int
                    or original_inventory["count"] != len(originals)
                    or len(original_names) != len(originals)
                    or not original_names.issubset(known_names)
                    or original_names != observed_names
                    or (method_result.get("ok") is True and not normal_names.issubset(original_names))
                    or original_inventory["bytes"] != sum(row["bytes"] for row in originals)
                    or original_inventory["excludes"] != ["inventory.json", "completion.json"]):
                raise ValueError("actual original method inventory differs")
            for row in originals:
                actual = full.get(row["name"])
                if actual is None or any(actual[key] != row[key] for key in ("bytes", "sha256", "git_blob")):
                    raise ValueError("original method inventory body differs")
        except FileNotFoundError:
            pass
        except Exception as error:
            errors.append({"name": "evidence/inventory.json", "kind": type(error).__name__,
                           "code": "METHOD_ORIGINAL_INVENTORY_JOIN_FAILED"})
            # A partial or failed method remains HOLD. Retain other complete,
            # independently read bodies instead of discarding its diagnostics.
        for path, (fd, name, observed_identity) in saved.items():
            check_deadline(deadline)
            if identity(os.stat(name, dir_fd=fd, follow_symlinks=False)) != observed_identity:
                raise ValueError("retained evidence file changed during collection")
        for name, (observed_identity, parent, leaf) in directory_identities.items():
            check_deadline(deadline)
            if (identity(os.fstat(directories[name])) != observed_identity
                    or identity(os.stat(leaf, dir_fd=parent, follow_symlinks=False)) != observed_identity):
                raise ValueError("retained evidence directory changed")
        if identity(os.fstat(root)) != root_identity or identity(capture.stat(follow_symlinks=False)) != root_identity:
            raise ValueError("capture directory changed")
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
    complete = (not errors and not missing and not unprocessed and len(controls) == 3
                and len(rows) == 56 + len(changed_names) +
                    sum(name in {row["name"] for row in rows} for name, _ in OPTIONAL))
    manifest = {
        "schema": "hia.audit.runtime-rustfmt-inventory.v1",
        "status": "INVENTORY_COMPLETE" if complete else "HOLD_EVIDENCE_INCOMPLETE",
        "required_fixed_names": 56, "required_changed_names": len(changed_names),
        "files": rows, "control_references": controls,
        "missing_required": missing, "missing_optional": missing_optional,
        "unprocessed": unprocessed, "errors": errors,
        "unique_raw_bytes_collected": raw_total, "unique_raw_cap": RAW_UNIQUE_CAP,
        "unique_body_count_collected": len(bodies),
        "body_log_enabled": body_log_enabled, "block_chars": BLOCK_CHARS,
        "read_seconds": READ_SECONDS, "read_only": True,
        "semantic_diff_review": "PENDING", "product_qualification": False,
        "original_method_result_unmodified": True,
        "excluded": "Any name outside the fixed records and exact changed-Rust body whitelist; the original map/method/plan are pin references.",
        "completeness_scope": "Declared original bytes only; all part logs and receiver union are required.",
    }
    return manifest, bodies if body_log_enabled else {}


def run_context():
    value = {
        "repository": os.environ.get("GITHUB_REPOSITORY"),
        "ref": os.environ.get("GITHUB_REF"),
        "run_id": os.environ.get("GITHUB_RUN_ID"),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        "controller_commit": os.environ.get("GITHUB_SHA"),
        "source_commit": SOURCE_COMMIT, "source_tree": SOURCE_TREE,
    }
    if (value["repository"] != REPOSITORY or value["ref"] != BRANCH
            or value["run_attempt"] != "1"
            or re.fullmatch("[1-9][0-9]{0,19}", value["run_id"] or "") is None
            or re.fullmatch("[0-9a-f]{40}", value["controller_commit"] or "") is None):
        raise ValueError("fixed same-run evidence context required")
    return value


def inventory(capture, deadline):
    context = run_context()
    value, bodies = collect(capture, deadline)
    parts, errors = [], []
    for digest in sorted(bodies):
        check_deadline(deadline)
        size = len(bodies[digest])
        if size > PART_RAW_CAP:
            errors.append({"sha256": digest, "bytes": size, "code": "WHOLE_BODY_PART_CAP_EXCEEDED"})
            break
        chosen = next((part for part in parts if part["raw_bytes"] + size <= PART_RAW_CAP), None)
        if chosen is None:
            if len(parts) == MAX_PARTS:
                errors.append({"sha256": digest, "bytes": size, "code": "MAX_PART_COUNT_EXCEEDED"})
                break
            chosen = {"index": len(parts), "sha256": [], "raw_bytes": 0}
            parts.append(chosen)
        chosen["sha256"].append(digest)
        chosen["raw_bytes"] += size
    partition_complete = not errors and value["body_log_enabled"]
    if not partition_complete:
        value["status"] = "HOLD_EVIDENCE_INCOMPLETE"
        parts = []
    if not parts:
        parts = [{"index": 0, "sha256": [], "raw_bytes": 0}]
    value["context"] = context
    value["part_plan"] = {
        "algorithm": "sha256-ascending-first-fit-whole-bodies-v1",
        "part_count": len(parts), "maximum_part_count": MAX_PARTS,
        "part_raw_cap": PART_RAW_CAP, "frame_bytes_cap": FRAME_BYTES_CAP,
        "parts": parts, "partition_complete": partition_complete,
        "errors": errors, "every_part_required": True,
        "global_complete_may_only_be_determined_by_receiver_union": True,
    }
    value["global_evidence_recovery_claimed"] = False
    return value, bodies


def inventory_mode(capture, deadline):
    value, _ = inventory(capture, deadline)
    raw = canonical(value)
    if len(raw) > MANIFEST_CAP:
        raise ValueError("complete evidence inventory exceeds its declared bound")
    check_deadline(deadline)
    sys.stdout.buffer.write(raw)
    sys.stdout.flush()
    check_deadline(deadline)
    return 0 if value["status"] == "INVENTORY_COMPLETE" else 1


def part_mode(args, capture, deadline):
    if (args.part_index is None or not 0 <= args.part_index < MAX_PARTS
            or re.fullmatch("[0-9a-f]{64}", args.inventory_sha256 or "") is None
            or re.fullmatch("[0-9a-f]{40}", args.inventory_git_blob or "") is None
            or args.inventory_bytes is None or not 0 < args.inventory_bytes <= MANIFEST_CAP
            or re.fullmatch("[1-9][0-9]{0,19}", args.artifact_id or "") is None
            or re.fullmatch("[0-9a-f]{64}", args.artifact_sha256 or "") is None):
        raise ValueError("original inventory/artifact pins and one part required")
    if not capture.is_absolute() or capture.resolve(strict=True) != capture:
        raise ValueError("canonical downloaded capture required")
    root = open_directory(str(capture))
    try:
        root_identity = identity(os.fstat(root))
        raw, original_identity = read_file(root, "transport-inventory.json", MANIFEST_CAP, deadline)
        expected = {"bytes": args.inventory_bytes, "sha256": args.inventory_sha256, "git_blob": args.inventory_git_blob}
        if pin(raw) != expected:
            raise ValueError("downloaded inventory differs from original producer output")
        recorded = json.loads(raw)
        observed, bodies = inventory(capture, deadline)
        if canonical(observed) != raw:
            raise ValueError("downloaded complete evidence differs from original inventory")
        if (identity(os.stat("transport-inventory.json", dir_fd=root, follow_symlinks=False)) != original_identity
                or identity(os.fstat(root)) != root_identity
                or identity(capture.stat(follow_symlinks=False)) != root_identity):
            raise ValueError("original inventory/capture changed during read")
    finally:
        os.close(root)
    plan = recorded["part_plan"]
    if args.part_index >= plan["part_count"]:
        raise ValueError("part not declared by original producer")
    part = plan["parts"][args.part_index]
    selected = {digest: bodies[digest] for digest in part["sha256"]}
    manifest = {
        "schema": "hia.audit.runtime-rustfmt-evidence-part.v1",
        "status": "PART_COMPLETE" if plan["partition_complete"] else "PART_HOLD",
        "part_index": args.part_index, "part_count": plan["part_count"],
        "inventory_pin": expected, "inventory": recorded,
        "assigned_body_sha256": part["sha256"], "assigned_raw_bytes": part["raw_bytes"],
        "emitted_body_sha256": sorted(selected), "emitted_raw_bytes": sum(map(len, selected.values())),
        "part_raw_cap": PART_RAW_CAP, "framed_payload_cap": FRAME_BYTES_CAP,
        "block_chars": BLOCK_CHARS,
        "artifact": {"id": args.artifact_id, "expected_sha256": args.artifact_sha256,
                     "scope": "Original upload output; logical original records are fully rechecked, ZIP bytes are not rehashed here."},
        "logger_python_version": sys.version, "all_parts_required": True,
        "global_evidence_complete": False, "read_only": True,
        "semantic_diff_review": "PENDING", "product_qualification": False,
        "original_method_result_unmodified": True,
    }
    data = canonical(manifest)
    if len(data) > MANIFEST_CAP:
        raise ValueError("complete part manifest exceeds its declared bound")
    info = pin(data)
    size = frame_size("MANIFEST", len(data), info["sha256"], info["git_blob"])
    for digest in sorted(selected):
        body_pin = pin(selected[digest])
        size += frame_size("BODY", body_pin["bytes"], digest, body_pin["git_blob"])
    size += len(f"{PREFIX} END {info['sha256']} {len(selected)} {sum(map(len, selected.values()))} {manifest['status']}\n")
    if sum(map(len, selected.values())) > PART_RAW_CAP or size > FRAME_BYTES_CAP:
        raise ValueError("complete whole-body part cannot fit; no prefix is emitted")
    check_deadline(deadline)
    emitted = emit_blocks("MANIFEST", data, deadline)
    for digest in sorted(selected):
        emit_blocks("BODY", selected[digest], deadline, digest)
    sys.stdout.flush()
    check_deadline(deadline)
    print(f"{PREFIX} END {emitted['sha256']} {len(selected)} "
          f"{sum(map(len, selected.values()))} {manifest['status']}", flush=True)
    check_deadline(deadline)
    return 0 if manifest["status"] == "PART_COMPLETE" else 1


def main():
    if sys.flags.isolated != 1 or not sys.dont_write_bytecode or sys.version_info[:3] != (3, 14, 10):
        raise ValueError("isolated bytecode-free Python3.14.10 transport required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("inventory", "part"))
    parser.add_argument("capture", type=Path)
    parser.add_argument("--part-index", type=int)
    parser.add_argument("--inventory-sha256")
    parser.add_argument("--inventory-git-blob")
    parser.add_argument("--inventory-bytes", type=int)
    parser.add_argument("--artifact-id")
    parser.add_argument("--artifact-sha256")
    args = parser.parse_args()
    deadline = time.monotonic() + READ_SECONDS
    if args.mode == "inventory":
        if any(value is not None for value in (args.part_index, args.inventory_sha256,
                args.inventory_git_blob, args.inventory_bytes, args.artifact_id, args.artifact_sha256)):
            raise ValueError("inventory mode accepts only capture path")
        return inventory_mode(args.capture, deadline)
    return part_mode(args, args.capture, deadline)


if __name__ == "__main__":
    try:
        status = main()
    except Exception as error:
        print(f"{PREFIX} HOLD_EVIDENCE_INCOMPLETE {type(error).__name__}", file=sys.stderr, flush=True)
        raise
    raise SystemExit(status)
