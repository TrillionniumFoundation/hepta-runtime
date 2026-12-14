"""Fixed retained-ZIP data recovery and unapproved RUNPATH candidates; never execute ELF."""
from __future__ import annotations
import argparse
from hashlib import sha1, sha256
import json
import os
from pathlib import Path, PurePosixPath
import stat
import struct
import sys
import time
import types
import zlib

SCHEMA = "hepta.audit.private-python-5526-zip-byte-candidates.v1"
PLAN_SCHEMA = "hepta.audit.private-python-5526-zip-byte-plan.v1"
POLICY = {"enabled": False, "qualification": False, "runtime_usable": False,
          "approved_environment": None, "resolved_dependency_files": None}
ARCHIVE = {"bytes": 72197479, "entries": 92,
           "sha256": "cdc436a2aa35efebd18b86b0a9f853be6ef651b22659c049ad352fe272dccb67"}
INDEX_PIN = {"bytes": 114469, "sha256": "e2b553bebd270375d9e85e82dcaa70db3834c3461f4d14e4c2763d81aae4bf74",
             "git_blob": "1fb93a673ce5653d6f70f19b49181ad816606275"}
COMPONENT_DISABLED_PIN = {"bytes": 30493, "sha256": "487f33299aada8de30f2c715f7ca7dfc15b37bc64e00c314927d51a476e2434e",
                         "git_blob": "632c7e2ce6a1a6e5cf9318d2f468b6250529e207"}
COMPONENT_ACTIVE_PREVIEW_PIN = {"bytes": 30492, "sha256": "072b4f49c5db03246bdc713bf5bc204da68431bf95efd8ecb58bacf1331f2a8d",
                               "git_blob": "b726c5f9e500a2220edff91172ea9cf957c3ae9b"}
SOURCE20 = {"bytes": 86579, "sha256": "504e84cade37bb2ecfdc4dea1f6276b6128ca6c916ff066887203f16e717006d",
            "git_blob": "1831070b88bf7f81f40d379a5052c11c3ed7796d"}
COMPONENT_LIMITS = {"seconds": 120, "elf_file_bytes": 67108864, "elf_files": 256,
                    "elf_retained_bytes": 268435456, "evidence_bytes": 335544320,
                    "json_bytes": 16777216, "entries": 32768}
# New archive admission limits do not increase the existing component limits.
ZIP_LIMITS = {"central_bytes": 1048576, "name_bytes": 4096,
              "declared_all_member_bytes": 335544320, "chunk_bytes": 65536,
              "stream_reserve_bytes": 8388608}
FIELDS = ("dev", "ino", "mode", "nlink", "uid", "gid", "size", "mtime_ns", "ctime_ns")
REVIEW_STATUS = "REQUIRE_DEPENDENCY_AND_RUNTIME_REVIEW"
UNMODIFIED_ET_REL = "lib/python3.14/config-3.14-x86_64-linux-gnu/python.o"

class Refusal(RuntimeError):
    pass

def require(value, message):
    if not value:
        raise Refusal(message)

def exact_int(value, minimum=0, maximum=None):
    require(type(value) is int and value >= minimum
            and (maximum is None or value <= maximum), "integer bound refused")
    return value

def check_time(deadline):
    require(time.monotonic() < deadline, "shared 120-second data deadline exceeded")

def pin(raw):
    require(type(raw) is bytes, "immutable complete bytes required")
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest(),
            "git_blob": sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False) + "\n").encode()

def same(left, right):
    return wire(left) == wire(right)

def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key refused")
        result[key] = value
    return result

def attributes(info):
    return {key: getattr(info, "st_" + key) for key in FIELDS}

def no_symlinks(path):
    require(path.is_absolute(), "absolute path required")
    for item in (path, *path.parents):
        require(not item.is_symlink(), "symlink path component refused")

def regular(info, maximum, owned=False):
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and info.st_uid in ((os.geteuid(),) if owned else (0, os.geteuid()))
            and not info.st_mode & 0o7022 and 0 <= info.st_size <= maximum,
            "regular-file custody refused")

def open_regular(path, maximum):
    no_symlinks(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        regular(before, maximum)
        require(attributes(path.stat(follow_symlinks=False)) == attributes(before),
                "named/fd identity differs")
        return fd, attributes(before)
    except BaseException:
        os.close(fd)
        raise

def require_unchanged(fd, path, before):
    require(attributes(os.fstat(fd)) == before
            and attributes(path.stat(follow_symlinks=False)) == before, "held input changed")

def pread_exact(fd, offset, size, file_size, deadline):
    exact_int(offset, 0, file_size)
    exact_int(size, 0, file_size - offset)
    chunks, remaining = [], size
    while remaining:
        check_time(deadline)
        chunk = os.pread(fd, min(remaining, ZIP_LIMITS["chunk_bytes"]), offset)
        require(chunk, "short held-file read")
        chunks.append(chunk)
        offset += len(chunk)
        remaining -= len(chunk)
    check_time(deadline)
    return b"".join(chunks)

def complete_hash(fd, file_size, deadline):
    digest, offset = sha256(), 0
    while offset < file_size:
        check_time(deadline)
        chunk = os.pread(fd, min(ZIP_LIMITS["chunk_bytes"], file_size - offset), offset)
        require(chunk, "short complete archive read")
        digest.update(chunk)
        offset += len(chunk)
    require(os.pread(fd, 1, file_size) == b"", "archive extended beyond exact size")
    check_time(deadline)
    return {"bytes": offset, "sha256": digest.hexdigest()}

def read_small(path, maximum, deadline):
    fd, before = open_regular(path, maximum)
    try:
        raw = pread_exact(fd, 0, before["size"], before["size"], deadline)
        require_unchanged(fd, path, before)
        return raw, before
    finally:
        os.close(fd)

def canonical_name(name):
    require(type(name) is str and name and "\0" not in name
            and "\\" not in name and ":" not in name, "ZIP member name refused")
    directory = name.endswith("/")
    normalized = name[:-1] if directory else name
    path = PurePosixPath(normalized)
    require(normalized and not path.is_absolute() and str(path) == normalized
            and all(x not in ("", ".", "..") for x in path.parts), "ZIP path not canonical")
    return normalized, directory

def extra_fields(raw):
    position, seen = 0, set()
    while position < len(raw):
        require(position + 4 <= len(raw), "truncated ZIP extra field")
        tag, size = struct.unpack_from("<HH", raw, position)
        position += 4
        require(position + size <= len(raw) and tag not in seen,
                "duplicate or truncated ZIP extra field")
        require(tag not in (0x0001, 0x0017, 0x9901, 0x7075), "unsupported ZIP extension")
        seen.add(tag)
        position += size

def locate_eocd(fd, size, deadline, expected_entries):
    tail_start = max(0, size - 65557)
    tail = pread_exact(fd, tail_start, size - tail_start, size, deadline)
    matches, position = [], 0
    while True:
        check_time(deadline)
        position = tail.find(b"PK\x05\x06", position)
        if position < 0:
            break
        if position + 22 <= len(tail):
            fields = struct.unpack_from("<IHHHHIIH", tail, position)
            if position + 22 + fields[-1] == len(tail):
                matches.append((tail_start + position, fields))
        position += 1
    require(len(matches) == 1, "unique complete EOCD required")
    eocd, (_, disk, cd_disk, count_disk, count, central_size, central_at, _) = matches[0]
    require(disk == cd_disk == 0 and count_disk == count == expected_entries,
            "single-disk exact directory count required")
    require(0 < central_size <= ZIP_LIMITS["central_bytes"]
            and central_at + central_size == eocd,
            "central extent differs or ZIP64/trailing structure present")
    return central_at, central_size

def descriptor_end(fd, offset, row, central_at, file_size, deadline):
    require(offset + 12 <= central_at, "data descriptor overlaps directory")
    raw = pread_exact(fd, offset, min(16, central_at - offset), file_size, deadline)
    expected = (row["crc32"], row["compressed_bytes"], row["bytes"])
    ends = []
    if struct.unpack_from("<III", raw) == expected:
        ends.append(offset + 12)
    if len(raw) >= 16 and raw[:4] == b"PK\x07\x08" and struct.unpack_from("<III", raw, 4) == expected:
        ends.append(offset + 16)
    require(len(ends) == 1, "unique matching data descriptor required")
    return ends[0]

def read_directory(fd, size, deadline, expected_entries):
    """Check all central/local records and ranges without inflating any member."""
    exact_int(expected_entries, 1, ARCHIVE["entries"])
    central_at, central_size = locate_eocd(fd, size, deadline, expected_entries)
    central = pread_exact(fd, central_at, central_size, size, deadline)
    rows, position, names, declared = [], 0, {}, 0
    while position < len(central):
        check_time(deadline)
        require(len(rows) < expected_entries and position + 46 <= len(central),
                "directory count/extent exceeded")
        fields = struct.unpack_from("<I6H3I5H2I", central, position)
        (signature, made, needed, flags, method, stamp, date, crc, compressed, raw_size,
         name_size, extra_size, comment_size, disk, internal, external, local) = fields
        require(signature == 0x02014B50 and disk == 0
                and 0 < name_size <= ZIP_LIMITS["name_bytes"], "central header refused")
        require(method in (0, 8) and not flags & ~0x080E
                and (method == 8 or not flags & 6), "compression/flags refused")
        require(10 <= needed <= 63 and (not (method == 8 or flags & 8) or needed >= 20),
                "version-needed incompatible with compression/descriptor")
        require(compressed < 0xFFFFFFFF and raw_size < 0xFFFFFFFF and local < central_at,
                "ZIP64 or invalid local offset refused")
        end = position + 46 + name_size + extra_size + comment_size
        require(end <= len(central), "central variable extent refused")
        name_raw = central[position + 46:position + 46 + name_size]
        name = name_raw.decode("utf-8" if flags & 0x800 else "cp437", "strict")
        normalized, directory = canonical_name(name)
        require(normalized not in names, "duplicate normalized archive name")
        unix_type = (external >> 16) & 0o170000
        require(unix_type in (0, stat.S_IFREG, stat.S_IFDIR)
                and (unix_type != stat.S_IFDIR or directory)
                and (unix_type != stat.S_IFREG or not directory)
                and (not external & 0x10 or directory), "archive link/special/type mismatch")
        require(not directory or (raw_size == compressed == 0 and crc == 0 and method == 0),
                "directory payload refused")
        require(method != 0 or raw_size == compressed, "stored member size mismatch")
        extra_fields(central[position + 46 + name_size:position + 46 + name_size + extra_size])
        declared += raw_size
        require(declared <= ZIP_LIMITS["declared_all_member_bytes"], "declared raw total exceeded")
        row = {"name": name, "normalized": normalized, "directory": directory,
               "version_needed": needed, "flags": flags, "method": method,
               "stamp": stamp, "date": date, "crc32": crc, "compressed_bytes": compressed,
               "bytes": raw_size, "local_offset": local, "name_raw_hex": name_raw.hex(),
               "creator": made, "external_attributes": external, "internal_attributes": internal}
        names[normalized] = row
        rows.append(row)
        position = end
    require(position == len(central) and len(rows) == expected_entries, "directory is incomplete")
    for name in names:
        for parent in PurePosixPath(name).parents:
            if str(parent) != "." and str(parent) in names:
                require(names[str(parent)]["directory"], "archive file/parent alias")
    intervals = []
    for row in rows:
        check_time(deadline)
        local = row["local_offset"]
        header = pread_exact(fd, local, 30, size, deadline)
        (signature, needed, flags, method, stamp, date, crc, compressed,
         raw_size, name_size, extra_size) = struct.unpack("<I5H3I2H", header)
        require(signature == 0x04034B50
                and (needed, flags, method, stamp, date) ==
                    (row["version_needed"], row["flags"], row["method"], row["stamp"], row["date"]),
                "local/central fixed headers differ")
        require(0 < name_size <= ZIP_LIMITS["name_bytes"]
                and local + 30 + name_size + extra_size <= central_at, "local variable extent refused")
        variable = pread_exact(fd, local + 30, name_size + extra_size, size, deadline)
        require(variable[:name_size].hex() == row["name_raw_hex"], "local/central names differ")
        extra_fields(variable[name_size:])
        expected = (row["crc32"], row["compressed_bytes"], row["bytes"])
        if flags & 8:
            require((crc, compressed, raw_size) in ((0, 0, 0), expected),
                    "descriptor local placeholders differ")
        else:
            require((crc, compressed, raw_size) == expected, "local/central CRC or sizes differ")
        start = local + 30 + name_size + extra_size
        end = start + row["compressed_bytes"]
        require(end <= central_at, "compressed range overlaps central directory")
        if flags & 8:
            end = descriptor_end(fd, end, row, central_at, size, deadline)
        row["data_offset"], row["local_end"] = start, end
        intervals.append((local, end))
    previous = 0
    for start, end in sorted(intervals):
        require(start == previous and end >= start, "overlap, prefix or unexplained ZIP gap")
        previous = end
    require(previous == central_at, "local records do not close at central directory")
    return {"rows": rows, "entry_count": len(rows), "central_pin": pin(central),
            "central_offset": central_at, "declared_total_bytes": declared,
            "all_payload_crc_verified": False}

def select_originals(directory, index):
    selected, prefix = [], None
    rows = directory["rows"]
    require(len(index["rows"]) == 81, "fixed index count differs")
    for record in index["rows"]:
        suffix = "python-elf-originals/" + record["path"]
        hits = [row for row in rows if not row["directory"]
                and (row["name"] == suffix or row["name"].endswith("/" + suffix))]
        require(len(hits) == 1, "indexed original has no unique real directory member")
        member = hits[0]
        candidate_prefix = member["name"][:-len(suffix)]
        require(prefix is None or candidate_prefix == prefix, "indexed members have different roots")
        prefix = candidate_prefix
        require(member["bytes"] == record["original_pin"]["bytes"]
                and member["crc32"] == record["original_crc32"], "index/directory size or CRC differs")
        selected.append((member, record))
    require(len({row["name"] for row, _ in selected}) == 81
            and sum(row["bytes"] for row, _ in selected) == 60688904, "selected extent differs")
    selected_names = {row["name"] for row, _ in selected}
    require({row["name"] for row in rows
             if not row["directory"] and row["name"].startswith(prefix + "python-elf-originals/")}
            == selected_names, "unindexed original payload present")
    return selected, prefix

def inflate_chunks(fd, row, file_size, deadline):
    """Use standard-library raw-DEFLATE as bounded data processing, never an ELF loader."""
    remaining, offset, produced, crc = row["compressed_bytes"], row["data_offset"], 0, 0
    decoder = zlib.decompressobj(-15) if row["method"] == 8 else None
    while remaining:
        check_time(deadline)
        block = pread_exact(fd, offset, min(remaining, ZIP_LIMITS["chunk_bytes"]), file_size, deadline)
        remaining -= len(block)
        offset += len(block)
        pending = block
        while pending:
            check_time(deadline)
            if decoder is None:
                output, pending = pending, b""
            else:
                incoming = len(pending)
                output = decoder.decompress(pending, min(ZIP_LIMITS["chunk_bytes"], row["bytes"] - produced + 1))
                pending = decoder.unconsumed_tail
                require(not decoder.unused_data, "trailing compressed bytes")
                require(output or len(pending) < incoming or decoder.eof, "DEFLATE made no progress")
            produced += len(output)
            require(produced <= row["bytes"], "member expanded beyond declared/fixed size")
            crc = zlib.crc32(output, crc)
            if output:
                yield output
            if decoder is not None and decoder.eof:
                require(not pending and remaining == 0, "early compressed EOF")
                break
    if decoder is not None:
        while not decoder.eof:
            check_time(deadline)
            output = decoder.decompress(b"", min(ZIP_LIMITS["chunk_bytes"], row["bytes"] - produced + 1))
            require(not decoder.unused_data and not decoder.unconsumed_tail, "incomplete compressed state")
            if not output:
                break
            produced += len(output)
            require(produced <= row["bytes"], "member expanded beyond fixed size")
            crc = zlib.crc32(output, crc)
            yield output
        require(decoder.eof, "truncated raw-DEFLATE stream")
    require(produced == row["bytes"] and (crc & 0xFFFFFFFF) == row["crc32"],
            "selected complete size/CRC mismatch")
    check_time(deadline)

def outer_ledger(snapshot, input_bytes, reserve):
    total = exact_int(input_bytes) + exact_int(snapshot["totals"]["bytes"]) + exact_int(reserve)
    require(total <= COMPONENT_LIMITS["evidence_bytes"], "combined archive/input/evidence/streams cap")
    return {"archive_and_definition_input_bytes": input_bytes,
            "evidence_snapshot_bytes": snapshot["totals"]["bytes"],
            "stream_reserve_bytes": reserve, "combined_reserved_bytes": total,
            "limit_bytes": COMPONENT_LIMITS["evidence_bytes"],
            "not_a_final_artifact_size": True}

def write_extracted(fd, archive_size, row, record, root, component, ledger, deadline):
    target = component.make_member_parent(root, record["path"])
    require(ledger["bytes"] + row["bytes"] <= COMPONENT_LIMITS["evidence_bytes"],
            "extraction ledger cap")
    ledger["bytes"] += row["bytes"]
    out = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        before = os.fstat(out)
        component.regular(before, COMPONENT_LIMITS["elf_file_bytes"], owned=True)
        require(before.st_size == 0 and stat.S_IMODE(before.st_mode) == 0o600,
                "new original identity refused")
        digest = sha256()
        git = sha1(b"blob " + str(row["bytes"]).encode() + b"\0")
        length = 0
        for block in inflate_chunks(fd, row, archive_size, deadline):
            check_time(deadline)
            digest.update(block)
            git.update(block)
            position = 0
            while position < len(block):
                check_time(deadline)
                written = os.write(out, block[position:])
                require(written > 0, "short selected-member write")
                position += written
                length += written
        require({"bytes": length, "sha256": digest.hexdigest(), "git_blob": git.hexdigest()}
                == record["original_pin"], "full selected-member SHA/Git mismatch")
        os.fsync(out)
        check_time(deadline)
        after = os.fstat(out)
        require(before.st_dev == after.st_dev and before.st_ino == after.st_ino
                and before.st_uid == after.st_uid and after.st_nlink == 1
                and after.st_size == length and stat.S_IMODE(after.st_mode) == 0o600
                and attributes(target.stat(follow_symlinks=False)) == attributes(after),
                "selected member custody changed")
    finally:
        os.close(out)
    reread, _ = component.read_regular(target, COMPONENT_LIMITS["elf_file_bytes"], deadline, owned=True)
    require(pin(reread) == record["original_pin"], "selected written bytes differ")
    return {"path": record["path"], "archive_name": row["name"], "original": pin(reread),
            "crc32": row["crc32"], "complete_crc_sha_git_verified": True}

def require_plan(plan, method_pin):
    expected_keys = {"schema", "enabled", "method", "archive", "fixed_index",
                     "component_disabled", "active_component", "source20_observation",
                     "component_limits", "zip_limits", "data_stage_review",
                     "qualification", "runtime_usable", "approved_environment",
                     "resolved_dependency_files"}
    require(type(plan) is dict and set(plan) == expected_keys, "closed plan fields differ")
    require(plan["schema"] == PLAN_SCHEMA and plan["enabled"] is True,
            "explicit separate active data plan required")
    fixed = {"method": method_pin, "archive": ARCHIVE, "fixed_index": INDEX_PIN,
             "component_disabled": COMPONENT_DISABLED_PIN, "active_component": COMPONENT_ACTIVE_PREVIEW_PIN,
             "source20_observation": SOURCE20, "component_limits": COMPONENT_LIMITS, "zip_limits": ZIP_LIMITS}
    require(all(same(plan[key], value) for key, value in fixed.items()), "fixed input/type/limit bindings differ")
    require(plan["qualification"] is False and plan["runtime_usable"] is False
            and plan["approved_environment"] is None and plan["resolved_dependency_files"] is None,
            "data plan cannot authorize a runtime")
    review = plan["data_stage_review"]
    require(type(review) is dict and set(review) == {"receipt", "scope"}
            and review["scope"] == "fixed-retained-5526-archive-byte-only"
            and type(review["receipt"]) is dict
            and set(review["receipt"]) == {"bytes", "git_blob", "sha256"},
            "external review receipt is not yet bound")
    exact_int(review["receipt"]["bytes"], 1, COMPONENT_LIMITS["json_bytes"])
    for key, size in (("git_blob", 40), ("sha256", 64)):
        value = review["receipt"][key]
        require(type(value) is str and len(value) == size
                and all(x in "0123456789abcdef" for x in value), "review pin malformed")

def load_component(raw, path):
    require(pin(raw) == COMPONENT_ACTIVE_PREVIEW_PIN, "reviewed active component bytes required")
    module = types.ModuleType("hia_runpath_5526_fixed_component")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    require(same(module.POLICY, dict(POLICY, enabled=True))
            and same(module.LIMITS, COMPONENT_LIMITS) and same(module.INDEX_PIN, INDEX_PIN),
            "component closed policy/limits differ")
    return module

def audit_refusals(event, _args):
    if (event.startswith(("subprocess.", "os.exec", "os.spawn", "os.fork", "os.posix_spawn"))
            or event in ("os.system", "ctypes.dlopen", "ctypes.dlsym", "mmap.__new__")):
        raise Refusal("child/native-library/mmap is outside byte-only scope")

def run(args, deadline, state, context):
    paths = {"method": Path(__file__).absolute(), "plan": args.plan,
             "component": args.component, "index": args.fixed_index}
    require(all(path.is_absolute() for path in paths.values()) and args.archive.is_absolute()
            and args.evidence.is_absolute(), "all caller paths must be explicit absolute paths")
    originals = {}
    for label, path in paths.items():
        originals[label] = read_small(path, COMPONENT_LIMITS["json_bytes"], deadline)
    require(sha256(originals["method"][0]).hexdigest() == args.method_sha256
            and sha256(originals["plan"][0]).hexdigest() == args.plan_sha256,
            "external reviewed method/plan SHA differs")
    plan = json.loads(originals["plan"][0].decode("utf-8", "strict"), object_pairs_hook=unique_pairs)
    require_plan(plan, pin(originals["method"][0]))
    require(pin(originals["index"][0]) == INDEX_PIN, "fixed index bytes differ")
    component = load_component(originals["component"][0], paths["component"])
    index = component.load_index(originals["index"][0])
    review_raw, review_stat = read_small(args.review_receipt, COMPONENT_LIMITS["json_bytes"], deadline)
    require(pin(review_raw) == plan["data_stage_review"]["receipt"], "external review body differs")
    review = json.loads(review_raw.decode("utf-8", "strict"), object_pairs_hook=unique_pairs)
    fixed_review = {"scope": "fixed-retained-5526-archive-byte-only",
                    "wrapper": pin(originals["method"][0]), "source20_observation": SOURCE20,
                    "active_component": COMPONENT_ACTIVE_PREVIEW_PIN, "fixed_index": INDEX_PIN,
                    "archive": ARCHIVE, "qualification": False, "runtime_usable": False,
                    "approved_environment": None}
    require(type(review) is dict and all(key in review and same(review[key], value)
            for key, value in fixed_review.items()), "external review does not bind this byte-only operation")
    paths["review"] = args.review_receipt
    originals["review"] = (review_raw, review_stat)
    state.update(stage="archive-admission", plan=pin(originals["plan"][0]),
                 method=pin(originals["method"][0]), review=pin(review_raw))
    archive_fd, archive_stat = open_regular(args.archive, ARCHIVE["bytes"])
    try:
        require(archive_stat["size"] == ARCHIVE["bytes"], "exact archive length required")
        before_hash = complete_hash(archive_fd, archive_stat["size"], deadline)
        require(before_hash == {"bytes": ARCHIVE["bytes"], "sha256": ARCHIVE["sha256"]},
                "complete original archive SHA differs")
        require_unchanged(archive_fd, args.archive, archive_stat)
        directory = read_directory(archive_fd, archive_stat["size"], deadline, ARCHIVE["entries"])
        selected, prefix = select_originals(directory, index)
        state.update(stage="selected-originals", complete_archive_sha_verified=True,
                     directory_rows=directory["entry_count"], selected_members_completed=0)
        no_symlinks(args.evidence.parent)
        require(not args.evidence.exists() and not args.evidence.is_symlink(),
                "new independent evidence directory must be absent")
        args.evidence.mkdir(mode=0o700)
        top = args.evidence.stat(follow_symlinks=False)
        require(stat.S_ISDIR(top.st_mode) and top.st_uid == os.geteuid()
                and stat.S_IMODE(top.st_mode) == 0o700, "new owned evidence root required")
        state["evidence_created"] = True
        input_bytes = ARCHIVE["bytes"] + sum(len(raw) for raw, _ in originals.values())
        context.update(component=component, input_bytes=input_bytes)
        original_root = args.evidence / "python-elf-originals"
        original_root.mkdir(mode=0o700)
        ledger = {"bytes": 0}
        admission = {"schema": SCHEMA, "archive": ARCHIVE, "archive_before": before_hash,
                     "fixed_index": INDEX_PIN, "active_component": COMPONENT_ACTIVE_PREVIEW_PIN,
                     "source20_observation": SOURCE20, "runtime_usable": False,
                     "qualification": False, "approved_environment": None,
                     "archive_prefix_observed": prefix, "whole_runtime_prefix": False}
        component.write_new(args.evidence / "archive-admission.json", wire(admission), ledger, deadline)
        component.write_new(args.evidence / "archive-directory.json", wire(directory), ledger, deadline)
        completed = []
        for member, record in selected:
            state["current_member"] = record["path"]
            require(input_bytes + ledger["bytes"] + member["bytes"] + 60688904
                    + ZIP_LIMITS["stream_reserve_bytes"] + COMPONENT_LIMITS["json_bytes"]
                    <= COMPONENT_LIMITS["evidence_bytes"], "combined retained allocation cap")
            completed.append(write_extracted(archive_fd, archive_stat["size"], member, record,
                                             original_root, component, ledger, deadline))
            state["selected_members_completed"] = len(completed)
        state.pop("current_member", None)
        component.write_new(args.evidence / "selected-originals.json",
                            wire({"selected": completed, "nonselected_payloads_inflated": 0,
                                  "all_archive_payload_crc_verified": False}), ledger, deadline)
        before_candidates = component.snapshot(args.evidence, deadline)
        outer_ledger(before_candidates, input_bytes, ZIP_LIMITS["stream_reserve_bytes"])
        state["stage"] = "same-deadline-runpath-component"
        outcome = component.prepare_candidates(args.evidence, args.fixed_index, deadline)
        require(outcome["status"] == REVIEW_STATUS and outcome["qualification"] is False
                and outcome["runtime_usable"] is False and outcome["approved_environment"] is None,
                "component outcome differs")
        state["stage"] = "final-readback"
        after_candidates = component.snapshot(args.evidence, deadline)
        for name, value in before_candidates["files"].items():
            require(after_candidates["files"].get(name) == value,
                    "retained original or directory evidence changed")
        expected_new = {"python-elf-runpath-candidates/" + record["path"] for _, record in selected}
        expected_new.add("runpath-candidate-manifest.json")
        require(set(after_candidates["files"]) - set(before_candidates["files"]) == expected_new,
                "unexpected component output")
        manifest = after_candidates["files"]["runpath-candidate-manifest.json"]["pin"]
        require(manifest == outcome["manifest"], "component manifest join differs")
        elf_records = [item for item in after_candidates["files"].values() if item["elf"]]
        require(len(elf_records) == 162
                and sum(item["pin"]["bytes"] for item in elf_records) == 121377808,
                "combined ELF byte/count closure differs")
        after_hash = complete_hash(archive_fd, archive_stat["size"], deadline)
        require(after_hash == before_hash, "archive bytes changed after candidate creation")
        require_unchanged(archive_fd, args.archive, archive_stat)
        for label, path in paths.items():
            raw, observed = read_small(path, COMPONENT_LIMITS["json_bytes"], deadline)
            require((raw, observed) == originals[label], "method/input identity changed")
        tally = outer_ledger(after_candidates, input_bytes,
                             ZIP_LIMITS["stream_reserve_bytes"] + COMPONENT_LIMITS["json_bytes"])
        result = {"schema": SCHEMA, "status": REVIEW_STATUS,
                  "archive": ARCHIVE, "full_archive_before_after_equal": True,
                  "directory": {"rows": 92, "central_pin": directory["central_pin"],
                                "all_local_ranges_and_headers_checked": True,
                                "all_archive_payload_crc_verified": False},
                  "selected_originals": 81, "selected_original_bytes": 60688904,
                  "selected_complete_crc_sha_git_verified": True,
                  "nonselected_payloads_inflated": 0, "transformed_RUNPATH_members": 80,
                  "unchanged_ET_REL_members": 1, "unchanged_ET_REL_path": UNMODIFIED_ET_REL,
                  "candidate_manifest": manifest, "combined_ELF_count": 162,
                  "combined_ELF_bytes": 121377808, "before_after_inputs_equal": True,
                  "old_originals_preserved": True, "same_original_deadline": True,
                  "elapsed_seconds": COMPONENT_LIMITS["seconds"] - (deadline - time.monotonic()),
                  "reserved_outer_ledger": tally, "component_limits": COMPONENT_LIMITS,
                  "zip_limits": ZIP_LIMITS, "direct_needed_name_count": 21,
                  "resolved_dependency_files": None, "jsonschema_rpds_venv_review_required": True,
                  "whole_runtime_prefix": False, "copied_runtime_executed": False,
                  "qualification": False, "runtime_usable": False, "approved_environment": None}
        post_ledger = {"bytes": after_candidates["totals"]["bytes"]}
        result_pin = component.write_new(args.evidence / "zip-byte-result.json",
                                         wire(result), post_ledger, deadline)
        final = component.snapshot(args.evidence, deadline)
        require(set(final["files"]) == set(after_candidates["files"]) | {"zip-byte-result.json"},
                "unexpected final retained file")
        for name, value in after_candidates["files"].items():
            require(final["files"][name] == value, "evidence changed during final result write")
        require(final["files"]["zip-byte-result.json"]["pin"] == result_pin, "result readback join differs")
        outer_ledger(final, input_bytes, ZIP_LIMITS["stream_reserve_bytes"])
        check_time(deadline)
        state.update(stage="complete-data-only", result=result_pin)
        return {"schema": SCHEMA, "status": REVIEW_STATUS, "result": result_pin,
                "qualification": False, "runtime_usable": False, "approved_environment": None}
    finally:
        os.close(archive_fd)

def preserve_failure(args, state, context, exc, deadline):
    state.update(schema=SCHEMA, status="FAILURE", exception_type=type(exc).__name__,
                 message=str(exc), partial_outputs_retained=True, qualification=False,
                 runtime_usable=False, approved_environment=None, copied_runtime_executed=False)
    if not state.get("evidence_created") or time.monotonic() >= deadline or not context:
        return False
    try:
        check_time(deadline)
        raw = wire(state)
        require(len(raw) <= COMPONENT_LIMITS["json_bytes"], "failure record cap")
        component = context["component"]
        observed = component.snapshot(args.evidence, deadline)
        outer_ledger(observed, context["input_bytes"], ZIP_LIMITS["stream_reserve_bytes"] + len(raw))
        component.write_new(args.evidence / "zip-byte-failure.json", raw,
                            {"bytes": observed["totals"]["bytes"]}, deadline)
        return True
    except Exception:
        # Failed or expired retention cannot add time, retry, or remove partial data.
        return False

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--method-sha256", required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--review-receipt", type=Path, required=True)
    parser.add_argument("--component", type=Path, required=True)
    parser.add_argument("--fixed-index", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args(argv)
    if POLICY["enabled"] is not True:
        print(json.dumps({"schema": SCHEMA, "status": "DISABLED", "qualification": False,
                          "runtime_usable": False, "approved_environment": None}, sort_keys=True), flush=True)
        return 2
    require(same(POLICY, {"enabled": True, "qualification": False, "runtime_usable": False,
                         "approved_environment": None, "resolved_dependency_files": None}),
            "data-only policy differs")
    require(sys.platform == "linux" and sys.flags.isolated == 1 and sys.dont_write_bytecode,
            "isolated Linux Python required")
    deadline = time.monotonic() + COMPONENT_LIMITS["seconds"]
    state, context = {"stage": "bindings", "evidence_created": False}, {}
    sys.addaudithook(audit_refusals)
    try:
        result = run(args, deadline, state, context)
        check_time(deadline)
        print(json.dumps(result, sort_keys=True), flush=True)
        check_time(deadline)
        return 2
    except Exception as exc:
        retained = preserve_failure(args, state, context, exc, deadline)
        if time.monotonic() < deadline:
            print(json.dumps({"schema": SCHEMA, "status": "FAILURE",
                              "exception_type": type(exc).__name__,
                              "failure_record_retained": retained,
                              "partial_outputs_retained": True, "qualification": False,
                              "runtime_usable": False, "approved_environment": None}, sort_keys=True),
                  file=sys.stderr, flush=True)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
