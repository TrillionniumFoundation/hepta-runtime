"""Create fixed RUNPATH data candidates, never execute or approve a runtime."""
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

SCHEMA = "hepta.audit.private-python-runpath-candidates.v1"
POLICY = {"enabled": False, "qualification": False, "runtime_usable": False,
          "approved_environment": None, "resolved_dependency_files": None}
INDEX_PIN = {"bytes": 114469,
             "sha256": "e2b553bebd270375d9e85e82dcaa70db3834c3461f4d14e4c2763d81aae4bf74",
             "git_blob": "1fb93a673ce5653d6f70f19b49181ad816606275"}
PARSER_ORIGIN = "940d45312822e34eb6c24648b922d599104fe951"
OLD = b"/opt/hostedtoolcache/Python/3.14.10/x64/lib"
UNCHANGED = "lib/python3.14/config-3.14-x86_64-linux-gnu/python.o"
LIMITS = {"seconds": 120, "elf_file_bytes": 67108864, "elf_files": 256,
          "elf_retained_bytes": 268435456, "evidence_bytes": 335544320,
          "json_bytes": 16777216, "entries": 32768}
FIELDS = ("dev", "ino", "mode", "nlink", "uid", "gid", "size", "mtime_ns", "ctime_ns")
DYNAMIC_TAGS = frozenset((1,2,3,5,6,7,8,9,10,11,12,13,14,20,21,23,25,26,27,28,29,30,
                         0x6ffffef5,0x6ffffff0,0x6ffffff9,0x6ffffffb,0x6ffffffe,0x6fffffff))

class Refusal(RuntimeError):
    pass

def require(ok, message):
    if not ok:
        raise Refusal(message)

def exact_int(value, minimum=0, maximum=None):
    require(type(value) is int and value >= minimum
            and (maximum is None or value <= maximum), "integer bound refused")
    return value

def pin(raw):
    require(type(raw) is bytes, "complete immutable bytes required")
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest(),
            "git_blob": sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False) + "\n").encode()

def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key refused")
        result[key] = value
    return result

def check_time(deadline):
    require(time.monotonic() < deadline, "RUNPATH data deadline exceeded")

def attributes(info):
    return {key: getattr(info, "st_" + key) for key in FIELDS}

def relative_name(name):
    require(type(name) is str and name and "\0" not in name and "\\" not in name,
            "member name refused")
    p = PurePosixPath(name)
    require(not p.is_absolute() and str(p) == name
            and all(part not in ("", ".", "..") for part in p.parts), "member path refused")
    return name

def no_symlinks(path):
    require(path.is_absolute(), "absolute owned path required")
    for part in (path, *path.parents):
        require(not part.is_symlink(), "symlink path component refused")

def regular(info, maximum, owned=False):
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and info.st_uid in ((os.geteuid(),) if owned else (0, os.geteuid()))
            and not info.st_mode & 0o7022 and 0 <= info.st_size <= maximum,
            "regular-file custody refused")

def read_regular(path, maximum, deadline, owned=False):
    no_symlinks(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        regular(before, maximum, owned)
        require(attributes(path.stat(follow_symlinks=False)) == attributes(before),
                "named/fd identity differs")
        chunks, length = [], 0
        while True:
            check_time(deadline)
            part = os.read(fd, min(65536, maximum + 1 - length))
            if not part:
                break
            length += len(part)
            require(length <= maximum, "complete-file bound refused")
            chunks.append(part)
        raw = b"".join(chunks)
        require(len(raw) == before.st_size
                and attributes(os.fstat(fd)) == attributes(before)
                and attributes(path.stat(follow_symlinks=False)) == attributes(before),
                "original changed during complete read")
        check_time(deadline)
        return raw, attributes(before)
    finally:
        os.close(fd)

def fixed_replacement(name):
    relative_name(name)
    if name == "bin/python3.14":
        return b"$ORIGIN/../lib"
    if name in ("lib/libpython3.14.so.1.0", "lib/libpython3.so"):
        return b"$ORIGIN"
    require(PurePosixPath(name).parent == PurePosixPath("lib/python3.14/lib-dynload")
            and name.endswith(".so"), "unlisted RUNPATH path class")
    return b"$ORIGIN/../.."

def fixed_span(row):
    rp = row["runpath"]
    require(type(rp) is dict, "RUNPATH record required")
    lo = exact_int(rp["string_file_offset"])
    require(exact_int(rp["string_bytes"]) == 43
            and exact_int(rp["old_including_nul_bytes"]) == 44
            and rp["proposed_affected_file_span"] == [lo, lo + 44], "44-byte range differs")
    return lo, lo + 44

def load_index(raw):
    require(pin(raw) == INDEX_PIN, "exact reviewed 81-member index required")
    value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=unique_pairs)
    require(value["schema"] == "hepta.audit.private-python-5526-static-relocation-index.v1"
            and value["status"] == "DATA_ONLY_PROPOSAL_UNAPPLIED_RUNTIME_UNAPPROVED"
            and value["approved_environment"] is None, "index scope differs")
    rows = value["rows"]
    require(type(rows) is list and len(rows) == 81, "closed member count differs")
    names, total, groups = set(), 0, {}
    for row in rows:
        name = relative_name(row["path"])
        require(name not in names, "duplicate indexed member")
        names.add(name)
        total += exact_int(row["original_pin"]["bytes"], 1, LIMITS["elf_file_bytes"])
        require(row["binary_modified"] is False and row["executed"] is False,
                "original record state differs")
        if name == UNCHANGED:
            require(row["kind"] == 1 and row["runpath"] is None, "ET_REL entry differs")
            continue
        fixed_span(row)
        new = fixed_replacement(name)
        require(row["runpath"]["value"].encode() == OLD
                and row["runpath"]["candidate_literal"].encode() == new
                and row["runpath"]["candidate_literal_bytes"] == len(new)
                and row["runpath"]["known_dynamic_string_reference_overlap"] is False
                and row["runpath"]["executable_LOAD_overlap"] is False,
                "fixed replacement differs")
        groups[new] = groups.get(new, 0) + 1
    require(UNCHANGED in names and total == 60688904
            and groups == {b"$ORIGIN/../lib": 1, b"$ORIGIN": 2, b"$ORIGIN/../..": 77},
            "closed original member set differs")
    return value

def elf_dynamic(raw):
    """Inspect standard ELF64 metadata, without a loader or an image mapping."""
    if not raw.startswith(b"\x7fELF"):
        return None
    if len(raw) < 64 or raw[4:7] != b"\x02\x01\x01":
        raise Refusal("unsupported ELF identity")
    head = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    _, kind, machine, version, _entry, phoff, _shoff, _flags, ehsize, phsize, phnum, *_ = head
    if machine != 62 or version != 1 or ehsize != 64 or kind not in (1, 2, 3):
        raise Refusal("unsupported ELF header")
    result = {"kind": "relocatable_not_loaded" if kind == 1 else "executable_or_shared",
              "needed": [], "rpath": [], "runpath": [], "interpreter": None}
    if kind == 1:
        return result
    if phsize != 56 or not 0 < phnum <= 512 or phoff + phnum * 56 > len(raw):
        raise Refusal("ELF program table extent refused")
    segments = [struct.unpack_from("<IIQQQQQQ", raw, phoff + n * 56) for n in range(phnum)]
    for _tag, _flags, offset, _vaddr, _paddr, filesz, _memsz, _align in segments:
        if offset + filesz > len(raw):
            raise Refusal("ELF segment exceeds complete file")
    dynamic = []
    seen_dynamic = False
    for tag, _flags, offset, _vaddr, _paddr, size, _memsz, _align in segments:
        if tag == 3:
            if result["interpreter"] is not None or not 1 < size <= 4096 or raw[offset + size - 1] != 0:
                raise Refusal("ELF interpreter string refused")
            result["interpreter"] = raw[offset:offset + size - 1].decode("ascii", "strict")
        if tag == 2:
            if seen_dynamic or size % 16 or size // 16 > 8192:
                raise Refusal("ELF dynamic table refused")
            seen_dynamic = True
            for pos in range(offset, offset + size, 16):
                dtype, value = struct.unpack_from("<qQ", raw, pos)
                if dtype == 0:
                    break
                dynamic.append((dtype, value, pos))
            else:
                raise Refusal("ELF dynamic table lacks terminator")
    if not dynamic:
        return result
    address = [value for tag, value, _ in dynamic if tag == 5]
    size = [value for tag, value, _ in dynamic if tag == 10]
    if len(address) != 1 or len(size) != 1 or not 0 < size[0] <= 16777216:
        raise Refusal("ELF dynamic string table refused")
    locations = [offset + address[0] - vaddr
                 for tag, _flags, offset, vaddr, _paddr, filesz, _memsz, _align in segments
                 if tag == 1 and vaddr <= address[0] and address[0] + size[0] <= vaddr + filesz]
    if len(locations) != 1:
        raise Refusal("ELF strings do not map to one complete file span")
    start = locations[0]
    for tag, value, position in dynamic:
        if tag not in (1, 15, 29):
            continue
        if value >= size[0]:
            raise Refusal("ELF dynamic string offset refused")
        end = raw.find(b"\0", start + value, start + size[0])
        if end < 0:
            raise Refusal("ELF dynamic string is incomplete")
        text = raw[start + value:end].decode("ascii", "strict")
        if not text:
            raise Refusal("empty ELF dependency/search path refused")
        field = {1: "needed", 15: "rpath", 29: "runpath"}[tag]
        result[field].append({"value": text, "dynamic_entry_offset": position,
                              "string_file_offset": start + value, "string_bytes": end - start - value})
    if len(result["rpath"]) > 1 or len(result["runpath"]) > 1:
        raise Refusal("multiple ELF search path tags refused")
    return result


def alias_guard(raw, lo, hi):
    """Check the actual fixed ELF's other dynstr users and executable segments."""
    head = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    phoff, shoff, phsize, phnum, shsize, shnum = head[5], head[6], head[9], head[10], head[11], head[12]
    segments = [struct.unpack_from("<IIQQQQQQ", raw, phoff + n * phsize) for n in range(phnum)]
    for seg in segments:
        require(not (seg[0] == 1 and seg[1] & 1 and seg[2] < hi and lo < seg[2] + seg[5]),
                "RUNPATH overlaps executable LOAD")
    ds = [seg for seg in segments if seg[0] == 2]
    require(len(ds) == 1, "unique dynamic segment required")
    ds = ds[0]
    dynamic = []
    for pos in range(ds[2], ds[2] + ds[5], 16):
        tag, value = struct.unpack_from("<qQ", raw, pos)
        if tag == 0:
            break
        require(tag in DYNAMIC_TAGS, "unreviewed dynamic tag refused")
        dynamic.append((tag, value))
    def one(tag):
        values = [value for item, value in dynamic if item == tag]
        require(len(values) == 1, "unique dynamic string metadata required")
        return values[0]
    address, size = one(5), one(10)
    locations = [seg[2] + address - seg[3] for seg in segments
                 if seg[0] == 1 and seg[3] <= address and address + size <= seg[3] + seg[5]]
    require(len(locations) == 1, "dynamic strings map differs")
    start = locations[0]
    def use(offset):
        require(0 <= offset < size, "string reference out of bounds")
        end = raw.find(b"\0", start + offset, start + size)
        require(end >= 0, "string reference lacks terminator")
        require(not (start + offset < hi and lo < end + 1), "RUNPATH string alias refused")
    for tag, value in dynamic:
        if tag in (1, 14, 15, 0x6ffffefa, 0x6ffffefb, 0x6ffffefc, 0x7ffffffd, 0x7fffffff):
            use(value)
    require(shsize == 64 and 0 < shnum <= 4096 and shoff + shnum * 64 <= len(raw),
            "reviewed section table required")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + n * 64) for n in range(shnum)]
    strings = [n for n, s in enumerate(sections) if s[1] == 3 and s[4] == start and s[5] == size]
    require(len(strings) == 1, "unique dynstr section required")
    for n, section in enumerate(sections):
        if n == strings[0] or section[6] != strings[0]:
            continue
        stype, off, size2, entsize = section[1], section[4], section[5], section[9]
        require(off + size2 <= len(raw), "linked section extent refused")
        if stype in (2, 11):
            require(entsize == 24 and size2 % 24 == 0 and size2 // 24 <= 1048576,
                    "symbol count refused")
            for pos in range(off, off + size2, 24):
                name = struct.unpack_from("<I", raw, pos)[0]
                if name:
                    use(name)
        elif stype == 6:
            require(off == ds[2] and size2 == ds[5], "dynamic section differs from segment")
        elif stype in (0x6ffffffe, 0x6ffffffd):
            cursor, count = off, 0
            while True:
                width = 16 if stype == 0x6ffffffe else 20
                require(off <= cursor and cursor + width <= off + size2, "version extent refused")
                if stype == 0x6ffffffe:
                    version, cnt, file_name, aux, nxt = struct.unpack_from("<HHIII", raw, cursor)
                    use(file_name)
                else:
                    version, _flags, _index, cnt, _hash, aux, nxt = struct.unpack_from("<HHHHIII", raw, cursor)
                require(version == 1 and 0 < cnt <= 4096, "version count refused")
                ap = cursor + aux
                for i in range(cnt):
                    awidth = 16 if stype == 0x6ffffffe else 8
                    require(off <= ap and ap + awidth <= off + size2, "version auxiliary extent refused")
                    if stype == 0x6ffffffe:
                        _hash, _flags, _other, name, anext = struct.unpack_from("<IHHII", raw, ap)
                    else:
                        name, anext = struct.unpack_from("<II", raw, ap)
                    use(name)
                    if i + 1 < cnt:
                        require(anext >= awidth, "version auxiliary chain refused")
                        ap += anext
                count += 1
                require(count <= 4096, "version chain bound refused")
                if not nxt:
                    break
                require(nxt >= width, "version chain offset refused")
                cursor += nxt
        else:
            raise Refusal("unreviewed dynstr-linked section refused")

def metadata_without_value(meta):
    result = dict(meta)
    rp = [dict(row) for row in result["runpath"]]
    for row in rp:
        row.pop("value")
        row.pop("string_bytes")
    result["runpath"] = rp
    return result

def verify_byte_diff(before, after, row):
    require(type(after) is bytes and len(after) == len(before), "same-size output required")
    lo, hi = fixed_span(row)
    require(0 <= lo < hi <= len(before) and before[lo:hi] == OLD + b"\0",
            "original byte-diff span differs")
    new = fixed_replacement(row["path"])
    require(row["runpath"]["candidate_literal"].encode() == new, "replacement policy differs")
    require(len(new) < hi - lo
            and after[lo:hi] == new + b"\0" * (hi - lo - len(new)),
            "replacement literal or zero tail differs")
    require(before[:lo] == after[:lo] and before[hi:] == after[hi:],
            "byte changed outside fixed data span")

def transform_member(raw, row):
    """Pure helper; the I/O entry uses only records from exact load_index()."""
    require(pin(raw) == row["original_pin"], "original ELF pin differs")
    require(row["binary_modified"] is False and row["executed"] is False,
            "original state differs")
    meta = elf_dynamic(raw)
    require(meta is not None, "ELF original required")
    if row["path"] == UNCHANGED:
        require(row["kind"] == 1 and row["runpath"] is None
                and meta["kind"] == "relocatable_not_loaded", "ET_REL scope differs")
        return raw, {"path": row["path"], "changed": False, "before": pin(raw), "after": pin(raw)}
    require(row["kind"] in (2, 3) and meta["kind"] == "executable_or_shared"
            and not meta["rpath"] and len(meta["runpath"]) == 1, "dynamic ELF scope differs")
    lo, hi = fixed_span(row)
    rp = meta["runpath"][0]
    require(hi <= len(raw) and raw[lo:hi] == OLD + b"\0"
            and rp["value"].encode() == OLD and rp["string_file_offset"] == lo
            and rp["string_bytes"] == 43
            and rp["dynamic_entry_offset"] == row["runpath"]["dynamic_entry_offset"]
            and meta["interpreter"] == row["interpreter"]
            and [x["value"] for x in meta["needed"]] == row["needed"],
            "fixed dynamic metadata differs")
    alias_guard(raw, lo, hi)
    new = fixed_replacement(row["path"])
    after = raw[:lo] + new + b"\0" * (hi - lo - len(new)) + raw[hi:]
    verify_byte_diff(raw, after, row)
    after_meta = elf_dynamic(after)
    require(metadata_without_value(meta) == metadata_without_value(after_meta)
            and after_meta["runpath"][0]["value"].encode() == new,
            "post-parse metadata differs")
    alias_guard(after, lo, hi)
    return after, {"path": row["path"], "changed": True,
                   "before": pin(raw), "after": pin(after), "data_span": [lo, hi],
                   "old_runpath": OLD.decode(), "candidate_runpath": new.decode(),
                   "all_other_bytes_equal": True, "runtime_usable": False}


def bounded_names(fd, maximum, deadline):
    """Bound allocation before append in both directory-membership passes."""
    exact_int(maximum, 0, LIMITS["entries"])
    names = []
    with os.scandir(fd) as entries:
        for item in entries:
            check_time(deadline)
            require(len(names) < maximum, "evidence entry cap before allocation")
            names.append(item.name)
    check_time(deadline)
    names.sort()
    check_time(deadline)
    return names


def snapshot(root, deadline):
    """Bounded held-directory traversal with full file hashes and custody."""
    no_symlinks(root)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    named = root.stat(follow_symlinks=False)
    require(stat.S_ISDIR(named.st_mode) and named.st_uid == os.geteuid()
            and stat.S_IMODE(named.st_mode) == 0o700, "owned 0700 evidence root required")
    top = os.open(root, flags)
    files, dirs, totals = {}, {}, {"entries": 0, "bytes": 0}
    try:
        require(attributes(os.fstat(top)) == attributes(named), "root fd differs")
        def visit(fd, relative):
            check_time(deadline)
            before = os.fstat(fd)
            require(stat.S_ISDIR(before.st_mode) and before.st_uid == os.geteuid()
                    and not before.st_mode & 0o7022, "evidence directory custody refused")
            dirs[str(relative)] = attributes(before)
            names = bounded_names(fd, LIMITS["entries"] - totals["entries"], deadline)
            for name in names:
                check_time(deadline)
                rel = str(relative / name)
                relative_name(rel)
                totals["entries"] += 1
                require(totals["entries"] <= LIMITS["entries"], "evidence entry cap")
                item = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISDIR(item.st_mode):
                    child = os.open(name, flags, dir_fd=fd)
                    try:
                        require(attributes(os.fstat(child)) == attributes(item), "directory fd differs")
                        visit(child, relative / name)
                    finally:
                        os.close(child)
                else:
                    regular(item, LIMITS["elf_file_bytes"], owned=True)
                    raw, observed = read_regular(root / rel, LIMITS["elf_file_bytes"], deadline, owned=True)
                    require(observed == attributes(item), "scanned/read identity differs")
                    totals["bytes"] += len(raw)
                    require(totals["bytes"] <= LIMITS["evidence_bytes"], "evidence byte cap")
                    files[rel] = {"pin": pin(raw), "stat": observed, "elf": raw.startswith(b"\x7fELF")}
                require(attributes(os.stat(name, dir_fd=fd, follow_symlinks=False)) == attributes(item),
                        "named evidence member changed")
            require(bounded_names(fd, len(names), deadline) == names,
                    "directory membership changed")
            require(attributes(os.fstat(fd)) == attributes(before), "directory changed during scan")
        visit(top, Path("."))
        require(attributes(os.fstat(top)) == attributes(named)
                and attributes(root.stat(follow_symlinks=False)) == attributes(named), "root changed")
        return {"files": files, "directories": dirs, "totals": totals}
    finally:
        os.close(top)

def make_member_parent(root, name):
    relative_name(name)
    parent = root
    for part in PurePosixPath(name).parts[:-1]:
        parent = parent / part
        try:
            parent.mkdir(mode=0o700)
        except FileExistsError:
            pass
        no_symlinks(parent)
        info = parent.stat(follow_symlinks=False)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o700, "candidate parent custody refused")
    return root / name

def write_new(path, raw, ledger, deadline):
    require(type(raw) is bytes and len(raw) <= LIMITS["elf_file_bytes"], "output extent refused")
    require(ledger["bytes"] + len(raw) <= LIMITS["evidence_bytes"], "combined evidence byte cap")
    check_time(deadline)
    no_symlinks(path.parent)
    ledger["bytes"] += len(raw)  # Reserve even if a later write fails.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        before = os.fstat(fd)
        regular(before, LIMITS["elf_file_bytes"], owned=True)
        require(stat.S_IMODE(before.st_mode) == 0o600 and before.st_size == 0,
                "new output identity refused")
        offset = 0
        while offset < len(raw):
            check_time(deadline)
            wrote = os.write(fd, raw[offset:offset + 65536])
            require(wrote > 0, "short candidate write")
            offset += wrote
        os.fsync(fd)
        check_time(deadline)
        after = os.fstat(fd)
        require(after.st_size == len(raw) and before.st_dev == after.st_dev
                and before.st_ino == after.st_ino and before.st_uid == after.st_uid
                and after.st_nlink == 1 and stat.S_IMODE(after.st_mode) == 0o600
                and attributes(path.stat(follow_symlinks=False)) == attributes(after),
                "new output custody changed")
    finally:
        os.close(fd)
    observed, _ = read_regular(path, LIMITS["elf_file_bytes"], deadline, owned=True)
    require(observed == raw, "complete written output differs")
    check_time(deadline)
    return pin(observed)


def retain_failure(path, state, ledger, deadline):
    """Best-effort evidence only within the caller's original absolute deadline."""
    try:
        write_new(path, wire(state), ledger, deadline)
        return True
    except Exception as retention:
        print(json.dumps({"status": "FAILURE", "failure_retention_failed": True,
                          "error_type": type(retention).__name__, "qualification": False}),
              file=sys.stderr, flush=True)
        return False


def prepare_candidates(evidence_root, index_path, deadline):
    """Same-process stager hook: use its original deadline, never start a new one."""
    require(POLICY["enabled"] is True, "RUNPATH candidate method is disabled")
    require(POLICY["qualification"] is False and POLICY["runtime_usable"] is False
            and POLICY["approved_environment"] is None
            and POLICY["resolved_dependency_files"] is None, "review-only policy differs")
    require(sys.platform == "linux" and sys.flags.isolated == 1 and sys.dont_write_bytecode,
            "isolated Linux Python data-only entry required")
    check_time(deadline)
    require(deadline - time.monotonic() <= LIMITS["seconds"], "caller deadline exceeds bound")
    index_raw, _ = read_regular(index_path, LIMITS["json_bytes"], deadline)
    index = load_index(index_raw)
    original_root = evidence_root / "python-elf-originals"
    output_root = evidence_root / "python-elf-runpath-candidates"
    all_before = snapshot(evidence_root, deadline)
    original_before = snapshot(original_root, deadline)
    rows = {row["path"]: row for row in index["rows"]}
    require(set(original_before["files"]) == set(rows), "retained original member set differs")
    for name, row in rows.items():
        require(original_before["files"][name]["pin"] == row["original_pin"],
                "retained original pin differs")
    originals = [row for row in all_before["files"].values() if row["elf"]]
    require(len(originals) == 81
            and sum(row["pin"]["bytes"] for row in originals) == 60688904,
            "unexpected ELF outside the closed originals")
    require(not output_root.exists() and not output_root.is_symlink(),
            "new candidate directory must be absent")
    ledger = {"bytes": all_before["totals"]["bytes"]}
    state = {"schema": SCHEMA, "status": "STARTED", "index": pin(index_raw),
             "qualification": False, "runtime_usable": False, "approved_environment": None,
             "resolved_dependency_files": None, "copied_runtime_executed": False,
             "originals_modified": False, "complete_runtime_prefix": False,
             "dependency_review_required": True, "jsonschema_rpds_venv_review_required": True,
             "limits": LIMITS, "candidate_members_completed": 0}
    output_root.mkdir(mode=0o700)
    receipts = []
    try:
        retained_count, retained_bytes = 81, 60688904
        for name in sorted(rows):
            check_time(deadline)
            state["current_member"] = name
            raw, _ = read_regular(original_root / name, LIMITS["elf_file_bytes"], deadline, owned=True)
            after, receipt = transform_member(raw, rows[name])
            check_time(deadline)
            retained_count += 1
            retained_bytes += len(after)
            require(retained_count <= LIMITS["elf_files"]
                    and retained_bytes <= LIMITS["elf_retained_bytes"], "combined original/after ELF cap")
            target = make_member_parent(output_root, name)
            require(write_new(target, after, ledger, deadline) == receipt["after"], "output pin differs")
            reread, _ = read_regular(target, LIMITS["elf_file_bytes"], deadline, owned=True)
            if receipt["changed"]:
                verify_byte_diff(raw, reread, rows[name])
            else:
                require(reread == raw, "ET_REL candidate differs")
            receipts.append(receipt)
            state.update(candidate_members_completed=len(receipts),
                         combined_retained_elf_count=retained_count,
                         combined_retained_elf_bytes=retained_bytes)
        original_after = snapshot(original_root, deadline)
        require(original_after == original_before, "read-only original tree changed")
        all_after = snapshot(evidence_root, deadline)
        for name, before in all_before["files"].items():
            require(all_after["files"].get(name) == before, "preexisting evidence file changed")
        expected_new = {"python-elf-runpath-candidates/" + name for name in rows}
        require(set(all_after["files"]) - set(all_before["files"]) == expected_new,
                "unexpected new evidence file")
        state.pop("current_member", None)
        state.update(status="REQUIRE_DEPENDENCY_AND_RUNTIME_REVIEW",
                     original_before_after_equal=True, transformed_members=80,
                     unchanged_ET_REL_members=1, members=receipts,
                     complete_candidate_manifest=True)
        result = write_new(evidence_root / "runpath-candidate-manifest.json",
                           wire(state), ledger, deadline)
        check_time(deadline)
        return {"status": state["status"], "manifest": result, "qualification": False,
                "runtime_usable": False, "approved_environment": None}
    except Exception as exc:
        state.update(status="FAILURE", exception_type=type(exc).__name__, message=str(exc),
                     partial_outputs_retained=True, complete_candidate_manifest=False)
        retain_failure(evidence_root / "runpath-candidate-failure.json",
                       state, ledger, deadline)
        raise

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--method-sha256", required=True)
    parser.add_argument("--fixed-index", required=True, type=Path)
    parser.add_argument("--evidence", required=True, type=Path)
    args = parser.parse_args(argv)
    if POLICY["enabled"] is not True:
        print(json.dumps({"schema": SCHEMA, "status": "DISABLED",
                          "qualification": False, "runtime_usable": False}, sort_keys=True), flush=True)
        return 2
    # Standalone use is a separately bounded data-only artifact operation.
    # A stager successor calls prepare_candidates with its ORIGINAL deadline.
    deadline = time.monotonic() + LIMITS["seconds"]
    raw, _ = read_regular(Path(__file__).resolve(strict=True), LIMITS["json_bytes"], deadline)
    require(sha256(raw).hexdigest() == args.method_sha256, "method differs from reviewed caller")
    result = prepare_candidates(args.evidence, args.fixed_index, deadline)
    print(json.dumps(result, sort_keys=True), flush=True)
    check_time(deadline)
    return 2

if __name__ == "__main__":
    raise SystemExit(main())
