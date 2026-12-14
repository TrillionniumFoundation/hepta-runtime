"""Copy and statically inspect Python; never execute or approve the copied runtime."""
from __future__ import annotations
import argparse
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import stat
import struct
import sys
import time

SOURCE = Path("/opt/hostedtoolcache/Python/3.14.10/x64")
ROOT = Path("/tmp/hia-resource-v2-runtime-a6095-v1")
PREFIX = ROOT / "python"
BRANCH = "refs/heads/qualification/hia-resource-v2-a6095"
PARENT = "5526e987d40b3f90dff4a1f3354596fc706b9ee2"
LIMITS = {"seconds": 120, "entries": 32768, "file_bytes": 134217728,
          "total_bytes": 1073741824, "json_bytes": 16777216,
          "elf_files": 256, "elf_file_bytes": 67108864,
          "elf_retained_bytes": 268435456, "evidence_bytes": 335544320}
ENV_KEYS = {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "PYTHONDONTWRITEBYTECODE"}
FIELDS = ("dev", "ino", "mode", "nlink", "uid", "gid", "size", "mtime_ns", "ctime_ns")
REQUIRED = ("bin/python3.14", "lib/python3.14/os.py",
            "lib/python3.14/encodings/__init__.py", "lib/python3.14/venv/__init__.py",
            "lib/python3.14/ensurepip/__init__.py")


class Refusal(RuntimeError):
    pass

# Future activation requires a separately reviewed method pin. Frozen c507 stays disabled.
RUNPATH_HOOK = {
    "enabled": False, "active_method": None,
    "baseline_component_tree": "c50791d70e3ba8c7c5d1b9315d01a3d0012e1a6f",
    "baseline_method": {"bytes": 30493,
        "sha256": "487f33299aada8de30f2c715f7ca7dfc15b37bc64e00c314927d51a476e2434e",
        "git_blob": "632c7e2ce6a1a6e5cf9318d2f468b6250529e207"},
    "index": {"bytes": 114469,
        "sha256": "e2b553bebd270375d9e85e82dcaa70db3834c3461f4d14e4c2763d81aae4bf74",
        "git_blob": "1fb93a673ce5653d6f70f19b49181ad816606275"},
    "qualification": False, "runtime_usable": False, "approved_environment": None,
}


def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest(),
            "git_blob": sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def attributes(value):
    return {key: getattr(value, "st_" + key) for key in FIELDS}


def check_time(deadline):
    if time.monotonic() >= deadline:
        raise Refusal("private Python preparation deadline exceeded")


def plain(value, maximum, *, hardened):
    if (not stat.S_ISREG(value.st_mode) or value.st_nlink != 1
            or value.st_uid not in (0, os.geteuid()) or value.st_mode & 0o7000
            or not 0 <= value.st_size <= maximum or hardened and value.st_mode & 0o022):
        raise Refusal("regular/single-link/owner/mode/extent custody refused")


def write_all(fd, data):
    offset = 0
    while offset < len(data):
        count = os.write(fd, data[offset:])
        if count <= 0:
            raise OSError("short private write")
        offset += count


def read_fd(fd, maximum, deadline, output=None):
    before = os.fstat(fd)
    plain(before, maximum, hardened=False)
    h, g, length = sha256(), sha1(b"blob " + str(before.st_size).encode() + b"\0"), 0
    while True:
        check_time(deadline)
        part = os.read(fd, min(65536, maximum + 1 - length))
        if not part:
            break
        length += len(part)
        if length > maximum:
            raise Refusal("file body exceeded preparation bound")
        h.update(part)
        g.update(part)
        if output is not None:
            write_all(output, part)
    if attributes(before) != attributes(os.fstat(fd)) or length != before.st_size:
        raise Refusal("held file changed")
    return {"bytes": length, "sha256": h.hexdigest(), "git_blob": g.hexdigest()}


def tree_read(source, deadline, *, destination=None, hardened=False, state=None):
    """Traverse through held directory FDs; never follow a copied source symlink."""
    if source.resolve(strict=True) != source or source.is_symlink():
        raise Refusal("canonical source prefix required")
    state = {} if state is None else state
    totals, rows = {"entries": 0, "bytes": 0}, []
    state["copy_progress"] = totals
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    root_named = attributes(source.stat(follow_symlinks=False))
    top, out = os.open(source, flags), None
    try:
        if attributes(os.fstat(top)) != root_named:
            raise Refusal("opened prefix differs from named root")
        if destination is not None:
            destination.mkdir(mode=0o700)
            out = os.open(destination, flags)

        def visit(fd, relative, target):
            check_time(deadline)
            before = os.fstat(fd)
            if (not stat.S_ISDIR(before.st_mode) or before.st_uid not in (0, os.geteuid())
                    or before.st_mode & 0o7000 or hardened and before.st_mode & 0o022):
                raise Refusal("directory custody refused")
            with os.scandir(fd) as entries:
                names = sorted(entry.name for entry in entries)
            for name in names:
                check_time(deadline)
                if name in (".", "..") or "/" in name or "\0" in name:
                    raise Refusal("invalid prefix member")
                totals["entries"] += 1
                if totals["entries"] > LIMITS["entries"]:
                    raise Refusal("prefix member count exceeded")
                rel = str(relative / name)
                named = os.stat(name, dir_fd=fd, follow_symlinks=False)
                state.update(current_member=rel, current_member_stat=attributes(named), current_member_pin=None)
                row = {"path": rel, "stat": attributes(named)}
                if stat.S_ISDIR(named.st_mode):
                    row["kind"] = "directory"
                    child, child_out = os.open(name, flags, dir_fd=fd), None
                    try:
                        if attributes(os.fstat(child)) != attributes(named):
                            raise Refusal("opened directory differs")
                        if target is not None:
                            os.mkdir(name, 0o700, dir_fd=target)
                            child_out = os.open(name, flags, dir_fd=target)
                        visit(child, relative / name, child_out)
                        if child_out is not None:
                            os.fchmod(child_out, stat.S_IMODE(named.st_mode) & ~0o022)
                    finally:
                        os.close(child)
                        if child_out is not None:
                            os.close(child_out)
                elif stat.S_ISREG(named.st_mode):
                    row["kind"] = "file"
                    plain(named, LIMITS["file_bytes"], hardened=hardened)
                    if totals["bytes"] + named.st_size > LIMITS["total_bytes"]:
                        raise Refusal("complete prefix byte bound exceeded")
                    opened = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    copied = None
                    try:
                        if attributes(os.fstat(opened)) != attributes(named):
                            raise Refusal("opened file differs")
                        if target is not None:
                            copied = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                                             os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=target)
                        row["pin"] = read_fd(opened, LIMITS["file_bytes"], deadline, copied)
                        state["current_member_pin"] = row["pin"]
                        totals["bytes"] += row["pin"]["bytes"]
                        if copied is not None:
                            os.fchmod(copied, stat.S_IMODE(named.st_mode) & ~0o022)
                            os.fsync(copied)
                    finally:
                        os.close(opened)
                        if copied is not None:
                            os.close(copied)
                elif stat.S_ISLNK(named.st_mode):
                    row["kind"] = "symlink"
                    if named.st_nlink != 1 or named.st_uid not in (0, os.geteuid()):
                        raise Refusal("source symlink custody refused")
                    link = os.readlink(name, dir_fd=fd)
                    resolved = (source / rel).resolve(strict=True)
                    if not resolved.is_relative_to(source):
                        raise Refusal("symlink dependency escapes the complete prefix")
                    row.update(link_text=link, resolved_relative=str(resolved.relative_to(source)))
                    if target is not None:
                        private_link = os.path.relpath(destination / row["resolved_relative"], destination / relative)
                        os.symlink(private_link, name, dir_fd=target)
                else:
                    raise Refusal("special prefix member refused")
                if attributes(os.stat(name, dir_fd=fd, follow_symlinks=False)) != attributes(named):
                    raise Refusal("named prefix member changed")
                rows.append(row)
            with os.scandir(fd) as entries:
                after_names = sorted(entry.name for entry in entries)
            if names != after_names or attributes(os.fstat(fd)) != attributes(before):
                raise Refusal("prefix directory changed during traversal")

        visit(top, Path("."), out)
        if (attributes(os.fstat(top)) != root_named
                or attributes(source.stat(follow_symlinks=False)) != root_named
                or source.resolve(strict=True) != source):
            raise Refusal("named or held source prefix changed")
        for key in ("current_member", "current_member_stat", "current_member_pin"):
            state.pop(key, None)
        return sorted(rows, key=lambda row: row["path"])
    finally:
        os.close(top)
        if out is not None:
            os.close(out)


def compare_copy(source_rows, copied_rows):
    if [r["path"] for r in source_rows] != [r["path"] for r in copied_rows]:
        raise Refusal("private copy member set differs")
    for before, after in zip(source_rows, copied_rows):
        if before["kind"] != after["kind"]:
            raise Refusal("private copy member type differs")
        if before["kind"] == "file" and before["pin"] != after["pin"]:
            raise Refusal("private copy file bytes differ")
        if before["kind"] == "symlink":
            if before["resolved_relative"] != after["resolved_relative"]:
                raise Refusal("private symlink target differs")
        elif stat.S_IMODE(after["stat"]["mode"]) != (stat.S_IMODE(before["stat"]["mode"]) & ~0o022):
            raise Refusal("copy permissions changed beyond clearing 022")
        if after["stat"]["uid"] != os.geteuid():
            raise Refusal("private copy is not task owned")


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


def dependency_review(relative, metadata, prefix):
    reasons = []
    for record in metadata["needed"]:
        if "/" in record["value"] or "$" in record["value"]:
            reasons.append("non_basename_needed_requires_review")
    for field in ("rpath", "runpath"):
        for record in metadata[field]:
            for part in record["value"].split(":"):
                expanded = part.replace("$" + "{ORIGIN}", str((prefix / relative).parent))
                expanded = expanded.replace("$ORIGIN", str((prefix / relative).parent))
                if not part or "$" in expanded or not Path(expanded).is_absolute():
                    reasons.append("unresolved_search_path_requires_review")
                elif not Path(os.path.normpath(expanded)).is_relative_to(prefix):
                    reasons.append("search_path_outside_private_prefix_requires_review")
    return sorted(set(reasons))


def review_status(entries):
    return ("REQUIRE_RELOCATION_REVIEW" if any(e["review_reasons"] for e in entries)
            else "REQUIRE_RUNTIME_CLOSURE_REVIEW")


def retain(path, raw, maximum, state, deadline):
    if len(raw) > maximum or state["evidence_bytes"] + len(raw) > LIMITS["evidence_bytes"]:
        raise Refusal("bounded preparation evidence is full")
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        write_all(fd, raw)
        os.fsync(fd)
        before = attributes(os.fstat(fd))
        os.lseek(fd, 0, os.SEEK_SET)
        reread = read_fd(fd, maximum, deadline)
        if reread != pin(raw) or attributes(os.fstat(fd)) != before:
            raise Refusal("evidence same-FD readback differs")
        if attributes(path.stat(follow_symlinks=False)) != before:
            raise Refusal("named evidence differs from held file")
    finally:
        os.close(fd)
    state["evidence_bytes"] += len(raw)
    return pin(raw)


def new_record(folder, name, value, state, deadline):
    return retain(folder / name, wire(value), LIMITS["json_bytes"], state, deadline)


def inspect_originals(prefix, rows, folder, deadline, state):
    entries, retained = [], 0
    original_root = folder / "python-elf-originals"
    original_root.mkdir(mode=0o700)
    for row in rows:
        if row["kind"] != "file":
            continue
        check_time(deadline)
        path = prefix / row["path"]
        state["current_elf_candidate"] = {"path": row["path"], "source_pin": row["pin"],
                                          "complete_original_retained": False}
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            before = os.fstat(fd)
            plain(before, LIMITS["file_bytes"], hardened=True)
            if os.read(fd, 4) != b"\x7fELF":
                continue
            if (len(entries) >= LIMITS["elf_files"] or before.st_size > LIMITS["elf_file_bytes"]
                    or retained + before.st_size > LIMITS["elf_retained_bytes"]):
                raise Refusal("complete original ELF retention bound exceeded")
            os.lseek(fd, 0, os.SEEK_SET)
            chunks, length = [], 0
            while True:
                check_time(deadline)
                part = os.read(fd, min(65536, LIMITS["elf_file_bytes"] + 1 - length))
                if not part:
                    break
                length += len(part)
                if length > LIMITS["elf_file_bytes"]:
                    raise Refusal("complete ELF body exceeds bound")
                chunks.append(part)
            raw = b"".join(chunks)
            if (attributes(before) != attributes(os.fstat(fd)) or pin(raw) != row["pin"]
                    or attributes(path.stat(follow_symlinks=False)) != attributes(before)):
                raise Refusal("copied ELF identity changed before inspection")
        finally:
            os.close(fd)
        target = original_root / row["path"]
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        original_pin = retain(target, raw, LIMITS["elf_file_bytes"], state, deadline)
        retained += len(raw)
        retained_path = str(target.relative_to(folder))
        state["current_elf_candidate"].update(
            complete_original_retained=retained_path, retained_original_pin=original_pin)
        state.update(retained_elf_count=len(entries) + 1, retained_elf_bytes=retained)
        # Parser refusal must leave the complete already-read original available.
        details = elf_dynamic(raw)
        entries.append({"path": row["path"], "original_pin": original_pin, "metadata": details,
                        "review_reasons": dependency_review(Path(row["path"]), details, prefix),
                        "complete_original_retained": retained_path,
                        "binary_modified": False, "resolved_dependency_files": None})
    if not any(row["path"] == "bin/python3.14" for row in entries):
        raise Refusal("actual Python launcher ELF was not retained")
    state.pop("current_elf_candidate", None)
    return entries



def hook_require(condition, message):
    if not condition:
        raise Refusal("RUNPATH wiring: " + message)


def hook_pin(value, maximum=1 << 20):
    hook_require(type(value) is dict and set(value) == {"bytes", "sha256", "git_blob"},
                 "explicit complete reviewed pin required")
    hook_require(type(value["bytes"]) is int and 0 < value["bytes"] <= maximum,
                 "reviewed extent refused")
    for key, length in (("sha256", 64), ("git_blob", 40)):
        item = value[key]
        hook_require(type(item) is str and len(item) == length
                     and all(c in "0123456789abcdef" for c in item), "reviewed digest refused")
    return value


def evidence_ledger(folder, deadline):
    """Recount complete ordinary files through held FDs under the original deadline."""
    check_time(deadline)
    hook_require(folder.is_absolute() and folder.resolve(strict=True) == folder,
                 "evidence root must not contain a symlink")
    named = folder.stat(follow_symlinks=False)
    hook_require(stat.S_ISDIR(named.st_mode) and named.st_uid == os.geteuid()
                 and stat.S_IMODE(named.st_mode) == 0o700, "owned evidence root required")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    top = os.open(folder, flags)
    files, totals = {}, {"entries": 0, "bytes": 0, "elf_files": 0, "elf_bytes": 0}

    def names(fd, maximum, *, reserve=False):
        found = []
        with os.scandir(fd) as items:
            for item in items:
                check_time(deadline)
                hook_require(len(found) < maximum, "evidence entry cap before allocation")
                if reserve:
                    totals["entries"] += 1
                    hook_require(totals["entries"] <= LIMITS["entries"], "evidence entry cap")
                found.append(item.name)
        check_time(deadline)
        found.sort()
        check_time(deadline)
        return found

    def visit(fd, relative):
        check_time(deadline)
        before = os.fstat(fd)
        hook_require(stat.S_ISDIR(before.st_mode) and before.st_uid == os.geteuid()
                     and not before.st_mode & 0o7022, "evidence directory custody refused")
        entries = names(fd, LIMITS["entries"] - totals["entries"], reserve=True)
        for name in entries:
            check_time(deadline)
            rel = str(relative / name)
            item = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISDIR(item.st_mode):
                child = os.open(name, flags, dir_fd=fd)
                try:
                    hook_require(attributes(os.fstat(child)) == attributes(item),
                                 "evidence directory FD differs")
                    visit(child, relative / name)
                finally:
                    os.close(child)
            else:
                plain(item, LIMITS["elf_file_bytes"], hardened=True)
                hook_require(item.st_uid == os.geteuid(), "evidence file owner differs")
                child = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                                dir_fd=fd)
                try:
                    hook_require(attributes(os.fstat(child)) == attributes(item),
                                 "evidence file FD differs")
                    is_elf = os.read(child, 4) == b"\x7fELF"
                    os.lseek(child, 0, os.SEEK_SET)
                    identity = read_fd(child, LIMITS["elf_file_bytes"], deadline)
                    hook_require(attributes(os.fstat(child)) == attributes(item),
                                 "evidence file changed")
                finally:
                    os.close(child)
                totals["bytes"] += identity["bytes"]
                hook_require(totals["bytes"] <= LIMITS["evidence_bytes"],
                             "combined evidence byte cap")
                if is_elf:
                    totals["elf_files"] += 1
                    totals["elf_bytes"] += identity["bytes"]
                hook_require(totals["elf_files"] <= LIMITS["elf_files"]
                             and totals["elf_bytes"] <= LIMITS["elf_retained_bytes"],
                             "combined retained ELF cap")
                files[rel] = {"pin": identity, "stat": attributes(item), "elf": is_elf}
            hook_require(attributes(os.stat(name, dir_fd=fd, follow_symlinks=False)) == attributes(item),
                         "named evidence changed")
        hook_require(names(fd, len(entries)) == entries, "evidence membership changed")
        hook_require(attributes(os.fstat(fd)) == attributes(before), "evidence directory changed")
    try:
        hook_require(attributes(os.fstat(top)) == attributes(named), "evidence root FD differs")
        visit(top, Path("."))
        hook_require(attributes(os.fstat(top)) == attributes(named)
                     and attributes(folder.stat(follow_symlinks=False)) == attributes(named),
                     "evidence root changed")
        check_time(deadline)
        return {"files": files, "totals": totals}
    finally:
        os.close(top)


def recount_evidence(folder, state, deadline):
    state["evidence_ledger_verified"] = False
    result = evidence_ledger(folder, deadline)
    state["evidence_bytes"] = result["totals"]["bytes"]
    state["evidence_ledger_verified"] = True
    state["evidence_ledger"] = {
        **result["totals"],
        "scope": "all complete ordinary evidence files at this snapshot",
        "later_terminal_record_and_stream_bytes_not_in_snapshot": True,
    }
    return result


def read_hook_file(path, expected, deadline, maximum=1 << 20):
    """Read reviewed Python source or JSON bytes; never an executable image."""
    hook_pin(expected, maximum)
    check_time(deadline)
    hook_require(path.is_absolute() and path.resolve(strict=True) == path,
                 "reviewed component path contains a symlink")
    named = path.stat(follow_symlinks=False)
    plain(named, expected["bytes"], hardened=True)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        hook_require(attributes(os.fstat(fd)) == attributes(named), "reviewed component FD differs")
        data = bytearray()
        while True:
            check_time(deadline)
            part = os.read(fd, min(65536, expected["bytes"] + 1 - len(data)))
            if not part:
                break
            data.extend(part)
            hook_require(len(data) <= expected["bytes"], "reviewed component exceeds pin")
        raw = bytes(data)
        hook_require(attributes(os.fstat(fd)) == attributes(named)
                     and attributes(path.stat(follow_symlinks=False)) == attributes(named),
                     "reviewed component changed")
    finally:
        os.close(fd)
    hook_require(pin(raw) == expected, "reviewed component bytes differ")
    check_time(deadline)
    return raw


def load_runpath_hook(deadline):
    expected = hook_pin(RUNPATH_HOOK["active_method"])
    hook_require(expected != RUNPATH_HOOK["baseline_method"],
                 "disabled baseline cannot be an active method")
    directory = Path(__file__).resolve(strict=True).parent
    method = directory / "hia_private_python_runpath_a6095.py"
    index_path = directory / "hia_private_python_runpath_a6095_index.json"
    raw = read_hook_file(method, expected, deadline)
    index_raw = read_hook_file(index_path, RUNPATH_HOOK["index"], deadline)
    namespace = {"__name__": "_hia_reviewed_runpath_candidate", "__file__": str(method)}
    # This imports literal-pinned, separately reviewed Python definitions only.
    # It does not invoke any copied interpreter or ELF loader.
    exec(compile(raw, str(method), "exec"), namespace)
    expected_policy = {"enabled": True, "qualification": False, "runtime_usable": False,
                       "approved_environment": None, "resolved_dependency_files": None}
    hook_require(wire(namespace.get("POLICY")) == wire(expected_policy),
                 "active data-only policy differs")
    hook_require(namespace.get("PARSER_ORIGIN") == "940d45312822e34eb6c24648b922d599104fe951",
                 "original parser source differs")
    for key in ("seconds", "entries", "elf_file_bytes", "elf_files",
                "elf_retained_bytes", "evidence_bytes", "json_bytes"):
        hook_require(type(namespace["LIMITS"].get(key)) is int
                     and namespace["LIMITS"][key] == LIMITS[key], "shared limit differs")
    index = namespace["load_index"](index_raw)
    return {"prepare": namespace["prepare_candidates"], "index": index,
            "method_path": method, "index_path": index_path,
            "method_raw": raw, "index_raw": index_raw}


def validate_runpath_result(before, after, index, result, manifest):
    hook_require(type(result) is dict and set(result) ==
                 {"status", "manifest", "qualification", "runtime_usable", "approved_environment"},
                 "candidate result fields differ")
    hook_require(result["status"] == "REQUIRE_DEPENDENCY_AND_RUNTIME_REVIEW"
                 and result["qualification"] is False and result["runtime_usable"] is False
                 and result["approved_environment"] is None, "candidate result cannot approve a runtime")
    rows = index["rows"]
    expected = {"python-elf-runpath-candidates/" + row["path"] for row in rows}
    hook_require(len(rows) == 81 and len(expected) == 81, "closed candidate member count differs")
    for name, old in before["files"].items():
        hook_require(after["files"].get(name) == old, "preexisting evidence file changed")
    hook_require(set(after["files"]) - set(before["files"]) ==
                 expected | {"runpath-candidate-manifest.json"}, "candidate output set differs")
    hook_require(after["files"]["runpath-candidate-manifest.json"]["pin"] == result["manifest"],
                 "candidate manifest differs from actual retained file")
    for key in ("qualification", "runtime_usable", "copied_runtime_executed",
                "originals_modified", "complete_runtime_prefix"):
        hook_require(manifest.get(key) is False, "candidate set is not a complete approved prefix")
    for key in ("approved_environment", "resolved_dependency_files"):
        hook_require(manifest.get(key) is None and key in manifest, "candidate dependency approval refused")
    hook_require(manifest.get("status") == result["status"]
                 and manifest.get("original_before_after_equal") is True
                 and manifest.get("complete_candidate_manifest") is True
                 and manifest.get("dependency_review_required") is True
                 and manifest.get("jsonschema_rpds_venv_review_required") is True,
                 "candidate review state differs")
    for key, value in (("candidate_members_completed", 81), ("transformed_members", 80),
                       ("unchanged_ET_REL_members", 1), ("combined_retained_elf_count", 162),
                       ("combined_retained_elf_bytes", 121377808)):
        hook_require(type(manifest.get(key)) is int and manifest[key] == value,
                     "closed candidate extent differs")
    hook_require(after["totals"]["elf_files"] == 162
                 and after["totals"]["elf_bytes"] == 121377808, "outer ELF ledger differs")


def runpath_candidate_stage(folder, state, deadline, before):
    check_time(deadline)
    hook_require(type(RUNPATH_HOOK["enabled"]) is bool, "explicit hook boolean required")
    hook_require(RUNPATH_HOOK["qualification"] is False and RUNPATH_HOOK["runtime_usable"] is False
                 and RUNPATH_HOOK["approved_environment"] is None, "hook cannot issue runtime approval")
    state["runpath_candidates"] = {
        "status": "DISABLED", "baseline_component_tree": RUNPATH_HOOK["baseline_component_tree"],
        "active_method": RUNPATH_HOOK["active_method"], "qualification": False,
        "runtime_usable": False, "approved_environment": None, "complete_runtime_prefix": False,
        "runtime_prefix_modified": False,
    }
    if RUNPATH_HOOK["enabled"] is False:
        return
    hook_pin(RUNPATH_HOOK["active_method"])  # Null refuses before source/file import.
    hook = load_runpath_hook(deadline)
    state["runpath_candidates"]["status"] = "STARTED"
    state["evidence_ledger_verified"] = False
    original, result, after = None, None, None
    try:
        result = hook["prepare"](folder, hook["index_path"], deadline)
        check_time(deadline)
    except BaseException as error:
        original = error
    try:
        after = recount_evidence(folder, state, deadline)
    except BaseException as error:
        state["runpath_candidates"]["ledger_failure"] = type(error).__name__
        if original is None or not isinstance(error, Exception):
            original = error
    if original is not None:
        state["runpath_candidates"].update(status="FAILURE", partial_outputs_retained=True)
        raise original
    try:
        manifest_raw = read_hook_file(folder / "runpath-candidate-manifest.json",
                                      result["manifest"], deadline, LIMITS["json_bytes"])
        manifest = json.loads(manifest_raw)
        validate_runpath_result(before, after, hook["index"], result, manifest)
        hook_require(read_hook_file(hook["method_path"], RUNPATH_HOOK["active_method"], deadline)
                     == hook["method_raw"]
                     and read_hook_file(hook["index_path"], RUNPATH_HOOK["index"], deadline)
                     == hook["index_raw"], "component source changed during candidate preparation")
        check_time(deadline)
    except BaseException:
        state["runpath_candidates"].update(status="FAILURE", partial_outputs_retained=True)
        raise
    state["runpath_candidates"].update(
        status=result["status"], manifest=result["manifest"],
        original_before_after_equal=True, combined_retained_elf_count=162,
        combined_retained_elf_bytes=121377808,
        dependency_review_required=True, jsonschema_rpds_venv_review_required=True,
        copied_runtime_executed=False,
    )


def retain_stage_failure(folder, state, deadline):
    """Retain only after the same-deadline ledger includes every partial output."""
    check_time(deadline)
    recount_evidence(folder, state, deadline)
    check_time(deadline)
    result = new_record(folder, "python-stage-failure.json", state, state, deadline)
    check_time(deadline)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--method-sha256", required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--controller-commit", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", type=int, required=True)
    parser.add_argument("--ref", required=True)
    args = parser.parse_args(argv)
    started = time.monotonic()
    deadline = started + LIMITS["seconds"]
    state = {"schema": "hepta.audit.private-python-staging-inspection.v1", "status": "STARTED",
             "qualification": False, "approved_environment": None, "relocation_authorized": False,
             "copied_runtime_executed": False, "runtime_dependency_identity_accepted": False,
             "resolved_dependency_files": None, "evidence_bytes": 0, "runtime_usable": False,
             "source_prefix": str(SOURCE), "private_prefix": str(PREFIX), "limits": LIMITS,
             "context": {"controller_commit": args.controller_commit, "sole_parent": PARENT,
                         "run_id": args.run_id, "run_attempt": args.run_attempt, "ref": args.ref},
             "context_arguments_are_not_original_actions_api_proof": True}
    folder = args.evidence
    if (folder.resolve(strict=True) != folder or folder.is_symlink() or not folder.is_dir()
            or folder.stat().st_uid != os.geteuid() or stat.S_IMODE(folder.stat().st_mode) != 0o700):
        raise Refusal("existing private evidence directory required")
    try:
        if (sys.flags.isolated != 1 or not sys.dont_write_bytecode
                or set(os.environ) != ENV_KEYS or os.environ["PATH"] != "/usr/bin:/bin"
                or sys.platform != "linux" or os.geteuid() != 1001
                or args.run_attempt != 1 or args.ref != BRANCH
                or len(args.controller_commit) != 40 or any(c not in "0123456789abcdef" for c in args.controller_commit)
                or not args.run_id.isascii() or not args.run_id.isdigit() or args.run_id.startswith("0")):
            raise Refusal("fixed isolated hosted preparation context required")
        method = Path(__file__).resolve(strict=True).read_bytes()
        if sha256(method).hexdigest() != args.method_sha256:
            raise Refusal("preparation method differs from reviewed workflow")
        state["method"] = pin(method)
        state["bootstrap_python"] = {"executable": sys.executable, "version": sys.version}
        if SOURCE.resolve(strict=True) != SOURCE or not SOURCE.is_dir() or SOURCE.is_symlink():
            raise Refusal("fixed setup-python source prefix differs")
        for path in (SOURCE, *SOURCE.parents):
            if path.is_symlink():
                raise Refusal("source prefix has a symlink parent")
        if ROOT.exists() or ROOT.is_symlink():
            raise Refusal("stable private runtime prefix must be newly absent")
        parent = ROOT.parent.stat(follow_symlinks=False)
        if ROOT.parent != Path("/tmp") or parent.st_uid != 0 or stat.S_IMODE(parent.st_mode) != 0o1777:
            raise Refusal("reviewed private-prefix parent differs")
        ROOT.mkdir(mode=0o700)
        source_rows = tree_read(SOURCE, deadline, destination=PREFIX, state=state)
        state["source_inventory"] = new_record(folder, "python-source-before.json", source_rows, state, deadline)
        after_rows = tree_read(SOURCE, deadline, state=state)
        state["source_after_inventory"] = new_record(folder, "python-source-after.json", after_rows, state, deadline)
        if source_rows != after_rows:
            raise Refusal("complete shared Python source changed during copying")
        copied_rows = tree_read(PREFIX, deadline, hardened=True, state=state)
        compare_copy(source_rows, copied_rows)
        present = {row["path"] for row in copied_rows if row["kind"] == "file"}
        if not set(REQUIRED) <= present:
            raise Refusal("complete required Python standard-library landmarks missing")
        state["copy_inventory"] = new_record(folder, "python-private-copy.json", copied_rows, state, deadline)
        state.update(shared_source_content_and_identity_unchanged=True,
                     copy_regular_file_bytes_equal=True, copy_permissions_clear_022=True,
                     all_symlinks_remain_inside_private_prefix=True)
        entries = inspect_originals(PREFIX, copied_rows, folder, deadline, state)
        state["ELF_inspection"] = new_record(folder, "python-elf-inspection.json", entries, state, deadline)
        if tree_read(PREFIX, deadline, hardened=True, state=state) != copied_rows:
            raise Refusal("private runtime changed during read-only ELF inspection")
        state["copy_after_equal"] = True
        before_candidates = recount_evidence(folder, state, deadline)
        runpath_candidate_stage(folder, state, deadline, before_candidates)
        if state["runpath_candidates"]["status"] != "DISABLED":
            if tree_read(PREFIX, deadline, hardened=True, state=state) != copied_rows:
                raise Refusal("private prefix changed during candidate preparation")
            state["runtime_prefix_after_candidates_equal"] = True
        prefix_status = review_status(entries)
        candidate_status = state["runpath_candidates"]["status"]
        state.update(private_prefix_elf_status=prefix_status,
                     status=(candidate_status if candidate_status ==
                             "REQUIRE_DEPENDENCY_AND_RUNTIME_REVIEW" else prefix_status),
                     reason="Static evidence only; candidates are not a complete runtime prefix, "
                            "and dependency files, jsonschema/rpds/venv and runtime use remain unapproved.",
                     elapsed_seconds=time.monotonic() - started)
        check_time(deadline)
        terminal = new_record(folder, "python-stage-result.json", state, state, deadline)
        check_time(deadline)
        print(json.dumps({"status": state["status"], "result": terminal,
                          "qualification": False, "runtime_usable": False}, sort_keys=True), flush=True)
        check_time(deadline)
        return 2
    except Exception as exc:
        state.update(status="FAILURE", exception_type=type(exc).__name__, message=str(exc),
                     elapsed_seconds=time.monotonic() - started)
        try:
            # Recount partial evidence and retain within the same original deadline.
            retain_stage_failure(folder, state, deadline)
        except Exception as evidence_error:
            print(json.dumps({"status": "FAILURE", "original_exception_type": type(exc).__name__,
                              "original_message": str(exc), "failure_record_retained": False,
                              "evidence_error_type": type(evidence_error).__name__,
                              "evidence_error": str(evidence_error), "qualification": False}),
                  file=sys.stderr, flush=True)
        raise


def source_controls():
    """Use temporary ordinary files only; forbid child/library/image execution."""
    import tempfile
    import unittest
    from unittest.mock import patch
    counts = {"child": 0, "library": 0, "mmap": 0}

    def audit(event, args):
        if event in ("subprocess.Popen", "os.system", "os.fork", "os.forkpty", "os.exec", "os.posix_spawn"):
            counts["child"] += 1
            raise AssertionError("Source controls cannot launch a child")
        if event == "ctypes.dlopen":
            counts["library"] += 1
            raise AssertionError("Source controls cannot open a library")
        if event == "mmap.__new__":
            counts["mmap"] += 1
            raise AssertionError("Source controls cannot map a file")
    sys.addaudithook(audit)

    def fixture(root):
        source = root / "source"
        source.mkdir(mode=0o700)
        for name in REQUIRED:
            path = source / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.write_bytes((name + "\n").encode())
            path.chmod(0o777 if name == "bin/python3.14" else 0o666)
        return source

    def elf(*, rpath=None, runpath=None):
        strings = bytearray(b"\0libpython3.14.so.1.0\0")
        tags = [(1, 1)]
        for tag, value in ((15, rpath), (29, runpath)):
            if value is not None:
                offset = len(strings)
                strings.extend(value.encode() + b"\0")
                tags.append((tag, offset))
        dynamic_at, strings_at, address = 176, 320, 0x400000
        tags.extend(((5, address + strings_at), (10, len(strings)), (0, 0)))
        raw = bytearray(strings_at + len(strings))
        ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
        struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0, ident, 3, 62, 1,
                         0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
        struct.pack_into("<IIQQQQQQ", raw, 64, 1, 4, 0, address, address, len(raw), len(raw), 4096)
        struct.pack_into("<IIQQQQQQ", raw, 120, 2, 4, dynamic_at, address + dynamic_at,
                         address + dynamic_at, len(tags) * 16, len(tags) * 16, 8)
        for n, (tag, value) in enumerate(tags):
            struct.pack_into("<qQ", raw, dynamic_at + n * 16, tag, value)
        raw[strings_at:] = strings
        return bytes(raw)

    class PrivatePythonSourceTests(unittest.TestCase):
        def test_complete_copy_retains_bytes_and_clears_only_022(self):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source = fixture(root)
                target = root / "private"
                original = tree_read(source, time.monotonic() + 10, destination=target)
                copied = tree_read(target, time.monotonic() + 10, hardened=True)
                compare_copy(original, copied)
                self.assertEqual((target / "bin/python3.14").stat().st_mode & 0o777, 0o755)
                self.assertEqual((target / REQUIRED[1]).stat().st_mode & 0o777, 0o644)

        def test_shared_source_contents_and_modes_remain_unchanged(self):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source = fixture(root)
                before = tree_read(source, time.monotonic() + 10)
                copied_from = tree_read(source, time.monotonic() + 10, destination=root / "private")
                self.assertEqual(before, copied_from)
                self.assertEqual(before, tree_read(source, time.monotonic() + 10))

        def test_internal_absolute_symlink_is_rebased_inside_private_prefix(self):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source = fixture(root)
                (source / "bin/python").symlink_to(source / "bin/python3.14")
                target = root / "private"
                original = tree_read(source, time.monotonic() + 10, destination=target)
                compare_copy(original, tree_read(target, time.monotonic() + 10, hardened=True))
                self.assertEqual((target / "bin/python").resolve(), target / "bin/python3.14")
                self.assertFalse(Path(os.readlink(target / "bin/python")).is_absolute())

        def test_external_symlink_dependency_is_refused(self):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source = fixture(root)
                outside = root / "outside"
                outside.write_text("not a runtime member")
                (source / "external").symlink_to(outside)
                with self.assertRaisesRegex(Refusal, "escapes"):
                    tree_read(source, time.monotonic() + 10, destination=root / "private")

        def test_multiple_hard_links_are_refused_before_copy(self):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source = fixture(root)
                os.link(source / "bin/python3.14", source / "bin/alias")
                state = {}
                with self.assertRaisesRegex(Refusal, "single-link"):
                    tree_read(source, time.monotonic() + 10, destination=root / "private", state=state)
                self.assertEqual(state["current_member_stat"]["nlink"], 2)
                self.assertIsNone(state["current_member_pin"])

        def test_private_inventory_refuses_group_or_other_writable_file(self):
            with tempfile.TemporaryDirectory() as temp:
                with self.assertRaisesRegex(Refusal, "custody"):
                    tree_read(fixture(Path(temp)), time.monotonic() + 10, hardened=True)

        def test_file_extent_bound_precedes_copy_body(self):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source = fixture(root)
                with patch.dict(LIMITS, file_bytes=1):
                    with self.assertRaisesRegex(Refusal, "extent"):
                        tree_read(source, time.monotonic() + 10, destination=root / "private")
                self.assertFalse((root / "private/bin/python3.14").exists())

        def test_actual_dynamic_tags_keep_rpath_and_runpath_distinct(self):
            raw = elf(rpath="/original/lib", runpath="$ORIGIN/../lib")
            got = elf_dynamic(raw)
            self.assertEqual(got["rpath"][0]["value"], "/original/lib")
            self.assertEqual(got["runpath"][0]["value"], "$ORIGIN/../lib")
            self.assertEqual(got["needed"][0]["value"], "libpython3.14.so.1.0")
            for name in ("needed", "rpath", "runpath"):
                for item in got[name]:
                    start = item["string_file_offset"]
                    self.assertEqual(raw[start:start + item["string_bytes"]], item["value"].encode())

        def test_private_origin_is_static_evidence_not_a_usable_runtime(self):
            info = elf_dynamic(elf(runpath="$ORIGIN/../lib"))
            reasons = dependency_review(Path("bin/python3.14"), info, PREFIX)
            self.assertEqual(reasons, [])
            self.assertEqual(review_status([{"review_reasons": reasons}]), "REQUIRE_RUNTIME_CLOSURE_REVIEW")

        def test_dependency_search_outside_prefix_requires_review(self):
            for value in (str(SOURCE / "lib"), "/unapproved/lib", "$ORIGIN/../../outside", "relative"):
                with self.subTest(value=value):
                    reasons = dependency_review(Path("bin/python3.14"), elf_dynamic(elf(runpath=value)), PREFIX)
                    self.assertTrue(reasons)
                    self.assertEqual(review_status([{"review_reasons": reasons}]), "REQUIRE_RELOCATION_REVIEW")

        def test_complete_original_elf_is_retained_unmodified(self):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source = fixture(root)
                raw = elf(runpath=str(SOURCE / "lib"))
                (source / "bin/python3.14").write_bytes(raw)
                target = root / "private"
                tree_read(source, time.monotonic() + 10, destination=target)
                rows = tree_read(target, time.monotonic() + 10, hardened=True)
                evidence = root / "evidence"
                evidence.mkdir(mode=0o700)
                records = inspect_originals(target, rows, evidence, time.monotonic() + 10, {"evidence_bytes": 0})
                self.assertEqual(len(records), 1)
                self.assertEqual((evidence / records[0]["complete_original_retained"]).read_bytes(), raw)
                self.assertEqual(records[0]["original_pin"], pin(raw))
                self.assertIs(records[0]["binary_modified"], False)
                self.assertIsNone(records[0]["resolved_dependency_files"])

        def test_parser_refusal_preserves_complete_original_and_identity(self):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source = fixture(root)
                raw = bytearray(elf(runpath="$ORIGIN/../lib"))
                struct.pack_into("<H", raw, 18, 183)
                raw = bytes(raw)
                (source / "bin/python3.14").write_bytes(raw)
                target = root / "private"
                tree_read(source, time.monotonic() + 10, destination=target)
                rows = tree_read(target, time.monotonic() + 10, hardened=True)
                evidence = root / "evidence"
                evidence.mkdir(mode=0o700)
                state = {"evidence_bytes": 0}
                with self.assertRaisesRegex(Refusal, "unsupported ELF header"):
                    inspect_originals(target, rows, evidence, time.monotonic() + 10, state)
                current = state["current_elf_candidate"]
                self.assertEqual(current["complete_original_retained"],
                                 "python-elf-originals/bin/python3.14")
                self.assertEqual(current["retained_original_pin"], pin(raw))
                self.assertEqual((evidence / current["complete_original_retained"]).read_bytes(), raw)
                self.assertEqual(state["retained_elf_count"], 1)
                self.assertEqual(state["retained_elf_bytes"], len(raw))

        def test_other_architecture_or_incomplete_elf_is_refused(self):
            raw = bytearray(elf(runpath="$ORIGIN/../lib"))
            struct.pack_into("<H", raw, 18, 183)
            with self.assertRaisesRegex(Refusal, "unsupported ELF header"):
                elf_dynamic(bytes(raw))
            with self.assertRaises(Refusal):
                elf_dynamic(b"\x7fELF")

        def test_copy_mismatch_and_missing_landmarks_cannot_be_success(self):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source = fixture(root)
                target = root / "private"
                rows = tree_read(source, time.monotonic() + 10, destination=target)
                (target / "bin/python3.14").write_bytes(b"different")
                with self.assertRaisesRegex(Refusal, "bytes differ"):
                    compare_copy(rows, tree_read(target, time.monotonic() + 10, hardened=True))
                (target / REQUIRED[-1]).unlink()
                present = {r["path"] for r in tree_read(target, time.monotonic() + 10, hardened=True)}
                self.assertFalse(set(REQUIRED) <= present)

    class Recorded(unittest.TextTestResult):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.seen, self.passed = [], []
        def startTest(self, test):
            self.seen.append(test.id())
            super().startTest(test)
        def addSuccess(self, test):
            self.passed.append(test.id())
            super().addSuccess(test)

    started = time.monotonic()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(PrivatePythonSourceTests)
    if suite.countTestCases() != 14:
        raise Refusal("fixed preparation Source inventory differs")
    result = unittest.TextTestRunner(verbosity=2, resultclass=Recorded).run(suite)
    elapsed = time.monotonic() - started
    summary = {"schema": "hepta.audit.private-python-staging-source.v1", "runtime": sys.version,
               "tests_run": result.testsRun, "seen": result.seen, "passed": result.passed,
               "errors": len(result.errors), "failures": len(result.failures), "skips": len(result.skipped),
               "expected_failures": len(result.expectedFailures), "unexpected_successes": len(result.unexpectedSuccesses),
               "elapsed_seconds": elapsed, "audit": counts, "hosted_prefix_read": False,
               "copied_runtime_executed": False, "qualification": False}
    print(json.dumps(summary, sort_keys=True, indent=2), flush=True)
    ok = (result.wasSuccessful() and result.testsRun == 14 and len(set(result.seen)) == 14
          and set(result.seen) == set(result.passed) and not result.skipped
          and not result.expectedFailures and not result.unexpectedSuccesses
          and not any(counts.values()) and elapsed < 30)
    return 0 if ok else 1



def wiring_source_controls():
    """Six new interface controls; inert bytes and simulated hook returns only."""
    import copy
    import tempfile
    import unittest
    from unittest.mock import patch
    counts = {"child": 0, "library": 0, "mmap": 0}

    def audit(event, args):
        if event in ("subprocess.Popen", "os.system", "os.fork", "os.forkpty", "os.exec", "os.posix_spawn"):
            counts["child"] += 1
            raise AssertionError("wiring Source cannot launch a child")
        if event == "ctypes.dlopen":
            counts["library"] += 1
            raise AssertionError("wiring Source cannot load a library")
        if event == "mmap.__new__":
            counts["mmap"] += 1
            raise AssertionError("wiring Source cannot map a file")
    sys.addaudithook(audit)

    def fixture():
        manifest = {
            "status": "REQUIRE_DEPENDENCY_AND_RUNTIME_REVIEW",
            "qualification": False, "runtime_usable": False, "copied_runtime_executed": False,
            "originals_modified": False, "complete_runtime_prefix": False,
            "approved_environment": None, "resolved_dependency_files": None,
            "original_before_after_equal": True, "complete_candidate_manifest": True,
            "dependency_review_required": True, "jsonschema_rpds_venv_review_required": True,
            "candidate_members_completed": 81, "transformed_members": 80,
            "unchanged_ET_REL_members": 1, "combined_retained_elf_count": 162,
            "combined_retained_elf_bytes": 121377808,
        }
        raw = wire(manifest)
        result = {"status": manifest["status"], "manifest": pin(raw),
                  "qualification": False, "runtime_usable": False, "approved_environment": None}
        index = {"rows": [{"path": "lib/member" + str(i).zfill(3)} for i in range(81)]}
        before = {"files": {"prior.json": {"pin": pin(b"prior\n"), "stat": {}, "elf": False}},
                  "totals": {"bytes": 6, "entries": 1, "elf_files": 0, "elf_bytes": 0}}
        after = copy.deepcopy(before)
        for row in index["rows"]:
            after["files"]["python-elf-runpath-candidates/" + row["path"]] = {
                "pin": pin(b"\x7fELF"), "stat": {}, "elf": True}
        after["files"]["runpath-candidate-manifest.json"] = {
            "pin": pin(raw), "stat": {}, "elf": False}
        # This deliberately represents only an interface response, not 81 real ELF bodies.
        after["totals"] = {"bytes": 121377808 + len(raw) + 6, "entries": 85,
                           "elf_files": 162, "elf_bytes": 121377808}
        return before, after, index, result, manifest, raw

    class RunpathWiringSourceTests(unittest.TestCase):
        def test_default_disabled_never_reads_or_imports_candidate(self):
            self.assertIs(RUNPATH_HOOK["enabled"], False)
            self.assertIsNone(RUNPATH_HOOK["active_method"])
            state = {}
            with patch(__name__ + ".load_runpath_hook", side_effect=AssertionError("import")), \
                 patch(__name__ + ".read_hook_file", side_effect=AssertionError("read")), \
                 patch(__name__ + ".evidence_ledger", side_effect=AssertionError("scan")):
                runpath_candidate_stage(Path("/inert"), state, time.monotonic() + 1, None)
            self.assertEqual(state["runpath_candidates"]["status"], "DISABLED")
            self.assertIs(state["runpath_candidates"]["runtime_usable"], False)
            self.assertIsNone(state["runpath_candidates"]["approved_environment"])

        def test_activation_requires_an_explicit_separate_pin_before_io(self):
            for bad in (None, {}, {"bytes": False, "sha256": "0" * 64, "git_blob": "0" * 40}):
                with self.subTest(pin=bad), patch.dict(RUNPATH_HOOK, enabled=True, active_method=bad), \
                     patch(__name__ + ".load_runpath_hook", side_effect=AssertionError("import")):
                    with self.assertRaises(Refusal):
                        runpath_candidate_stage(Path("/inert"), {}, time.monotonic() + 1, None)
            with patch.dict(RUNPATH_HOOK, enabled=1):
                with self.assertRaisesRegex(Refusal, "boolean"):
                    runpath_candidate_stage(Path("/inert"), {}, time.monotonic() + 1, None)
            with patch.dict(RUNPATH_HOOK, enabled=True, active_method=RUNPATH_HOOK["baseline_method"]), \
                 patch(__name__ + ".read_hook_file", side_effect=AssertionError("read")):
                with self.assertRaisesRegex(Refusal, "disabled baseline"):
                    load_runpath_hook(time.monotonic() + 1)

        def test_same_deadline_reaches_hook_and_late_return_is_refused(self):
            for late in (False, True):
                with self.subTest(late=late):
                    before, after, index, result, manifest, raw = fixture()
                    observed, clock = [], [100.0]
                    def prepare(folder, index_path, deadline):
                        observed.append(deadline)
                        if late:
                            clock[0] = 124.0
                        return result
                    hook = {"prepare": prepare, "index": index, "index_path": Path("/index"),
                            "method_path": Path("/method"), "index_raw": b"index", "method_raw": b"method"}
                    def loader(deadline):
                        observed.append(deadline)
                        return hook
                    def scan(folder, deadline):
                        observed.append(deadline)
                        return after
                    def read(path, expected, deadline, maximum=1 << 20):
                        observed.append(deadline)
                        return (b"method" if path == Path("/method") else
                                b"index" if path == Path("/index") else raw)
                    state = {}
                    with patch.dict(RUNPATH_HOOK, enabled=True, active_method=pin(b"method")), \
                         patch(__name__ + ".time.monotonic", side_effect=lambda: clock[0]), \
                         patch(__name__ + ".load_runpath_hook", side_effect=loader), \
                         patch(__name__ + ".evidence_ledger", side_effect=scan), \
                         patch(__name__ + ".read_hook_file", side_effect=read):
                        if late:
                            with self.assertRaisesRegex(Refusal, "deadline"):
                                runpath_candidate_stage(Path("/inert"), state, 123.0, before)
                            self.assertEqual(state["runpath_candidates"]["status"], "FAILURE")
                        else:
                            runpath_candidate_stage(Path("/inert"), state, 123.0, before)
                            self.assertEqual(state["evidence_bytes"], after["totals"]["bytes"])
                            self.assertFalse(state["runpath_candidates"]["complete_runtime_prefix"])
                    self.assertTrue(observed)
                    self.assertEqual(set(observed), {123.0})
            with patch(__name__ + ".time.monotonic", return_value=124.0), \
                 patch(__name__ + ".new_record", side_effect=AssertionError("late write")):
                with self.assertRaisesRegex(Refusal, "deadline"):
                    retain_stage_failure(Path("/inert"), {}, 123.0)

        def test_candidate_output_cannot_approve_prefix_or_mutate_old_evidence(self):
            before, after, index, result, manifest, raw = fixture()
            validate_runpath_result(before, after, index, result, manifest)
            for key, value in (("runtime_usable", True), ("complete_runtime_prefix", True),
                               ("approved_environment", {}), ("resolved_dependency_files", []),
                               ("candidate_members_completed", 81.0),
                               ("combined_retained_elf_count", 163)):
                with self.subTest(field=key):
                    changed = copy.deepcopy(manifest)
                    changed[key] = value
                    with self.assertRaises(Refusal):
                        validate_runpath_result(before, after, index, result, changed)
            for kind in ("old", "extra", "elf_total"):
                with self.subTest(kind=kind):
                    changed = copy.deepcopy(after)
                    if kind == "old":
                        changed["files"]["prior.json"]["pin"] = pin(b"tampered")
                    elif kind == "extra":
                        changed["files"]["complete-python-prefix/bin/python"] = {"pin": pin(b"inert")}
                    else:
                        changed["totals"]["elf_bytes"] += 1
                    with self.assertRaises(Refusal):
                        validate_runpath_result(before, changed, index, result, manifest)

        def test_outer_ledger_counts_ordinary_bytes_and_refuses_total(self):
            with tempfile.TemporaryDirectory() as temp:
                folder = Path(temp)
                (folder / "one").write_bytes(b"abc")
                (folder / "two").write_bytes(b"\x7fELFx")
                for path in folder.iterdir():
                    path.chmod(0o600)
                state = {"evidence_bytes": 999}
                got = recount_evidence(folder, state, time.monotonic() + 10)
                self.assertEqual(got["totals"], {"entries": 2, "bytes": 8,
                                                "elf_files": 1, "elf_bytes": 5})
                self.assertEqual(state["evidence_bytes"], 8)
                for key, value in (("evidence_bytes", 7), ("elf_retained_bytes", 4),
                                   ("elf_files", 0), ("entries", 1)):
                    with self.subTest(cap=key), patch.dict(LIMITS, **{key: value}):
                        with self.assertRaises(Refusal):
                            recount_evidence(folder, state, time.monotonic() + 10)
                        self.assertFalse(state["evidence_ledger_verified"])
                (folder / "alias").symlink_to(folder / "one")
                with self.assertRaises(Refusal):
                    evidence_ledger(folder, time.monotonic() + 10)

        def test_partial_failure_recounts_and_preserves_original_exception(self):
            before, after, index, result, manifest, raw = fixture()
            sentinel = RuntimeError("synthetic partial preparation failure")
            for bad_ledger in (False, True):
                with self.subTest(bad_ledger=bad_ledger):
                    calls, deadlines = [], []
                    def prepare(folder, index_path, deadline):
                        calls.append("prepare")
                        deadlines.append(deadline)
                        raise sentinel
                    def scan(folder, deadline):
                        deadlines.append(deadline)
                        if bad_ledger:
                            raise Refusal("synthetic total cap")
                        return after
                    hook = {"prepare": prepare, "index": index, "index_path": Path("/index")}
                    state = {}
                    deadline = time.monotonic() + 10
                    with patch.dict(RUNPATH_HOOK, enabled=True, active_method=pin(b"method")), \
                         patch(__name__ + ".load_runpath_hook", return_value=hook), \
                         patch(__name__ + ".evidence_ledger", side_effect=scan):
                        with self.assertRaises(RuntimeError) as raised:
                            runpath_candidate_stage(Path("/inert"), state, deadline, before)
                    self.assertIs(raised.exception, sentinel)
                    self.assertEqual(calls, ["prepare"])
                    self.assertEqual(set(deadlines), {deadline})
                    self.assertEqual(state["runpath_candidates"]["status"], "FAILURE")
                    self.assertTrue(state["runpath_candidates"]["partial_outputs_retained"])
                    self.assertEqual(state["evidence_ledger_verified"], not bad_ledger)
                    if not bad_ledger:
                        self.assertEqual(state["evidence_bytes"], after["totals"]["bytes"])

    started = time.monotonic()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(RunpathWiringSourceTests)
    if suite.countTestCases() != 6:
        raise Refusal("fixed RUNPATH wiring Source inventory differs")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    elapsed = time.monotonic() - started
    summary = {"schema": "hepta.audit.runpath-stager-wiring-source.v1",
               "tests_run": result.testsRun, "successful": result.wasSuccessful(),
               "elapsed_seconds": elapsed, "audit": counts,
               "synthetic_interface_and_ordinary_file_controls_only": True,
               "actual_81_ELFs_read": 0, "copied_runtime_executed": False,
               "runtime_usable": False, "qualification": False}
    print(json.dumps(summary, sort_keys=True), flush=True)
    return 0 if (result.wasSuccessful() and result.testsRun == 6
                 and not result.skipped and not result.expectedFailures
                 and not result.unexpectedSuccesses and not any(counts.values())
                 and elapsed < 30) else 1



if __name__ == "__main__":
    raise SystemExit(wiring_source_controls() if sys.argv[1:] == ["--wiring-source-controls"]
                     else source_controls() if sys.argv[1:] == ["--source-controls"] else main())
