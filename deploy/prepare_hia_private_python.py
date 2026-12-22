#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Copy the selected standalone Python prefix into a protected task directory.

The shared setup-python installation is observed as input, never chmodded or
admitted as an installed Worker executable. Both real interpreters are probed
without loader/Python environment overrides. This is toolchain preparation,
not an installed MCP qualification or permission to change a host.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import time

MAX_FILE = 512 << 20
MAX_BYTES = 2 << 30
MAX_ENTRIES = 100_000
BUDGET_SECONDS = 120
SCHEMA = "hepta.runtime.private-python-preparation.v1"
FIELDS = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
          "st_size", "st_mtime_ns", "st_ctime_ns")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def identity(value):
    return {key: getattr(value, key) for key in FIELDS}


ELF_LIMIT = 16 << 20
RELATIVE_LIBRARY_PATH = b"$ORIGIN/../lib"


def inspect_loader(raw):
    """Inspect the bounded ELF64 x86-64 layout that can be derived in place.

    Headers and dynamic entries remain intact. Every supported string-table
    user is joined before one non-aliased RPATH/RUNPATH string can change.
    Unknown string-table users and loader features are refused.
    """
    require(type(raw) is bytes and 64 <= len(raw) <= ELF_LIMIT, "ELF size is unsupported")

    def span(offset, size):
        require(type(offset) is int and type(size) is int and 0 <= offset <= len(raw)
                and 0 <= size <= len(raw) - offset, "ELF range leaves the original bytes")
        return raw[offset:offset + size]

    header = struct.unpack("<16sHHIQQQIHHHHHH", span(0, 64))
    ident, kind, machine, version, _, phoff, shoff, flags, ehsize, phsize, phnum, shsize, shnum, shnames = header
    require(ident[:7] == b"\x7fELF\x02\x01\x01" and ident[7] in (0, 3)
            and ident[8:] == b"\0" * 8 and kind in (2, 3) and machine == 62
            and version == 1 and flags == 0 and ehsize == 64,
            "only ELF64 little-endian x86-64 executables are supported")
    require(phsize == 56 and 1 <= phnum <= 128 and shsize == 64
            and 1 <= shnum <= 4096 and 0 < shnames < shnum, "ELF header tables are unsupported")
    span(phoff, phsize * phnum)
    span(shoff, shsize * shnum)
    programs = [struct.unpack("<IIQQQQQQ", span(phoff + index * 56, 56)) for index in range(phnum)]
    sections = [struct.unpack("<IIQQQQIIQQ", span(shoff + index * 64, 64)) for index in range(shnum)]
    for row in programs:
        span(row[2], row[5])
        require(row[5] <= row[6], "ELF segment file size exceeds memory size")
    for row in sections:
        if row[1] != 8:
            span(row[4], row[5])

    def program(kind):
        rows = [row for row in programs if row[0] == kind]
        require(len(rows) == 1, "ELF requires one interpreter and one dynamic segment")
        return rows[0]

    interpreter_row, dynamic = program(3), program(2)
    interpreter_raw = span(interpreter_row[2], interpreter_row[5])
    require(interpreter_raw.endswith(b"\0") and b"\0" not in interpreter_raw[:-1],
            "ELF interpreter string is malformed")
    interpreter = interpreter_raw[:-1].decode("ascii")
    require(interpreter.startswith("/") and str(Path(interpreter)) == interpreter
            and ".." not in Path(interpreter).parts and "$" not in interpreter,
            "ELF interpreter must remain an ordinary absolute loader path")
    require(dynamic[5] % 16 == 0 and 1 <= dynamic[5] // 16 <= 16384,
            "ELF dynamic table is unsupported")
    entries, ended = [], False
    allowed = set(range(0, 14)) | set(range(15, 31)) | set(range(32, 38)) | {
        0x6FFFFEF5, 0x6FFFFEF6, 0x6FFFFEF7, 0x6FFFFFF0, 0x6FFFFFF9,
        0x6FFFFFFA, 0x6FFFFFFB, 0x6FFFFFFE, 0x6FFFFFFF}
    for offset in range(dynamic[2], dynamic[2] + dynamic[5], 16):
        tag, value = struct.unpack("<qQ", span(offset, 16))
        if ended:
            require(tag == value == 0, "ELF dynamic data follows its terminator")
        elif tag == 0:
            require(value == 0, "ELF dynamic terminator is malformed")
            ended = True
        else:
            require(tag in allowed, "ELF has an unsupported dynamic loader tag")
            entries.append((tag, value, offset))
    require(ended, "ELF dynamic table lacks a terminator")
    for tag in {row[0] for row in entries} - {1}:
        require(sum(row[0] == tag for row in entries) == 1, "ELF dynamic entry is duplicated")

    def one(tag):
        rows = [row for row in entries if row[0] == tag]
        require(len(rows) == 1, "ELF required dynamic entry is absent or duplicated")
        return rows[0]

    def file_offset(address, size):
        matches = [row[2] + address - row[3] for row in programs if row[0] == 1
            and row[3] <= address and 0 <= size <= row[5]
            and address - row[3] <= row[5] - size]
        require(len(matches) == 1, "ELF virtual address is not uniquely file-backed")
        span(matches[0], size)
        return matches[0]

    protected_ranges = ((0, 64), (phoff, phsize * phnum), (shoff, shsize * shnum),
                        (interpreter_row[2], interpreter_row[5]), (dynamic[2], dynamic[5]))
    return _inspect_loader_strings(raw, span, sections, dynamic, entries,
                                   kind, interpreter, one, file_offset, protected_ranges)


def _inspect_loader_strings(raw, span, sections, dynamic, entries,
                            kind, interpreter, one, file_offset, protected_ranges):
    string_address, string_size = one(5)[1], one(10)[1]
    require(1 <= string_size <= 1 << 20, "ELF dynamic strings exceed the bound")
    string_offset = file_offset(string_address, string_size)
    string_sections = [(index, row) for index, row in enumerate(sections)
        if row[1] == 3 and row[3:6] == (string_address, string_offset, string_size)]
    require(len(string_sections) == 1 and string_sections[0][1][2] == 2,
            "ELF dynamic strings lack one read-only allocated section")
    string_index = string_sections[0][0]
    other_ranges = [(row[4], row[5]) for index, row in enumerate(sections)
                    if index != string_index and row[1] != 8 and row[5]]
    require(all(offset + size <= string_offset or offset >= string_offset + string_size
                for offset, size in [*protected_ranges, *other_ranges]),
            "ELF dynamic strings overlap other headers or sections")
    strings = span(string_offset, string_size)
    require(strings[:1] == strings[-1:] == b"\0", "ELF dynamic string table is malformed")
    references = []

    def string(index, owner):
        require(type(index) is int and 0 <= index < string_size, "ELF string offset is outside its table")
        require(len(references) < 16384, "ELF dynamic string references exceed the bound")
        end = strings.find(b"\0", index, min(string_size, index + 4097))
        require(end >= index, "ELF dynamic string is unterminated")
        value = strings[index:end].decode("ascii")
        require(all(32 <= ord(char) < 127 for char in value), "ELF dynamic string has control bytes")
        references.append((index, end + 1, owner))
        return value

    paths = [row for row in entries if row[0] in (15, 29)]
    require(len(paths) == 1, "ELF requires exactly one RPATH or RUNPATH entry")
    path_tag, path_index, path_entry = paths[0]
    path = string(path_index, "library_path")
    require(path, "ELF library search path is empty")
    path_end = path_index + len(path.encode("ascii")) + 1
    needed = [string(row[1], "needed") for row in entries if row[0] == 1]
    require(1 <= len(needed) <= 128 and len(needed) == len(set(needed))
            and all(name and all(char.isascii() and (char.isalnum() or char in "._-") for char in name)
                    and name not in (".", "..") for name in needed)
            and sum(name.startswith("libpython") for name in needed) == 1,
            "ELF dependencies must be distinct bare sonames including one libpython")
    linked = [(index, row) for index, row in enumerate(sections) if row[6] == string_index]
    require(all(row[1] in (6, 11, 0x6FFFFFFE) for _, row in linked),
            "ELF has an unsupported dynamic-string section user")
    dynamic_sections = [row for _, row in linked if row[1] == 6]
    require(len(dynamic_sections) == 1 and dynamic_sections[0][4:6] == (dynamic[2], dynamic[5])
            and dynamic_sections[0][9] == 16, "ELF dynamic section and segment disagree")
    symbols = [row for _, row in linked if row[1] == 11]
    require(len(symbols) == 1 and symbols[0][9] == one(11)[1] == 24
            and symbols[0][3] == one(6)[1] and 1 <= symbols[0][5] // 24 <= 8192
            and symbols[0][5] % 24 == 0
            and file_offset(one(6)[1], symbols[0][5]) == symbols[0][4],
            "ELF dynamic symbol section disagrees with the loader")
    for offset in range(symbols[0][4], symbols[0][4] + symbols[0][5], 24):
        string(struct.unpack("<I", span(offset, 4))[0], "symbol")
    versions = [row for _, row in linked if row[1] == 0x6FFFFFFE]
    version_tags = [row for row in entries if row[0] in (0x6FFFFFFE, 0x6FFFFFFF)]
    require((not versions and not version_tags) or (len(versions) == 1 and len(version_tags) == 2),
            "ELF version dependency metadata disagrees")
    version_records = 0
    if versions:
        section = versions[0]
        require(file_offset(one(0x6FFFFFFE)[1], section[5]) == section[4]
                and 1 <= one(0x6FFFFFFF)[1] <= 128,
                "ELF version dependency range is unsupported")
        position, seen = 0, set()

        def version_bytes(offset, size):
            require(0 <= offset <= section[5] and size <= section[5] - offset,
                    "ELF version dependency leaves its section")
            return span(section[4] + offset, size)

        while True:
            require(position not in seen and len(seen) < 128, "ELF version dependency repeats")
            seen.add(position)
            vversion, count, name, auxiliary, following = struct.unpack("<HHIII", version_bytes(position, 16))
            require(vversion == 1 and 1 <= count <= 128 and auxiliary >= 16,
                    "ELF version dependency header is unsupported")
            string(name, "version_file")
            aux_position, aux_seen = position + auxiliary, set()
            for index in range(count):
                require(aux_position not in aux_seen, "ELF version auxiliary repeats")
                aux_seen.add(aux_position)
                _, _, _, name, next_aux = struct.unpack("<IHHII", version_bytes(aux_position, 16))
                string(name, "version_name")
                require((index + 1 == count and next_aux == 0)
                        or (index + 1 < count and next_aux >= 16),
                        "ELF version auxiliary chain is malformed")
                aux_position += next_aux
            version_records += 1
            if following == 0:
                break
            require(following >= 16, "ELF version dependency chain is malformed")
            position += following
        require(version_records == one(0x6FFFFFFF)[1], "ELF version dependency count differs")
    for start, end, owner in references:
        require(owner == "library_path" or end <= path_index or start >= path_end,
                "ELF library path aliases another loader string")
    return {"schema": "hepta.runtime.private-python-elf.v1", "elf_class": 64,
        "endian": "little", "machine": "x86_64", "type": kind,
        "interpreter": interpreter, "needed": needed,
        "path_tag": "DT_RPATH" if path_tag == 15 else "DT_RUNPATH",
        "path_dynamic_entry_offset": path_entry, "string_table_offset": string_offset,
        "string_table_bytes": string_size, "path_offset": string_offset + path_index,
        "path_capacity": path_end - path_index, "path": path,
        "dynamic_entries": len(entries), "string_references": len(references),
        "version_dependency_records": version_records}


def derive_loader_path(raw, source_prefix):
    """Derive only the original absolute path bytes; never instructions/headers."""
    source_prefix = str(source_prefix)
    require(source_prefix.startswith("/") and source_prefix not in ("/", "/usr")
            and str(Path(source_prefix)) == source_prefix and ".." not in Path(source_prefix).parts
            and not source_prefix.startswith("//")
            and all(32 <= ord(char) < 127 and char not in "$:" for char in source_prefix),
            "ELF source prefix is not an ordinary canonical absolute path")
    original = inspect_loader(raw)
    require(original["path"] == source_prefix + "/lib",
            "ELF library path must exactly match the observed source prefix/lib")
    start, capacity = original["path_offset"], original["path_capacity"]
    require(len(RELATIVE_LIBRARY_PATH) + 1 <= capacity, "ELF original string has insufficient capacity")
    replacement = RELATIVE_LIBRARY_PATH + b"\0" * (capacity - len(RELATIVE_LIBRARY_PATH))
    derived = raw[:start] + replacement + raw[start + capacity:]
    observed = inspect_loader(derived)
    require(observed["path"] == RELATIVE_LIBRARY_PATH.decode("ascii")
            and {key: value for key, value in original.items() if key not in ("path", "path_capacity")}
            == {key: value for key, value in observed.items() if key not in ("path", "path_capacity")}
            and len(raw) == len(derived) and raw[:start] == derived[:start]
            and raw[start + capacity:] == derived[start + capacity:],
            "ELF derivation changed data outside the original library path")
    receipt = {"schema": "hepta.runtime.private-python-loader-derivation.v1",
        "source_prefix": source_prefix, "bytes": len(raw),
        "original_sha256": hashlib.sha256(raw).hexdigest(),
        "derived_sha256": hashlib.sha256(derived).hexdigest(),
        "allowed_difference": {"offset": start, "bytes": capacity,
            "original_hex": raw[start:start + capacity].hex(), "derived_hex": replacement.hex()},
        "original_elf": original, "derived_elf": observed,
        "shared_source_modified": False, "loader_environment_used": False}
    return derived, receipt


class Deadline:
    def __init__(self):
        self.started = time.monotonic()

    def remaining(self, maximum=BUDGET_SECONDS):
        remaining = BUDGET_SECONDS - (time.monotonic() - self.started)
        if remaining <= 0:
            raise TimeoutError("fixed 120 second Python preparation budget exhausted")
        return min(maximum, remaining)


def ordinary_name(name):
    require(name not in {"", ".", ".."} and "/" not in name and "\\" not in name
            and not any(ord(char) < 32 for char in name), "unsupported prefix member name")


class DirectoryBinding:
    """Keep a protected, owned directory descriptor bound to its original path."""
    def __init__(self, path, *, fd=None):
        self.path = Path(path).absolute()
        self.fd = fd
        try:
            require(self.path.resolve(strict=True) == self.path, "private parent traverses a symlink")
            if self.fd is None:
                self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
            self.before = identity(os.fstat(self.fd))
            self.check()
        except BaseException:
            self.close()
            raise

    def check(self):
        current = identity(os.fstat(self.fd))
        mode = current["st_mode"]
        require(stat.S_ISDIR(mode) and not mode & 0o7022 and current["st_uid"] == os.getuid(),
                "private parent must be owned and protected from group/other writes")
        fixed = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")
        require(all(current[key] == self.before[key] for key in fixed)
                and self.path.resolve(strict=True) == self.path
                and current == identity(self.path.stat(follow_symlinks=False)),
                "private parent path or directory object changed")
        return current

    def mkdir(self, name):
        ordinary_name(name)
        self.check()
        os.mkdir(name, 0o700, dir_fd=self.fd)
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=self.fd)
        try:
            created = identity(os.fstat(fd))
            require(created["st_uid"] == os.getuid() and stat.S_IMODE(created["st_mode"]) == 0o700
                    and created == identity(os.stat(name, dir_fd=self.fd, follow_symlinks=False)),
                    "new private directory identity differs")
            self.check()
        except BaseException:
            os.close(fd)
            raise
        return fd

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def read_regular(parent, name, before, deadline, destination=None):
    require(stat.S_ISREG(before.st_mode) and not before.st_mode & 0o7000
            and 0 <= before.st_size <= MAX_FILE, "prefix input is not a bounded ordinary file")
    fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                 dir_fd=parent)
    try:
        require(identity(os.fstat(fd)) == identity(before), "prefix file changed before open")
        digest, count = hashlib.sha256(), 0
        while count <= before.st_size:
            deadline.remaining()
            raw = os.read(fd, min(1 << 20, before.st_size + 1 - count))
            if not raw:
                break
            digest.update(raw)
            count += len(raw)
            if destination is not None:
                view = memoryview(raw)
                while view:
                    written = os.write(destination, view)
                    require(written > 0, "short private prefix write")
                    view = view[written:]
        require(count == before.st_size
                and identity(before) == identity(os.fstat(fd))
                == identity(os.stat(name, dir_fd=parent, follow_symlinks=False)),
                "prefix file changed while read")
        return {"kind": "file", "identity": identity(before),
                "bytes": count, "sha256": digest.hexdigest()}
    finally:
        os.close(fd)


def inventory(root, deadline, *, copy_to=None, protected=False):
    """Read descriptor-relative entries without following an input symlink."""
    root = Path(root).absolute()
    require(root.resolve(strict=True) == root and root != Path("/"),
            "prefix must be an explicit canonical directory")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    root_fd = os.open(root, flags)
    destination_fd = None
    destination_parent = None
    rows, total = {}, 0
    try:
        if copy_to is not None:
            copy_to = Path(copy_to).absolute()
            destination_parent = DirectoryBinding(copy_to.parent)
            destination_fd = destination_parent.mkdir(copy_to.name)
    except BaseException:
        os.close(root_fd)
        if destination_parent is not None:
            destination_parent.close()
        raise

    def visit(fd, relative, target):
        nonlocal total
        deadline.remaining()
        before = os.fstat(fd)
        require(stat.S_ISDIR(before.st_mode) and not before.st_mode & 0o7000,
                "prefix directory has a special mode")
        if protected:
            require(before.st_uid == os.getuid() and stat.S_IMODE(before.st_mode) == 0o500,
                    "private prefix directory is not protected")
        rows[relative] = {"kind": "directory", "identity": identity(before)}
        names = sorted(os.listdir(fd))
        for name in names:
            ordinary_name(name)
            require(len(rows) < MAX_ENTRIES, "prefix entry limit exceeded")
            full = relative + "/" + name if relative else name
            observed = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISDIR(observed.st_mode):
                child = os.open(name, flags, dir_fd=fd)
                output = None
                try:
                    require(identity(os.fstat(child)) == identity(observed),
                            "prefix directory changed before open")
                    if target is not None:
                        os.mkdir(name, 0o700, dir_fd=target)
                        output = os.open(name, flags, dir_fd=target)
                    visit(child, full, output)
                    require(identity(observed) == identity(os.stat(name, dir_fd=fd, follow_symlinks=False)),
                            "prefix directory replaced while read")
                finally:
                    os.close(child)
                    if output is not None:
                        os.close(output)
            elif stat.S_ISREG(observed.st_mode):
                total += observed.st_size
                require(total <= MAX_BYTES, "prefix byte limit exceeded")
                if protected:
                    require(observed.st_uid == os.getuid() and observed.st_nlink == 1
                            and stat.S_IMODE(observed.st_mode) in {0o444, 0o555},
                            "private prefix file is not protected")
                output = None
                try:
                    if target is not None:
                        output = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                         | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=target)
                    rows[full] = read_regular(fd, name, observed, deadline, output)
                    if output is not None:
                        os.fchmod(output, 0o555 if observed.st_mode & 0o111 else 0o444)
                        # Timestamp-based .pyc files still validate their .py
                        # mtime under -B. Preserve the observed source timestamp
                        # on this already-bound private descriptor so unchanged
                        # copied caches do not force source compilation per child.
                        os.utime(output, ns=(observed.st_atime_ns, observed.st_mtime_ns))
                        require(os.fstat(output).st_mtime_ns == observed.st_mtime_ns,
                                "private prefix modification time differs")
                finally:
                    if output is not None:
                        os.close(output)
            elif stat.S_ISLNK(observed.st_mode):
                link = os.readlink(name, dir_fd=fd)
                require(identity(observed) == identity(os.stat(name, dir_fd=fd, follow_symlinks=False)),
                        "prefix link changed while read")
                if protected:
                    require(observed.st_uid == os.getuid(), "private prefix symlink owner differs")
                rows[full] = {"kind": "link", "identity": identity(observed), "target": link}
                if target is not None:
                    os.symlink(link, name, dir_fd=target)
            else:
                raise ValueError("prefix contains a non-ordinary filesystem entry")
        require(names == sorted(os.listdir(fd)) and identity(before) == identity(os.fstat(fd)),
                "prefix directory changed while read")
        if target is not None:
            os.fchmod(target, 0o500)

    try:
        visit(root_fd, "", destination_fd)
        require(identity(os.fstat(root_fd)) == identity(root.stat(follow_symlinks=False)),
                "prefix root replaced while read")
        if destination_parent is not None:
            destination_parent.check()
            require(identity(os.fstat(destination_fd)) == identity(copy_to.stat(follow_symlinks=False)),
                    "private prefix root replaced during copying")
    finally:
        os.close(root_fd)
        if destination_fd is not None:
            os.close(destination_fd)
        if destination_parent is not None:
            destination_parent.close()
    validate_links(rows)
    return rows


def validate_links(rows):
    for name, value in rows.items():
        if value["kind"] != "link":
            continue
        pending, resolved, seen = name.split("/"), [], set()
        while pending:
            part = pending.pop(0)
            if part == ".":
                continue
            if part == "..":
                require(bool(resolved), "prefix symlink escapes its root")
                resolved.pop()
                continue
            ordinary_name(part)
            key = "/".join([*resolved, part])
            require(key in rows, "prefix symlink is dangling")
            row = rows[key]
            if row["kind"] == "link":
                require(key not in seen and len(seen) < 40, "prefix symlink cycle or excessive depth")
                seen.add(key)
                target = row["target"]
                require(target and not target.startswith("/") and "\\" not in target,
                        "prefix symlink must remain relative and internal")
                pending = target.split("/") + pending
            else:
                resolved.append(part)
                require(not pending or row["kind"] == "directory", "prefix symlink traverses a file")
        final = "/".join(resolved)
        require(final and final in rows, "prefix symlink resolves to its root")
        require(rows[final]["kind"] != "directory"
                or not (name == final or name.startswith(final + "/")),
                "prefix directory symlink creates an ancestor cycle")


def compare_copy(source, destination):
    require(source.keys() == destination.keys(), "private prefix membership differs")
    for name, old in source.items():
        new = destination[name]
        require(old["kind"] == new["kind"], "private prefix entry type differs")
        if old["kind"] == "file":
            require((old["bytes"], old["sha256"]) == (new["bytes"], new["sha256"]),
                    "private prefix bytes differ")
            require(old["identity"]["st_mtime_ns"] == new["identity"]["st_mtime_ns"],
                    "private prefix modification time differs")
            expected = 0o555 if old["identity"]["st_mode"] & 0o111 else 0o444
            require(stat.S_IMODE(new["identity"]["st_mode"]) == expected,
                    "private prefix executable mode differs")
        elif old["kind"] == "link":
            require(old["target"] == new["target"], "private prefix symlink differs")


def copy_prefix(source, destination, deadline):
    source, destination = Path(source).absolute(), Path(destination).absolute()
    require(destination.parent.resolve(strict=True) == destination.parent
            and not destination.is_relative_to(source) and not source.is_relative_to(destination),
            "source and private prefix must be disjoint canonical directories")
    source_rows = inventory(source, deadline, copy_to=destination)
    destination_rows = inventory(destination, deadline, protected=True)
    compare_copy(source_rows, destination_rows)
    require(source_rows == inventory(source, deadline), "source prefix changed during copying")
    return source_rows, destination_rows


def derive_private_executable(source, executable, destination, old, new, output, deadline):
    """Change one verified string in the task copy, with the original inode bound.

    Only this task's copied executable is briefly owner-writable. Its original
    0555 mode is restored before any probe, including after a failed write.
    The shared source is never opened for writing or chmod.
    """
    relative = str(executable.relative_to(source))
    require(Path(relative).parent == Path("bin"), "private interpreter must be directly inside bin")
    selected = destination / relative
    parent = DirectoryBinding(selected.parent)
    fd = write_fd = None
    try:
        before = new[relative]
        require(before["kind"] == "file" and before["bytes"] <= ELF_LIMIT
                and stat.S_IMODE(before["identity"]["st_mode"]) == 0o555
                and before["identity"]["st_uid"] == os.getuid()
                and before["identity"]["st_nlink"] == 1,
                "private interpreter is not an owned protected bounded copy")
        fd = os.open(selected.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     dir_fd=parent.fd)
        require(identity(os.fstat(fd)) == before["identity"], "private interpreter changed before derivation")

        def read_bound():
            os.lseek(fd, 0, os.SEEK_SET)
            parts, count = [], 0
            while count <= before["bytes"]:
                deadline.remaining()
                chunk = os.read(fd, min(1 << 20, before["bytes"] + 1 - count))
                if not chunk:
                    break
                parts.append(chunk)
                count += len(chunk)
            require(count == before["bytes"], "private interpreter size changed during derivation")
            return b"".join(parts)

        raw = read_bound()
        require(hashlib.sha256(raw).hexdigest() == before["sha256"] == old[relative]["sha256"]
                and identity(os.fstat(fd)) == before["identity"]
                == identity(os.stat(selected.name, dir_fd=parent.fd, follow_symlinks=False)),
                "private interpreter no longer equals the observed source")
        write_new(output / "source-executable.elf", raw)
        original_elf = inspect_loader(raw)
        write_new(output / "source-executable-elf.json", canonical(original_elf) + b"\n")
        if original_elf["path"] == RELATIVE_LIBRARY_PATH.decode("ascii"):
            parent.check()
            return None
        derived, receipt = derive_loader_path(raw, source)
        parent.check()
        require(identity(os.fstat(fd)) == before["identity"],
                "private interpreter changed after its original ELF inspection")
        os.fchmod(fd, 0o755)
        try:
            write_fd = os.open(selected.name, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                               dir_fd=parent.fd)
            current = identity(os.fstat(fd))
            require(current == identity(os.fstat(write_fd))
                    == identity(os.stat(selected.name, dir_fd=parent.fd, follow_symlinks=False))
                    and all(current[key] == before["identity"][key]
                        for key in ("st_dev", "st_ino", "st_uid", "st_gid", "st_nlink", "st_size"))
                    and stat.S_IMODE(current["st_mode"]) == 0o755,
                    "private interpreter object changed before its bounded write")
            change = receipt["allowed_difference"]
            remaining, offset = memoryview(derived)[change["offset"]:change["offset"] + change["bytes"]], change["offset"]
            while remaining:
                deadline.remaining()
                written = os.pwrite(write_fd, remaining, offset)
                require(written > 0, "short private interpreter string write")
                remaining, offset = remaining[written:], offset + written
            os.fsync(write_fd)
        finally:
            os.fchmod(fd, 0o555)
            if write_fd is not None:
                os.close(write_fd)
                write_fd = None
        observed = read_bound()
        after = identity(os.fstat(fd))
        require(observed == derived and after == identity(os.stat(selected.name,
                dir_fd=parent.fd, follow_symlinks=False))
                and all(after[key] == before["identity"][key]
                    for key in ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size")),
                "private interpreter changed beyond its permitted string derivation")
        new[relative] = {"kind": "file", "identity": after,
                         "bytes": len(derived), "sha256": receipt["derived_sha256"]}
        parent.check()
        write_new(output / "private-executable.elf", derived)
        write_new(output / "loader-derivation.json", canonical({**receipt,
            "relative_executable": relative, "private_before": before, "private_after": new[relative]}) + b"\n")
        return raw, derived, receipt
    finally:
        if write_fd is not None:
            os.close(write_fd)
        if fd is not None:
            os.close(fd)
        parent.close()


PROBE = r'''
import bz2, ctypes, datetime, hashlib, json, lzma, math, os, ssl, struct, sys, sysconfig, zlib
from pathlib import Path
mapped = {}
for line in Path('/proc/self/maps').read_text().splitlines():
    fields = line.split(maxsplit=5)
    if len(fields) != 6 or not fields[5].startswith('/'):
        continue
    if fields[5].endswith(' (deleted)'):
        raise RuntimeError('Python probe has a deleted mapped file')
    path = str(Path(fields[5]).resolve(strict=True))
    major, minor = fields[3].split(':')
    row = {'path': path, 'mapped_path': fields[5], 'device_major': int(major, 16),
           'device_minor': int(minor, 16), 'inode': int(fields[4])}
    if path in mapped and mapped[path] != row:
        raise RuntimeError('Python probe maps one path to different file objects')
    mapped[path] = row
print(json.dumps({'schema': 'hepta.runtime.private-python-probe.v1',
    'executable': str(Path(sys.executable).resolve(strict=True)),
    'proc_self_exe': str(Path('/proc/self/exe').resolve(strict=True)),
    'prefix': sys.prefix, 'base_prefix': sys.base_prefix,
    'exec_prefix': sys.exec_prefix, 'base_exec_prefix': sys.base_exec_prefix,
    'version': sys.version, 'shared_libpython': sysconfig.get_config_var('Py_ENABLE_SHARED'),
    'isolated': sys.flags.isolated, 'no_site': sys.flags.no_site,
    'dont_write_bytecode': sys.dont_write_bytecode, 'sys_path': sys.path,
    'stdlib_paths': sysconfig.get_paths(),
    'modules': {name: str(Path(module.__file__).resolve(strict=True))
        for name, module in sorted(sys.modules.items())
        if getattr(module, '__file__', None) and Path(module.__file__).is_absolute()},
    'mapped_files': [mapped[path] for path in sorted(mapped)],
    'environment_overrides': sorted(key for key in os.environ
        if key.startswith(('LD_', 'DYLD_', 'PYTHON')))}, sort_keys=True))
'''


def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def probe(executable, prefix, output, label, deadline):
    command = [str(executable), "-I", "-S", "-B", "-c", PROBE]
    environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
    started = time.monotonic()
    try:
        result = subprocess.run(command, cwd=output / "empty-cwd", env=environment,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=deadline.remaining(15))
    except subprocess.TimeoutExpired as exc:
        write_new(output / (label + ".stdout"), exc.stdout or b"")
        write_new(output / (label + ".stderr"), exc.stderr or b"")
        write_new(output / (label + ".process.json"), canonical({"returncode": None,
            "timeout": True, "elapsed_seconds": time.monotonic() - started,
            "argv_prefix": command[:-1], "probe_sha256": hashlib.sha256(PROBE.encode()).hexdigest(),
            "environment": environment}) + b"\n")
        raise
    write_new(output / (label + ".stdout"), result.stdout)
    write_new(output / (label + ".stderr"), result.stderr)
    write_new(output / (label + ".process.json"), canonical({"returncode": result.returncode,
        "timeout": False, "elapsed_seconds": time.monotonic() - started,
        "argv_prefix": command[:-1], "probe_sha256": hashlib.sha256(PROBE.encode()).hexdigest(),
        "environment": environment}) + b"\n")
    require(result.returncode == 0, "actual Python prefix probe failed: " + label)
    require(len(result.stdout) <= 1 << 20, "Python probe output exceeds bound")
    value = json.loads(result.stdout)
    require(value.get("schema") == "hepta.runtime.private-python-probe.v1"
            and type(value["isolated"]) is int and type(value["no_site"]) is int
            and value["isolated"] == value["no_site"] == 1 and value["dont_write_bytecode"] is True
            and type(value["shared_libpython"]) is int and value["shared_libpython"] in {0, 1}
            and value["environment_overrides"] == [], "Python probe isolation differs")
    require(value["executable"] == value["proc_self_exe"] == str(executable),
            "actual Python executable differs from its requested prefix")
    require(all(value[key] == str(prefix) for key in ("prefix", "base_prefix", "exec_prefix", "base_exec_prefix")),
            "Python probe selected another prefix")
    for path in [*value["sys_path"], *value["stdlib_paths"].values(), *value["modules"].values()]:
        require(Path(path).is_absolute() and Path(path).is_relative_to(prefix),
                "Python standard-library path leaves its private prefix")
    mapped = {}
    for mapping in value["mapped_files"]:
        require(set(mapping) == {"path", "mapped_path", "device_major", "device_minor", "inode"}
                and all(type(mapping[key]) is int and mapping[key] >= 0
                        for key in ("device_major", "device_minor", "inode"))
                and mapping["inode"] > 0 and type(mapping["path"]) is str
                and type(mapping["mapped_path"]) is str
                and not mapping["mapped_path"].endswith(" (deleted)"),
                "Python mapped object has incomplete or deleted identity")
        selected = Path(mapping["path"])
        require(selected.is_absolute() and selected.resolve(strict=True) == selected
                and Path(mapping["mapped_path"]).resolve(strict=True) == selected,
                "Python mapped path changed after observation")
        parent = os.open(selected.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            row = read_regular(parent, selected.name, selected.stat(follow_symlinks=False), deadline)
        finally:
            os.close(parent)
        require((os.major(row["identity"]["st_dev"]), os.minor(row["identity"]["st_dev"]),
                 row["identity"]["st_ino"])
                == (mapping["device_major"], mapping["device_minor"], mapping["inode"]),
                "Python mapped file object was replaced after observation")
        key = "prefix/" + str(selected.relative_to(prefix)) if selected.is_relative_to(prefix) else str(selected)
        require(key not in mapped, "Python mapped file observation is duplicated")
        mapped[key] = row
    require("prefix/" + str(executable.relative_to(prefix)) in mapped,
            "actual Python executable is absent from its mapped file identities")
    if value["shared_libpython"] == 1:
        require(any(key.startswith("prefix/") and Path(key).name.startswith("libpython") for key in mapped),
                "shared libpython was not loaded from the selected prefix")
    value["mapped_identities"] = mapped
    return value


def compare_probes(source, destination, source_root, destination_root, loader_derivation=None):
    require(source["version"] == destination["version"] and source["shared_libpython"] == destination["shared_libpython"],
            "private Python version or link mode differs")
    for key in ("modules", "stdlib_paths"):
        old = {name: str(Path(path).relative_to(source_root)) for name, path in source[key].items()}
        new = {name: str(Path(path).relative_to(destination_root)) for name, path in destination[key].items()}
        require(old == new, "private Python module or standard-library layout differs")
    require([str(Path(path).relative_to(source_root)) for path in source["sys_path"]]
            == [str(Path(path).relative_to(destination_root)) for path in destination["sys_path"]],
            "private Python search path differs")
    old, new = source["mapped_identities"], destination["mapped_identities"]
    require(old.keys() == new.keys(), "private Python mapped dependency set differs")
    changed = None
    if loader_derivation is not None:
        require(type(loader_derivation) is tuple and len(loader_derivation) == 3,
                "private loader derivation is incomplete")
        original, derived, receipt = loader_derivation
        expected, expected_receipt = derive_loader_path(original, source_root)
        require(derived == expected and canonical(receipt) == canonical(expected_receipt),
                "private loader derivation differs from its original ELF bytes")
        relative = Path(source["proc_self_exe"]).relative_to(source_root)
        require(relative.parent == Path("bin") and source["executable"] == source["proc_self_exe"]
                and destination["executable"] == destination["proc_self_exe"] == str(destination_root / relative),
                "private loader derivation does not bind both actual interpreters")
        changed = "prefix/" + str(relative)
        require(changed in old and changed in new
                and old[changed]["bytes"] == new[changed]["bytes"] == receipt["bytes"]
                and old[changed]["sha256"] == receipt["original_sha256"]
                and new[changed]["sha256"] == receipt["derived_sha256"],
                "private loader mapping differs from the exact derived executable")
    for name in old:
        require(name == changed or (old[name]["bytes"], old[name]["sha256"])
                == (new[name]["bytes"], new[name]["sha256"]),
                "private Python mapped dependency bytes differ")
        if not name.startswith("prefix/"):
            require(old[name] == new[name], "external system dependency changed between probes")


def prepare(output):
    deadline = Deadline()
    output = Path(output).absolute()
    parent = DirectoryBinding(output.parent)
    try:
        owned = DirectoryBinding(output, fd=parent.mkdir(output.name))
    except BaseException:
        parent.close()
        raise
    report = {"schema": SCHEMA, "status": "HOLD", "budget_seconds": BUDGET_SECONDS,
              "output": str(output), "output_parent_before": parent.before,
              "output_directory_before": owned.before,
              "source_is_observed_input_not_an_admitted_worker": True,
              "installed_MCP_verified": False, "production_activated": False}
    try:
        source = Path(sys.base_prefix).resolve(strict=True)
        executable = Path("/proc/self/exe").resolve(strict=True)
        report["source_prefix"] = str(source)
        require(sys.prefix == sys.base_prefix and executable.is_relative_to(source / "bin")
                and source != Path("/usr") and source != Path("/"),
                "only the current standalone, non-venv Python prefix can be prepared")
        require(not output.is_relative_to(source) and not source.is_relative_to(output),
                "source and private prefix must not overlap")
        destination = output / "prefix"
        old, new = copy_prefix(source, destination, deadline)
        os.close(owned.mkdir("empty-cwd"))
        selected = destination / executable.relative_to(source)
        original_probe = probe(executable, source, output, "source-probe", deadline)
        derivation = (derive_private_executable(source, executable, destination, old, new, output, deadline)
                      if original_probe["shared_libpython"] == 1 else None)
        private_probe = probe(selected, destination, output, "private-probe", deadline)
        compare_probes(original_probe, private_probe, source, destination, derivation)
        owned.check()
        parent.check()
        require(old == inventory(source, deadline), "source prefix changed during probes")
        require(new == inventory(destination, deadline, protected=True), "private prefix changed during probes")
        for label, rows in (("source", old), ("private", new)):
            deadline.remaining()
            raw = canonical(rows) + b"\n"
            write_new(output / (label + "-inventory.json"), raw)
            report[label + "_inventory"] = {"entries": len(rows), "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest()}
        deadline.remaining()
        report.update(status="PREPARED", selected_executable=str(selected),
            selected_identity=new[str(executable.relative_to(source))],
            source_probe=original_probe, private_probe=private_probe,
            source_prefix_unchanged=True, private_prefix_unchanged=True,
            loader_derivation=None if derivation is None else derivation[2],
            probe_source_sha256=hashlib.sha256(PROBE.encode()).hexdigest(),
            scope="protected private Python with an explicitly bound loader-string derivation when required; "
                  "all other executable/library bytes unchanged; original installed-MCP gate still required")
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - deadline.started
        try:
            report["output_parent_after"] = parent.check()
            report["output_directory_before_receipt"] = owned.check()
            write_new(output / "preparation.json", canonical(report) + b"\n")
            owned.check()
            parent.check()
        finally:
            owned.close()
            parent.close()
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    value = prepare(args.output)
    print(json.dumps({key: value[key] for key in ("schema", "status", "selected_executable", "elapsed_seconds")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
