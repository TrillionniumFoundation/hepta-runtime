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
import errno
from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path, PosixPath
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


class PreparationObservation:
    """In-memory diagnostics only; no item effects or qualification are inferred."""

    def __init__(self, started):
        self.started = started
        self.phases = []
        self.active = None
        self.failure = None
        self.copy_subphases = []
        self.counts = {
            "copied_items_completed": None,
            "mode_restriction_items_completed": None,
            "planned_timestamp_items": None,
            "compiler_reported_items": None,
            "validated_and_backed_up_items": None,
            "attempted_replacements": None,
            "completed_apply_items": None,
            "current_apply_index": None,
        }

    def _close(self, now, status):
        if self.active is not None:
            self.active.update(status=status, ended_seconds=now - self.started,
                               elapsed_seconds=now - self.started - self.active["started_seconds"])
            self.active = None

    def phase(self, name):
        if self.failure is not None:
            return
        now = time.monotonic()
        self._close(now, "completed")
        self.active = {"name": name, "status": "running",
                       "started_seconds": now - self.started,
                       "ended_seconds": None, "elapsed_seconds": None}
        self.phases.append(self.active)

    def complete(self):
        if self.active is not None and self.failure is None:
            self._close(time.monotonic(), "completed")

    def fail(self, error):
        if self.failure is None:
            now = time.monotonic()
            self.failure = {
                "phase": None if self.active is None else self.active["name"],
                "at_seconds": now - self.started,
                "type": type(error).__name__, "message": str(error),
            }
            self._close(now, "failed")

    @contextmanager
    def copy_subphase(self, name):
        """Observe one existing operation without closing the aggregate phase."""
        if self.failure is not None:
            yield
            return
        row = {"name": name,
               "parent_phase": None if self.active is None else self.active["name"],
               "status": "running", "started_seconds": time.monotonic() - self.started,
               "ended_seconds": None, "elapsed_seconds": None, "error": None}
        self.copy_subphases.append(row)
        status, error = "running", None
        try:
            yield
        except BaseException as exc:
            status = "failed"
            error = {"type": type(exc).__name__, "message": str(exc)}
            raise
        else:
            status = "completed"
        finally:
            ended = time.monotonic() - self.started
            row.update(status=status, ended_seconds=ended,
                       elapsed_seconds=ended - row["started_seconds"], error=error)

    def snapshot(self):
        return {
            "schema": "hepta.runtime.private-python-preparation-observation.v1",
            "clock": "time.monotonic", "origin": "Deadline.started",
            "deadline_started_monotonic": self.started,
            "phases": [dict(row) for row in self.phases],
            "copy_subphases": [{**row, "error": None if row["error"] is None else dict(row["error"])}
                               for row in self.copy_subphases],
            "counts": dict(self.counts),
            "failure": None if self.failure is None else dict(self.failure),
            "unknown_counts_are_null": True,
            "incomplete_item_effect_is_not_inferred": True,
            "completed_apply_includes_original_equality_and_mapping_update": True,
            "qualification_granted": False,
        }


class Deadline:
    def __init__(self):
        self.started = time.monotonic()
        self.observation = PreparationObservation(self.started)

    def remaining(self, maximum=BUDGET_SECONDS):
        remaining = BUDGET_SECONDS - (time.monotonic() - self.started)
        if remaining <= 0:
            raise TimeoutError("fixed 120 second Python preparation budget exhausted")
        return min(maximum, remaining)


def ordinary_name(name):
    require(name not in {"", ".", ".."} and "/" not in name and "\\" not in name
            and not any(ord(char) < 32 for char in name), "unsupported prefix member name")


def canonical_directory_path(path):
    """Avoid general resolver bookkeeping for ordinary CPython 3.14 directories.

    This case repeats strict realpath's live component lstat calls and propagates
    its first read error. Other interpreters, path forms, links and final
    non-directories retain the complete original resolver. Those fallbacks can
    observe a prefix again; no filesystem observation or descriptor is cached.
    """
    if (sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 14)
            and type(path) is PosixPath):
        parts = path.parts
        if len(parts) > 1 and parts[0] == "/" and ".." not in parts:
            current = ""
            lstat = os.lstat
            for index, part in enumerate(parts[1:], 1):
                current += "/" + part
                mode = lstat(current).st_mode
                if not stat.S_ISDIR(mode):
                    if index < len(parts) - 1 and not stat.S_ISLNK(mode):
                        raise OSError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), current)
                    break
            else:
                return True
    return path.resolve(strict=True) == path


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
                and canonical_directory_path(self.path)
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



class PrefixParentBindings:
    """Hold at most two prefix parents; every use checks the live object again."""
    def __init__(self, prefix, deadline):
        require(type(deadline) is Deadline, "prefix parent scope requires its original deadline")
        self.prefix = Path(prefix).absolute()
        require(self.prefix != Path("/") and self.prefix.resolve(strict=True) == self.prefix,
                "prefix parent scope requires a canonical task prefix")
        self.deadline, self.entries, self.closed = deadline, {}, False

    def acquire(self, path):
        path = Path(path).absolute()
        require(not self.closed and path.is_relative_to(self.prefix),
                "prefix parent is outside its active scope")
        self.deadline.remaining()
        entry = self.entries.get(path)
        if entry is None:
            if len(self.entries) == 2:
                idle = next((key for key, value in self.entries.items() if value[1] == 0), None)
                require(idle is not None, "both bounded prefix parents are still borrowed")
                self.entries[idle][0].close()
                del self.entries[idle]
            parent = DirectoryBinding(path)
            entry = [parent, 0]
            self.entries[path] = entry
        else:
            require(type(entry[0]) is DirectoryBinding and type(entry[0].fd) is int
                    and entry[0].fd >= 0 and entry[0].path == path,
                    "cached prefix parent descriptor differs")
            entry[0].check()
            del self.entries[path]
            self.entries[path] = entry
        entry[1] += 1
        return entry[0]

    def release(self, parent):
        entry = self.entries.get(parent.path)
        require(entry is not None and entry[0] is parent and entry[1] > 0,
                "prefix parent release is not its original live lease")
        entry[1] -= 1

    def close(self):
        failure = None
        for parent, leases in self.entries.values():
            if leases and failure is None:
                failure = ValueError("prefix parent scope ended with an active lease")
            try:
                parent.close()
            except BaseException as exc:
                if failure is None:
                    failure = exc
        self.entries.clear()
        self.closed = True
        if failure is not None:
            raise failure


@contextmanager
def prefix_parent_bindings(prefix, deadline):
    """One phase-local, two-FD scope; it never retains file bytes or observations."""
    require(type(deadline) is Deadline
            and getattr(deadline, "_prefix_parent_bindings", None) is None,
            "prefix parent scope is already active or foreign")
    scope = PrefixParentBindings(prefix, deadline)
    deadline._prefix_parent_bindings = scope
    try:
        yield scope
    finally:
        try:
            require(getattr(deadline, "_prefix_parent_bindings", None) is scope,
                    "prefix parent scope owner changed")
        finally:
            try:
                scope.close()
            finally:
                deadline._prefix_parent_bindings = None


def take_cache_parent(path, deadline):
    scope = getattr(deadline, "_prefix_parent_bindings", None)
    if scope is None:
        return DirectoryBinding(path.parent), None
    require(type(scope) is PrefixParentBindings and scope.deadline is deadline,
            "cache prefix parent belongs to a different scope or deadline")
    return scope.acquire(path.parent), scope


def release_cache_parent(parent, scope):
    if scope is None:
        parent.close()
    else:
        scope.release(parent)


@contextmanager
def retained_cache_parent(deadline, parent):
    """Borrow one outer staging descriptor without changing helper arguments."""
    require(type(deadline) is Deadline
            and getattr(deadline, "_retained_cache_parent", None) is None,
            "retained cache parent scope is already active or foreign")
    require(type(parent) is DirectoryBinding and type(parent.fd) is int and parent.fd >= 0,
            "retained cache parent scope requires a live directory binding")
    deadline._retained_cache_parent = parent
    try:
        yield
    finally:
        deadline._retained_cache_parent = None


def read_regular(parent, name, before, deadline, destination=None):
    require(stat.S_ISREG(before.st_mode) and not before.st_mode & 0o7000
            and 0 <= before.st_size <= MAX_FILE, "prefix input is not a bounded ordinary file")
    fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                 dir_fd=parent)
    try:
        opened_identity = identity(os.fstat(fd))
        before_identity = identity(before)
        # Reuse only the immutable input snapshot's projection. Fresh filesystem
        # observations, and projections of mutable test/caller inputs, stay fresh.
        immutable_before = type(before) is os.stat_result
        require(opened_identity == before_identity, "prefix file changed before open")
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
                and (before_identity if immutable_before else identity(before)) == identity(os.fstat(fd))
                == identity(os.stat(name, dir_fd=parent, follow_symlinks=False)),
                "prefix file changed while read")
        return {"kind": "file", "identity": before_identity if immutable_before else identity(before),
                "bytes": count, "sha256": digest.hexdigest()}
    finally:
        os.close(fd)


class _AdjacentPrefixCopy:
    """Join at most two adjacent copies before releasing borrowed parent FDs.

    A second leaf can have effects before the first fails. This does not
    preserve serial partial-effect order or promise hard interruption of IO.
    """

    def __init__(self, deadline):
        # The original serial path does not import or create an executor.
        import threading
        from concurrent.futures import ThreadPoolExecutor
        require(type(deadline) is Deadline and threading.current_thread() is threading.main_thread()
                and not threading.current_thread().daemon,
                "adjacent prefix copy requires the original main-thread Deadline")
        require(not hasattr(deadline, "_adjacent_prefix_copy_state"),
                "one selected adjacent copy scope per preparation is required")
        self.deadline, self.threading = deadline, threading
        self.lock = threading.RLock()
        self.pending, self.failure, self.interruption = [], None, None
        self.closed, self.shutdown_complete = False, False
        self.join_interrupted = False
        self.workers = {}
        self.state = {"schema": "hepta.runtime.adjacent-prefix-copy.v1", "status": "HOLD",
            "workers_limit": 2, "maximum_pending_observed": 0, "submission_attempts": 0,
            "completed_leaves": 0, "failed_leaves": 0, "not_started_leaves": 0,
            "unobserved_submissions": 0, "all_threads_joined": None, "join_interrupted": False, "last_pair": [],
            "error": None, "worker_startup_complete": False, "serial_partial_effect_order_preserved": False,
            "hard_deadline_join_guaranteed": False, "qualification_granted": False}
        self.state["operation_timing"] = {
            "schema": "hepta.runtime.adjacent-copy-operation-observation.v1",
            "wall_clock": "time.monotonic_ns", "worker_cpu_clock": "time.thread_time_ns",
            "completed_intervals_only": True, "overlapping_worker_wall_sums": True,
            "incomplete_intervals_are_not_inferred": True, "qualification_granted": False,
            "queue_delay": {"samples": 0, "wall_ns": 0},
            "complete_read_result_leaves": 0, "complete_read_result_bytes": 0,
            "completed_copy_bytes": 0, "missing_complete_read_results": 0,
            "partial_leaf_io_bytes_are_not_inferred": True,
            "operations": {name: {"samples": 0, "wall_ns": 0, "worker_cpu_ns": 0}
                for name in ("open", "read_copy", "chmod", "utime", "mtime_fstat", "close")}}
        deadline._adjacent_prefix_copy_state = self.state
        self.pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="hia-prefix-adjacent-copy")
        try:
            self.start_workers()
        except BaseException as exc:
            self.remember(exc)
            self.close({}, suppress=True)
            raise

    def start_workers(self):
        # Start both workers before queuing any borrowed-FD task. A later
        # submit cannot lazily start an unreturned thread behind a leaf copy.
        release = self.threading.Event()
        ready = [self.threading.Event(), self.threading.Event()]
        futures, results, failures = [], [], []
        # Use distinct ready events before the release wait, including errors.
        def ready_worker(event):
            thread = self.threading.current_thread()
            try:
                require(not thread.daemon, "adjacent copy cannot start daemon workers")
                with self.lock:
                    self.workers[thread.ident] = thread
                event.set()
                release.wait()
                return thread.ident
            finally:
                event.set()
        try:
            for event in ready:
                futures.append(self.pool.submit(ready_worker, event))
            for event in ready:
                require(event.wait(timeout=self.deadline.remaining()),
                        "adjacent worker startup exceeded the original preparation budget")
        except BaseException as exc:
            failures.append(exc)
            self.remember(exc)
        finally:
            release.set()
            for future in futures:
                try:
                    results.append(self.result({"future": future}))
                except BaseException as exc:
                    failures.append(exc)
                    self.remember(exc)
        if failures:
            raise failures[0]
        require(len(results) == len(set(results)) == len(self.workers) == 2,
                "both fixed adjacent workers must be observed before copying")
        self.state["worker_startup_complete"] = True
        if self.failure is not None:
            raise self.interruption or self.failure

    def remember(self, exc, *, interruption=False):
        with self.lock:
            if self.failure is None:
                self.failure = exc
                self.state["error"] = {"type": type(exc).__name__, "message": str(exc)}
            if interruption and self.interruption is None:
                self.interruption = exc
            self.state["status"] = "HOLD"

    def submit(self, parent, name, observed, target, relative):
        require(not self.closed and len(self.pending) < 2,
                "adjacent copy has no room for a third unfinished leaf")
        require(type(parent) is int and parent >= 0 and type(target) is int and target >= 0,
                "adjacent copy requires both borrowed directory descriptors")
        if self.pending:
            require((parent, target) == (self.pending[0]["parent"], self.pending[0]["target"]),
                    "adjacent leaves must borrow the same live directory descriptors")
        self.deadline.remaining()
        with self.lock:
            if self.failure is not None:
                raise self.failure
            job = {"parent": parent, "name": name, "observed": observed, "target": target,
                   "relative": relative, "future": None, "submit_error": None,
                   "started": False, "finished": False, "not_started": False,
                   "output_opened": False, "output_close_observed": None,
                   "mode_applied": False, "timestamp_applied": False,
                   "timestamp_verified": False, "complete": False, "row": None,
                   "errors": [], "settled": self.threading.Event(),
                   "timing": {"queued_wall_ns": time.monotonic_ns(), "points": []}}
            self.pending.append(job)
            self.state["submission_attempts"] += 1
            self.state["maximum_pending_observed"] = max(
                self.state["maximum_pending_observed"], len(self.pending))
            try:
                # A raising submit may already have queued the work. Keep this
                # job until shutdown, even when no Future was returned.
                job["future"] = self.pool.submit(self.run_leaf, job)
            except BaseException as exc:
                job["submit_error"] = exc
                self.remember(exc)
                raise

    def mark_operation(self, job, name):
        # Called only after the real effect/observation flag has been recorded.
        # Both clocks are diagnostics, never deadline or admission inputs.
        job["timing"]["points"].append({"name": name, "wall_ns": time.monotonic_ns(),
                                       "worker_cpu_ns": time.thread_time_ns()})

    def retained_timing(self, job):
        # drain() reaches this only after the original Future/settled protocol.
        # Keep at most the current pair plus fixed aggregates, not one row/file.
        original = job["timing"]
        points = [dict(point) for point in original["points"]]
        aggregate = self.state["operation_timing"]
        row = job["row"]
        if type(row) is dict and type(row.get("bytes")) is int and row["bytes"] >= 0:
            aggregate["complete_read_result_leaves"] += 1
            aggregate["complete_read_result_bytes"] += row["bytes"]
            if job["complete"] is True:
                aggregate["completed_copy_bytes"] += row["bytes"]
        else:
            aggregate["missing_complete_read_results"] += 1
        if points and points[0]["name"] == "start":
            queue = aggregate["queue_delay"]
            queue["samples"] += 1
            queue["wall_ns"] += points[0]["wall_ns"] - original["queued_wall_ns"]
        predecessors = {"open": "start", "read_copy": "open", "chmod": "read_copy",
                        "utime": "chmod", "mtime_fstat": "utime", "close": "mtime_fstat"}
        for first, last in zip(points, points[1:]):
            if predecessors.get(last["name"]) != first["name"]:
                # A failed operation can jump to cleanup. Its unresolved time
                # must not be assigned to the close or a completed effect.
                continue
            row = aggregate["operations"][last["name"]]
            row["samples"] += 1
            row["wall_ns"] += last["wall_ns"] - first["wall_ns"]
            row["worker_cpu_ns"] += last["worker_cpu_ns"] - first["worker_cpu_ns"]
        return {"queued_wall_ns": original["queued_wall_ns"], "points": points}

    def run_leaf(self, job):
        try:
            return self.copy_leaf(job)
        finally:
            # A raising submit can hide its Future. This is the task's own
            # completion observation, independent of Thread.join bookkeeping.
            job["settled"].set()

    def copy_leaf(self, job):
        with self.lock:
            if self.failure is not None:
                job["not_started"], job["finished"] = True, True
                return None
            job["started"] = True
        output = None
        try:
            require(not self.threading.current_thread().daemon,
                    "adjacent copy cannot use a daemon worker")
            self.mark_operation(job, "start")
            output = os.open(job["name"], os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=job["target"])
            job["output_opened"] = True
            self.mark_operation(job, "open")
            row = read_regular(job["parent"], job["name"], job["observed"], self.deadline, output)
            job["row"] = row
            self.mark_operation(job, "read_copy")
            os.fchmod(output, 0o555 if job["observed"].st_mode & 0o111 else 0o444)
            job["mode_applied"] = True
            self.mark_operation(job, "chmod")
            os.utime(output, ns=(job["observed"].st_atime_ns, job["observed"].st_mtime_ns))
            job["timestamp_applied"] = True
            self.mark_operation(job, "utime")
            require(os.fstat(output).st_mtime_ns == job["observed"].st_mtime_ns,
                    "private prefix modification time differs")
            job["timestamp_verified"] = True
            self.mark_operation(job, "mtime_fstat")
        except BaseException as exc:
            job["errors"].append(exc)
            self.remember(exc)
            raise
        finally:
            try:
                if output is not None:
                    os.close(output)
                    job["output_close_observed"] = True
                    if not job["errors"]:
                        self.mark_operation(job, "close")
            except BaseException as exc:
                job["errors"].append(exc)
                self.remember(exc)
                raise
            finally:
                job["finished"] = True
        job["complete"] = True
        return row

    def result(self, job):
        future = job["future"]
        require(future is not None or self.shutdown_complete,
                "an unreturned submission must be settled before reading its effects")
        if future is None:
            with self.lock:
                require(self.failure is not None,
                        "an unreturned submission must retain its original failure")
                started = job["started"]
            # This same lock guards copy_leaf's failure check and start flag.
            # If it has not started, the latched failure prevents later FD IO.
            # If it did start, observe its real completion even when a prior
            # interrupted join made the Thread object's state untrustworthy.
            if started:
                while not job["settled"].is_set():
                    try:
                        job["settled"].wait()
                    except BaseException as exc:
                        self.remember(exc, interruption=True)
            if job["submit_error"] is not None:
                raise job["submit_error"]
            raise RuntimeError("adjacent copy submission has no original result")
        while True:
            try:
                return future.result()
            except BaseException as exc:
                # An interrupted main-thread wait is not the task's terminal
                # exception. Read its real result even after that interruption.
                if future.done():
                    if future.cancelled():
                        self.remember(exc)
                        raise
                    try:
                        original = future.exception()
                    except BaseException as interrupted:
                        self.remember(interrupted, interruption=True)
                        continue
                    if original is exc:
                        self.remember(exc)
                        raise
                self.remember(exc, interruption=True)

    def drain(self, rows, *, suppress=False):
        failures, retained = [], []
        for job in self.pending:
            try:
                result = self.result(job)
                if job["complete"]:
                    require(result is job["row"] and result is not None,
                            "adjacent leaf result differs from its completed original read")
                    rows[job["relative"]] = result
                else:
                    require(job["not_started"] and self.failure is not None,
                            "adjacent leaf has no observed completion")
            except BaseException as exc:
                self.remember(exc)
                failures.append(exc)
            finally:
                complete = job["complete"] is True
                self.state["completed_leaves"] += int(complete)
                self.state["failed_leaves"] += int(bool(job["errors"]))
                self.state["not_started_leaves"] += int(job["not_started"] is True)
                self.state["unobserved_submissions"] += int(job["future"] is None
                    and not job["started"] and not job["not_started"])
                retained.append({"relative": job["relative"], "submission_returned": job["future"] is not None,
                    "start_observed": job["started"], "finish_observed": job["finished"],
                    "not_started_due_to_prior_failure": job["not_started"],
                    "output_opened": job["output_opened"], "output_close_observed": job["output_close_observed"],
                    "mode_applied": job["mode_applied"], "timestamp_applied": job["timestamp_applied"],
                    "timestamp_verified": job["timestamp_verified"], "completed": complete,
                    "read_result": job["row"], "operation_timing": self.retained_timing(job),
                    "submit_error": None if job["submit_error"] is None else {
                        "type": type(job["submit_error"]).__name__, "message": str(job["submit_error"])},
                    "errors": [{"type": type(exc).__name__, "message": str(exc)} for exc in job["errors"]]})
        if self.pending:
            self.state["last_pair"] = retained
        self.pending.clear()
        failure = self.interruption or (failures[0] if failures else self.failure)
        if failure is None:
            try:
                self.deadline.remaining()
            except BaseException as exc:
                self.remember(exc)
                failure = exc
        if failure is not None and not suppress:
            raise failure

    def close(self, rows, *, suppress=False):
        if not self.closed:
            # Joining does not replay a task or give it a new grace budget.
            # Blocked filesystem IO has no claimed hard cancellation bound.
            while not self.shutdown_complete:
                try:
                    self.pool.shutdown(wait=True, cancel_futures=False)
                    self.shutdown_complete = True
                except BaseException as exc:
                    self.join_interrupted = True
                    self.state["join_interrupted"] = True
                    self.remember(exc, interruption=True)
            for worker in tuple(self.workers.values()):
                while worker.is_alive():
                    try:
                        worker.join()
                    except BaseException as exc:
                        self.join_interrupted = True
                        self.state["join_interrupted"] = True
                        self.remember(exc, interruption=True)
            # CPython can mark a Thread stopped when an interrupted join has
            # not independently established OS-thread exit. Retrying shutdown
            # or observing is_alive=False cannot repair that lost observation.
            self.state["all_threads_joined"] = (
                True if self.state["worker_startup_complete"] and not self.join_interrupted else None)
            try:
                self.drain(rows, suppress=suppress)
            finally:
                self.closed = True
                self.state["status"] = "COMPLETE" if self.failure is None else "HOLD"
        if self.failure is not None and not suppress:
            raise self.interruption or self.failure


def inventory(root, deadline, *, copy_to=None, protected=False, adjacent_prefix_copy=False):
    """Read descriptor-relative entries without following an input symlink."""
    require(type(adjacent_prefix_copy) is bool, "adjacent prefix copy selection must be boolean")
    require(not adjacent_prefix_copy or (copy_to is not None and type(deadline) is Deadline),
            "adjacent prefix copy requires a copy destination and the exact original Deadline")
    root = Path(root).absolute()
    require(root.resolve(strict=True) == root and root != Path("/"),
            "prefix must be an explicit canonical directory")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    root_fd = os.open(root, flags)
    destination_fd = None
    destination_parent = None
    adjacent = None
    rows, total = {}, 0
    try:
        if copy_to is not None:
            copy_to = Path(copy_to).absolute()
            destination_parent = DirectoryBinding(copy_to.parent)
            destination_fd = destination_parent.mkdir(copy_to.name)
        if adjacent_prefix_copy:
            adjacent = _AdjacentPrefixCopy(deadline)
    except BaseException:
        try:
            os.close(root_fd)
        finally:
            try:
                if destination_fd is not None:
                    os.close(destination_fd)
            finally:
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
            reserved = 0 if adjacent is None else len(adjacent.pending)
            require(len(rows) + reserved < MAX_ENTRIES, "prefix entry limit exceeded")
            full = relative + "/" + name if relative else name
            observed = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if adjacent is not None and adjacent.pending and not stat.S_ISREG(observed.st_mode):
                adjacent.drain(rows)
                # The early lookup only classified a barrier. Its metadata is
                # not reused after waiting for another file's effects.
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
                except BaseException as exc:
                    if adjacent is not None:
                        adjacent.remember(exc)
                        # These are the descriptors borrowed by any pending
                        # leaf in this recursion. Settle it before this finally.
                        adjacent.close(rows, suppress=True)
                    raise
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
                if adjacent is not None:
                    adjacent.submit(fd, name, observed, target, full)
                    if len(adjacent.pending) == 2:
                        adjacent.drain(rows)
                    continue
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
        if adjacent is not None:
            adjacent.drain(rows)
        require(names == sorted(os.listdir(fd)) and identity(before) == identity(os.fstat(fd)),
                "prefix directory changed while read")
        if target is not None:
            os.fchmod(target, 0o500)

    try:
        visit(root_fd, "", destination_fd)
        if adjacent is not None:
            adjacent.close(rows)
        require(identity(os.fstat(root_fd)) == identity(root.stat(follow_symlinks=False)),
                "prefix root replaced while read")
        if destination_parent is not None:
            destination_parent.check()
            require(identity(os.fstat(destination_fd)) == identity(copy_to.stat(follow_symlinks=False)),
                    "private prefix root replaced during copying")
    except BaseException as exc:
        if adjacent is not None:
            adjacent.remember(exc)
        raise
    finally:
        try:
            if adjacent is not None:
                adjacent.close(rows, suppress=True)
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


def copy_prefix(source, destination, deadline, *, adjacent_prefix_copy=False):
    require(type(adjacent_prefix_copy) is bool, "adjacent prefix copy selection must be boolean")
    source, destination = Path(source).absolute(), Path(destination).absolute()
    require(destination.parent.resolve(strict=True) == destination.parent
            and not destination.is_relative_to(source) and not source.is_relative_to(destination),
            "source and private prefix must be disjoint canonical directories")
    # Legacy/custom deadline callers need only remaining(); do not invoke any
    # new observer protocol on them or on a substituted observation object.
    observation = deadline.observation if type(deadline) is Deadline else None
    subphase = (observation.copy_subphase if type(observation) is PreparationObservation else nullcontext)
    with subphase("source_inventory_and_copy"):
        if adjacent_prefix_copy:
            source_rows = inventory(source, deadline, copy_to=destination, adjacent_prefix_copy=True)
        else:
            source_rows = inventory(source, deadline, copy_to=destination)
    with subphase("private_inventory_readback"):
        destination_rows = inventory(destination, deadline, protected=True)
    with subphase("compare_copy"):
        compare_copy(source_rows, destination_rows)
    with subphase("source_inventory_revalidation"):
        source_after = inventory(source, deadline)
    with subphase("compare_source_inventory"):
        require(source_rows == source_after, "source prefix changed during copying")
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


# This opt-in profile is deliberately separate from the byte-preserving copy.
# Its limits are preparation admission limits, not a larger preparation budget.
CACHE_FILE_LIMIT = 16 << 20
CACHE_TOTAL_LIMIT = 512 << 20
CACHE_ENTRY_LIMIT = 20_000
CACHE_REQUEST_LIMIT = 16 << 20
CACHE_SCHEMA = "hepta.runtime.private-python-timestamp-pyc-derivation.v1"
CACHE_MODE_SCHEMA = "hepta.runtime.private-python-cache-mode-derivation.v1"


class _ModeCacheFileOwner:
    """One leaf FD owned by a current prefix phase, never transferred to a caller."""
    __slots__ = ("path", "row", "parent", "parent_fd", "deadline", "scope", "_fd", "closed")

    def __init__(self, path, row, parent, deadline, scope):
        self.path, self.row, self.parent = path, row, parent
        self.parent_fd, self.deadline, self.scope = parent.fd, deadline, scope
        self._fd, self.closed = None, False

    @property
    def fd(self):
        return self._fd

    def live(self):
        entry = self.scope.entries.get(self.parent.path)
        require(not self.closed and not self.scope.closed
                and getattr(self.deadline, "_prefix_parent_bindings", None) is self.scope
                and getattr(self.deadline, "_mode_cache_file_owner", None) is self
                and self.scope.deadline is self.deadline
                and entry is not None and entry[0] is self.parent and entry[1] > 0
                and self.parent.fd == self.parent_fd,
                "owned cache mode leaf scope or parent changed")

    def admit_read(self, path, row, parent, deadline, file_fd, with_timestamp):
        self.live()
        require(path == self.path and parent is self.parent and deadline is self.deadline
                and with_timestamp is False, "owned cache mode leaf read binding differs")
        if file_fd is None:
            require(row is self.row and self._fd is None,
                    "owned cache mode leaf initial read is not unique")
        else:
            require(type(file_fd) is int and file_fd == self._fd,
                    "owned cache mode leaf descriptor differs")

    def adopt(self, fd):
        self.live()
        require(self._fd is None and type(fd) is int and fd >= 0,
                "owned cache mode leaf descriptor already exists")
        self._fd = fd

    def borrowed(self):
        self.live()
        require(type(self._fd) is int and self._fd >= 0,
                "owned cache mode leaf was not fully read")
        return self._fd

    def close(self):
        fd, self._fd = self._fd, None
        self.closed = True
        if fd is not None:
            os.close(fd)


@contextmanager
def owned_mode_cache_file(path, row, deadline, parent):
    """Opt into one owned leaf only inside the existing bounded prefix phase."""
    scope = getattr(deadline, "_prefix_parent_bindings", None)
    if scope is None:
        # Standalone/custom callers retain the original API and descriptor trace.
        yield None
        return
    require(type(deadline) is Deadline and type(scope) is PrefixParentBindings
            and scope.deadline is deadline and not scope.closed,
            "owned cache mode leaf requires its original prefix phase")
    require(getattr(deadline, "_mode_cache_file_owner", None) is None,
            "owned cache mode leaf scopes cannot nest")
    owner = _ModeCacheFileOwner(path, row, parent, deadline, scope)
    deadline._mode_cache_file_owner = owner
    try:
        owner.live()
        yield owner
    finally:
        try:
            require(getattr(deadline, "_mode_cache_file_owner", None) is owner,
                    "owned cache mode leaf owner changed")
        finally:
            # Close only this context's FD even when its public slot was replaced.
            try:
                owner.close()
            finally:
                deadline._mode_cache_file_owner = None


def cache_bound_bytes(path, row, deadline, *, with_timestamp=False, parent=None, file_fd=None):
    """Read a protected file; an explicit borrowed FD is rewound, never closed."""
    require(type(row) is dict and set(row) == {"kind", "identity", "bytes", "sha256"}
            and type(row["identity"]) is dict and set(row["identity"]) == set(FIELDS)
            and all(type(value) is int for value in row["identity"].values())
            and type(row["sha256"]) is str and len(row["sha256"]) == 64
            and all(char in "0123456789abcdef" for char in row["sha256"])
            and row["kind"] == "file" and type(row["bytes"]) is int
            and 0 <= row["bytes"] <= CACHE_FILE_LIMIT
            and stat.S_IMODE(row["identity"]["st_mode"]) in (0o444, 0o555)
            and row["identity"]["st_uid"] == os.getuid()
            and row["identity"]["st_nlink"] == 1,
            "cache input must be an owned protected bounded regular file")
    require(file_fd is None or (parent is not None and type(file_fd) is int and file_fd >= 0),
            "cache input borrowed file descriptor binding differs")
    own_parent = parent is None
    scope = None
    if own_parent:
        parent, scope = take_cache_parent(path, deadline)
    else:
        # Borrow only a currently held descriptor for this exact parent. The
        # full path/directory check remains fresh before and after every read;
        # no file bytes, file identity, or directory observation is cached.
        require(type(parent) is DirectoryBinding and type(parent.fd) is int
                and parent.fd >= 0 and parent.path == path.parent.absolute(),
                "cache input parent binding differs")
        parent.check()
    fd = None
    file_owner = None
    try:
        file_owner = getattr(deadline, "_mode_cache_file_owner", None)
        if file_owner is not None:
            require(type(file_owner) is _ModeCacheFileOwner,
                    "owned cache mode leaf has a foreign owner")
            file_owner.admit_read(path, row, parent, deadline, file_fd, with_timestamp)
        fd = (os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                      dir_fd=parent.fd) if file_fd is None else file_fd)
        if file_fd is None and file_owner is not None:
            file_owner.adopt(fd)
        observed = os.fstat(fd)
        require(identity(observed) == row["identity"], "cache input changed before open")
        if file_fd is not None:
            require(stat.S_ISREG(observed.st_mode) and not os.get_inheritable(fd)
                    and identity(os.stat(path.name, dir_fd=parent.fd, follow_symlinks=False)) == row["identity"],
                    "borrowed cache file path or descriptor changed")
            os.lseek(fd, 0, os.SEEK_SET)
        # Keep the first immutable read result without copying it into a
        # bytearray. A later chunk uses the original growable buffer; mutable
        # read substitutes are copied immediately. Every read, EOF/extra-byte
        # probe, deadline and complete-body/identity check remains in place.
        raw = b""
        while len(raw) <= row["bytes"]:
            deadline.remaining()
            part = os.read(fd, min(1 << 20, row["bytes"] + 1 - len(raw)))
            if not part:
                break
            if not raw and type(part) is bytes:
                raw = part
            else:
                if type(raw) is bytes:
                    raw = bytearray(raw)
                raw.extend(part)
        require(len(raw) == row["bytes"] and hashlib.sha256(raw).hexdigest() == row["sha256"]
                and identity(os.fstat(fd)) == row["identity"]
                == identity(os.stat(path.name, dir_fd=parent.fd, follow_symlinks=False)),
                "cache input bytes or file identity changed")
        parent.check()
        return (bytes(raw), int(observed.st_mtime)) if with_timestamp else bytes(raw)
    finally:
        if (fd is not None and file_fd is None
                and (file_owner is None or file_owner.fd != fd)):
            os.close(fd)
        if own_parent:
            release_cache_parent(parent, scope)


def mapped_cache_source(name, tag):
    """Resolve only the same interpreter's ordinary PEP 3147 cache names."""
    path = Path(name)
    require(not path.is_absolute() and str(path) == name
            and all(part not in ("", ".", "..") for part in path.parts),
            "cache member is not an ordinary relative path")
    if path.parent.name == "__pycache__":
        for optimization, suffix in ((0, "." + tag + ".pyc"),
                                     (1, "." + tag + ".opt-1.pyc"),
                                     (2, "." + tag + ".opt-2.pyc")):
            if path.name.endswith(suffix) and len(path.name) > len(suffix):
                stem = path.name[:-len(suffix)]
                ordinary_name(stem)
                return str(path.parent.parent / (stem + ".py")), optimization
    return None, None


def timestamp_cache_plan(prefix, old, new, deadline):
    """Select only existing stale PEP 3147 timestamp caches for this interpreter.

    A current header is retained, not claimed to prove the old bytecode body.
    Hash-based, legacy, foreign-tag and unmappable caches remain unchanged.
    """
    import importlib.util
    tag, files, retained, total = sys.implementation.cache_tag, [], [], 0
    require(type(tag) is str and tag and tag.isascii(), "Python cache tag is unsupported")
    with prefix_parent_bindings(prefix, deadline):
        for name, row in sorted(new.items()):
            if not name.endswith(".pyc"):
                continue
            deadline.remaining()
            source_name, optimization = mapped_cache_source(name, tag)
            if source_name is None or row["kind"] != "file" or new.get(source_name, {}).get("kind") != "file":
                retained.append({"cache_path": name, "reason": "not-a-mapped-regular-current-tag-cache"})
                continue
            require(stat.S_IMODE(row["identity"]["st_mode"]) == 0o444,
                    "mapped bytecode cache must not be executable: " + name)
            raw = cache_bound_bytes(prefix / name, row, deadline)
            require(len(raw) >= 16, "mapped cache lacks a complete bytecode header")
            magic, flags, seconds, size = struct.unpack("<4sIII", raw[:16])
            if magic != importlib.util.MAGIC_NUMBER or flags != 0:
                retained.append({"cache_path": name, "reason": "not-current-timestamp-bytecode"})
                continue
            source = new[source_name]
            require(old.get(source_name, {}).get("kind") == "file"
                    and (source["bytes"], source["sha256"], source["identity"]["st_mtime_ns"])
                    == (old[source_name]["bytes"], old[source_name]["sha256"],
                        old[source_name]["identity"]["st_mtime_ns"]),
                    "cache source is not the unchanged observed source copy")
            _, source_seconds = cache_bound_bytes(prefix / source_name, source, deadline, with_timestamp=True)
            # Match this interpreter's actual import/py_compile conversion. A
            # nanosecond floor differs for negative or float-rounding boundaries.
            expected_seconds = source_seconds & 0xffffffff
            if (seconds, size) == (expected_seconds, source["bytes"]):
                retained.append({"cache_path": name, "reason": "header-current-not-recompiled"})
                continue
            require(len(files) < CACHE_ENTRY_LIMIT, "timestamp cache entry bound exceeded")
            total += row["bytes"] + source["bytes"]
            require(total <= CACHE_TOTAL_LIMIT, "timestamp cache input byte bound exceeded")
            files.append({"cache_path": name, "source_path": source_name,
                "optimization": optimization, "source": source, "original": row,
                "source_mtime_seconds": source_seconds,
                "original_header_hex": raw[:16].hex()})
    return {"schema": CACHE_SCHEMA, "cache_tag": tag,
        "magic_hex": importlib.util.MAGIC_NUMBER.hex(), "files": files,
        "retained": retained, "input_bytes_with_repeated_sources": total}


# One fresh instance of the already-probed private interpreter compiles captured
# source buffers. It never imports or executes a selected source module. Outputs
# are create-only evidence files; no private cache is writable in this child.
CACHE_COMPILER = r'''
import errno, hashlib, importlib._bootstrap_external, importlib.util, json, os, stat, sys
from pathlib import Path, PosixPath
FIELDS = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
          "st_size", "st_mtime_ns", "st_ctime_ns")
def require(ok, message):
    if not ok:
        raise ValueError(message)
def identity(value):
    return {key: getattr(value, key) for key in FIELDS}
def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
def canonical_input_path(path):
    """Repeat live strict lstat observations for ordinary CPython 3.14 paths.

    No result is cached. A first OSError propagates without a second attempt.
    Links and unsupported path forms use the original complete resolver; those
    fallbacks may observe their prefix again.
    """
    if (sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 14)
            and type(path) is PosixPath):
        parts = path.parts
        if len(parts) > 1 and parts[0] == "/" and ".." not in parts:
            current = ""
            lstat = os.lstat
            for index, part in enumerate(parts[1:], 1):
                current += "/" + part
                mode = lstat(current).st_mode
                if stat.S_ISLNK(mode):
                    break
                if index < len(parts) - 1 and not stat.S_ISDIR(mode):
                    raise OSError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), current)
            else:
                return True
    return path.resolve(strict=True) == path
def read_bound(path, expected, *, with_timestamp=False):
    require(path.is_absolute() and canonical_input_path(path),
            "compiler input path is not canonical")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(identity(before) == expected["identity"] and stat.S_ISREG(before.st_mode)
                and before.st_uid == os.getuid() and before.st_nlink == 1
                and stat.S_IMODE(before.st_mode) in (0o444, 0o555)
                and type(expected["bytes"]) is int and 0 <= expected["bytes"] <= 16 << 20,
                "compiler input is not its protected bound file")
        raw = b""
        while len(raw) <= expected["bytes"]:
            part = os.read(fd, min(1 << 20, expected["bytes"] + 1 - len(raw)))
            if not part:
                break
            if not raw and type(part) is bytes:
                raw = part
            else:
                if type(raw) is bytes:
                    raw = bytearray(raw)
                raw.extend(part)
        require(len(raw) == expected["bytes"] and hashlib.sha256(raw).hexdigest() == expected["sha256"]
                and identity(os.fstat(fd)) == expected["identity"] == identity(path.stat(follow_symlinks=False)),
                "compiler input changed while read")
        return (bytes(raw), int(before.st_mtime)) if with_timestamp else bytes(raw)
    finally:
        os.close(fd)
def compile_bytes(raw, filename, mtime_seconds, optimization):
    require(type(raw) is bytes and len(raw) <= 16 << 20 and type(mtime_seconds) is int
            and type(optimization) is int and optimization in (0, 1, 2), "invalid compilation input")
    code = compile(raw, filename, "exec", dont_inherit=True, optimize=optimization)
    # Match public py_compile, including the code object's marshal reference
    # table. A container keeps an owning reference across CPython 3.14's borrowed
    # local-variable loads; changing FLAG_REF bytes after encoding is unsound.
    retained = [code]
    result = bytes(importlib._bootstrap_external._code_to_timestamp_pyc(
        code, mtime_seconds, len(raw)))
    require(retained[0] is code, "compiled cache object changed during encoding")
    return result
def run():
    raw_request = sys.stdin.buffer.read((16 << 20) + 1)
    require(len(raw_request) <= 16 << 20, "cache request exceeds bound")
    request = json.loads(raw_request)
    require(set(request) == {"schema", "prefix", "executable", "executable_identity", "version",
            "cache_tag", "magic_hex", "files", "staging", "staging_identity"}
            and request["schema"] == "hepta.runtime.private-python-timestamp-pyc-derivation.v1",
            "cache request schema differs")
    prefix, executable, staging = (Path(request[name]) for name in ("prefix", "executable", "staging"))
    require(prefix.is_absolute() and prefix.resolve(strict=True) == prefix
            and executable.is_relative_to(prefix / "bin")
            and str(Path(sys.executable).resolve(strict=True)) == str(Path("/proc/self/exe").resolve(strict=True))
            == str(executable) and identity(Path("/proc/self/exe").stat()) == request["executable_identity"]["identity"]
            and sys.prefix == sys.base_prefix == sys.exec_prefix == sys.base_exec_prefix == str(prefix)
            and sys.version == request["version"] and sys.implementation.cache_tag == request["cache_tag"]
            and importlib.util.MAGIC_NUMBER.hex() == request["magic_hex"]
            and sys.flags.isolated == sys.flags.no_site == 1 and sys.dont_write_bytecode is True
            and not any(key.startswith(("LD_", "DYLD_", "PYTHON")) for key in os.environ),
            "cache compiler is not the bound isolated private interpreter")
    read_bound(executable, request["executable_identity"])
    require(staging.is_absolute() and staging.resolve(strict=True) == staging
            and not staging.is_relative_to(prefix) and not prefix.is_relative_to(staging),
            "cache staging overlaps the private prefix")
    output = os.open(staging, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        def check_output():
            observed = identity(os.fstat(output))
            require(stat.S_IMODE(observed["st_mode"]) == 0o700 and observed["st_uid"] == os.getuid()
                    and observed == identity(staging.stat(follow_symlinks=False))
                    and all(observed[key] == request["staging_identity"][key]
                        for key in ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")),
                    "cache staging object changed")
        check_output()
        require(not os.listdir(output) and type(request["files"]) is list
                and len(request["files"]) <= 20_000, "cache output is not empty or request is unbounded")
        rows, seen, total = [], set(), 0
        for index, entry in enumerate(request["files"]):
            require(set(entry) == {"cache_path", "source_path", "optimization", "source", "original",
                    "original_header_hex", "source_mtime_seconds"}, "cache entry schema differs")
            source_name, cache_name = (Path(entry[key]) for key in ("source_path", "cache_path"))
            require(not source_name.is_absolute() and not cache_name.is_absolute()
                    and source_name.as_posix() == entry["source_path"]
                    and cache_name.as_posix() == entry["cache_path"]
                    and all(part not in ("", ".", "..") for part in (*source_name.parts, *cache_name.parts))
                    and source_name.suffix == ".py" and cache_name.parent == source_name.parent / "__pycache__"
                    and type(entry["optimization"]) is int and entry["optimization"] in (0, 1, 2),
                    "cache source mapping is invalid")
            suffix = ("" if entry["optimization"] == 0 else ".opt-" + str(entry["optimization"]))
            require(cache_name.name == source_name.stem + "." + request["cache_tag"] + suffix + ".pyc"
                    and str(cache_name) not in seen, "cache mapping differs or repeats")
            seen.add(str(cache_name))
            source, source_seconds = read_bound(prefix / source_name, entry["source"], with_timestamp=True)
            require(type(entry["source_mtime_seconds"]) is int and source_seconds == entry["source_mtime_seconds"],
                    "compiler source timestamp conversion differs from its bound observation")
            derived = compile_bytes(source, str(prefix / source_name),
                source_seconds, entry["optimization"])
            total += len(derived)
            require(len(derived) <= 16 << 20 and total <= 512 << 20, "derived bytecode exceeds bound")
            name = "%06d.derived.pyc" % index
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=output)
            try:
                view = memoryview(derived)
                while view:
                    written = os.write(fd, view)
                    require(written > 0, "short derived bytecode write")
                    view = view[written:]
                os.fsync(fd)
                os.fchmod(fd, 0o444)
                observed = identity(os.fstat(fd))
                require(observed == identity(os.stat(name, dir_fd=output, follow_symlinks=False)),
                        "derived bytecode path changed")
            finally:
                os.close(fd)
            rows.append({"cache_path": entry["cache_path"], "source_path": entry["source_path"],
                "optimization": entry["optimization"], "source_sha256": entry["source"]["sha256"],
                "source_mtime_seconds": source_seconds,
                "output_name": name, "derived": {"kind": "file", "identity": observed,
                "bytes": len(derived), "sha256": hashlib.sha256(derived).hexdigest()}})
        read_bound(executable, request["executable_identity"])
        check_output()
        require(set(os.listdir(output)) == {row["output_name"] for row in rows}, "cache output membership differs")
        result = {"schema": request["schema"], "request_sha256": hashlib.sha256(raw_request).hexdigest(),
            "executable_identity": request["executable_identity"], "version": sys.version,
            "cache_tag": sys.implementation.cache_tag, "magic_hex": importlib.util.MAGIC_NUMBER.hex(),
            "files": rows, "compiler_executed_generated_code": False, "derived_bytes": total}
        encoded = canonical(result)
        require(len(encoded) <= 16 << 20, "cache receipt exceeds bound")
        sys.stdout.buffer.write(encoded + b"\n")
    finally:
        os.close(output)
if __name__ == "__main__":
    run()
'''


def replace_timestamp_cache(path, before, derived, deadline):
    """Replace only one pre-admitted cache body on its original private inode."""
    require(type(derived) is bytes and 16 < len(derived) <= CACHE_FILE_LIMIT,
            "derived bytecode is not a bounded complete output")
    parent, scope = take_cache_parent(path, deadline)
    fd = write_fd = None
    try:
        require(stat.S_IMODE(before["identity"]["st_mode"]) == 0o444,
                "cache target must be protected non-executable data")
        original = cache_bound_bytes(path, before, deadline, parent=parent)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     dir_fd=parent.fd)
        require(identity(os.fstat(fd)) == before["identity"], "cache target changed before derivation")
        os.fchmod(fd, 0o644)
        try:
            write_fd = os.open(path.name, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                               dir_fd=parent.fd)
            current = identity(os.fstat(fd))
            require(current == identity(os.fstat(write_fd))
                    == identity(os.stat(path.name, dir_fd=parent.fd, follow_symlinks=False))
                    and all(current[key] == before["identity"][key]
                            for key in ("st_dev", "st_ino", "st_uid", "st_gid", "st_nlink", "st_size"))
                    and stat.S_IMODE(current["st_mode"]) == 0o644,
                    "cache target object changed before write")
            view = memoryview(derived)
            while view:
                deadline.remaining()
                written = os.write(write_fd, view)
                require(written > 0, "short private cache write")
                view = view[written:]
            os.ftruncate(write_fd, len(derived))
            os.utime(write_fd, ns=(os.fstat(fd).st_atime_ns, before["identity"]["st_mtime_ns"]))
            os.fsync(write_fd)
        finally:
            os.fchmod(fd, 0o444)
            if write_fd is not None:
                os.close(write_fd)
                write_fd = None
        after = identity(os.fstat(fd))
        require(all(after[key] == before["identity"][key]
                    for key in ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_mtime_ns")),
                "cache derivation changed an undeclared file property")
        row = {"kind": "file", "identity": after, "bytes": len(derived),
               "sha256": hashlib.sha256(derived).hexdigest()}
        require(cache_bound_bytes(path, row, deadline, parent=parent, file_fd=fd) == derived, "cache derivation readback differs")
        parent.check()
        return original, row
    finally:
        if write_fd is not None:
            os.close(write_fd)
        if fd is not None:
            os.close(fd)
        release_cache_parent(parent, scope)


def retain_original_cache(path, raw, deadline):
    """Keep and read back the original body before any private cache write."""
    parent = getattr(deadline, "_retained_cache_parent", None)
    own_parent = parent is None
    if own_parent:
        parent = DirectoryBinding(path.parent)
    else:
        require(type(parent) is DirectoryBinding and type(parent.fd) is int
                and parent.fd >= 0 and parent.path == path.parent.absolute(),
                "retained cache parent binding differs")
        parent.check()
    fd = None
    try:
        require(type(raw) is bytes and 16 <= len(raw) <= CACHE_FILE_LIMIT,
                "original cache evidence is not bounded")
        fd = os.open(path.name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=parent.fd)
        view = memoryview(raw)
        while view:
            deadline.remaining()
            written = os.write(fd, view)
            require(written > 0, "short original cache evidence write")
            view = view[written:]
        os.fsync(fd)
        os.fchmod(fd, 0o444)
        observed = identity(os.fstat(fd))
        require(observed == identity(os.stat(path.name, dir_fd=parent.fd, follow_symlinks=False)),
                "original cache evidence path changed")
        row = {"kind": "file", "identity": observed, "bytes": len(raw),
               "sha256": hashlib.sha256(raw).hexdigest()}
        require(cache_bound_bytes(path, row, deadline, parent=parent, file_fd=fd) == raw, "original cache evidence readback differs")
        parent.check()
        return row
    finally:
        if fd is not None:
            os.close(fd)
        if own_parent:
            parent.close()


def restrict_cache_mode(path, before, deadline):
    """Remove execute bits from one bound private inode; never grant a mode."""
    require(stat.S_IMODE(before["identity"]["st_mode"]) == 0o555,
            "cache mode derivation requires the original protected executable copy")
    parent, scope = take_cache_parent(path, deadline)
    fd = None
    owner = None
    try:
        with owned_mode_cache_file(path, before, deadline, parent) as owner:
            original = cache_bound_bytes(path, before, deadline, parent=parent)
            fd = (os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                          dir_fd=parent.fd) if owner is None else owner.borrowed())
            require(identity(os.fstat(fd)) == before["identity"]
                    == identity(os.stat(path.name, dir_fd=parent.fd, follow_symlinks=False)),
                    "private cache changed before mode restriction")
            deadline.remaining()
            os.fchmod(fd, 0o444)
            os.fsync(fd)
            after = identity(os.fstat(fd))
            require(stat.S_IMODE(after["st_mode"]) == 0o444
                    and all(after[key] == before["identity"][key] for key in FIELDS
                            if key not in {"st_mode", "st_ctime_ns"})
                    and after == identity(os.stat(path.name, dir_fd=parent.fd, follow_symlinks=False)),
                    "private cache changed beyond execute-bit removal")
            row = {**before, "identity": after}
            require(cache_bound_bytes(path, row, deadline, parent=parent, file_fd=fd) == original,
                    "cache bytes changed during mode restriction")
            parent.check()
            deadline.remaining()
            return row
    finally:
        # The scoped owner closes its one leaf; the legacy path still closes here.
        # Neither path restores execute permission after a partial failure.
        if fd is not None and owner is None:
            os.close(fd)
        release_cache_parent(parent, scope)


def restrict_timestamp_cache_modes(prefix, old, new, output, deadline):
    """Retain every old body/identity before narrowing mapped cache permissions.

    The ordinary copy and non-executable cache guard remain unchanged. This
    opt-in step only handles a task copy of an observed executable timestamp
    cache; source/native-library bytes and modes are never written.
    """
    import importlib.util
    tag, files, total = sys.implementation.cache_tag, [], 0
    require(type(tag) is str and tag and tag.isascii(), "Python cache tag is unsupported")
    require(prefix.is_absolute() and prefix.resolve(strict=True) == prefix
            and prefix != output and not output.is_relative_to(prefix)
            and old.get("", {}).get("kind") == new.get("", {}).get("kind") == "directory"
            and new[""]["identity"] == identity(prefix.stat(follow_symlinks=False))
            and stat.S_IMODE(new[""]["identity"]["st_mode"]) == 0o500
            and (old[""]["identity"]["st_dev"], old[""]["identity"]["st_ino"])
                != (new[""]["identity"]["st_dev"], new[""]["identity"]["st_ino"]),
            "cache mode restriction requires a distinct protected task copy")
    with prefix_parent_bindings(prefix, deadline):
        for name, row in sorted(new.items()):
            if not name.endswith(".pyc") or row["kind"] != "file":
                continue
            source_name, optimization = mapped_cache_source(name, tag)
            if (source_name is None or new.get(source_name, {}).get("kind") != "file"
                    or stat.S_IMODE(row["identity"]["st_mode"]) != 0o555):
                continue
            source = new[source_name]
            for selected, copied in ((name, row), (source_name, source)):
                original = old.get(selected, {})
                require(original.get("kind") == "file"
                        and (original["bytes"], original["sha256"], original["identity"]["st_mtime_ns"])
                        == (copied["bytes"], copied["sha256"], copied["identity"]["st_mtime_ns"]),
                        "cache mode input differs from its original copy: " + selected)
            require(old[name]["identity"]["st_mode"] & 0o111,
                    "cache execute bits were not present in the original source observation: " + name)
            raw = cache_bound_bytes(prefix / name, row, deadline)
            cache_bound_bytes(prefix / source_name, source, deadline)
            require(len(raw) >= 16 and raw[:4] == importlib.util.MAGIC_NUMBER
                    and struct.unpack("<I", raw[4:8])[0] == 0,
                    "cache permission derivation requires current timestamp bytecode: " + name)
            require(len(files) < CACHE_ENTRY_LIMIT, "timestamp cache mode entry bound exceeded")
            total += row["bytes"] + source["bytes"]
            require(total <= CACHE_TOTAL_LIMIT, "timestamp cache mode input byte bound exceeded")
            files.append({"cache_path": name, "source_path": source_name, "optimization": optimization,
                "source_original": old[source_name], "source_private": source,
                "cache_original": old[name], "cache_private": row, "original_header_hex": raw[:16].hex()})
    if not files:
        return None
    request = {"schema": CACHE_MODE_SCHEMA, "cache_tag": tag,
        "private_prefix": str(prefix), "original_prefix_identity": old[""], "private_prefix_identity": new[""],
        "magic_hex": importlib.util.MAGIC_NUMBER.hex(), "files": files,
        "input_bytes_with_repeated_sources": total, "before_mode": "0555", "after_mode": "0444"}
    raw_request = canonical(request) + b"\n"
    require(len(raw_request) <= CACHE_REQUEST_LIMIT, "timestamp cache mode request bound exceeded")
    owner = DirectoryBinding(output)
    staging = output / "timestamp-cache-mode-files"
    binding, prefix_owner, failure = None, None, None
    report = {"schema": CACHE_MODE_SCHEMA, "status": "HOLD",
        "request_sha256": hashlib.sha256(raw_request).hexdigest(), "originals": [], "files": [],
        "source_prefix_modified": False, "cache_bytes_modified": False,
        "installed_MCP_verified": False, "preparation_budget_seconds": BUDGET_SECONDS}
    try:
        prefix_owner = DirectoryBinding(prefix)
        require(prefix_owner.check() == new[""]["identity"], "private cache prefix changed")
        write_new(output / "timestamp-cache-mode-request.json", raw_request)
        binding = DirectoryBinding(staging, fd=owner.mkdir(staging.name))
        with retained_cache_parent(deadline, binding), prefix_parent_bindings(prefix, deadline):
            for index, entry in enumerate(files):
                body = cache_bound_bytes(prefix / entry["cache_path"], entry["cache_private"], deadline)
                saved = retain_original_cache(staging / ("%06d.original.pyc" % index), body, deadline)
                report["originals"].append({"cache_path": entry["cache_path"],
                    "output_name": "%06d.original.pyc" % index, "retained": saved})
        write_new(output / "timestamp-cache-mode-originals.json", canonical({
            "schema": CACHE_MODE_SCHEMA, "request_sha256": report["request_sha256"],
            "files": report["originals"]}) + b"\n")
        # No mode change can precede complete retained body/metadata readback.
        with prefix_parent_bindings(prefix, deadline):
            for entry, retained in zip(files, report["originals"]):
                require(prefix_owner.check() == new[""]["identity"], "private cache prefix changed")
                body = cache_bound_bytes(prefix / entry["cache_path"], entry["cache_private"], deadline)
                require(cache_bound_bytes(staging / retained["output_name"], retained["retained"], deadline, parent=binding) == body,
                        "mode derivation original evidence changed")
                cache_bound_bytes(prefix / entry["source_path"], entry["source_private"], deadline)
                after = restrict_cache_mode(prefix / entry["cache_path"], entry["cache_private"], deadline)
                new[entry["cache_path"]] = after
                report["files"].append({"cache_path": entry["cache_path"],
                    "before": entry["cache_private"], "after": after})
        binding.check()
        owner.check()
        require(prefix_owner.check() == new[""]["identity"], "private cache prefix changed")
        deadline.remaining()
        report["status"] = "RESTRICTED_TO_NONEXECUTABLE_DATA"
        return report
    except BaseException as exc:
        failure = exc
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
        raise
    finally:
        try:
            write_new(output / "timestamp-cache-mode-derivation.json", canonical(report) + b"\n")
            owner.check()
        except BaseException as exc:
            if failure is None:
                raise
            failure.add_note("Cache mode evidence retention failed: " + type(exc).__name__)
        finally:
            if binding is not None:
                binding.close()
            if prefix_owner is not None:
                prefix_owner.close()
            owner.close()


def derive_timestamp_caches(selected, prefix, old, new, output, deadline):
    """Recompile an exact stale-cache whitelist using the bound private Python."""
    observation = deadline.observation
    observation.phase("cache_mode_restriction")
    mode_derivation = restrict_timestamp_cache_modes(prefix, old, new, output, deadline)
    observation.counts["mode_restriction_items_completed"] = (
        0 if mode_derivation is None else len(mode_derivation["files"]))
    observation.phase("cache_plan")
    plan = timestamp_cache_plan(prefix, old, new, deadline)
    observation.counts["planned_timestamp_items"] = len(plan["files"])
    observation.phase("cache_setup")
    owner = DirectoryBinding(output)
    staging = output / "timestamp-cache-files"
    binding = None
    completed = False
    try:
        binding = DirectoryBinding(staging, fd=owner.mkdir(staging.name))
        request = {key: plan[key] for key in ("schema", "cache_tag", "magic_hex", "files")}
        request.update(prefix=str(prefix), executable=str(selected),
            executable_identity=new[str(selected.relative_to(prefix))], version=sys.version,
            staging=str(staging), staging_identity=binding.before)
        raw = canonical(request) + b"\n"
        require(len(raw) <= CACHE_REQUEST_LIMIT, "timestamp cache request bound exceeded")
        write_new(output / "timestamp-cache-plan.json", canonical(plan) + b"\n")
        write_new(output / "timestamp-cache-request.json", raw)
        command = [str(selected), "-I", "-S", "-B", "-c", CACHE_COMPILER]
        environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
        observation.phase("cache_compiler_and_original_receipts")
        started = time.monotonic()
        try:
            result = subprocess.run(command, input=raw, cwd=output / "empty-cwd", env=environment,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=deadline.remaining())
        except subprocess.TimeoutExpired as exc:
            write_new(output / "timestamp-cache-compiler.stdout", exc.stdout or b"")
            write_new(output / "timestamp-cache-compiler.stderr", exc.stderr or b"")
            write_new(output / "timestamp-cache-compiler.process.json", canonical({"returncode": None,
                "timeout": True, "elapsed_seconds": time.monotonic() - started,
                "argv_prefix": command[:-1], "compiler_sha256": hashlib.sha256(CACHE_COMPILER.encode()).hexdigest(),
                "environment": environment}) + b"\n")
            raise
        write_new(output / "timestamp-cache-compiler.stdout", result.stdout)
        write_new(output / "timestamp-cache-compiler.stderr", result.stderr)
        write_new(output / "timestamp-cache-compiler.process.json", canonical({"returncode": result.returncode,
            "timeout": False, "elapsed_seconds": time.monotonic() - started,
            "argv_prefix": command[:-1], "compiler_sha256": hashlib.sha256(CACHE_COMPILER.encode()).hexdigest(),
            "environment": environment}) + b"\n")
        observation.phase("cache_compiler_receipt_validation")
        require(result.returncode == 0 and len(result.stdout) <= CACHE_REQUEST_LIMIT,
                "bound timestamp cache compiler failed or exceeded receipt bound")
        observed = json.loads(result.stdout)
        require(set(observed) == {"schema", "request_sha256", "executable_identity", "version", "cache_tag",
                "magic_hex", "files", "compiler_executed_generated_code", "derived_bytes"}
                and observed["schema"] == CACHE_SCHEMA
                and observed["request_sha256"] == hashlib.sha256(raw).hexdigest()
                and all(observed[key] == request[key] for key in
                    ("executable_identity", "version", "cache_tag", "magic_hex"))
                and observed["compiler_executed_generated_code"] is False
                and type(observed["derived_bytes"]) is int and 0 <= observed["derived_bytes"] <= CACHE_TOTAL_LIMIT
                and type(observed["files"]) is list and len(observed["files"]) == len(plan["files"]),
                "timestamp compiler receipt is not bound to its exact request")
        require(set(os.listdir(binding.fd)) == {"%06d.derived.pyc" % i for i in range(len(plan["files"]))},
                "timestamp compiler output whitelist differs")
        observation.counts["compiler_reported_items"] = len(observed["files"])
        observation.phase("cache_outputs_validate_and_backup")
        observation.counts["validated_and_backed_up_items"] = 0
        total, originals = 0, []
        # Validate every generated output and source before making any cache writable.
        with retained_cache_parent(deadline, binding), prefix_parent_bindings(prefix, deadline):
            for index, (expected, row) in enumerate(zip(plan["files"], observed["files"])):
                require(set(row) == {"cache_path", "source_path", "optimization", "source_sha256", "output_name", "derived", "source_mtime_seconds"}
                        and type(row["optimization"]) is int and type(row["source_mtime_seconds"]) is int
                        and all(row[key] == expected[key] for key in
                            ("cache_path", "source_path", "optimization", "source_mtime_seconds"))
                        and row["source_sha256"] == expected["source"]["sha256"]
                        and row["output_name"] == "%06d.derived.pyc" % index,
                        "timestamp compiler output mapping differs")
                data = cache_bound_bytes(staging / row["output_name"], row["derived"], deadline, parent=binding)
                header = bytes.fromhex(plan["magic_hex"]) + struct.pack("<III", 0,
                    expected["source_mtime_seconds"] & 0xffffffff,
                    expected["source"]["bytes"])
                require(len(data) > 16 and data[:16] == header, "generated timestamp header does not match source")
                cache_bound_bytes(prefix / expected["source_path"], expected["source"], deadline)
                original = cache_bound_bytes(prefix / expected["cache_path"], expected["original"], deadline)
                originals.append(retain_original_cache(staging / ("%06d.original.pyc" % index), original, deadline))
                total += len(data)
                observation.counts["validated_and_backed_up_items"] += 1
        require(total == observed["derived_bytes"], "derived timestamp byte total differs")
        observation.phase("cache_apply")
        observation.counts["attempted_replacements"] = 0
        observation.counts["completed_apply_items"] = 0
        bindings = []
        with prefix_parent_bindings(prefix, deadline):
            for index, (expected, row) in enumerate(zip(plan["files"], observed["files"])):
                observation.counts["current_apply_index"] = index
                data = cache_bound_bytes(staging / row["output_name"], row["derived"], deadline, parent=binding)
                saved = cache_bound_bytes(staging / ("%06d.original.pyc" % index), originals[index], deadline, parent=binding)
                observation.counts["attempted_replacements"] += 1
                original, after = replace_timestamp_cache(prefix / expected["cache_path"], expected["original"], data, deadline)
                require(original == saved, "applied cache original differs from retained evidence")
                new[expected["cache_path"]] = after
                bindings.append({"cache_path": expected["cache_path"], "source_path": expected["source_path"],
                    "optimization": expected["optimization"], "source": expected["source"],
                    "source_mtime_seconds": expected["source_mtime_seconds"],
                    "original": expected["original"], "derived": after, "staged_derived": row["derived"],
                    "staged_original": originals[index]})
                observation.counts["completed_apply_items"] += 1
        observation.counts["current_apply_index"] = None
        observation.phase("cache_final_guards_and_receipt")
        binding.check()
        owner.check()
        receipt = {"schema": CACHE_SCHEMA, "status": "DERIVED", "cache_tag": plan["cache_tag"],
            "magic_hex": plan["magic_hex"], "request_sha256": hashlib.sha256(raw).hexdigest(),
            "compiler_sha256": hashlib.sha256(CACHE_COMPILER.encode()).hexdigest(),
            "files": bindings, "retained": plan["retained"], "derived_bytes": total,
            "source_prefix_modified": False, "compiler_executed_generated_code": False,
            "installed_MCP_verified": False, "preparation_budget_seconds": BUDGET_SECONDS}
        if mode_derivation is not None:
            receipt["mode_derivation"] = mode_derivation
        write_new(output / "timestamp-cache-derivation.json", canonical(receipt) + b"\n")
        completed = True
        return receipt
    except BaseException as exc:
        observation.fail(exc)
        raise
    finally:
        if binding is not None:
            binding.close()
        owner.close()
        if completed:
            observation.complete()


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


def prepare(output, *, derive_timestamp_pyc=False, adjacent_prefix_copy=False):
    require(type(derive_timestamp_pyc) is bool, "timestamp cache derivation selection must be boolean")
    require(type(adjacent_prefix_copy) is bool, "adjacent prefix copy selection must be boolean")
    require(not derive_timestamp_pyc or (sys.flags.isolated == 1 and sys.dont_write_bytecode is True),
            "timestamp cache derivation requires the preparer itself to run with -I -B")
    deadline = Deadline()
    observation = deadline.observation
    observation.phase("output_admission")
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
        observation.phase("source_admission")
        source = Path(sys.base_prefix).resolve(strict=True)
        executable = Path("/proc/self/exe").resolve(strict=True)
        report["source_prefix"] = str(source)
        require(sys.prefix == sys.base_prefix and executable.is_relative_to(source / "bin")
                and source != Path("/usr") and source != Path("/"),
                "only the current standalone, non-venv Python prefix can be prepared")
        require(not output.is_relative_to(source) and not source.is_relative_to(output),
                "source and private prefix must not overlap")
        destination = output / "prefix"
        observation.phase("copy_and_select_private_prefix")
        if adjacent_prefix_copy:
            old, new = copy_prefix(source, destination, deadline, adjacent_prefix_copy=True)
        else:
            old, new = copy_prefix(source, destination, deadline)
        os.close(owned.mkdir("empty-cwd"))
        selected = destination / executable.relative_to(source)
        observation.phase("source_probe")
        original_probe = probe(executable, source, output, "source-probe", deadline)
        observation.phase("loader_derivation")
        derivation = (derive_private_executable(source, executable, destination, old, new, output, deadline)
                      if original_probe["shared_libpython"] == 1 else None)
        observation.phase("private_probe_and_comparison")
        private_probe = probe(selected, destination, output, "private-probe", deadline)
        compare_probes(original_probe, private_probe, source, destination, derivation)
        private_probe_before_cache_derivation = private_probe
        cache_derivation = None
        if derive_timestamp_pyc:
            cache_derivation = derive_timestamp_caches(selected, destination, old, new, output, deadline)
            observation.phase("private_derived_cache_probe_and_comparison")
            private_probe = probe(selected, destination, output, "private-derived-cache-probe", deadline)
            compare_probes(original_probe, private_probe, source, destination, derivation)
        observation.phase("final_directory_bindings")
        owned.check()
        parent.check()
        observation.phase("source_inventory_revalidation")
        require(old == inventory(source, deadline), "source prefix changed during probes")
        observation.phase("private_inventory_revalidation")
        require(new == inventory(destination, deadline, protected=True), "private prefix changed during probes")
        observation.phase("final_inventories_publication")
        for label, rows in (("source", old), ("private", new)):
            deadline.remaining()
            raw = canonical(rows) + b"\n"
            write_new(output / (label + "-inventory.json"), raw)
            report[label + "_inventory"] = {"entries": len(rows), "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest()}
        deadline.remaining()
        observation.phase("final_report_assembly")
        report.update(status="PREPARED", selected_executable=str(selected),
            selected_identity=new[str(executable.relative_to(source))],
            source_probe=original_probe, private_probe=private_probe,
            source_prefix_unchanged=True, private_prefix_unchanged=True,
            loader_derivation=None if derivation is None else derivation[2],
            probe_source_sha256=hashlib.sha256(PROBE.encode()).hexdigest(),
            scope="protected private Python with an explicitly bound loader-string derivation when required; "
                  "all other executable/library bytes unchanged; original installed-MCP gate still required")
        if derive_timestamp_pyc:
            report["timestamp_cache_derivation"] = cache_derivation
            report["private_probe_before_cache_derivation"] = private_probe_before_cache_derivation
            report["scope"] = (
                "protected private Python with separately declared loader and timestamp-bytecode derivations; "
                "original Python source and native-library bytes unchanged; installed-MCP gate still required")
        observation.complete()
    except BaseException as exc:
        observation.fail(exc)
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - deadline.started
        if adjacent_prefix_copy:
            report["adjacent_prefix_copy"] = {"selected": True,
                "observation": getattr(deadline, "_adjacent_prefix_copy_state", None)}
        report["observation"] = observation.snapshot()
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
    parser.add_argument("--derive-timestamp-pyc", action="store_true",
        help="explicitly recompile existing stale mapped timestamp caches inside the same 120-second preparation")
    parser.add_argument("--adjacent-prefix-copy", action="store_true",
        help="explicitly overlap at most two adjacent regular-file copies; keep the original 120-second admission")
    args = parser.parse_args(argv)
    if args.adjacent_prefix_copy:
        value = prepare(args.output, derive_timestamp_pyc=args.derive_timestamp_pyc, adjacent_prefix_copy=True)
    else:
        value = prepare(args.output, derive_timestamp_pyc=args.derive_timestamp_pyc)
    print(json.dumps({key: value[key] for key in ("schema", "status", "selected_executable", "elapsed_seconds")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
