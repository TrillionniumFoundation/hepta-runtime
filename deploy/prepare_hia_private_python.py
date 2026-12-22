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


def compare_probes(source, destination, source_root, destination_root):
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
    for name in old:
        require((old[name]["bytes"], old[name]["sha256"]) == (new[name]["bytes"], new[name]["sha256"]),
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
        private_probe = probe(selected, destination, output, "private-probe", deadline)
        compare_probes(original_probe, private_probe, source, destination)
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
            probe_source_sha256=hashlib.sha256(PROBE.encode()).hexdigest(),
            scope="same Python bytes with protected private modes; original installed-MCP gate still required")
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
