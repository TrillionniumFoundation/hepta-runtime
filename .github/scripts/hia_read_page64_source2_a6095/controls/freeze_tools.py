"""Observe exact hosted Python files before the one Source2 child; no product import."""
from __future__ import annotations
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import stat
import sys
import sysconfig
import time

MAX_ENTRIES = 32768
MAX_FILES = 8192
MAX_TOTAL_BYTES = 512 << 20
MAX_FILE_BYTES = 64 << 20
MAX_MAP_BYTES = 2 << 20

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def wire(value):
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                      allow_nan=False).encode() + b"\n"

def _check(deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError("original Source2 whole budget before post reserve")

def _read(path, deadline):
    _check(deadline)
    path = Path(path).resolve(strict=True)
    before = path.stat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_FILE_BYTES:
        raise ValueError("bounded ordinary Python tool file required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        opened = os.fstat(fd)
        parts, total = [], 0
        while True:
            _check(deadline)
            chunk = os.read(fd, min(65536, MAX_FILE_BYTES + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise ValueError("Python tool file exceeds fixed bound")
            parts.append(chunk)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns,
                          s.st_ctime_ns, s.st_mode)
    if not (identity(before) == identity(opened) == identity(after) == identity(path.stat())):
        raise ValueError("Python tool changed while freezing its complete bytes")
    return b"".join(parts)

def _save_new(path, raw, deadline):
    _check(deadline)
    if len(raw) > MAX_MAP_BYTES:
        raise ValueError("tool observation exceeds fixed map byte bound")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(raw)
        while view:
            _check(deadline)
            count = os.write(fd, view)
            if count <= 0:
                raise OSError("tool observation write made no progress")
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    if _read(path, deadline) != raw:
        raise ValueError("complete tool observation readback differs")
    return pin(raw)

def freeze(root, deadline):
    """Called once by the fixed parent, inside its original 600-second clock."""
    began = time.monotonic()
    _check(deadline)
    if (sys.platform != "linux" or sys.flags.isolated != 1
            or not sys.dont_write_bytecode or sys.version_info[:3] != (3, 14, 10)
            or importlib.metadata.version("jsonschema") != "4.26.0"):
        raise ValueError("actual isolated Linux Python3.14.10/jsonschema4.26.0 required")
    root = Path(root).resolve(strict=True)
    executable = Path(sys.executable).resolve(strict=True)
    stdlib = Path(sysconfig.get_path("stdlib")).resolve(strict=True)
    site_roots = sorted({Path(sysconfig.get_path(k)).resolve(strict=True)
                         for k in ("purelib", "platlib")}, key=str)
    if any(p == stdlib for p in site_roots):
        raise ValueError("venv package roots must be separate from stdlib")
    paths = {executable}
    entries_seen = 0
    roots = [(stdlib, True), *((p, False) for p in site_roots)]
    for start, is_stdlib in roots:
        if not start.is_dir():
            raise ValueError("actual standard-library/package root is unavailable")
        stack = [start]
        while stack:
            _check(deadline)
            parent = stack.pop()
            pending = []
            with os.scandir(parent) as entries:
                for entry in entries:
                    _check(deadline)
                    entries_seen += 1
                    if entries_seen > MAX_ENTRIES:
                        raise ValueError("tool-directory traversal bound")
                    pending.append(entry.name)
            for name in sorted(pending):
                _check(deadline)
                selected = parent / name
                st = selected.lstat()
                if stat.S_ISDIR(st.st_mode):
                    if is_stdlib and name in ("site-packages", "dist-packages"):
                        continue
                    stack.append(selected)
                elif stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                    resolved = selected.resolve(strict=True)
                    if resolved.is_dir():
                        raise ValueError("tool directory aliases are not traversed")
                    if not resolved.is_file():
                        raise ValueError("non-regular selected Python file")
                    if resolved not in paths and len(paths) >= MAX_FILES:
                        raise ValueError("tool-file count bound")
                    paths.add(resolved)
                else:
                    raise ValueError("non-ordinary member in Python tool roots")
    # The interpreter's named libpython is measured when provided by this build.
    libdir = sysconfig.get_config_var("LIBDIR")
    for variable in ("LDLIBRARY", "INSTSONAME"):
        value = sysconfig.get_config_var(variable)
        if libdir and value:
            selected = Path(libdir) / value
            if selected.is_file():
                paths.add(selected.resolve(strict=True))
    if len(paths) > MAX_FILES:
        raise ValueError("tool-file count bound")
    rows, total = [], 0
    for path in sorted(paths, key=str):
        data = _read(path, deadline)
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise ValueError("complete Python tool inventory byte bound")
        rows.append({"path": str(path), **pin(data)})
    python = {"selected": sys.executable, "resolved": str(executable),
              "version": sys.version, **pin(_read(executable, deadline))}
    distributions = sorted(
        ({"name": d.metadata["Name"], "version": d.version}
         for d in importlib.metadata.distributions(path=[str(p) for p in site_roots])),
        key=lambda r: (r["name"], r["version"]))
    toolmap = {"schema": "hia.audit.runtime-page64-source2-tool-map.v1",
               "python": python, "jsonschema_version": "4.26.0",
               "stdlib_root": str(stdlib), "site_roots": [str(p) for p in site_roots],
               "distributions": distributions, "files": rows,
               "file_count": len(rows), "total_bytes": total,
               "scope": "Actual interpreter, optional named libpython, complete regular stdlib and venv package files including preexisting bytecode. Unlisted system shared libraries, loader, kernel and hardware remain TCB."}
    raw = wire(toolmap)
    tool_pin = _save_new(root / "controls/tool-map.json", raw, deadline)
    observation = {"schema": "hia.audit.runtime-page64-source2-tool-preparation.v1",
                   "status": "FROZEN_BEFORE_SOURCE_CHILD", "tool_map": tool_pin,
                   "python": python, "jsonschema_version": "4.26.0",
                   "file_count": len(rows), "total_bytes": total,
                   "directory_entries_observed": entries_seen,
                   "seconds": time.monotonic() - began,
                   "product_imports": False, "Source_started": False,
                   "Native": False, "MCP": False,
                   "budget_origin": "same parent 600-second absolute deadline, before its 30-second post reserve"}
    observation_pin = _save_new(root / "evidence/tool-preparation.json", wire(observation), deadline)
    _check(deadline)
    return toolmap, tool_pin, observation_pin
