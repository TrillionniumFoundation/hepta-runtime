"""Observe exact hosted Python files before the one Source2 child; no product import."""
from __future__ import annotations
import hashlib
import importlib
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

# Exact tool imports already required by the fixed child and six Source inputs.
# These are stdlib/test-library imports only; no product/fixture module is loaded.
TOOL_MODULES = (
    "argparse", "ast", "base64", "binascii", "contextlib", "copy", "hashlib",
    "importlib.metadata", "importlib.util", "json", "os", "pathlib", "pwd",
    "py_compile", "re", "runpy", "select", "shutil", "signal", "socket",
    "sqlite3", "stat", "struct", "subprocess", "sys", "tarfile", "tempfile",
    "time", "traceback", "types", "typing", "unittest", "unittest.mock",
    "zipfile", "jsonschema",
)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def wire(value):
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                      allow_nan=False).encode() + b"\n"

def _check(deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError("original Source2 whole budget before post reserve")

def read_tool_observed(path, deadline):
    """Observe external tool bytes/identity; do not apply sealed Source permissions."""
    _check(deadline)
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("frozen tool path must remain canonical")
    before = path.stat(follow_symlinks=False)
    if not stat.S_ISREG(before.st_mode) or not 0 <= before.st_size <= MAX_FILE_BYTES:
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
    fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid",
              "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    identity = lambda value: {name: getattr(value, name) for name in fields}
    observed = identity(opened)
    if (not identity(before) == observed == identity(after)
            == identity(path.stat(follow_symlinks=False)) or total != before.st_size):
        raise ValueError("Python tool changed during its complete observation")
    # Provider-managed mode/link count are recorded, not rewritten or treated as
    # a sealed product-source guarantee. Before/after callers require exact equality.
    return b"".join(parts), observed

def _read(path, deadline):
    return read_tool_observed(path, deadline)[0]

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
    observation = {
        "schema": "hia.audit.runtime-page64-source2-tool-preparation.v3",
        "status": "HOLD", "Source_started": False, "product_imports": False,
        "Native": False, "MCP": False,
        "stdlib_root": str(stdlib), "site_roots": [str(p) for p in site_roots],
        "declared_tool_modules": list(TOOL_MODULES),
        "directory_entries_observed": 0, "selected_files": 0,
        "selection_roots": [], "last_observed_path": None,
        "budget_origin": "same parent 600-second absolute deadline, before its 30-second post reserve",
    }
    paths = {executable}
    entries_seen = 0
    try:
        prefix = Path(sys.prefix).resolve(strict=True)
        if prefix == Path(sys.base_prefix).resolve(strict=True):
            raise ValueError("a separate copied interpreter venv is required")
        if any(not p.is_relative_to(prefix) for p in site_roots):
            raise ValueError("package roots must belong to this separate venv")
        cfg = prefix / "pyvenv.cfg"
        cfg_raw = _read(cfg, deadline)
        cfg_values = [line.partition("=")[2].strip().lower()
                      for line in cfg_raw.decode("utf-8").splitlines()
                      if line.partition("=")[0].strip().lower() == "include-system-site-packages"]
        if cfg_values != ["false"]:
            raise ValueError("global site packages must remain unavailable")
        paths.add(cfg.resolve(strict=True))
        permitted_path_entries = {stdlib, stdlib / "lib-dynload", *site_roots}
        absent_stdlib_zip = stdlib.parent / "python314.zip"
        for value in sys.path:
            _check(deadline)
            selected = Path(value).resolve()
            if selected in permitted_path_entries:
                continue
            if selected == absent_stdlib_zip and not selected.exists():
                continue
            raise ValueError("unexpected interpreter import path: " + str(selected))
        def tool_path(value):
            selected = Path(value).resolve(strict=True)
            if any(selected.is_relative_to(p) for p in site_roots):
                return selected
            if (selected.is_relative_to(stdlib)
                    and not any(selected.is_relative_to(stdlib / name)
                                for name in ("site-packages", "dist-packages"))):
                return selected
            raise ValueError("tool module origin outside this interpreter/venv: " + str(selected))
        def add_file(selected):
            _check(deadline)
            selected = selected.resolve(strict=True)
            observation["last_observed_path"] = str(selected)
            if not selected.is_file():
                raise ValueError("non-regular selected Python file")
            if selected not in paths and len(paths) >= MAX_FILES:
                raise ValueError("tool-file count bound")
            paths.add(selected)
            observation["selected_files"] = len(paths)
        for name in TOOL_MODULES:
            _check(deadline)
            importlib.import_module(name)
        roots, loaded = set(), []
        parent_path = root / "controls/source_method.py"
        for name, module in sorted(sys.modules.items()):
            _check(deadline)
            origin = getattr(module, "__file__", None)
            if type(origin) is not str:
                continue
            if Path(origin).resolve(strict=True) == parent_path:
                continue  # Already pinned by the unchanged parent control snapshot.
            selected = tool_path(origin)
            add_file(selected)
            row = {"module": name, "path": str(selected), "cached": None}
            cached = getattr(module, "__cached__", None)
            if type(cached) is str and Path(cached).exists():
                cache_path = tool_path(cached)
                add_file(cache_path)
                row["cached"] = str(cache_path)
            package = getattr(module, "__path__", None)
            if package is not None:
                for value in package:
                    selected_root = tool_path(value)
                    if not selected_root.is_dir() or selected_root in (stdlib, *site_roots):
                        raise ValueError("tool package cannot expand to a whole installation root")
                    roots.add(selected_root)
            loaded.append(row)
        # Site startup can read .pth even when no module reports that file as
        # its origin. Retain those bytes and every ordinary wheel metadata root.
        metadata_roots = set()
        for site_root in site_roots:
            with os.scandir(site_root) as entries:
                for entry in entries:
                    _check(deadline)
                    entries_seen += 1
                    observation["directory_entries_observed"] = entries_seen
                    observation["last_observed_path"] = str(site_root / entry.name)
                    if entries_seen > MAX_ENTRIES:
                        raise ValueError("tool-directory traversal bound")
                    selected = site_root / entry.name
                    if entry.name.endswith(".dist-info"):
                        if not stat.S_ISDIR(selected.lstat().st_mode):
                            raise ValueError("ordinary wheel metadata directory required")
                        metadata_roots.add(tool_path(selected))
                    elif entry.name.endswith((".egg-info", ".egg-link", ".egg")):
                        raise ValueError("only ordinary wheel metadata is admitted in this venv")
                    elif entry.name.endswith(".pth"):
                        add_file(tool_path(selected))
        roots.update(metadata_roots)
        distributions = sorted(
            ({"name": d.metadata["Name"], "version": d.version}
             for d in importlib.metadata.distributions(path=[str(p) for p in site_roots])),
            key=lambda r: (r["name"], r["version"]))
        if len(distributions) != len(metadata_roots):
            raise ValueError("installed distribution metadata roots differ")
        selected_roots = []
        for selected in sorted(roots, key=lambda p: (len(p.parts), str(p))):
            if not any(selected.is_relative_to(parent) for parent in selected_roots):
                selected_roots.append(selected)
        selected_roots.sort(key=str)
        observation["selection_roots"] = [str(p) for p in selected_roots]
        # Freeze complete selected package/metadata directories, including their
        # resources, tests and existing pyc. Do not walk unrelated stdlib trees,
        # global site-packages or unimported venv packages such as pip.
        for start in selected_roots:
            stack = [start]
            while stack:
                _check(deadline)
                parent = stack.pop()
                pending = []
                with os.scandir(parent) as entries:
                    for entry in entries:
                        _check(deadline)
                        entries_seen += 1
                        observation["directory_entries_observed"] = entries_seen
                        observation["last_observed_path"] = str(parent / entry.name)
                        if entries_seen > MAX_ENTRIES:
                            raise ValueError("tool-directory traversal bound")
                        pending.append(entry.name)
                for name in sorted(pending):
                    _check(deadline)
                    selected = parent / name
                    st = selected.lstat()
                    if stat.S_ISDIR(st.st_mode):
                        stack.append(selected)
                    elif stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                        resolved = tool_path(selected)
                        if resolved.is_dir():
                            raise ValueError("tool directory aliases are not traversed")
                        add_file(resolved)
                    else:
                        raise ValueError("non-ordinary member in Python tool roots")
        # Preserve the original named-libpython and interpreter measurement.
        libdir = sysconfig.get_config_var("LIBDIR")
        for variable in ("LDLIBRARY", "INSTSONAME"):
            value = sysconfig.get_config_var(variable)
            if libdir and value:
                selected = Path(libdir) / value
                if selected.is_file():
                    add_file(selected)
        if len(paths) > MAX_FILES:
            raise ValueError("tool-file count bound")
        rows, total = [], 0
        for path in sorted(paths, key=str):
            observation["last_observed_path"] = str(path)
            data, host_identity = read_tool_observed(path, deadline)
            total += len(data)
            if total > MAX_TOTAL_BYTES:
                raise ValueError("complete Python tool inventory byte bound")
            rows.append({"path": str(path), **pin(data), "host_identity": host_identity})
        python = {"selected": sys.executable, "resolved": str(executable),
                  "version": sys.version, **pin(_read(executable, deadline))}
        toolmap = {"schema": "hia.audit.runtime-page64-source2-tool-map.v3",
                   "python": python, "jsonschema_version": "4.26.0",
                   "stdlib_root": str(stdlib), "site_roots": [str(p) for p in site_roots],
                   "distributions": distributions, "files": rows,
                   "file_count": len(rows), "total_bytes": total,
                   "declared_tool_modules": list(TOOL_MODULES),
                   "preparation_loaded_modules": loaded,
                   "selection_roots": [str(p) for p in selected_roots],
                   "scope": "Actual interpreter, venv config, optional named libpython, declared tool-import origins and existing bytecode, complete loaded tool-package directories, venv .pth startup files and distribution metadata. Both child loaded-origin and cached-byte observations must match this frozen inventory. Every external file also retains its device/inode/mode/owner/link/size/timestamps; the same FD-stable observer and exact content/identity checks are used before and after the child. External tool permissions and hard links are observed, not normalized or claimed sealed; provider-managed host files and concurrent host writers remain TCB. Unused installation trees are not claimed measured; unlisted system shared libraries, loader, kernel and hardware remain TCB."}
    except BaseException as exc:
        observation.update(seconds=time.monotonic() - began,
                           selected_files=len(paths),
                           failure={"type": type(exc).__name__, "message": str(exc)})
        try:
            _save_new(root / "evidence/tool-preparation.json", wire(observation), deadline)
        except BaseException as record_error:
            exc.add_note("tool preparation failure record unavailable: "
                         + type(record_error).__name__ + ": " + str(record_error))
        raise
    raw = wire(toolmap)
    tool_pin = _save_new(root / "controls/tool-map.json", raw, deadline)
    observation.update(status="FROZEN_BEFORE_SOURCE_CHILD", tool_map=tool_pin,
                       python=python, jsonschema_version="4.26.0",
                       file_count=len(rows), total_bytes=total,
                       seconds=time.monotonic() - began)
    observation_pin = _save_new(root / "evidence/tool-preparation.json", wire(observation), deadline)
    _check(deadline)
    return toolmap, tool_pin, observation_pin
