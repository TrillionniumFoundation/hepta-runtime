# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Audited fd-relative source reads for the immutable Hepta 329f loader.

This is a task-root Python audit boundary, not an OS syscall sandbox.  The
unchanged upstream loader, fresh trusted interpreter, and non-adversarial
filesystem remain explicit prerequisites.  No os/posix function is patched.
"""
from __future__ import annotations
import importlib.util
import os
import posix
import stat
import struct
import sys
import types
from pathlib import Path

LOADER_RELATIVE = "hepta/hia_loaded_source.py"
LOADER_BYTES = 10098
LOADER_SHA256 = "5a87d223045d7d1f0042b0ccccbd1e38bb5f5619c5fa15115246a01406cc6781"
LOADER_MODULE = "hepta.hia_loaded_source"
LOADER_FUNCTION = "_open_source_without_symlinks"
MAX_DIRECTORY_IDENTITIES = 8192

def require(value, code):
    if not value:
        raise PermissionError(code)

def directory_identity(value):
    require(stat.S_ISDIR(value.st_mode), "BOUND_SOURCE_ANCESTOR_IS_NOT_DIRECTORY")
    return (value.st_dev, value.st_ino, stat.S_IFMT(value.st_mode))

def file_identity(value):
    require(stat.S_ISREG(value.st_mode), "BOUND_SOURCE_LEAF_IS_NOT_REGULAR")
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns,
            value.st_ctime_ns, stat.S_IFMT(value.st_mode))

def constant_shape(value):
    typ = type(value)
    if typ is types.CodeType:
        return ("code", code_shape(value))
    if typ is tuple:
        return ("tuple", tuple(constant_shape(item) for item in value))
    if typ is frozenset:
        return ("frozenset", frozenset(constant_shape(item) for item in value))
    if typ is slice:
        return ("slice", constant_shape(value.start), constant_shape(value.stop),
                constant_shape(value.step))
    if typ is float:
        return ("float", struct.pack("!d", value))
    if typ is complex:
        return ("complex", struct.pack("!dd", value.real), struct.pack("!dd", value.imag))
    require(typ in (type(None), type(Ellipsis), bool, int, str, bytes),
            "UNREVIEWED_LOADER_CODE_CONSTANT")
    return (typ.__name__, value)

def code_shape(code):
    fields = ("co_argcount", "co_posonlyargcount", "co_kwonlyargcount", "co_nlocals",
              "co_stacksize", "co_flags", "co_code", "co_names", "co_varnames",
              "co_freevars", "co_cellvars", "co_name", "co_qualname", "co_filename",
              "co_firstlineno", "co_linetable", "co_exceptiontable")
    return (tuple(getattr(code, name) for name in fields),
            tuple(constant_shape(value) for value in code.co_consts))

class BoundOpenGuard:
    def __init__(self, boundary, tasks):
        self.boundary = boundary
        self.tasks = Path(tasks)
        self.frozen = boundary.frozen
        self.out = boundary.out
        self.service = boundary.service_root
        self.compiler = boundary.compiler
        self.audit_counts = boundary.access_audit
        for name in ("source_fd_root_open_attempts", "source_fd_directory_open_attempts",
                     "source_fd_leaf_open_attempts", "source_fd_refusals",
                     "unbound_relative_open_refusals", "bound_absolute_directory_opens",
                     "guard_loader_python_compile_attempts",
                     "guard_loader_python_compile_completed"):
            self.audit_counts[name] = 0
        self.loader_path = self.compiler / LOADER_RELATIVE
        descriptor = self.frozen.get(str(self.loader_path))
        require(descriptor is not None and descriptor["bytes"] == LOADER_BYTES
                and descriptor["sha256"] == LOADER_SHA256, "EXACT_329F_SOURCE_LOADER")
        raw = boundary.bytes(self.loader_path)
        self.audit_counts["guard_loader_python_compile_attempts"] += 1
        # Compile the pinned text only.  Do not execute it or import Hepta here.
        top = compile(raw, str(self.loader_path), "exec", dont_inherit=True,
                      optimize=sys.flags.optimize)
        candidates = [value for value in top.co_consts
                      if type(value) is types.CodeType and value.co_name == LOADER_FUNCTION]
        require(len(candidates) == 1, "UNIQUE_PINNED_SOURCE_LOADER_CODE")
        self.expected_code_shape = code_shape(candidates[0])
        self.audit_counts["guard_loader_python_compile_completed"] += 1
        self.verified_code = None
        self.verified_namespace = None
        self.directories = {}
        self.sources = {}
        self.source_parents = {}
        self.absent_cache_paths = set()
        directories = set()
        for path in tuple(self.frozen):
            boundary.due()
            p = Path(path)
            require(p.is_absolute() and str(p) == os.path.normpath(path),
                    "FROZEN_PATH_HAS_AMBIGUOUS_COMPONENT")
            directories.update(p.parents)
            if p.suffix == ".py":
                self.absent_cache_paths.add(importlib.util.cache_from_source(str(p)))
            if p.is_relative_to(self.compiler) and p.suffix == ".py":
                value = os.stat(p, follow_symlinks=False)
                require(value.st_size == self.frozen[path]["bytes"], "SOURCE_EXTENT_CHANGED")
                self.sources[path] = file_identity(value)
                self.source_parents[path] = tuple(reversed(p.parents))
        require(0 < len(self.sources) <= 492, "BOUNDED_FROZEN_COMPILER_SOURCE_SET")
        require(len(directories) <= MAX_DIRECTORY_IDENTITIES, "BOUND_ANCESTOR_COUNT")
        for p in sorted(directories, key=str):
            boundary.due()
            require(p.resolve() == p, "BOUND_ANCESTOR_SYMLINK")
            self.directories[str(p)] = directory_identity(os.stat(p, follow_symlinks=False))
        require("/" in self.directories, "BOUND_ROOT_DIRECTORY")
        require(os.O_DIRECTORY and os.O_NOFOLLOW, "FD_CHAIN_PLATFORM_SUPPORT")
        cloexec = getattr(os, "O_CLOEXEC", 0)
        self.directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | cloexec
        self.source_flags = (os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
                             | getattr(os, "O_BINARY", 0) | cloexec)
        self.original_posix_open = posix.open
        boundary.open_guard_metadata = {
            "schema": "hepta.fixed-source-fd-open-guard.v2",
            "loader_source_sha256": LOADER_SHA256,
            "loader_source_bytes": LOADER_BYTES,
            "bound_directory_identity_count": len(self.directories),
            "bound_compiler_python_source_count": len(self.sources),
            "bound_absent_bytecode_probe_path_count": len(self.absent_cache_paths),
            "expected_loader_python_compile_completed": 1,
            "loader_module_executed_by_preparation": False,
            "SDK_or_posix_functions_monkeypatched": False,
            "open_audit_event_contains_dir_fd": False,
            "relative_permission_from_verified_caller_and_actual_parent_fd": True,
            "OS_syscall_sandbox_claimed": False,
            "arbitrary_monkeypatch_or_hostile_filesystem_authenticated": False,
        }

    def source_frame(self, frame):
        return (frame.f_code.co_filename == str(self.loader_path)
                and frame.f_code.co_name == LOADER_FUNCTION)

    def authenticate_frame(self, frame):
        namespace = frame.f_globals
        module = sys.modules.get(LOADER_MODULE)
        function = namespace.get(LOADER_FUNCTION)
        require(type(module) is types.ModuleType and module.__dict__ is namespace
                and namespace.get("__name__") == LOADER_MODULE
                and type(function) is types.FunctionType
                and function.__code__ is frame.f_code,
                "EXACT_LOADED_SOURCE_CALLER_NAMESPACE")
        require(namespace.get("_source_io") is posix
                and posix.open is self.original_posix_open,
                "UNCHANGED_ORIGINAL_POSIX_SOURCE_OPEN")
        if self.verified_code is None:
            require(code_shape(frame.f_code) == self.expected_code_shape,
                    "SOURCE_CALLER_CODE_DOES_NOT_MATCH_FROZEN_TEXT")
            self.verified_code = frame.f_code
            self.verified_namespace = namespace
        require(frame.f_code is self.verified_code
                and namespace is self.verified_namespace, "SOURCE_CALLER_REPLACED")

    def source_open(self, frame, event_path, mode, flags):
        self.authenticate_frame(frame)
        local = frame.f_locals
        raw = local.get("raw")
        require(type(raw) is str and raw in self.sources, "UNBOUND_SOURCE_REQUEST")
        p = Path(raw)
        require(local.get("components") == list(p.parts[1:]),
                "SOURCE_COMPONENTS_MISMATCH")
        require(mode is None and type(flags) is int
                and local.get("directory_flags") == self.directory_flags
                and local.get("source_flags") == self.source_flags,
                "SOURCE_FD_FLAGS_OR_MODE_CHANGED")
        require(type(event_path) is str, "SOURCE_EVENT_PATH_MUST_BE_ORIGINAL_STRING")
        if event_path == "/":
            require(flags == self.directory_flags and "parent" not in local,
                    "SOURCE_ROOT_OPEN_IS_NOT_INITIAL_READONLY_DIRECTORY")
            require(directory_identity(os.stat("/", follow_symlinks=False))
                    == self.directories["/"], "ROOT_DIRECTORY_REPLACED")
            self.audit_counts["source_fd_root_open_attempts"] += 1
            return
        require(event_path not in ("", ".", "..") and "/" not in event_path,
                "SOURCE_OPEN_REQUIRES_ONE_LITERAL_COMPONENT")
        parent = local.get("parent")
        require(type(parent) is int and parent >= 0, "SOURCE_PARENT_FD_REQUIRED")
        identity = directory_identity(os.fstat(parent))
        matches = [q for q in self.source_parents[raw]
                   if self.directories[str(q)] == identity]
        require(len(matches) == 1, "SOURCE_PARENT_FD_IS_NOT_UNIQUE_BOUND_ANCESTOR")
        parent_path = matches[0]
        target = parent_path / event_path
        current = os.stat(event_path, dir_fd=parent, follow_symlinks=False)
        if flags == self.directory_flags:
            require(local.get("name") == event_path and target in self.source_parents[raw],
                    "SOURCE_DIRECTORY_IS_NOT_NEXT_FROZEN_ANCESTOR")
            require(directory_identity(current) == self.directories[str(target)],
                    "SOURCE_DIRECTORY_IDENTITY_CHANGED")
            self.audit_counts["source_fd_directory_open_attempts"] += 1
            return
        require(flags == self.source_flags and target == p and parent_path == p.parent
                and event_path == p.name, "SOURCE_LEAF_IS_NOT_EXACT_FROZEN_PATH")
        require(file_identity(current) == self.sources[raw], "SOURCE_LEAF_IDENTITY_CHANGED")
        self.audit_counts["source_fd_leaf_open_attempts"] += 1

    def reject(self, code, *, relative=False, frozen_write=False):
        self.audit_counts["unbound_task_refusals"] += 1
        if relative:
            self.audit_counts["unbound_relative_open_refusals"] += 1
        if frozen_write:
            self.audit_counts["frozen_write_refusals"] += 1
        raise PermissionError(code)

    def audit(self, event, args):
        if event == "socket.connect":
            raise PermissionError("OFFLINE_TASK_PRIVATE_SDK")
        if event != "open" or not args:
            return
        raw_value = args[0]
        # Existing fdopen calls do not carry a path.  The original boundary did
        # not claim to mediate C/native syscalls or authenticate arbitrary fds.
        if not isinstance(raw_value, (str, bytes, os.PathLike)):
            return
        mode = args[1] if len(args) > 1 else None
        flags = args[2] if len(args) > 2 else 0
        writing = ((isinstance(mode, str) and any(ch in mode for ch in "wax+"))
                   or (isinstance(flags, int) and
                       bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT |
                                     os.O_TRUNC | os.O_APPEND))))
        try:
            frame = sys._getframe(1)
        except ValueError:
            frame = None
        try:
            if frame is not None and self.source_frame(frame):
                try:
                    require(not writing, "FROZEN_SOURCE_FD_WRITE")
                    self.source_open(frame, raw_value, mode, flags)
                    return
                except BaseException:
                    self.audit_counts["source_fd_refusals"] += 1
                    self.audit_counts["unbound_task_refusals"] += 1
                    if writing:
                        self.audit_counts["frozen_write_refusals"] += 1
                    raise
        finally:
            del frame
        raw = os.fsdecode(raw_value)
        p = Path(raw)
        if not p.is_absolute():
            self.reject("OPAQUE_RELATIVE_OPEN_NOT_AUTHORIZED", relative=True)
        normalized = os.path.normpath(raw)
        p = Path(normalized)
        # Task names are canonical.  Never use lexical out/../source to claim
        # an output exception.  Outside-task absolute runtime policy is unchanged.
        if (p.is_relative_to(self.tasks) or raw.startswith(str(self.tasks) + "/")):
            if raw != normalized or raw.startswith("//"):
                self.reject("AMBIGUOUS_TASK_OPEN_PATH")
        if writing and (str(p) in self.frozen or p.is_relative_to(self.compiler)):
            self.reject("FROZEN_SOURCE_OR_INPUT_WRITE", frozen_write=True)
        if not p.is_relative_to(self.tasks):
            return
        if str(p) in self.frozen:
            return
        if p.is_relative_to(self.out) or p.is_relative_to(self.service):
            return
        if (not writing and mode is None and type(flags) is int
                and flags & os.O_DIRECTORY and str(p) in self.directories):
            try:
                matches = (directory_identity(os.stat(p, follow_symlinks=False))
                           == self.directories[str(p)])
            except OSError:
                matches = False
            if not matches:
                self.reject("BOUND_ABSOLUTE_DIRECTORY_CHANGED")
            self.audit_counts["bound_absolute_directory_opens"] += 1
            return
        if (not writing and str(p) in self.absent_cache_paths
                and not os.path.lexists(p)):
            self.audit_counts["absent_bytecode_probes"] += 1
            return  # The original OS call still raises FileNotFoundError.
        self.reject("UNBOUND_TASK_FILE_ACCESS")

def install_bound_open_guard(boundary, tasks):
    guard = BoundOpenGuard(boundary, tasks)
    boundary.bound_open_guard = guard
    sys.addaudithook(guard.audit)
    return guard
