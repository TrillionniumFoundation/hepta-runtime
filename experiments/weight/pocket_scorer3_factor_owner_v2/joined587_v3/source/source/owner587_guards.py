"""Direct audit entry for the existing two-store/one-owner scope.

The original reviewed audit method is copied exactly except for the six-line
absolute second-store/owner allowance after immutable-file precedence. Direct
registration preserves sys._getframe(1) as the actual open caller. No wrapper,
ancestor-frame search, extra relative-path allowance or SDK patch is used.
"""
from __future__ import annotations
import os
import sys
from pathlib import Path
from bound_open_guard import require, directory_identity
from capture_guard import ImageOpenGuard

class PairedOpenGuard(ImageOpenGuard):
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
            if (frame is not None and self.artifact_read_frame(frame)
                    and isinstance(raw_value,str) and not os.path.isabs(raw_value)):
                try:
                    require(not writing,"FROZEN_WORKLOAD_FD_WRITE")
                    self.artifact_leaf_open(frame,raw_value,mode,flags)
                    return
                except BaseException:
                    self.audit_counts["artifact_fd_refusals"]+=1
                    self.audit_counts["unbound_task_refusals"]+=1
                    if writing:self.audit_counts["frozen_write_refusals"]+=1
                    raise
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
        # Existing second-store/owner scope, after immutable-file precedence.
        owner_files = {str(self.boundary.owner_db_path) + suffix
                       for suffix in ("", "-wal", "-shm")}
        if p.is_relative_to(self.boundary.parameter_root) or str(p) in owner_files:
            self.audit_counts["explicit_second_store_or_owner_path_opens"] += 1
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

def install(boundary,tasks):
    boundary.access_audit["explicit_second_store_or_owner_path_opens"] = 0
    guard = PairedOpenGuard(boundary,tasks)
    boundary.bound_open_guard = guard
    sys.addaudithook(guard.audit)
    return guard
