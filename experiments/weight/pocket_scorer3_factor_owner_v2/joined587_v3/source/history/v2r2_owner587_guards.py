"""Finite two-service extension; preserves the original fd source/image guard.

This is a trusted Python audit boundary, not an OS sandbox.  It adds no relative
path exception, changes no SDK function and authorizes no execution selector.
"""
from __future__ import annotations
import os
import sys
from pathlib import Path
from capture_guard import ImageOpenGuard

class PairedOpenGuard(ImageOpenGuard):
    def audit(self, event, args):
        if event == "open" and args and isinstance(args[0], (str,bytes,os.PathLike)):
            raw = os.fsdecode(args[0]); p = Path(raw)
            mode = args[1] if len(args)>1 else None
            flags = args[2] if len(args)>2 else 0
            writing = ((isinstance(mode,str) and any(c in mode for c in "wax+")) or
                       (isinstance(flags,int) and bool(flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND))))
            b = self.boundary
            owner_files = {str(b.owner_db_path)+suffix for suffix in ("","-wal","-shm")}
            exact_extra = p.is_absolute() and (p.is_relative_to(b.parameter_root) or str(p) in owner_files)
            if exact_extra:
                if raw != os.path.normpath(raw) or raw.startswith("//"):
                    self.reject("AMBIGUOUS_ADDITIONAL_STORE_PATH")
                if str(p) in self.frozen or p.is_relative_to(self.compiler):
                    # Original frozen-file checks take precedence over mutable
                    # store scope, including all old artifact files.
                    return super().audit(event,args)
                b.access_audit["explicit_second_store_or_owner_path_opens"] += 1
                return
        return super().audit(event,args)

def install(boundary,tasks):
    boundary.access_audit["explicit_second_store_or_owner_path_opens"] = 0
    guard = PairedOpenGuard(boundary,tasks)
    boundary.bound_open_guard = guard
    sys.addaudithook(guard.audit)
    return guard
