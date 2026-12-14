"""Task-owned create-only host files; no production pointer and no cleanup.

The whole original artifact is preserved before native editing. Rollback writes
those exact retained bytes to a distinct returned artifact, fsyncs and reads back
the entire file. Native inverse separately proves the parameter view. Failed
writes are retained; this is not a multi-file crash-atomic commit protocol.
"""
import os
from pathlib import Path
import stat
from api import sha

LIMIT=4*1024*1024

class OfflineArtifactStore:
    def __init__(self,root):
        self.root=Path(root)
        if not self.root.is_absolute():
            raise ValueError("absolute task-owned output directory required")
        self.root.mkdir(mode=0o700,parents=False,exist_ok=False)
        self.parent_identity=None
        self.records=[]

    def _read(self,name,expected):
        path=self.root/name
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,"rb") as f:
            before=os.fstat(f.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size>LIMIT or before.st_nlink!=1:
                raise ValueError("bounded singly linked artifact file required")
            raw=f.read(LIMIT+1)
            after=os.fstat(f.fileno())
        if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise ValueError("artifact changed during full readback")
        if len(raw)>LIMIT or sha(raw)!=expected:
            raise ValueError("whole artifact identity differs")
        return raw

    def _write(self,name,raw):
        if not isinstance(raw,bytes) or len(raw)>LIMIT:
            raise ValueError("bounded immutable artifact bytes required")
        identity=sha(raw)
        self.records.append({"name":name,"write_attempted":True,
                             "bytes":len(raw),"sha256":identity,"readback_completed":False})
        fd=os.open(self.root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:
            f.write(raw);f.flush();os.fsync(f.fileno())
        dfd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(dfd)
        finally:os.close(dfd)
        returned=self._read(name,identity)
        if returned!=raw:
            raise ValueError("whole artifact bytes differ despite digest check")
        self.records[-1]["readback_completed"]=True
        return returned

    def capture_parent(self,raw):
        returned=self._write("parent_original.bin",raw)
        self.parent_identity=sha(returned)
        return returned

    def stage_candidate(self,raw):
        return self._write("candidate_staged.bin",raw)

    def restore_whole_parent(self):
        if self.parent_identity is None:
            raise ValueError("whole original artifact was not captured")
        original=self._read("parent_original.bin",self.parent_identity)
        return self._write("returned_parent.bin",original)
