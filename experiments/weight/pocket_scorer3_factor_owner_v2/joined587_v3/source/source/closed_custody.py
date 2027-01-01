"""Bounded packaging of closed retained stores, with no SDK operation."""
from __future__ import annotations
import os
import stat
from pathlib import Path
from fullnorm_common import need,wire,create

def preserve(b):
    need(b.owner is None and b.parameter_service_closed and b.service_closed,
         "CLOSE_ALL_THREE_SQL_HANDLES_BEFORE_CUSTODY")
    records=[];total=0
    sources=(("parameter",b.parameter_root),("norm",b.service_root))
    for label,root in sources:
        need(not (root/"state.sqlite3-wal").exists() and not (root/"state.sqlite3-shm").exists(),
             "CLOSED_SERVICE_NO_WAL_SHM")
        for base,dirs,names in os.walk(root,followlinks=False):
            b.due(4)
            for name in dirs:
                p=Path(base)/name
                need(not p.is_symlink() and p.is_dir(),"STORE_DIRECTORY_ONLY")
            for name in sorted(names):
                p=Path(base)/name;rel=p.relative_to(root)
                need((rel.as_posix()=="state.sqlite3" or len(rel.parts)==2 and rel.parts[0]=="artifacts")
                     and not p.is_symlink(),"FINITE_ORIGINAL_SERVICE_LAYOUT")
                s=p.stat(follow_symlinks=False)
                need(stat.S_ISREG(s.st_mode) and s.st_size<=16*1024*1024,"BOUNDED_REGULAR_STORE_FILE")
                raw=p.read_bytes();z=p.stat(follow_symlinks=False)
                identity=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
                need(identity(s)==identity(z) and len(raw)==s.st_size,"STABLE_CLOSED_STORE_BYTES")
                total+=len(raw)
                need(total<=96*1024*1024 and len(records)<7000,"COMBINED_COMPLETE_STORE_CUSTODY_CAP")
                d=create(b.out/"RETAINED_STORES_AFTER.private"/label/rel,raw)
                need(p.read_bytes()==raw,"ORIGINAL_STORE_READBACK_UNCHANGED")
                records.append({"store":label,"original_path":str(p),"relative_path":rel.as_posix(),**d})
    p=b.owner_db_path
    need(not Path(str(p)+"-wal").exists() and not Path(str(p)+"-shm").exists(),"OWNER_CLOSED_NO_WAL_SHM")
    s=p.stat(follow_symlinks=False);raw=p.read_bytes();z=p.stat(follow_symlinks=False)
    need(stat.S_ISREG(s.st_mode) and (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==
         (z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns) and len(raw)==s.st_size,
         "CLOSED_OWNER_BYTES_STABLE")
    d=create(b.out/"RETAINED_STORES_AFTER.private/owner.sqlite",raw)
    records.append({"store":"owner","original_path":str(p),**d});total+=len(raw)
    need(total<=96*1024*1024 and len(records)<=7000,"FINAL_STORE_CUSTODY_CAP")
    return create(b.out/"CLOSED_THREE_STORE_CUSTODY.private.json",wire({
      "schema":"hepta.target-word.original-owner587.closed-custody.v1","files":records,
      "file_count":len(records),"bytes":total,"all_source_files_readback_equal":True,
      "private_capability_values_must_not_be_published":True,"SDK_calls_during_copy":0}))
