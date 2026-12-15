# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Preserve original completed-child files in bounded byte shards, no JSON values decoded."""
import hashlib, io, json, os, stat, tarfile
from pathlib import Path
from private_bundle import need, clean, metadata, new, syncdir
CHUNK=8<<20
COUNT=16
PAYLOAD_MAX=98<<20
FILE_MAX=16<<20
MAX_FILES=4096
class Shards:
    def __init__(self,root):
        self.root=Path(root);self.total=0;self.h=hashlib.sha256();self.files=[];self.rows=[]
        try:
            for i in range(COUNT):
                name=f"wsp66-{i:02d}.tar.part"
                self.files.append((self.root/name).open("xb",buffering=0))
                self.rows.append({"path":name,"bytes":0,"sha":hashlib.sha256()})
        except BaseException:
            self.close();raise
    def write(self,data):
        count=len(data)
        need(self.total+count<=COUNT*CHUNK,"transport_shard_total")
        while data:
            k=self.total//CHUNK;n=min(len(data),CHUNK-self.rows[k]["bytes"])
            block=data[:n];view=memoryview(block)
            while view:
                written=self.files[k].write(view);need(written is not None and written>0,"output_short_write");view=view[written:]
            self.rows[k]["sha"].update(block)
            self.rows[k]["bytes"]+=n;self.total+=n;self.h.update(block);data=data[n:]
        return count
    def close(self):
        for f in self.files:
            if not f.closed:f.flush();os.fsync(f.fileno());f.close()
        if self.files:syncdir(self.root)
    def receipt(self):
        need(all(f.closed for f in self.files),"shards_not_closed")
        whole=hashlib.sha256();parts=[];size=0
        for row in self.rows:
            raw,identity=capture(self.root/row["path"])
            need(len(raw)<=CHUNK,"actual_shard_limit")
            whole.update(raw);size+=len(raw)
            parts.append({"name":row["path"],**identity})
        return {"whole_tar_bytes":size,"whole_tar_sha256":whole.hexdigest(),
            "parts":parts,"writer_accounting_matches":size==self.total and whole.hexdigest()==self.h.hexdigest()}

def capture(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_uid==os.geteuid()
             and a.st_nlink==1 and 0<=a.st_size<=FILE_MAX,"output_regular_and_bound")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(FILE_MAX+1)
        sid=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(len(b)==a.st_size and sid(a)==sid(os.fstat(fd))==sid(Path(path).lstat()),
             "output_original_changed")
        return b,{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
    finally:os.close(fd)
def archive(roots,shards):
    files={}
    for prefix,root in roots.items():
        clean(prefix);root=Path(root)
        if not root.exists():continue
        need(root.resolve()==root and root.is_dir(),"output_root")
        for directory,dirs,names in os.walk(root,followlinks=False):
            need(all(not (Path(directory)/d).is_symlink() for d in dirs),"output_dir_symlink")
            for name in names:
                p=Path(directory)/name;logical=clean(prefix+"/"+p.relative_to(root).as_posix())
                need(logical not in files,"output_duplicate")
                files[logical]=p;need(len(files)<=MAX_FILES,"output_file_count")
    identities={};payload=0
    with tarfile.open(fileobj=shards,mode="w|",format=tarfile.USTAR_FORMAT) as tf:
        for logical,path in sorted(files.items()):
            b,rec=capture(path);payload+=len(b)
            need(payload<=PAYLOAD_MAX,"output_payload_cap")
            tf.addfile(metadata(logical,len(b)),io.BytesIO(b));identities[logical]=rec
    return {"schema":"hepta-original-output-tar-v1","files":identities,
            "original_files":len(identities),"original_bytes":payload,"tar_complete":True}
