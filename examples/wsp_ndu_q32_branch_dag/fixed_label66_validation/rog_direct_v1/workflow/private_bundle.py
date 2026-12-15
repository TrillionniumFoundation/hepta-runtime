# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Byte-only private TAR preparation/extraction; original ZIP remains opaque."""
import hashlib, io, json, os, re, stat, tarfile
from pathlib import Path
MAX_BUNDLE=32<<20
def need(ok,why):
    if not ok:raise ValueError(why)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def clean(name):
    need(isinstance(name,str) and 0<len(name)<=200 and
         re.fullmatch(r"[A-Za-z0-9_./-]+",name) is not None and
         all(p not in ("",".","..") for p in name.split("/")),"transport_member_path")
    return name
def read(path,expected,cap):
    p=Path(path)
    need(p.is_absolute() and p.resolve()==p,"transport_original_path")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_nlink==1
            and a.st_uid==os.geteuid() and 0<=a.st_size<=cap,"transport_original_regular")
        with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(cap+1)
        sid=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(sid(a)==sid(os.fstat(fd))==sid(p.lstat()),"transport_original_changed")
        need(len(raw)==expected["bytes"] and sha(raw)==expected["sha256"],
             "transport_original_identity")
        return raw
    finally:os.close(fd)
def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def new(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
    syncdir(Path(path).parent)
def metadata(name,size):
    t=tarfile.TarInfo(clean(name));t.size=size;t.mode=0o600
    t.uid=t.gid=t.mtime=0;t.uname=t.gname="";return t
def check_rows(rows):
    need(isinstance(rows,dict) and 1<=len(rows)<=256,"transport_input_count")
    for name,r in rows.items():
        clean(name)
        need(set(r)=={"bytes","sha256"} and type(r["bytes"]) is int and 0<=r["bytes"]<=MAX_BUNDLE
             and isinstance(r["sha256"],str) and re.fullmatch("[0-9a-f]{64}",r["sha256"]),
             "transport_input_schema")
    need(sum(r["bytes"] for r in rows.values())<=MAX_BUNDLE,"transport_input_payload_limit")

def pack(paths,rows,destination):
    """Original bytes only; exact approved local paths/identities supplied by root."""
    check_rows(rows);need(set(paths)==set(rows),"transport_path_set")
    raw={n:read(paths[n],rows[n],MAX_BUNDLE) for n in sorted(rows)}
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode="w",format=tarfile.USTAR_FORMAT) as tf:
        for name,b in raw.items():tf.addfile(metadata(name,len(b)),io.BytesIO(b))
    result=out.getvalue();need(len(result)<=MAX_BUNDLE,"transport_TAR_limit")
    new(Path(destination),result)
    return {"bytes":len(result),"sha256":sha(result),"member_count":len(raw),
            "original_byte_reads":len(raw),"decoded_private_graphs":0}
def extract(bundle,bundle_id,rows,destination):
    check_rows(rows);raw=read(bundle,bundle_id,MAX_BUNDLE)
    root=Path(destination)
    need(root.is_absolute() and root.resolve()==root,"transport_destination")
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as tf:
        members=tf.getmembers()
        need(len(members)==len(rows) and len({m.name for m in members})==len(rows)
             and {m.name for m in members}==set(rows) and not tf.pax_headers,
             "transport_exact_member_set")
        for m in members:
            clean(m.name)
            need(m.isfile() and not m.pax_headers and m.size==rows[m.name]["bytes"],
                 "transport_regular_member")
        contents={}
        for m in members:
            b=tf.extractfile(m).read(m.size+1)
            need(len(b)==m.size and sha(b)==rows[m.name]["sha256"],"transport_member_identity")
            contents[m.name]=b
    root.mkdir(mode=0o700,exist_ok=False);syncdir(root.parent)
    for name,b in sorted(contents.items()):
        p=root/name;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        need(p.parent.resolve()==p.parent,"transport_extract_ancestor")
        new(p,b)
    for directory,_,_ in os.walk(root,topdown=False):syncdir(Path(directory))
    syncdir(root.parent)
    return {"member_count":len(contents),"bytes":sum(map(len,contents.values())),
            "all_member_sha_verified":True,"no_graph_json_decoded":True}
