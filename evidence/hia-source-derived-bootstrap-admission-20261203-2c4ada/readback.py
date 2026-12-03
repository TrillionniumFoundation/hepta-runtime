#!/usr/bin/env python3
"""Read the frozen transport-admission evidence. No contained code is executed."""
import argparse
from hashlib import sha256
import gzip
import io
import json
import os
from pathlib import Path
import stat
import tarfile
import zipfile

ARCHIVE_SHA = "201af4e56ff8e27b052ff0a9ee418e971a1b6d0dbc60d4ec62210993761c08f1"
INDEX_SHA = "8febbdb1af5ac149976d2158ce433bc7bb94a63e64970e3bdbaf8306642d2800"
F = "965a3043175d9f83e957e6fbd3b5e2cb975012fc"
D = "f514e5c4853e053d7de3ff363dff80f39d0a05b8"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def identity(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def ordinary(path, maximum):
    require(not any(p.is_symlink() for p in (path,*path.parents)), "symbolic evidence path")
    before=path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink==1
            and before.st_size<=maximum, "evidence file type or bound differs")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        require(identity(before)==identity(os.fstat(fd)), "evidence changed before open")
        with os.fdopen(os.dup(fd),"rb") as handle: raw=handle.read(maximum+1)
        require(len(raw)<=maximum and identity(before)==identity(os.fstat(fd))
                ==identity(path.lstat()),"evidence changed during read")
    finally:
        os.close(fd)
    return raw

def read(root):
    parts=json.loads(ordinary(root/"PARTS.json",16384))
    require(len(parts["parts"])==2, "evidence part count differs")
    compressed=bytearray()
    for i,row in enumerate(parts["parts"]):
        require(row["path"]=="originals.tar.gz.part%03d"%i,"part order differs")
        b=ordinary(root/row["path"],1000000)
        require(len(b)==row["bytes"] and sha256(b).hexdigest()==row["sha256"],"part extent or digest differs")
        compressed.extend(b)
    require(len(compressed)==1461756 and sha256(compressed).hexdigest()==ARCHIVE_SHA,"complete archive differs")
    decoded=gzip.decompress(compressed)
    require(len(decoded)==4843520 and sha256(decoded).hexdigest()=="9b91d00adf0222bb691e6c9b6b1092f9120bbb572c878f1271162f3a22a8991e","decoded tar differs")
    index_bytes=ordinary(root/"INDEX.json",1<<20)
    require(sha256(index_bytes).hexdigest()==INDEX_SHA,"frozen original index differs")
    expected=json.loads(index_bytes)["members"]
    payloads={}
    with tarfile.open(fileobj=io.BytesIO(decoded),mode="r:") as tar:
        for member in tar.getmembers():
            name=member.name
            require(member.isfile() and name in expected and name not in payloads
                    and not name.startswith("/") and ".." not in name.split("/"),"invalid archive member")
            raw=tar.extractfile(member).read()
            row=expected[name]
            require(len(raw)==row["bytes"] and member.mode==row["mode"]
                    and sha256(raw).hexdigest()==row["sha256"],"original member differs")
            payloads[name]=raw
    require(set(payloads)==set(expected) and len(payloads)==35,"archive inventory differs")
    original=json.loads(payloads["original-CI/READBACK.json"])
    old_zip=payloads["original-CI/original.zip"]
    require(len(old_zip)==9837 and sha256(old_zip).hexdigest()==original["artifact_sha256"],"original CI ZIP differs")
    with zipfile.ZipFile(io.BytesIO(old_zip)) as archive:
        rows={r["path"]:r for r in original["members"]}
        require(len(archive.infolist())==17 and set(archive.namelist())==set(rows),"original ZIP inventory differs")
        for entry in archive.infolist():
            b=archive.read(entry)
            row=rows[entry.filename]
            require(len(b)==row["bytes"] and entry.CRC==row["crc32"] and sha256(b).hexdigest()==row["sha256"],"original ZIP member differs")
        original_error=json.loads(archive.read("hia-common-stage/bootstrap-distribution.json"))["error"]
        require(original_error["message"]=="bootstrap distribution changed files outside its sole added directory","original refusal changed")
    control=json.loads(payloads["review-v3/REPORT.json"])
    binding=json.loads(payloads["review-v3/READMISSION.json"])
    require(control["status"]=="PASS" and control["native_execution_count"]==0,"data-only control result differs")
    require(binding["source"]["commit"]==F and binding["distribution"]["commit"]==D
            and len(binding["delivered_files"])==13 and binding["delivered_executable_count"]==10
            and binding["staging_execution_authority"]["executable_count"]==8
            and binding["native_source_count"]==1882,"actual admission identity or counts differ")
    require(binding["fresh_native_cold_qualified"] is False and binding["whole_native_qualified"] is False
            and binding["construction_reference_files_read"] is False
            and binding["retained_history_is_current_construction_evidence"] is False,"scope incorrectly broadened")
    return {"schema":"hepta.source-derived-admission-independent-data-readback.v1","status":"PASS",
        "archive_bytes":len(compressed),"archive_sha256":ARCHIVE_SHA,"members":len(payloads),
        "original_CI_zip_members":17,"original_refusal_preserved":True,
        "actual_F":F,"actual_D":D,"current_delivery_files":13,"delivered_ELFs":10,
        "staged_executable_authorities":8,"native_source_files":1882,
        "contained_code_executed":False,"new_native_execution_count":0,
        "whole_native_qualified":False}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory",type=Path,default=Path(__file__).resolve().parent)
    a=p.parse_args()
    print(json.dumps(read(a.directory.absolute()),sort_keys=True,indent=2))
