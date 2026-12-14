"""Retain one completed or failed native qualification; no scientific execution."""
from pathlib import Path
import hashlib
import json
import os
import stat
import zipfile

BASE=Path("/tmp/hepta_txn_qualified_wiring_5177_v2")
OUT=BASE/"actual_retained_v1"

def sha(b): return hashlib.sha256(b).hexdigest()
def encode(v): return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def create(p,b):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open("xb") as f:
        f.write(b);f.flush();os.fsync(f.fileno())

def main():
    os.umask(0o077)
    OUT.mkdir(exist_ok=False)
    payload={}
    for prefix,directory in (("run",BASE/"native_qualification_attempt_v1"),("transport",BASE/"native_transport_attempt_v1")):
        if not directory.is_dir() or directory.is_symlink(): raise ValueError("missing original attempt: "+prefix)
        for p in sorted(directory.rglob("*")):
            s=p.lstat()
            if stat.S_ISDIR(s.st_mode):continue
            if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:raise ValueError("nonregular retained artifact")
            if s.st_size>2*1024*1024:raise ValueError("individual retention budget")
            payload[prefix+"/"+p.relative_to(directory).as_posix()]=p.read_bytes()
    if len(payload)>512 or sum(map(len,payload.values()))>16*1024*1024:raise ValueError("retention budget")
    members={n:{"bytes":len(b),"sha256":sha(b)} for n,b in sorted(payload.items())}
    manifest={"schema":"wsp-real-native-qualification-archive-manifest-v1","members":members,
      "member_count":len(payload),"total_uncompressed_bytes":sum(map(len,payload.values())),
      "model_solver_native_calls_during_retention":0,"private_checkpoint_bytes_and_native_transcripts":True}
    manifest_raw=encode(manifest)
    create(OUT/"ARCHIVE_MANIFEST.json",manifest_raw)
    archive=OUT/"complete_native_qualification_private.zip"
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for n,b in sorted(payload.items()):
            info=zipfile.ZipInfo(n,(1980,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED
            info.external_attr=(stat.S_IFREG|0o600)<<16
            z.writestr(info,b)
    with zipfile.ZipFile(archive) as z:
        if set(z.namelist())!=set(payload) or len(z.namelist())!=len(payload) or z.testzip() is not None:
            raise ValueError("archive exact member/CRC check")
        for n in payload:
            if z.read(n)!=payload[n]:raise ValueError("archive exact member bytes")
    public=OUT/"public"
    public.mkdir()
    public_names={"run/RESULTS.json","run/FAILURE.json","run/QUALIFICATION_STARTED.json","run/private_native/NATIVE_LEDGER.jsonl"}
    public_names.update(n for n in payload if n.startswith("transport/"))
    for n in sorted(public_names & payload.keys()):create(public/n,payload[n])
    create(public/"ARCHIVE_MANIFEST.json",manifest_raw)
    raw=archive.read_bytes()
    receipt={"schema":"wsp-real-native-qualification-retention-v1","private_archive":{"bytes":len(raw),"sha256":sha(raw),"path":str(archive)},
      "manifest":{"bytes":len(manifest_raw),"sha256":sha(manifest_raw)},"member_count":len(payload),
      "all_members_bytes_sha256_crc_verified":True,"public_original_artifacts":sorted(public_names & payload.keys()),
      "new_native_model_solver_calls":0,"source_sha256":sha(Path(__file__).read_bytes())}
    create(public/"RETENTION_RECEIPT.json",encode(receipt))
    print(json.dumps(receipt,sort_keys=True))

if __name__=="__main__":main()
