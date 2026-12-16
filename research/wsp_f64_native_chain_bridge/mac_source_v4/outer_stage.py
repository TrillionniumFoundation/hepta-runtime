# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only same-source stage carrier. No H or provider call from this bootstrap."""
import os,sys,json,hashlib,stat
from pathlib import Path
ROOT=Path("/Users/qianqi/wsp_f64_native_chain_bridge_20261215_5177_mac_v4")
STATIC=json.loads("{\"mac_control_common.py\":{\"bytes\":21198,\"sha256\":\"da51eebcd8a9d7ab9e3aa35d5b7a9c9f674b3705b5bf16de42c173ecb4c7d51f\"},\"stage_mac.py\":{\"bytes\":17724,\"sha256\":\"65b1f4c1735c98a35032850e4b6d1089790b7c8055fdde52c69da5eb2858e7f2\"},\"qualify_mac.py\":{\"bytes\":17616,\"sha256\":\"b414f4eecdb20b2ed512074c1d94490b8a0eadadc091e575f21df5cde556cddb\"},\"remote_read.py\":{\"bytes\":5487,\"sha256\":\"c4a8fc5dbdec691c504c8378c667c3573ab6c7d1f262fe592225617223e8ebc2\"},\"SOURCE_DELTA.json\":{\"bytes\":31367,\"sha256\":\"d2fb53ce70dee4586dbe785ec8432350b20851af87469ed6d924bb2b5a8d6f01\"},\"EXPECTED_NEW_TESTS.json\":{\"bytes\":3186,\"sha256\":\"e2329e548144cc5ddbd18960a6e35989649da081699e2e76a6bbdaa2c35446ef\"},\"CONFIG_TEMPLATE.json\":{\"bytes\":8736,\"sha256\":\"bd55e6470986e9efe1484c034f8942c7aa7c1b7e8fa49bc1a5d67779b80ffec2\"}}")
def need(x,c):
    if not x:raise ValueError(c)
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def canon(x):return(json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def unique(items):
    d={}
    for k,v in items:need(k not in d,"duplicate JSON");d[k]=v
    return d
def parse(b):return json.loads(b,object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in()).throw(ValueError("nonfinite JSON")))
def save(path,b):
    need(len(b)<=1048576 and path.parent.resolve(strict=True)==path.parent,"bounded real destination")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        v=memoryview(b)
        while v:
            n=os.write(fd,v);need(n>0,"write");v=v[n:]
        os.fsync(fd)
    finally:os.close(fd)
    need(path.read_bytes()==b,"full write readback")
def main():
    need(len(sys.argv)==2 and sys.flags.isolated and sys.dont_write_bytecode and
         sys.version_info[:3]==(3,9,6)and os.geteuid()==501,"observed Mac bootstrap")
    raw=sys.stdin.buffer.read(524289);need(len(raw)<=524288 and
         hashlib.sha256(raw).hexdigest()==sys.argv[1],"whole carrier pin")
    c=parse(raw);need(set(c)=={"schema","files","seal"}and c["schema"]=="wsp-f64-mac-existing-source-carrier.v1","carrier schema")
    files={}
    for row in c["files"]:
        need(set(row)=={"path","bytes","sha256","content"}and type(row["path"])is str and
             "/"not in row["path"]and row["path"]not in files,"flat unique controls")
        b=row["content"].encode();need(pin(b)=={k:row[k]for k in("bytes","sha256")},"control whole pin")
        files[row["path"]]=b
    need(set(files)==set(STATIC)|{"CONFIG.json","EXPORT_BINDING.json"},"exact9 controls")
    for name,want in STATIC.items():need(pin(files[name])==want,"static source binding")
    cfg=parse(files["CONFIG_TEMPLATE.json"]);need(cfg["archive_binding"]is None,"unbound template")
    cfg["archive_binding"]=pin(files["EXPORT_BINDING.json"])
    need(parse(files["CONFIG.json"])==cfg and cfg["task_root"]==str(ROOT),"only actual export binding")
    seal={"schema":"wsp-f64-mac-control-seal.v1","files":[{"path":name,**pin(b)}for name,b in sorted(files.items())]}
    need(c["seal"]==seal,"canonical control seal")
    need(ROOT.parent.resolve(strict=True)==ROOT.parent,"real task parent")
    os.mkdir(ROOT,0o700);os.mkdir(ROOT/"control",0o700)
    for name,b in files.items():save(ROOT/"control"/name,b)
    save(ROOT/"control"/"CONTROL_SEAL.json",canon(seal))
    save(ROOT/"SOURCE_STAGE_REQUEST_CARRIER.original.json",raw)
    for p in(ROOT/"control",ROOT,ROOT.parent):
        fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    entry=ROOT/"control"/"stage_mac.py";sys.argv=[str(entry)]
    exec(compile(files["stage_mac.py"],str(entry),"exec"),{"__name__":"__main__","__file__":str(entry)})
if __name__=="__main__":main()
