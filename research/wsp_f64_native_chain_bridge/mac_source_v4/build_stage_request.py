# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Bind actual AI archive receipts to one unexecuted Mac request. Local bytes only."""
import argparse,os,json,hashlib,stat
from pathlib import Path
CONTRACT=json.loads("{\"static_pins\":{\"mac_control_common.py\":{\"bytes\":21198,\"sha256\":\"da51eebcd8a9d7ab9e3aa35d5b7a9c9f674b3705b5bf16de42c173ecb4c7d51f\"},\"stage_mac.py\":{\"bytes\":17724,\"sha256\":\"65b1f4c1735c98a35032850e4b6d1089790b7c8055fdde52c69da5eb2858e7f2\"},\"qualify_mac.py\":{\"bytes\":17616,\"sha256\":\"b414f4eecdb20b2ed512074c1d94490b8a0eadadc091e575f21df5cde556cddb\"},\"remote_read.py\":{\"bytes\":5487,\"sha256\":\"c4a8fc5dbdec691c504c8378c667c3573ab6c7d1f262fe592225617223e8ebc2\"},\"SOURCE_DELTA.json\":{\"bytes\":31367,\"sha256\":\"d2fb53ce70dee4586dbe785ec8432350b20851af87469ed6d924bb2b5a8d6f01\"},\"EXPECTED_NEW_TESTS.json\":{\"bytes\":3186,\"sha256\":\"e2329e548144cc5ddbd18960a6e35989649da081699e2e76a6bbdaa2c35446ef\"},\"CONFIG_TEMPLATE.json\":{\"bytes\":8736,\"sha256\":\"bd55e6470986e9efe1484c034f8942c7aa7c1b7e8fa49bc1a5d67779b80ffec2\"}},\"outer_pin\":{\"bytes\":4086,\"sha256\":\"0db0efec38a50d4f3abde5f0de5fd1f28d3f5ea3770001a0ba22f9fb02970d52\"},\"key\":\"wsp-f64-mac-existing-source-byte-stage-20261215-5177-v4\",\"host\":\"mac\",\"root\":\"/Users/qianqi/wsp_f64_native_chain_bridge_20261215_5177_mac_v4\",\"python\":{\"path\":\"/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9\",\"bytes\":102352,\"sha256\":\"4922e7e2cd78a2e2d1637b24f22e72f6ce9611fa41f2b37d09e73f51427f4e3a\"}}")
def need(x,c):
    if not x:raise ValueError(c)
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def canonical(x):return(json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def unique(items):
    d={}
    for k,v in items:need(k not in d,"duplicate JSON");d[k]=v
    return d
def parse(b):return json.loads(b,object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in()).throw(ValueError("nonfinite JSON")))
def read(p,cap):
    p=Path(p);need(p.is_absolute()and p.resolve(strict=True)==p,"real absolute input")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW);h=bytearray()
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode)and 0<=a.st_size<=cap,"bounded regular input")
        while True:
            b=os.read(fd,65536)
            if not b:break
            h.extend(b);need(len(h)<=cap,"input cap")
        z=os.fstat(fd)
    finally:os.close(fd)
    need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==
         (z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns)and len(h)==a.st_size and
         os.lstat(p).st_ino==a.st_ino,"input stable")
    return bytes(h)
def save(p,raw):
    p=Path(p);need(p.is_absolute()and p.parent.resolve(strict=True)==p.parent and len(raw)<=1048576,"output cap")
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        v=memoryview(raw)
        while v:
            n=os.write(fd,v);need(n>0,"write");v=v[n:]
        os.fsync(fd)
    finally:os.close(fd)
    fd=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    need(read(p,1048576)==raw,"full request readback")
def main():
    a=argparse.ArgumentParser()
    a.add_argument("--package",required=True);a.add_argument("--export-result",required=True)
    a.add_argument("--export-complete",required=True);a.add_argument("--export-terminal",required=True)
    a.add_argument("--output",required=True)
    x=a.parse_args();base=Path(x.package)
    files={}
    for name,want in CONTRACT["static_pins"].items():
        raw=read(base/name,1048576);need(pin(raw)==want,"package source pin:"+name)
        files[name]=raw
    outer=read(base/"outer_stage.py",65536);need(pin(outer)==CONTRACT["outer_pin"],"outer pin")
    rr=read(x.export_result,1048576);cr=read(x.export_complete,1048576);t=parse(read(x.export_terminal,65536))
    need(set(t)=={"host","job_id","request_digest","state","exit_code","terminal_publication_confirmed",
         "output_complete","output_durable"}and t["host"]=="ai395"and t["state"]=="succeeded"and
         type(t["exit_code"])is int and t["exit_code"]==0 and t["terminal_publication_confirmed"]is True and
         t["output_complete"]is True and t["output_durable"]is True and
         type(t["job_id"])is str and t["job_id"]and type(t["request_digest"])is str and
         len(t["request_digest"])==64 and set(t["request_digest"])<=set("0123456789abcdef"),
         "root actual export terminal required")
    r=parse(rr);c=parse(cr);cfg=parse(files["CONFIG_TEMPLATE.json"])
    fixed=cfg["actual_export_expected"]
    need(pin(rr)==fixed["result_pin"]and pin(cr)==fixed["complete_pin"]and
         t["job_id"]==fixed["job_id"]and t["request_digest"]==fixed["request_digest"],"fixed original export actual")
    need(r.get("schema")=="wsp-f64-existing-source-export.v1"and r.get("status")=="EXACT_SOURCE_ARCHIVED_NO_BUILD"and
         r.get("failure")is None and r.get("source_unchanged")is True and r.get("full_member_readback")is True and
         r.get("source_files")==11041 and r.get("source_bytes")==250185604 and r.get("archive_members")==11042 and
         r.get("snapshot")==cfg["original_source_snapshot"],"actual exact source archive required")
    ar=r["archive"];need(ar==fixed["archive"],"fixed original archive pin")
    need(set(ar)=={"path","bytes","sha256"}and ar["path"]==cfg["export_root"]+"/SOURCE.original.zip"and
         type(ar["bytes"])is int and 0<ar["bytes"]<=293601280 and type(ar["sha256"])is str and
         len(ar["sha256"])==64 and set(ar["sha256"])<=set("0123456789abcdef"),"archive exact role")
    need(c["status"]==r["status"]and c["archive"]==ar and
         c["RESULTS"]=={"path":cfg["export_root"]+"/RESULTS.json",**pin(rr)},"actual COMPLETE original chain")
    bind={"schema":"wsp-f64-existing-source-export-binding.v1","terminal":t,
          "result_raw":rr.decode(),"complete_raw":cr.decode(),"result_pin":pin(rr),"complete_pin":pin(cr)}
    files["EXPORT_BINDING.json"]=canonical(bind)
    need(cfg["archive_binding"]is None,"unbound original config")
    cfg["archive_binding"]=pin(files["EXPORT_BINDING.json"])
    files["CONFIG.json"]=canonical(cfg)
    seal={"schema":"wsp-f64-mac-control-seal.v1","files":[{"path":name,**pin(raw)}for name,raw in sorted(files.items())]}
    carrier=canonical({"schema":"wsp-f64-mac-existing-source-carrier.v1",
        "files":[{"path":name,**pin(raw),"content":raw.decode()}for name,raw in sorted(files.items())],"seal":seal})
    need(len(carrier)<=524288,"bounded source/control carrier")
    req={"host":"mac","executable":CONTRACT["python"]["path"],"args":["-I","-B","-u","-c",outer.decode(),pin(carrier)["sha256"]],
         "cwd":"/Users/qianqi","stdin":carrier.decode(),"timeout_seconds":640,"idempotency_key":CONTRACT["key"]}
    result=canonical(req);save(x.output,result)
    print(canonical({"status":"REQUEST_MATERIALIZED_NOT_DISPATCHED","request":pin(result),
        "carrier":pin(carrier),"seal":pin(canonical(seal)),"archive":ar,
        "H_calls":0,"Rust":0,"native":0,"models":0}).decode(),end="")
if __name__=="__main__":main()
