"""Only create new bound31 source/control/prepared bytes; never launch science."""
from pathlib import Path
import argparse,ast,hashlib,json,os,resource,signal,stat
ROOT=Path("/home/qq/wsp_joint3_captured_bound31_20261215_5177_v1")
def need(x,m):
    if not x:raise ValueError(m)
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def sync(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def save(p,b):
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    sync(p.parent);need(p.read_bytes()==b,"staged whole-byte readback")
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--packet",required=True)
    ap.add_argument("--bytes",type=int,required=True);ap.add_argument("--sha256",required=True)
    a=ap.parse_args()
    for limit,soft,hard in ((resource.RLIMIT_AS,128<<20,128<<20),(resource.RLIMIT_CPU,10,11)):
        old=resource.getrlimit(limit)
        need((old[0]==resource.RLIM_INFINITY or old[0]>=soft) and
             (old[1]==resource.RLIM_INFINITY or old[1]>=hard),"inherited metadata limit")
        resource.setrlimit(limit,(soft,hard))
    signal.alarm(20)
    fd=os.open(a.packet,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_size==a.bytes<=1024*1024,"packet size/type")
        with os.fdopen(os.dup(fd),"rb") as stream:raw=stream.read(1024*1024+1)
        end=os.fstat(fd)
        need((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==
             (end.st_dev,end.st_ino,end.st_size,end.st_mtime_ns,end.st_ctime_ns),"stable packet")
    finally:os.close(fd)
    need(ident(raw)=={"bytes":a.bytes,"sha256":a.sha256},"fixed original packet")
    packet=json.loads(raw);need(packet["schema"]=="joint3-bound31-staging-packet-v1","packet schema")
    files=packet["files"];need(type(files) is list and len(files)==24,"22 sealed+request+retained upper")
    seen=set();ast_count=0;payload={}
    for x in files:
        name=x["path"];p=Path(name)
        need(name not in seen and len(p.parts)==2 and
             p.parts[0] in ("source_v1","control","prepared") and
             p.name not in ("",".",".."),"only fixed flat owned file layout")
        b=x["content"].encode();need(ident(b)==x["identity"] and len(b)<=1024*1024,"member identity")
        if p.suffix==".py":ast.parse(x["content"],filename=name);ast_count+=1
        seen.add(name);payload[name]=b
    need(ast_count==15,"complete fifteen-module AST admission without import")
    seal=json.loads(payload["source_v1/SOURCE_SEAL.json"])
    expected={"source_v1/"+x for x in seal["files"]}|{"source_v1/SOURCE_SEAL.json",
              "control/REQUEST.json","prepared/HEADFREE_RESULTS.json"}
    need(seen==expected,"exact packet member closure")
    for n,pin in seal["files"].items():need(ident(payload["source_v1/"+n])==pin,"source seal")
    request=json.loads(payload["control/REQUEST.json"])
    need(request["source_directory"]==str(ROOT/"source_v1") and
         request["source_seal"]==ident(payload["source_v1/SOURCE_SEAL.json"]) and
         request["protocol"]==ident(payload["source_v1/PROTOCOL_FROZEN.json"]),"source/request joins")
    before=ROOT.parent.stat()
    ROOT.mkdir(mode=0o700,exist_ok=False);sync(ROOT.parent);sync(ROOT)
    for n in ("source_v1","control","prepared"):(ROOT/n).mkdir(mode=0o700);sync(ROOT)
    save(ROOT/"STAGING_INTENT.json",json.dumps({"packet":ident(raw),"science":0}).encode()+b"\n")
    for n,b in payload.items():save(ROOT/n,b)
    after=ROOT.parent.stat()
    need((before.st_dev,before.st_ino,before.st_uid,before.st_mode)==
         (after.st_dev,after.st_ino,after.st_uid,after.st_mode),"stable parent identity")
    report={"status":"STAGED_AND_AST_CHECKED_NO_SCIENCE","packet":ident(raw),"AST_modules":15,
            "files":{n:ident(b) for n,b in payload.items()},"new_DP":0,"model":0,"native":0,
            "owner_or_science_launch":0,"retry":False}
    save(ROOT/"STAGED.json",json.dumps(report,sort_keys=True).encode()+b"\n")
    print(json.dumps(report,sort_keys=True),flush=True)
if __name__=="__main__":main()
