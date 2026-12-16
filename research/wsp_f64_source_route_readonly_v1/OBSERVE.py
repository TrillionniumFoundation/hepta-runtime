# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Exact two-role source-route metadata. No subprocess, network, build or native."""
import os,sys,json,hashlib,stat,resource,signal,platform,time,shutil
from pathlib import Path
def need(x,c):
    if not x:raise ValueError(c)
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def canonical(x):return(json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def unique(items):
    d={}
    for k,v in items:need(k not in d,"duplicate JSON");d[k]=v
    return d
def meta(p):
    try:s=os.lstat(p)
    except FileNotFoundError:return {"path":str(p),"state":"ABSENT"}
    return {"path":str(p),"state":"PRESENT","kind":"file"if stat.S_ISREG(s.st_mode)else"directory"if stat.S_ISDIR(s.st_mode)else"symlink"if stat.S_ISLNK(s.st_mode)else"other",
        "bytes":s.st_size,"mode":str(s.st_mode),"uid":str(s.st_uid),"gid":str(s.st_gid),
        "device":str(s.st_dev),"inode":str(s.st_ino),"mtime_ns":str(s.st_mtime_ns),
        "ctime_ns":str(s.st_ctime_ns),"link_count":s.st_nlink}
def read(p,cap,want=None):
    p=Path(p);before=meta(p)
    need(before["state"]=="PRESENT" and before["kind"]=="file" and before["bytes"]<=cap and
         p.resolve(strict=True)==p,"bounded real file")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW);parts=[];count=0
    try:
        while True:
            b=os.read(fd,65536)
            if not b:break
            count+=len(b);need(count<=cap,"read cap");parts.append(b)
    finally:os.close(fd)
    raw=b"".join(parts);need(meta(p)==before and count==before["bytes"],"stable file")
    if want is not None:need(pin(raw)==want,"exact file pin")
    return raw,{**before,**pin(raw)}
def save(p,raw):
    need(len(raw)<=1048576,"receipt cap")
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        v=memoryview(raw)
        while v:
            n=os.write(fd,v);need(n>0,"write");v=v[n:]
        os.fsync(fd)
    finally:os.close(fd)
    df=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(df)
    finally:os.close(df)
    read(p,1048576,pin(raw));return {"path":str(p),**pin(raw)}
def stopped(*_):raise TimeoutError("metadata15")
def main():
    need(len(sys.argv)==2 and sys.argv[1]in("ai395","mac") and sys.flags.isolated and sys.dont_write_bytecode,"explicit isolated role")
    role=sys.argv[1]
    if role=="ai395":
        need(platform.system()=="Linux","AI Linux platform")
        home="/home/qq"
        root=Path(home+"/wsp_f64_source_route_readonly_ai395_20261215_5177_v1")
        py={"bytes":7477160,"sha256":"52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41"}
        resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    else:
        need(platform.system()=="Darwin" and os.geteuid()==501,"observed Mac uid")
        home="/Users/qianqi"
        root=Path(home+"/wsp_f64_source_route_readonly_mac_20261215_5177_v1")
        py={"bytes":102352,"sha256":"4922e7e2cd78a2e2d1637b24f22e72f6ce9611fa41f2b37d09e73f51427f4e3a"}
    need(os.environ.get("HOME")==home,"HOME unchanged")
    resource.setrlimit(resource.RLIMIT_CPU,(10,15));resource.setrlimit(resource.RLIMIT_FSIZE,(2097152,2097152))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));signal.signal(signal.SIGALRM,stopped)
    signal.signal(signal.SIGXCPU,stopped);signal.alarm(15)
    need(root.parent.resolve(strict=True)==root.parent,"real new parent");os.mkdir(root,0o700)
    started=time.monotonic();r={"schema":"wsp-f64-source-route-readonly.v1","host":role,"status":"FAILED",
        "failure":None,"subprocesses":0,"network_requests":0,"source_writes":0,"native":0,"models":0,"Rust":0}
    try:
        _,r["python"]=read(Path(sys.executable).resolve(),33554432,py)
        r["free_disk_bytes"]=shutil.disk_usage(root).free
        if role=="ai395":
            base=Path("/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v4")
            snapshot=base/"SOURCE_SNAPSHOT.json";workspace=base/"workspace"
            paths=[base,snapshot,workspace,base/"qualification_attempt_v1/target/debug/deps",
                   base/"qualification_attempt_v1/RESULTS.json"]
            r["exact_paths"]=[meta(x)for x in paths]
            r["affinity"]=sorted(os.sched_getaffinity(0))
            r["snapshot_authority"]={"bytes":2093063,"sha256":"edb65b6dc4fd4adba66abb5d89ed5606fe7eaa0265913afd8dbb13bd5b5241c5"}
            r["anchors"]=[]
            if snapshot.is_file():
                raw,sm=read(snapshot,4194304,r["snapshot_authority"])
                value=json.loads(raw,object_pairs_hook=unique)
                rows={x["path"]:x for x in value["files"]}
                need(len(rows)==11041 and sum(x["bytes"]for x in rows.values())==250185604,"original source count")
                r["snapshot_actual"]=sm
                for rel in("Cargo.toml","Cargo.lock","src/mcp/mod.rs",
                           "src/mcp/wsp_domain_owner/staging.rs","src/mcp/wsp_domain_owner/staging_tests.rs",
                           "src/mcp/wsp_domain_owner/f64_native_chain/owner.rs"):
                    p=workspace/rel;item=meta(p);item["source_role"]=rel
                    if item["state"]=="PRESENT":
                        b,bm=read(p,4194304)
                        item.update(actual_pin=pin(b),expected_pin={k:rows[rel][k]for k in("bytes","sha256")},
                                    matches=pin(b)=={k:rows[rel][k]for k in("bytes","sha256")})
                    r["anchors"].append(item)
            r["complete_source_current_bytes_verified"]=False
            r["next_export_requirement"]="Before publishing a source archive, verify all11041 file SHA from this exact snapshot; old target/binaries are not inputs."
        else:
            config=Path("/Users/qianqi/.config/hepta-runtime-mac/runtime.json")
            raw,cm=read(config,1048576,{"bytes":4420,"sha256":"b6a943830d88d02c4dd9dcfe7233a3328bc3655e1dc18b27ed3cbff2b033ed69"})
            need(os.lstat(config).st_uid==501 and stat.S_IMODE(os.lstat(config).st_mode)==0o600,"private config")
            value=json.loads(raw,object_pairs_hook=unique);host=value["hosts"]["ai395"]
            allowed=("ssh_target","platform","execution_mode","allow_execute","allow_write","allow_job_network","remote_state_dir")
            r["config_identity"]=cm;r["ai395_configured_projection"]={k:host.get(k)for k in allowed}
            r["ssh_tool"]=meta(Path("/usr/bin/ssh"))
            if r["ssh_tool"]["state"]=="PRESENT":
                _,r["ssh_tool"]=read("/usr/bin/ssh",16777216)
            r["ssh_network_connection_attempted"]=False
            r["current_disk_config_not_loaded_policy_proof"]=True
            r["credential_files_read"]=False;r["credential_fields_emitted"]=False
        r["status"]="READONLY_ROUTE_FACTS_ONLY"
    except BaseException as e:r["failure"]={"type":type(e).__name__,"message":str(e)[:2000]}
    finally:
        signal.alarm(0);signal.alarm(5);r["wall_seconds"]=time.monotonic()-started
        rr=save(root/"RESULTS.json",canonical(r));cc=save(root/"COMPLETE.json",canonical({"RESULTS":rr,"status":r["status"]}))
        print(canonical({"status":r["status"],"RESULTS":rr,"COMPLETE":cc}).decode(),end="");signal.alarm(0)
    return 0 if r["failure"]is None else 1
if __name__=="__main__":raise SystemExit(main())
