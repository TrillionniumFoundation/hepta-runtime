# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only isolated release staging; registry activation is a separate,
version-conditional H binary_write. No provider/account/numerical operations."""
from __future__ import annotations
import argparse, base64, copy, hashlib, json, os, signal, stat, sys, time, types
from contextlib import contextmanager
from pathlib import Path
class Refused(RuntimeError): pass
def need(condition,code):
    if not condition: raise Refused(code)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def encoded(obj): return (json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def unique(pairs):
    out={}
    for k,v in pairs:
        need(k not in out,"duplicate_json_key");out[k]=v
    return out
def parse(raw): return json.loads(raw,object_pairs_hook=unique)
def version(s): return ":".join(str(v) for v in (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns))
def absolute(value):
    need(isinstance(value,str) and value.startswith("/") and len(value)<4096 and "\x00" not in value and all(x not in ("",".","..") for x in value.split("/")[1:]),"unsafe_absolute_path")
    return Path(value)
@contextmanager
def parent(path):
    path=absolute(str(path));flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    fd=os.open("/",flags)
    try:
        for component in path.parts[1:-1]:
            child=os.open(component,flags,dir_fd=fd);os.close(fd);fd=child;s=os.fstat(fd)
            need(s.st_uid in (0,os.geteuid()) and not s.st_mode&0o022,"unsafe_parent")
        yield fd,path.name
    finally: os.close(fd)
def read(path,expected=None,limit=4<<20,private=False):
    with parent(path) as (p,name):
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=p)
        try:
            s=os.fstat(fd)
            need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid in ((os.geteuid(),) if private else (0,os.geteuid())) and not s.st_mode&(0o077 if private else 0o022) and s.st_size<=limit,"unsafe_file")
            chunks=[];size=0
            while True:
                b=os.read(fd,min(65536,limit+1-size))
                if not b: break
                chunks.append(b);size+=len(b);need(size<=limit,"file_limit")
            raw=b"".join(chunks)
            need(version(s)==version(os.fstat(fd))==version(os.stat(name,dir_fd=p,follow_symlinks=False)),"changed_during_read")
            if expected:
                need(sha(raw)==expected["sha256"] and ("bytes" not in expected or len(raw)==expected["bytes"]),"source_identity:"+str(path))
            return raw,{"path":str(path),"bytes":len(raw),"sha256":sha(raw),"version":version(s),"mode":stat.S_IMODE(s.st_mode),"uid":s.st_uid}
        finally: os.close(fd)
def absent(path):
    with parent(path) as (p,name):
        try: os.stat(name,dir_fd=p,follow_symlinks=False)
        except FileNotFoundError: return
    raise Refused("target_exists:"+str(path))
def mkdir_new(path):
    with parent(path) as (p,name):
        os.mkdir(name,0o700,dir_fd=p);os.fsync(p)
def write_new(path,raw,mode=0o600):
    with parent(path) as (p,name):
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode,dir_fd=p)
        try:
            view=memoryview(raw)
            while view:
                count=os.write(fd,view);need(count>0,"short_write");view=view[count:]
            os.fchmod(fd,mode);os.fsync(fd)
        finally: os.close(fd)
        os.fsync(p)
def module(raw):
    m=types.ModuleType("_frozen_colab_installer_dispatcher");sys.modules[m.__name__]=m
    exec(compile(raw,"<hash-checked-dispatcher>","exec"),m.__dict__);return m
def validate_manifest(m):
    need(set(m)=={"schema","label","map","old_dispatcher","source_package","inputs","interpreters","roots","claim_dir","writes","new_entry","dispatcher_path","compute_root"},"manifest_fields")
    need(m["schema"]=="hepta-isolated-colab-create-only-install-v1" and m["label"]=="wsp-private-inputs-20261215-5177-v1","manifest_identity")
    need(m["map"]["path"]=="/home/qian-qi/.config/hepta-colab/release-map.json","map_fixed")
    need(len(m["roots"])==len(set(m["roots"]))==3 and len(m["writes"])==32,"closure_counts")
    destinations=[x["destination"] for x in m["writes"]]
    need(len(destinations)==len(set(destinations)),"duplicate_destination")
    for path in [*m["inputs"],*destinations,*m["roots"],m["claim_dir"]]: absolute(path)
    for x in m["writes"]:
        need(x["mode"] in (0o600,0o700) and x["origin"]["kind"] in ("package","copy","literal"),"write_schema")
        inside=any(Path(r) in Path(x["destination"]).parents for r in m["roots"])
        need(inside or x["destination"] in (
            "/home/qian-qi/.local/bin/hepta-colab-account-wsp-private-inputs-5177-v1",
            "/home/qian-qi/.local/bin/hepta-compute-wsp-private-inputs-5177-v1"),"write_scope")
        if x["origin"]["kind"]=="copy":
            need(m["inputs"].get(x["origin"]["path"],{}).get("sha256")==x["sha256"],"copy_identity")
def proposed(old,m,d):
    need(type(old.get("schema")) is int and old["schema"]==2 and
         set(old)=={"schema","job_registry","control"},"schema2_required")
    d._routing_map(old)
    out=copy.deepcopy(old);releases=out["job_registry"]["releases"]
    need(m["label"] not in releases,"release_already_registered")
    releases[m["label"]]=copy.deepcopy(m["new_entry"])
    d._routing_map(out)
    verify=copy.deepcopy(out);del verify["job_registry"]["releases"][m["label"]]
    need(verify==old,"only_one_registry_addition")
    return out
def preflight(m,expected_version=None,check_absence=True):
    validate_manifest(m);raw_map,map_meta=read(m["map"]["path"],m["map"],private=True)
    if expected_version is not None: need(map_meta["version"]==expected_version,"map_version_changed")
    bodies={};metadata={}
    for path,identity in sorted(m["inputs"].items()):
        bodies[path],metadata[path]=read(path,identity)
    d=module(bodies[m["old_dispatcher"]])
    next_map=proposed(parse(raw_map),m,d);interpreters=[]
    for item in m["interpreters"]:
        target=d._interpreter_target(Path(item["path"]))
        _,info=read(target,item,128<<20)
        need(os.access(item["path"],os.X_OK),"interpreter_not_executable")
        interpreters.append({"configured_path":item["path"],**info})
    if check_absence:
        for path in [*m["roots"],m["claim_dir"]]: absent(path)
        for x in m["writes"]:
            if not any(Path(r) in Path(x["destination"]).parents for r in m["roots"]): absent(x["destination"])
    _,last=read(m["map"]["path"],m["map"],private=True)
    need(last["version"]==map_meta["version"],"map_changed_during_preflight")
    receipt={"schema":"hepta-isolated-release-preflight-v1","status":"PASS",
        "map":map_meta,"dependencies":metadata,"interpreters":interpreters,
        "dependencies_checked":len(metadata),"new_files_declared":len(m["writes"]),
        "targets_absent_checked":check_absence,"proposed_map_sha256":sha(encoded(next_map)),
        "default_current_control_and_history_equal":True,"provider_calls":0,
        "install_writes":0,"registry_writes":0}
    return receipt,raw_map,next_map,bodies
def payload(raw,m,bodies):
    need(len(raw)==m["source_package"]["bytes"] and sha(raw)==m["source_package"]["sha256"],"package_identity")
    obj=parse(raw);files={}
    for row in obj["files"]:
        data=row["content"].encode()
        need(len(data)==row["bytes"] and sha(data)==row["sha256"] and row["path"] not in files,"package_member")
        files[row["path"]]=data
    need(len(files)==22,"package_member_count")
    prepared={}
    for x in m["writes"]:
        o=x["origin"]
        if o["kind"]=="package": data=files[o["path"]]
        elif o["kind"]=="copy": data=bodies[o["path"]]
        else: data=o["content"].encode()
        need(sha(data)==x["sha256"] and ("bytes" not in x or len(data)==x["bytes"]),"new_file_identity")
        prepared[x["destination"]]=data
    return prepared
def verify_new(m,prepared):
    checks={}
    for x in m["writes"]:
        raw,info=read(x["destination"],{"bytes":len(prepared[x["destination"]]),"sha256":x["sha256"]},private=x["mode"]==0o600)
        need(info["mode"]==x["mode"] and info["uid"]==os.geteuid(),"new_file_metadata")
        checks[x["destination"]]=info
    for root in m["roots"]:
        found=set();entries=0
        for current,dirs,names in os.walk(root,followlinks=False):
            entries+=len(dirs)+len(names);need(entries<=128,"new_tree_limit")
            for name in dirs:
                with parent(Path(current)/name/".validate"): pass
            for name in names: found.add(str(Path(current)/name))
        wanted={p for p in prepared if Path(root) in Path(p).parents}
        need(found==wanted,"new_tree_exact_member_set")
    d=module(prepared[m["dispatcher_path"]]);d._verify_release(m["new_entry"])
    closure=parse(prepared[m["compute_root"]+"/runtime-files.json"])
    need(closure["schema"]=="hepta-kaggle-adoption-runtime-files-v1" and len(closure["files"])==18,"compute_closure")
    for name,digest in closure["files"].items():
        need(checks[m["compute_root"]+"/"+name]["sha256"]==digest,"compute_closure_identity")
    return checks
def stage(m,package_raw,expected_version,manifest_sha256):
    need(isinstance(expected_version,str) and len(expected_version)<256,"map_version_required")
    pre,old_raw,next_map,bodies=preflight(m,expected_version)
    ready=payload(package_raw,m,bodies);claim=Path(m["claim_dir"])
    mkdir_new(claim)
    try:
        write_new(claim/"INSTALL_INTENT.json",encoded({"manifest_sha256":manifest_sha256,
            "old_map":pre["map"],"source_package":m["source_package"],"registry_mutation_performed":False}))
        write_new(claim/"ORIGINAL_MAP.json",old_raw)
        write_new(claim/"PREFLIGHT.json",encoded(pre))
        for root in m["roots"]: mkdir_new(root)
        parents=set()
        for dest in ready:
            for root in m["roots"]:
                if Path(root) in Path(dest).parents:
                    p=Path(dest).parent
                    while str(p)!=root: parents.add(str(p));p=p.parent
        for p in sorted(parents,key=lambda x:(len(Path(x).parts),x)): mkdir_new(p)
        for x in m["writes"]: write_new(x["destination"],ready[x["destination"]],x["mode"])
        checks=verify_new(m,ready)
        after,_,after_map,_=preflight(m,expected_version,check_absence=False)
        need(after_map==next_map,"registry_proposal_changed")
        new_raw=encoded(next_map);write_new(claim/"PROPOSED_MAP.json",new_raw)
        request={"host":"rog","path":m["map"]["path"],"expected_version":expected_version,
                 "data_base64":base64.b64encode(new_raw).decode()}
        write_new(claim/"UNEXECUTED_MAP_WRITE_REQUEST.json",encoded(request))
        rollback={"status":"REVIEW_ONLY_NOT_AUTOMATIC","original_map_sha256":sha(old_raw),
            "new_map_sha256":sha(new_raw),"request":{"host":"rog","path":m["map"]["path"],
            "expected_version":"__ACTUAL_PUBLICATION_RETURN_VERSION__","data_base64":base64.b64encode(old_raw).decode()},
            "conditions":["explicit root authorization","exact new map still installed",
                "no job or historical ledger record depends on new runner; otherwise retain release",
                "all other writers preserve operator-maintained registry"]}
        write_new(claim/"ROLLBACK_BASIS.json",encoded(rollback))
        result={"schema":"hepta-isolated-release-stage-v1","status":"STAGED_UNREGISTERED",
            "files":checks,"old_map":pre["map"],"proposed_map":{"bytes":len(new_raw),"sha256":sha(new_raw)},
            "map_request_path":str(claim/"UNEXECUTED_MAP_WRITE_REQUEST.json"),
            "file_writes":len(checks),"provider_calls":0,"registry_writes":0,
            "conditional_publication":"Use existing H binary_write expected_version; unknown publication is observed, never blindly repeated.",
            "default_entries_modified":False,"rollback_performed":False}
        write_new(claim/"STAGED_RESULT.json",encoded(result));return result
    except BaseException as exc:
        try: write_new(claim/"FAILURE.json",encoded({"status":"FAILED_PARTIAL_NEW_PATHS_RETAINED",
              "error_type":type(exc).__name__,"error":str(exc)[:512],"registry_writes":0,"provider_calls":0}))
        except BaseException: pass
        raise
def main(argv=None):
    import resource
    os.umask(0o077)
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--mode",choices=("preflight","stage"),required=True)
    p.add_argument("--manifest",required=True)
    p.add_argument("--manifest-sha256",required=True)
    p.add_argument("--source-package")
    p.add_argument("--expected-map-version")
    args=p.parse_args(argv)
    need(sys.flags.isolated and sys.dont_write_bytecode,"isolated_no_bytecode_required")
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(20,20))
    resource.setrlimit(resource.RLIMIT_FSIZE,(2<<20,)*2)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    available=os.sched_getaffinity(0);need(bool(available),"cpu_unavailable")
    os.sched_setaffinity(0,{min(available)})
    def timeout(_sig,_frame): raise TimeoutError("installer_25s_acceptance")
    signal.signal(signal.SIGALRM,timeout);signal.setitimer(signal.ITIMER_REAL,25)
    began=time.monotonic()
    try:
        raw=sys.stdin.buffer.read((128<<10)+1) if args.manifest=="-" else read(args.manifest,limit=128<<10)[0]
        need(len(raw)<=128<<10 and sha(raw)==args.manifest_sha256,"manifest_identity")
        m=parse(raw)
        if args.mode=="preflight":
            need(args.source_package is None and args.expected_map_version is None,"preflight_scope")
            result=preflight(m)[0]
        else:
            need(args.source_package is not None and args.expected_map_version is not None,"stage_binding_required")
            package_raw=read(args.source_package,m["source_package"],1<<20)[0]
            result=stage(m,package_raw,args.expected_map_version,args.manifest_sha256)
        result["acceptance_elapsed_seconds"]=time.monotonic()-began
        result["mode"]=args.mode;result["manifest_sha256"]=args.manifest_sha256
        result["host_runtime"]={"python":sys.version,"executable":sys.executable,"affinity":sorted(os.sched_getaffinity(0)),
            "rlimit_as":list(resource.getrlimit(resource.RLIMIT_AS)),"rlimit_cpu":list(resource.getrlimit(resource.RLIMIT_CPU))}
        print(encoded(result).decode(),end="",flush=True);return 0
    except BaseException as exc:
        print(encoded({"status":"REFUSED_OR_FAILED","mode":args.mode,"error_type":type(exc).__name__,
            "error":str(exc)[:512],"provider_calls":0,"registry_writes":0,
            "elapsed_seconds":time.monotonic()-began}).decode(),end="",flush=True)
        return 2
    finally: signal.setitimer(signal.ITIMER_REAL,0)
if __name__=="__main__": raise SystemExit(main())
