"""Selected Stage B original-byte preparation; no scientific module imports."""
from pathlib import Path
import hashlib,io,json,os,resource,signal,stat,sys,time,traceback,zipfile
def need(x,m):
    if not x:raise ValueError(m)
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def enc(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()+b"\n"
def sync(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def stable(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def read(path,pin,cap):
    p=Path(path);fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=cap,"bounded regular original")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(cap+1)
        need(len(b)<=cap and stable(st)==stable(os.fstat(fd))==stable(p.lstat()),"stable original")
        need(ident(b)=={k:pin[k] for k in ("bytes","sha256")},"exact original "+str(path))
        return b,":".join(map(str,(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)))
    finally:os.close(fd)
def save(root,name,b):
    p=root/name;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    sync(p.parent);return ident(b)
def obj(path,pin,cap=1024**2):return json.loads(read(path,pin,cap)[0])
def main():
    start=time.monotonic();cpu=time.process_time();os.umask(0o077);os.sched_setaffinity(0,{0})
    resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,)*2);resource.setrlimit(resource.RLIMIT_CPU,(20,20));signal.alarm(50)
    raw=sys.stdin.buffer.read(131073);need(len(raw)<=131072 and hashlib.sha256(raw).hexdigest()==sys.argv[1],"frozen config")
    c=json.loads(raw);need(c["schema"]=="root12-selected-B-byte-binding-v2","schema")
    root=Path(c["root"]);need(root==Path("/home/qian-qi/wsp_global_root12_rog_20261215_5177_v1/stage_b_binding_v2"),"fresh binding root")
    read(c["python"]["path"],c["python"],32*1024**2)
    need(Path(sys.executable).resolve()==Path(c["python"]["path"]).resolve(),"exact interpreter")
    root.mkdir(mode=0o700,exist_ok=False);sync(root.parent);save(root,"CONFIG.json",raw)
    cost={"old_archive_reads":0,"risk_member_reads":0,"risk_bytes":0,"risk_writes":0,
          "source_reads":0,"actor_source_reads":0,"Hepta_array_decodes":0,"model_DP_solver_HIA_calls":0}
    save(root,"INTENT.json",enc({"config":ident(raw),"no_retry":True,"B_science_authorized":False,"limits":c["limits"]}))
    try:
        source=Path(c["source_directory"]);seal=obj(source/"SOURCE_SEAL.json",c["source_seal"],16384)
        need({p.name for p in source.iterdir()}==set(seal["files"])|{"SOURCE_SEAL.json"},"exact sealed source set")
        for n,pin in seal["files"].items():read(source/n,pin,1024**2);cost["source_reads"]+=1
        stage=c["stage_a"];owner=obj(stage["owner_result_path"],stage["owner_result"])
        complete=obj(Path(stage["directory"])/"COMPLETE.json",stage["complete"])
        manifest=obj(Path(stage["directory"])/"MANIFEST.json",complete["manifest"])
        result=obj(Path(stage["directory"])/"RESULTS.json",stage["results"])
        need(owner["status"]=="CHILD_SUCCEEDED" and owner["reaped"] and owner["exit_code"]==0 and owner["stage"]=="A","A reaped")
        need(complete["results"]==stage["results"]==manifest["files"]["RESULTS.json"],"A complete links")
        need(complete["status"]==result["status"]=="COMPLETE_FIXED_POOL_REFERENCE" and result["source_seal"]==c["source_seal"]
             and result["selected_ordinals"]==stage["selected"]==[4,1] and not result["no_positive_reference_point"],"actual two selected")
        profile=obj(c["metadata"]["PROFILE.json"]["path"],c["metadata"]["PROFILE.json"])
        pr=obj(c["metadata"]["RECEIPT.json"]["path"],c["metadata"]["RECEIPT.json"])
        po=obj(c["metadata"]["OWNER_RESULT.json"]["path"],c["metadata"]["OWNER_RESULT.json"])
        need(pr["status"]=="COMPLETE_OFFICIAL_ISOLATED_METADATA" and po["status"]=="SUCCEEDED_METADATA_ONLY" and po["reaped"]
             and pr["profile"]=={k:c["metadata"]["PROFILE.json"][k] for k in ("bytes","sha256")},"actual fixed profile")
        support=Path(c["support_directory"])
        for n,pin in pr["support_files"].items():read(support/n,pin,65536)
        read(support/"PROVENANCE.json",c["metadata"]["support/PROVENANCE.json"],65536)
        need({p.name for p in support.iterdir()}==set(pr["support_files"])|{"PROVENANCE.json"},"isolated support exact set")
        ab=obj(c["stage_a_binding"]["path"],c["stage_a_binding"],131072);bp=c["stage_B_pins"]
        need(len(bp["roles"])==226 and bp["summary"]["bytes"]==186402025,"fixed226")
        bindings={}
        for role,pin in bp["roles"].items():
            if not role.endswith("/RISK"):
                x=ab["roles"][role];need({k:x[k] for k in ("bytes","sha256")}==pin,"inherited immutable role")
                bindings[role]={**x,"binding_status":"inherited Stage A byte proof; future B rechecks original bytes"}
        need(len(bindings)==162,"exact162 inherited roles")
        actor_paths={}
        for n,item in c["actor_sources"].items():
            need(Path(item["path"]).is_absolute(),"bound absolute Actor source")
            read(item["path"],item,1024**2);cost["actor_source_reads"]+=1;actor_paths[n]=item["path"]
        vfs=os.statvfs(root);free=vfs.f_bavail*vfs.f_frsize
        need(free>=c["limits"]["required_free_for_risk_and_future_B"],"risk copies plus original future-B reserve")
        zcfg=c["original_archive"];zb,zver=read(zcfg["path"],zcfg["pin"],32*1024**2);cost["old_archive_reads"]=1
        with zipfile.ZipFile(io.BytesIO(zb)) as z:
            infos=z.infolist()
            need(len(infos)==192 and len({x.filename for x in infos})==192 and set(z.namelist())==set(zcfg["all_members"]),"exact original192")
            for x in infos:
                need(not x.is_dir() and not x.flag_bits&1 and x.file_size==zcfg["all_members"][x.filename]["bytes"]
                     and ((x.external_attr>>16)&0o170000) in (0,0o100000),"original regular members")
            for role,item in zcfg["risk_selected"].items():
                name=item["member"];pin={k:item[k] for k in ("bytes","sha256")}
                need(role.endswith("/RISK") and name.endswith("_RISK.json") and bp["roles"][role]==pin
                     and item["bytes"]<=c["limits"]["risk_member_max"],"fixed risk identity")
                with z.open(name) as f:b=f.read(c["limits"]["risk_member_max"]+1)
                cost["risk_member_reads"]+=1;cost["risk_bytes"]+=len(b);need(ident(b)==pin,"whole risk bytes SHA/CRC")
                outpin=save(root,"restored/"+name,b);cost["risk_writes"]+=1
                bindings[role]={"path":str(root/"restored"/name),**outpin,"source_archive":zcfg["pin"],"source_archive_version":zver,
                    "source_member":name,"no_semantic_decode":True}
        need(cost["risk_member_reads"]==cost["risk_writes"]==64 and cost["risk_bytes"]==c["risk_bytes"]==145868706,"complete64 risk")
        need(set(bindings)==set(bp["roles"]) and sum(x["bytes"] for x in bindings.values())==186402025,"complete226 bytes")
        q=c["qualification"];qc=obj(Path(q["directory"])/"COMPLETE.json",q["complete"])
        qr=obj(Path(q["directory"])/"RESULTS.json",qc["results"])
        need(qc["status"]==qr["status"]=="PASS_FIXED_PURE_MATRIX" and qr["source_seal"]==c["source_seal"]
             and qr["counts"]["checks"]==10,"original qualification reused, not executed")
        stagebind={k:stage[k] for k in ("directory","complete","owner_result_path","owner_result")}
        execution={"kind":"H-managed-host","identity":"rog original Python/NumPy plus isolated official threadpoolctl3.6.0",
          "numeric_profile_receipt":c["metadata"]["RECEIPT.json"],"numeric_profile_file":c["metadata"]["PROFILE.json"],
          "Stage_A_actual_results":stage["results"],"native_provider_claim":False,"selected_ordinals":[4,1],
          "qualification_reused":True,"B_science_GO":"PENDING_ROOT_EXACT_REQUEST_REVIEW"}
        req={"schema":"fixed-global-root-phase-request-v1","stage":"B","source_directory":c["source_directory"],
          "source_seal":c["source_seal"],"protocol":c["protocol"],"execution_context":execution,"python":c["python"],
          "cpu_affinity":[0],"dependency_paths":c["dependency_paths"],"run_root":c["future_B_run_root"],
          "evidence_directory":c["future_B_run_root"]+"/evidence","qualification":q,
          "original_paths":{k:x["path"] for k,x in bindings.items()},"stage_a":stagebind,
          "actor_source_paths":actor_paths,"numeric_profile":profile}
        need(not Path(c["future_B_run_root"]).exists(),"B still unexecuted")
        bpin=save(root,"STAGE_B_INPUT_BINDING.json",enc({"schema":"actual226-byte-binding-v1","roles":bindings,"counts":cost,
          "numeric_profile":c["metadata"]["PROFILE.json"],"selected_ordinals":[4,1],"common162_not_reread_now":True,
          "all226_rechecked_by_future_B":True,"science_dispatched":False}))
        rpin=save(root,"STAGE_B_REQUEST_NOT_EXECUTED.json",enc(req))
        done={"status":"B226_BOUND_NO_B_SCIENCE","Stage_B_binding":bpin,"Stage_B_request":rpin,"counts":cost,
          "selected_ordinals":[4,1],"metadata_profile":c["metadata"]["PROFILE.json"],"whole_old_archive":zcfg["pin"],
          "risk_semantic_decode":False,"wall_seconds":time.monotonic()-start,"CPU_seconds":time.process_time()-cpu,
          "filesystem_free_before_risk":free,"B_science_dispatches":0,"no_retry":True}
        need(done["wall_seconds"]<45,"byte preparation acceptance")
        save(root,"RESULTS.json",enc(done));print(json.dumps(done),flush=True)
    except BaseException:
        try:save(root,"FAILURE.json",enc({"status":"BYTE_PREPARATION_FAILED","counts":cost,"traceback":traceback.format_exc(),"B_science_dispatches":0,"no_retry":True}))
        except BaseException:pass
        raise
    finally:signal.alarm(0)
if __name__=="__main__":main()
