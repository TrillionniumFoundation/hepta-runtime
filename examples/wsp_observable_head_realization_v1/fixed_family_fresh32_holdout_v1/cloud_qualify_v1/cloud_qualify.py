"""Managed Colab source-only qualification and runtime observation. No world, seed or model."""
from pathlib import Path
import ast,hashlib,json,os,resource,signal,stat,subprocess,sys,time,traceback,zipfile
TASK="wsp-fresh32-colab-qualification-20261215-5177-v1"
CARRIER_PIN={"bytes":146018,"sha256":"09b507e1a86767a7dde64f931f1932157cd9adf5b456a6abd74d86b22b30bd81"}
SEAL_PIN={"path":"examples/wsp_observable_head_realization_v1/fixed_family_fresh32_holdout_v1/source_v1/SOURCE_SEAL.json","bytes":4290,"sha256":"0e78d82d648874efe0dbda5f7ba6e5902fec72f2663da6cfc11e1bb0e920472b"}
PROTOCOL_PIN={"path":"examples/wsp_observable_head_realization_v1/fixed_family_fresh32_holdout_v1/source_v1/PROTOCOL_FROZEN.json","bytes":9383,"sha256":"10850e5d5dc21b3c5aac9acf45c02494d52acc103081378e1fd2ce06e4bd32a0"}
def need(ok,msg):
    if not ok:raise ValueError(msg)
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def encoded(o):return json.dumps(o,sort_keys=True,separators=(",",":"),allow_nan=False).encode()+b"\n"
def new(p,b):
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    need(p.read_bytes()==b,"owned output readback")
def read(p,pin,cap):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size==pin["bytes"]<=cap,"bounded regular input")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(cap+1)
        z=os.fstat(fd)
        need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns),"stable input")
        need(ident(b)==pin,"whole source input pin");return b
    finally:os.close(fd)
def main():
    started=time.monotonic();os.umask(0o077)
    for k in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS","NUMEXPR_NUM_THREADS","VECLIB_MAXIMUM_THREADS","BLIS_NUM_THREADS"):os.environ[k]="1"
    cpu=min(os.sched_getaffinity(0));os.sched_setaffinity(0,{cpu})
    resource.setrlimit(resource.RLIMIT_AS,(1024**3,1024**3))
    resource.setrlimit(resource.RLIMIT_CPU,(40,40))
    resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024**2,)*2)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    def alarm(*_):raise TimeoutError("source-only cloud probe 90-second bound")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(90)
    work=Path.cwd().resolve();root=work/"fresh_qualification_v1"
    root.mkdir(mode=0o700,exist_ok=False)
    report={"schema":"fresh-cloud-source-only-qualification-v1","task":TASK,"status":"NOT_COMPLETED",
            "seed_draws":0,"worlds_generated":0,"model_checkpoint_reads":0,"model_forward":0,
            "value_DP":0,"native":0,"training":0,"provider_release_claim":False}
    owner=None;child=None;returncode=None;safe_archive=True
    try:
        inputroot=Path(os.environ["HEPTA_PRIVATE_INPUT_ROOT"])
        need(inputroot.is_absolute() and inputroot.resolve()==inputroot,"existing managed private mount")
        op=inputroot/"OWNER.json";need(op.is_file() and not op.is_symlink() and op.stat().st_size<=65536,"bounded managed input owner")
        ob=op.read_bytes();stage=json.loads(ob);ctx=stage["context"]
        need(ctx["task_id"]==TASK,"same managed job identity")
        new(root/"MANAGED_OWNER.original.json",ob)
        b=read(inputroot/"fresh-source.json",CARRIER_PIN,1024*1024)
        packet=json.loads(b);need(packet["schema"]=="fresh-holdout-source-only-carrier-v1" and len(packet["files"])==31,"exact source-only carrier")
        source=root/"source_v1";source.mkdir(mode=0o700)
        ast_files=0
        for name,row in sorted(packet["files"].items()):
            need(Path(name).name==name and name not in (".",".."),"one-level source names")
            raw=row["content"].encode();need(ident(raw)==row["identity"],"original source digest")
            if name.endswith(".py"):ast.parse(raw,filename=name);ast_files+=1
            new(source/name,raw)
        need(ast_files==20,"all20 original Python files parse")
        need(ident((source/"SOURCE_SEAL.json").read_bytes())==SEAL_PIN and
             ident((source/"PROTOCOL_FROZEN.json").read_bytes())==PROTOCOL_PIN,"same frozen scientific source")
        py=Path(sys.executable).resolve();need(py.is_file() and py.stat().st_size<=64*1024**2,"bounded actual interpreter")
        pyid=ident(py.read_bytes())
        metadata={"schema":"fresh-cloud-runtime-observation-v1","actual_python":{"path":str(py),**pyid},
          "python_version":list(sys.version_info[:3]),"implementation":sys.implementation.name,
          "platform":sys.platform,"byteorder":sys.byteorder,"uname":list(os.uname()),"CPU":cpu,
          "managed_owner":ident(ob),"managed_job":{k:ctx.get(k) for k in
          ("job_id","endpoint","kernel_id","session_id","profile_hash","account_identity_sha256","provision_key","code_sha256")},
          "source_carrier":CARRIER_PIN,"source_seal":SEAL_PIN,"protocol":PROTOCOL_PIN,
          "AST_files":ast_files,"numeric_observation_is_not_a_frozen_execution_contract":True}
        try:
            import numpy as np
            metadata["numpy"]={"version":np.__version__,"module_file":str(Path(np.__file__).resolve()),
              "module_file_identity":ident(Path(np.__file__).read_bytes())}
            try:
                import threadpoolctl
                metadata["threadpoolctl"]={"version":threadpoolctl.__version__,"pools":threadpoolctl.threadpool_info()}
            except ImportError:metadata["threadpoolctl"]={"available":False}
        except ImportError:metadata["numpy"]={"available":False}
        new(root/"NUMERIC_METADATA.json",encoded(metadata))
        cfg=json.loads((source/"REQUEST_CONTEXT_TEMPLATE.json").read_bytes())
        cfg.update(phase="QUALIFY",source_directory=str(source),run_root=str(root/"qualify_attempt_v1"),
           python={"path":str(py),**pyid},CPU=cpu,dependency_paths=[],
           execution_context={"kind":"heptacompute-colab","managed_entry":"existing folded release",
            "provider":"colab","account":"qiqian","route_receipt":ident(ob),"production_adoption":False},
           runtime_binding={"kind":"root-observed-runtime-manifest","numerical_contract":None})
        req=dict(cfg,schema="fresh-holdout-single-phase-request-v1",
           limits={"AS":268435456,"CPU":10,"science":12,"alarm":15,"wait":18,"reap":2,"reserve":33554432},
           source_seal=SEAL_PIN,protocol=PROTOCOL_PIN,evidence_directory=str(root/"qualify_attempt_v1"/"evidence"))
        rb=encoded(req);new(root/"QUALIFY_REQUEST.json",rb)
        boot="import sys;sys.path.insert(0,sys.argv[1]);sys.argv=['owner','--request',sys.argv[2],'--sha256',sys.argv[3],'--bytes',sys.argv[4]];from owner import main;main()"
        argv=[str(py),"-I","-B","-c",boot,str(source),str(root/"QUALIFY_REQUEST.json"),ident(rb)["sha256"],str(len(rb))]
        new(root/"QUALIFY_DISPATCH.json",encoded({"argv":argv,"request":ident(rb),"maximum_dispatches":1,"new_key_retry":False}))
        with (root/"owner.stdout").open("xb") as out,(root/"owner.stderr").open("xb") as err:
            child=subprocess.Popen(argv,cwd=root,stdin=subprocess.DEVNULL,stdout=out,stderr=err,env=dict(os.environ))
            safe_archive=False
            try:returncode=child.wait(timeout=40)
            except subprocess.TimeoutExpired:
                child.kill();returncode=child.wait(timeout=2);safe_archive=False
                raise TimeoutError("qualification owner deadline; nested finality unknown")
        op=root/"qualify_attempt_v1"/"OWNER_RESULT.json"
        need(op.is_file(),"owner completed receipt");owner=json.loads(op.read_bytes())
        safe_archive=(owner.get("reaped") is True or owner.get("child_started") is False)
        need(owner["status"]=="CHILD_SUCCEEDED" and owner["stage"]=="QUALIFY" and
             owner["reaped"] is True and owner["exit_code"]==0 and returncode==0,"one pure child success")
        ev=root/"qualify_attempt_v1"/"evidence"
        complete=json.loads((ev/"COMPLETE.json").read_bytes())
        rr=read(ev/"RESULTS.json",complete["results"],65536);result=json.loads(rr)
        need(result["status"]==complete["status"]=="PASS_FRESH_HOLDOUT_PURE_LINKS" and
             result["counts"]["checks"]==18 and result["source_seal"]==SEAL_PIN,"all18 pure checks on frozen source")
        report.update(status="PURE_QUALIFICATION_COMPLETE_RUNTIME_OBSERVED",source_seal=SEAL_PIN,
           actual_request=ident(rb),complete=ident((ev/"COMPLETE.json").read_bytes()),
           results=ident(rr),owner_result=ident(op.read_bytes()),actual_runtime=ident((root/"NUMERIC_METADATA.json").read_bytes()),
           qualifier_checks=18,qualifier_CPU_seconds=result["science_CPU_seconds"],qualifier_wall_seconds=result["science_wall_seconds"])
    except BaseException as exc:
        report.update(status="FAILED_OR_INDETERMINATE",error_type=type(exc).__name__,message=str(exc),traceback=traceback.format_exc())
        if child is not None and child.poll() is None:
            safe_archive=False;child.kill()
            try:returncode=child.wait(timeout=2)
            except BaseException:pass
    report.update(owner_process_exit=returncode,nested_child_finality_confirmed=bool(owner and owner.get("reaped")),
                  archive_safe=safe_archive,elapsed_seconds=time.monotonic()-started)
    new(root/"PROBE_RESULT.json",encoded(report))
    if safe_archive:
        members={};archive=work/"FRESH_QUALIFY_EVIDENCE.zip"
        with archive.open("xb") as out:
            with zipfile.ZipFile(out,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
                for p in sorted(root.rglob("*")):
                    if p.is_dir():continue
                    need(p.is_file() and not p.is_symlink() and p.stat().st_size<=1024*1024,"only bounded own evidence")
                    raw=p.read_bytes();name=p.relative_to(root).as_posix()
                    need(len(members)<100 and sum(x["bytes"] for x in members.values())+len(raw)<=4*1024*1024,"probe archive bound")
                    z.writestr(name,raw);members[name]=ident(raw)
            out.flush();os.fsync(out.fileno())
        report["original_archive"]={"identity":ident(archive.read_bytes()),"members":members,"scope":"source-only probe, complete pure qualification and metadata"}
    new(work/"FRESH_QUALIFY_RECEIPT.json",encoded(report))
    signal.alarm(0)
    print(json.dumps({k:report.get(k) for k in ("status","qualifier_checks","elapsed_seconds","seed_draws","worlds_generated","nested_child_finality_confirmed")}),flush=True)
    return 0 if report["status"]=="PURE_QUALIFICATION_COMPLETE_RUNTIME_OBSERVED" else 2
if __name__=="__main__":raise SystemExit(main())
