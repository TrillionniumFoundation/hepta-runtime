# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Managed resource-v2 pure qualification. Stdlib metadata only; no NumPy/world/seed/model."""
from pathlib import Path
import ast,hashlib,json,os,resource,signal,stat,subprocess,sys,time,traceback,zipfile
TASK="wsp-fresh32-colab-qualification-20261215-5177-v2"
PYTHON_PIN={"bytes":6536120,"sha256":"dc9c6efba6e3583b8a2570140928b5278d8d39858dfcfe3792ca39daba7e045f"}
ACCOUNT_IDENTITY="ad812df8ce0e1564a43d5ce91cb722553bf080b4934e844cecbb7d5a0adfef01"
CARRIER_PIN={"bytes":147168,"sha256":"704e48b43f8a634e5256cb920ca081e55fdcfc9c5dae1e9a05ce32699f68b4aa"}
SEAL_PIN={"bytes":4291,"sha256":"924a11da410b183bed5f2469725df76e6740a4156ee9466165dda81e1c7c0085"}
PROTOCOL_PIN={"bytes":9382,"sha256":"1c6b12a9954d3e06741bde4f2825c1108a6a160ca0fde840dd1ece87b07a8da9"}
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
    work=Path.cwd().resolve()
    inherited={"AS":list(resource.getrlimit(resource.RLIMIT_AS)),
               "CPU":list(resource.getrlimit(resource.RLIMIT_CPU)),
               "FSIZE":list(resource.getrlimit(resource.RLIMIT_FSIZE))}
    affinity=sorted(os.sched_getaffinity(0));need(0 in affinity,"fixed CPU0 available")
    fs=os.statvfs(work)
    def sufficient(value,minimum):return value==resource.RLIM_INFINITY or value>=minimum
    resource_observation={"schema":"fresh-resource-v2-inherited-observation-v1",
        "observed_before_wrapper_lowered_limits":True,"inherited":inherited,
        "affinity_before":affinity,"output_partition_free_bytes":fs.f_bavail*fs.f_frsize,
        "AS_hard_at_least_2GiB":sufficient(inherited["AS"][1],2*1024**3),
        "CPU_hard_at_least_500":sufficient(inherited["CPU"][1],500),
        "FSIZE_soft_and_hard_at_least_32MiB":all(sufficient(x,32*1024**2) for x in inherited["FSIZE"]),
        "output_partition_at_least_2GiB":fs.f_bavail*fs.f_frsize>=2*1024**3,
        "requested_managed_timeout_seconds":600,
        "formal_plan_and_current_future_EVAL_lease_still_require_root_verification":True,
        "does_not_observe_NumPy_or_guarantee_cross_lease_resources":True}
    cpu=0;os.sched_setaffinity(0,{cpu})
    resource.setrlimit(resource.RLIMIT_AS,(1024**3,1024**3))
    resource.setrlimit(resource.RLIMIT_CPU,(40,40))
    resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024**2,)*2)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    def alarm(*_):raise TimeoutError("source-only cloud probe 90-second bound")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(90)
    root=work/"fresh_qualification_v2"
    root.mkdir(mode=0o700,exist_ok=False)
    report={"schema":"fresh-cloud-source-only-qualification-v2","task":TASK,"status":"NOT_COMPLETED",
            "seed_draws":0,"worlds_generated":0,"model_checkpoint_reads":0,"model_forward":0,
            "value_DP":0,"native":0,"training":0,"provider_release_claim":False}
    owner=None;child=None;returncode=None;safe_archive=True
    try:
        inputroot=Path(os.environ["HEPTA_PRIVATE_INPUT_ROOT"])
        need(inputroot.is_absolute() and inputroot.resolve()==inputroot,"existing managed private mount")
        op=inputroot/"OWNER.json";need(op.is_file() and not op.is_symlink() and op.stat().st_size<=65536,"bounded managed input owner")
        ob=op.read_bytes();stage=json.loads(ob);ctx=stage["context"]
        need(ctx["task_id"]==TASK and ctx["account_identity_sha256"]==ACCOUNT_IDENTITY,
             "same managed job and existing qiqian identity")
        need(stage.get("schema")=="hepta-colab-private-remote-owner-v1"
             and stage.get("remote_root")==str(inputroot)
             and stage.get("files")==[{"name":"fresh-source.json",**CARRIER_PIN}],
             "exact managed source file manifest")
        need(type(ctx.get("job_id")) is str
             and work==Path("/content/hepta_jobs")/ctx["job_id"]/"work",
             "same original managed job cwd")
        new(root/"MANAGED_OWNER.original.json",ob)
        b=read(inputroot/"fresh-source.json",CARRIER_PIN,1024*1024)
        packet=json.loads(b);need(packet["schema"]=="fresh-holdout-source-only-carrier-v1" and len(packet["files"])==31,"exact source-only carrier")
        source=root/"source_v2";source.mkdir(mode=0o700)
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
        need(tuple(sys.version_info[:3])==(3,13,18) and sys.implementation.name=="cpython"
             and py==Path("/usr/bin/python3.13") and pyid==PYTHON_PIN
             and sys.byteorder=="little" and os.uname().machine=="x86_64",
             "previously observed fixed actual Python/ELF and CPU architecture")
        metadata={"schema":"fresh-cloud-runtime-observation-v1","actual_python":{"path":str(py),**pyid},
          "python_version":list(sys.version_info[:3]),"implementation":sys.implementation.name,
          "platform":sys.platform,"byteorder":sys.byteorder,"uname":list(os.uname()),"CPU":cpu,
          "managed_owner":ident(ob),"managed_job":{k:ctx.get(k) for k in
          ("job_id","endpoint","kernel_id","session_id","profile_hash","account_identity_sha256","provision_key","code_sha256")},
          "source_carrier":CARRIER_PIN,"source_seal":SEAL_PIN,"protocol":PROTOCOL_PIN,
          "AST_files":ast_files,"numeric_observation_is_not_a_frozen_execution_contract":True,
          "inherited_resource_observation":resource_observation,
          "numpy_imports":0,"numpy_profile_status":"NOT_OBSERVED_IN_THIS_QUALIFICATION",
          "no_automatic_FREEZE_ENTROPY_EVALUATE":True}
        # Reuse only the separately root-approved v3 numerical target later.
        # A stdlib qualification is not a new NumPy/BLAS profile probe.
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
        report.update(status="PURE_QUALIFICATION_COMPLETE_STDLIB_METADATA_OBSERVED",source_seal=SEAL_PIN,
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
        report["original_archive"]={"identity":ident(archive.read_bytes()),"members":members,"scope":"resource-v2 source, original18 pure checks and stdlib metadata; no automatic next phase"}
    new(work/"FRESH_QUALIFY_RECEIPT.json",encoded(report))
    signal.alarm(0)
    print(json.dumps({k:report.get(k) for k in ("status","qualifier_checks","elapsed_seconds","seed_draws","worlds_generated","nested_child_finality_confirmed")}),flush=True)
    return 0 if report["status"]=="PURE_QUALIFICATION_COMPLETE_STDLIB_METADATA_OBSERVED" else 2
if __name__=="__main__":raise SystemExit(main())
