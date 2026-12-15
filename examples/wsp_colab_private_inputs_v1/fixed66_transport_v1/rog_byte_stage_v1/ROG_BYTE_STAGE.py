# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only frozen byte staging. No provider, numerical module, or child process."""
import hashlib,io,json,os,resource,signal,stat,sys,tarfile,time,types,zipfile
from pathlib import Path
ROOT=Path("/home/qian-qi/wsp_colab_fixed66_byte_stage_20261215_5177_v1")
DEST=Path("/home/qian-qi/wsp_colab_fixed66_inputs_20261215_5177_v1")
CARRIER=Path("/home/qian-qi/wsp_colab_fixed66_stage_carrier_20261215_5177_v1.json")
KEY="wsp-colab-fixed66-byte-stage-20261215-5177-v1"
BUNDLE="c1554cee83e46cd4b73ffbc2187dab641fc1b0121a68747bc96f0c09e8f1f568"
BUNDLE_BYTES=31733760
HELPER="5badfa2539c5506f97b9e557dddd69610bbc48f3dfea0ac93a2e54d72b914374"
PYTHON_SHA="52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41"
def need(ok,why):
    if not ok:raise ValueError(why)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def enc(obj):return (json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def version(s):return ":".join(map(str,(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)))
def identity(raw):return {"bytes":len(raw),"sha256":sha(raw)}
def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def write_new(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as stream:
            stream.write(raw);stream.flush();os.fsync(stream.fileno())
    finally:os.close(fd)
    syncdir(path.parent)
def read_original(record,cap):
    p=Path(record["path"])
    need(p.is_absolute() and p.resolve()==p,"original_absolute_nonsymlink")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_uid==os.geteuid()
             and 0<=a.st_size<=cap,"original_regular_owner_size")
        if "version" in record:need(version(a)==record["version"],"original_pinned_version")
        with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(cap+1)
        need(version(a)==version(os.fstat(fd))==version(p.lstat()),"original_stable_read")
        need(identity(raw)=={k:record[k] for k in ("bytes","sha256")},"original_byte_identity")
        return raw,{"path":str(p),"version":version(a),**identity(raw)}
    finally:os.close(fd)
def frozen_text(files,name,rows):
    raw=files[name].encode("utf-8");need(identity(raw)==rows[name],"carrier_text_identity:"+name)
    return raw
def verify_tar(raw,rows):
    need(len(raw)==BUNDLE_BYTES and sha(raw)==BUNDLE,"final_whole_TAR_identity")
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as tf:
        ms=tf.getmembers()
        need(len(ms)==66 and len({m.name for m in ms})==66 and {m.name for m in ms}==set(rows)
             and not tf.pax_headers,"final_exact66_members")
        result=[]
        for m in ms:
            need(m.isfile() and not m.pax_headers and m.size==rows[m.name]["bytes"]
                 and m.mode==0o600 and m.uid==m.gid==m.mtime==0
                 and m.uname==m.gname=="","final_USTAR_metadata")
            data=tf.extractfile(m).read(m.size+1)
            need(identity(data)==rows[m.name],"final_member_identity:"+m.name)
            result.append({"path":m.name,**identity(data)})
    return result

def stage(carrier,began):
    need(carrier["schema"]=="fixed66-rog-original-byte-stage-carrier-v1","carrier_schema")
    files=carrier["files"];ids=carrier["file_ids"]
    need(set(files)==set(ids) and len(files)==28,"exact28_inline_files")
    for name in files:
        need(not name.startswith("/") and all(p not in ("",".","..") for p in name.split("/")),
             "carrier_relative_path")
        frozen_text(files,name,ids)
    cfg_raw=frozen_text(files,"control/CLOUD_CONFIG_FROZEN.json",ids)
    need(sha(cfg_raw)=="2a2b74101cf4fe237395179dc837eb30422787df0f4786558e4680e8c62d6b9c",
         "unchanged_cloud_config")
    cfg=json.loads(cfg_raw);rows=cfg["rows"]
    need(len(rows)==66 and sum(r["bytes"] for r in rows.values())==31679754
         and cfg["bundle"]=={"name":"fixed66-private-inputs.tar","bytes":BUNDLE_BYTES,"sha256":BUNDLE},
         "unchanged66_rows_and_TAR")
    helper_raw=frozen_text(files,"support/private_bundle.py",ids)
    need(sha(helper_raw)==HELPER,"unchanged_pack_helper")
    b=types.ModuleType("frozen_byte_helper")
    exec(compile(helper_raw,"<frozen-private_bundle.py>","exec"),b.__dict__)
    b.check_rows(rows)
    ss=frozen_text(files,"source_v2/SOURCE_SEAL.json",ids)
    need(sha(ss)=="d6ae6dc72dc4480c00b2dc2d50c6e7460b592cd3823267215bb73ed1a277b19c",
         "unchanged_scientific_seal")
    source_ids=json.loads(ss)["files"]
    source_ids=dict(source_ids);source_ids["SOURCE_SEAL.json"]=identity(ss)
    need(len(source_ids)==21 and {n for n in files if n.startswith("source_v2/")}
         =={"source_v2/"+n for n in source_ids},"exact_science21")
    for n,r in source_ids.items():
        need(ids["source_v2/"+n]==r==rows["source_v2/"+n],"source_to_tar_binding")
    need(sha(frozen_text(files,"source_v2/PROTOCOL_FROZEN.json",ids))==
         "36d02fd628e6c4e6abe8e73d5b5e29e11cf68798055c073a176314dcdac2dce1",
         "unchanged_scientific_protocol")
    selection=json.loads(frozen_text(files,"source_v2/INPUT_SELECTION.json",ids))
    original=json.loads(frozen_text(files,"source_v2/ORIGINAL_INPUT_MANIFEST.json",ids))
    public={n:r for n,r in selection["files"].items() if not n.startswith("private/")}
    public_all={n:r for n,r in original["files"].items() if not n.startswith("private/")}
    need(len(public)==38 and len(public_all)==40 and
         set(public_all)-set(public)=={"PROGRESS.json","RESEARCH_READBACK.json"},
         "exact_public_selection")
    needed={"private_zip","public_zip","native_image","qualification_result","qualification_complete"}
    need(set(carrier["originals"])==needed,"exact_original_roles")
    originals=carrier["originals"];readbacks={};public_zip=None
    for role in sorted(needed):
        data,observed=read_original(originals[role],32<<20);readbacks[role]=observed
        if role=="public_zip":public_zip=data
    need({k:originals["private_zip"][k] for k in ("bytes","sha256")}==
         rows["private/PRIVATE_ORIGINALS.zip"],"original_private_zip_binding")
    need({k:originals["public_zip"][k] for k in ("bytes","sha256")}==
         original["archives"]["PUBLIC_ORIGINALS.zip"],"original_public_zip_binding")
    available=os.statvfs(ROOT.parent)
    need(available.f_bavail*available.f_frsize>=64<<20,"observed64MiB_byte_stage_space")
    small=ROOT/"small";small.mkdir(mode=0o700);syncdir(ROOT)
    paths={}
    for name in sorted(files):
        p=small/name;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        need(p.parent.resolve()==p.parent,"new_small_parent")
        write_new(p,frozen_text(files,name,ids))
        if name in rows:paths[name]=str(p)
    public_root=ROOT/"public";public_root.mkdir(mode=0o700);syncdir(ROOT)
    with zipfile.ZipFile(io.BytesIO(public_zip)) as z:
        ms=z.infolist()
        need(len(ms)==40 and len({m.filename for m in ms})==40
             and {m.filename for m in ms}==set(public_all),"original_public_zip_exact40")
        for m in ms:
            mode=(m.external_attr>>16)&0xffff
            need(not m.is_dir() and not(m.flag_bits&1)
                 and stat.S_IFMT(mode) in (0,stat.S_IFREG)
                 and m.file_size==public_all[m.filename]["bytes"],"original_public_regular")
        for name in sorted(public):
            raw=z.read(name)
            need(identity(raw)==public[name]==rows["public/"+name],"selected_public_member_SHA")
            p=public_root/name;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            need(p.parent.resolve()==p.parent,"new_public_parent")
            write_new(p,raw);paths["public/"+name]=str(p)
    for target,role in (("private/PRIVATE_ORIGINALS.zip","private_zip"),
        ("native/q32_branch_dag.so","native_image"),("authority/RESULT.json","qualification_result"),
        ("authority/COMPLETE.json","qualification_complete")):
        record=originals[role]
        need({k:record[k] for k in ("bytes","sha256")}==rows[target],"direct_original_TAR_binding")
        paths[target]=record["path"]
    need(set(paths)==set(rows),"complete66_TAR_sources")
    need(DEST.resolve()==DEST,"final_parent_nonsymlink")
    DEST.mkdir(mode=0o700,exist_ok=False);syncdir(DEST.parent)
    packed=b.pack(paths,rows,DEST/"fixed66-private-inputs.tar")
    raw,whole_readback=read_original({"path":str(DEST/"fixed66-private-inputs.tar"),
        "bytes":BUNDLE_BYTES,"sha256":BUNDLE},32<<20)
    members=verify_tar(raw,rows)
    after={}
    for role,record in originals.items():
        current=Path(record["path"]).lstat()
        need(version(current)==record["version"],"original_version_after_pack")
        after[role]=version(current)
    products={"fixed66-private-inputs.tar":whole_readback}
    for name in ("cloud66_transport.py","PRIVATE_INPUT_MANIFEST.json"):
        data=frozen_text(files,"control/"+name,ids);p=DEST/name;write_new(p,data)
        _,observed=read_original({"path":str(p),**identity(data)},1<<20);products[name]=observed
    for directory,_,_ in os.walk(ROOT,topdown=False):syncdir(Path(directory))
    syncdir(DEST)
    return {"schema":"fixed66-rog-byte-stage-result-v1","status":"STAGED_ORIGINAL_BYTES",
        "key":KEY,"products":products,"members":members,"member_count":66,"payload_bytes":31679754,
        "whole_TAR_matches_original_local_preparation":True,"pack":packed,
        "originals_before":readbacks,"original_versions_after":after,
        "inline_file_count":28,"public_members_inspected":40,"public_members_read":38,
        "private_ZIP_opaque":True,"public_data_JSON_decodes":0,"private_data_JSON_decodes":0,
        "provider_calls":0,"lease_count":0,"native_model_solver_DP_calls":0,
        "source_helper_execution":"only the frozen stdlib byte packing helper",
        "elapsed_seconds_before_receipt":time.monotonic()-began,
        "limits":{"AS_bytes":512<<20,"CPU_seconds":20,"alarm_seconds":25,
                  "operator_seconds":40,"one_CPU":True},
        "scope":"byte staging only; no plan, allocation, cloud upload, or scientific execution"}

def main():
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(20,20))
    resource.setrlimit(resource.RLIMIT_FSIZE,(32<<20,)*2)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))});os.umask(0o077)
    def alarm(_s,_f):raise TimeoutError("byte_stage25s_alarm")
    signal.signal(signal.SIGALRM,alarm);signal.setitimer(signal.ITIMER_REAL,25)
    began=time.monotonic();claimed=False
    try:
        need(len(sys.argv)==3 and len(sys.argv[1])==64 and sys.argv[2].isdigit(),"carrier_args")
        py=Path(sys.executable).resolve();ps=py.stat()
        need(str(py)=="/usr/bin/python3.14" and stat.S_ISREG(ps.st_mode)
             and ps.st_size==7477160 and sha(py.read_bytes())==PYTHON_SHA,"host_python_image")
        need(ROOT.is_absolute() and ROOT.resolve()==ROOT and ROOT.parent.resolve()==ROOT.parent
             and DEST.parent.resolve()==DEST.parent,"stable_task_parent")
        raw,carrier_read=read_original({"path":str(CARRIER),"bytes":int(sys.argv[2]),
            "sha256":sys.argv[1]},1<<20)
        carrier=json.loads(raw)
        ROOT.mkdir(mode=0o700,exist_ok=False);claimed=True;syncdir(ROOT.parent)
        write_new(ROOT/"SOURCE_EXECUTED.py",__frozen_source__)
        write_new(ROOT/"INTENT.json",enc({"schema":"fixed66-byte-stage-intent-v1","key":KEY,
            "carrier":carrier_read,"source":identity(__frozen_source__),
            "scientific_execution_authorized":False,"provider_calls":0,"target":str(DEST)}))
        result=stage(carrier,began)
        write_new(ROOT/"RESULT.json",enc(result))
        need(time.monotonic()-began<25,"byte_stage_acceptance_deadline")
        print(json.dumps({"status":result["status"],"result_path":str(ROOT/"RESULT.json"),
            "result_identity":identity(enc(result)),"products":result["products"],
            "member_count":66,"provider_calls":0,"native_model_solver_DP_calls":0,
            "elapsed_seconds":time.monotonic()-began}),flush=True)
        return 0
    except BaseException as exc:
        result={"schema":"fixed66-byte-stage-failure-v1","status":"FAILED_OR_INCOMPLETE",
            "key":KEY,"error_type":type(exc).__name__,"message":str(exc)[:2048],
            "elapsed_seconds":time.monotonic()-began,"exclusive_claim_acquired":claimed,
            "provider_calls":0,"native_model_solver_DP_calls":0,"automatic_retry":False,
            "partial_new_files_retained":True,"originals_mutated":False}
        if claimed:
            try:write_new(ROOT/"FAILURE.json",enc(result))
            except BaseException:pass
        print(json.dumps(result),flush=True);return 2
    finally:signal.setitimer(signal.ITIMER_REAL,0)
if __name__=="__main__":raise SystemExit(main())
