#!/usr/bin/env python3
"""Normal private-input source; one bounded child, byte transport then one entry."""
import hashlib,io,json,os,resource,stat,struct,sys,time,traceback,zipfile
from pathlib import Path,PurePosixPath
sys.dont_write_bytecode=True
KEY="wsp601614-corewsp-official-three-fixtures-20261221-v1"
STAGING_ROOT="/tmp/wsp601614-corewsp-official-three-fixtures-20261221-v1"
CONFIG={'scientific_key': 'wsp601614-corewsp-official-three-fixtures-20261221-v1', 'private_files': {'OFFICIAL_INPUTS.zip': {'bytes': 239869, 'sha256': '10bbde16d1b37e8399b750242e9d51ad618fe4ba24adb7fb65068530145827f3'}, 'SOURCE_PREPARATION.zip': {'bytes': 76459, 'sha256': 'abd6f6de8796d1f7710d1765019482988e45a6b5fd67d6e93db7430623e93c84'}}, 'members': {'SOURCE_PREPARATION.zip': {'entry.py': {'bytes': 4579, 'sha256': '2713b0a96c448ad2f559aa0fe2f4e5c757668b54bc91e7f66a93bb48c008fbbd'}, 'PROTOCOL_FROZEN.json': {'bytes': 22912, 'sha256': '7de81b201bee3b13dc06af13d019f5c64429c7fa18d14a49d5dc5e90971ef4d0'}, 'source/byte_binding.py': {'bytes': 3889, 'sha256': 'b6282cf42a9c27b53df843c26b7fa69ed8836f42c830ea837d9aa96b936bde39'}, 'source/evidence_parts.py': {'bytes': 7756, 'sha256': '07cd427b3f48755bf91d3910a6fff6c711371112aca26493a1f40c95891b75a4'}, 'source/compare_results.py': {'bytes': 5398, 'sha256': '4dfde905466af74aa38d50c035747636d6e301b1d32e26375cb7669aac8bb18b'}, 'source/runtime_profile.py': {'bytes': 5014, 'sha256': '15ecf87875b8c0bbb052ba258c1e3bb663c34984e368994700c355bff8fba59c'}, 'source/capture_official.py': {'bytes': 12286, 'sha256': 'ea195d1e67e21705eb892b3c00383a05fbce205241c1bde2e678805ee4e98ad0'}, 'source/run_reproduction.py': {'bytes': 8268, 'sha256': '1c106a9622732f2f84166f992d251628f4d57c5c05df9691d136fc8f9189c409'}, 'provenance/DEPENDENCY_PROFILE.json': {'bytes': 2882, 'sha256': 'ed9ba1d86ba2942955f2c294121a3fabe917a4f24b5fc3203cb36c21b80d9c5a'}, 'provenance/hepta-input-attestation.json': {'bytes': 981, 'sha256': '2a03c7efed64b21ff1fd1612af9ac6ea6b9a78c8d22b2f85d9a889eee5196ae6'}, 'provenance/hepta-process-resources.json': {'bytes': 1060, 'sha256': '56e977a6e6b0710937592e6d911fbe798a2f954b9dc44fa288748c76cd2e8e31'}}}, 'entry_pin': {'bytes': 4579, 'sha256': '2713b0a96c448ad2f559aa0fe2f4e5c757668b54bc91e7f66a93bb48c008fbbd'}, 'protocol_pin': {'bytes': 22912, 'sha256': '7de81b201bee3b13dc06af13d019f5c64429c7fa18d14a49d5dc5e90971ef4d0'}, 'runtime_pins': {'python': {'path': '/usr/bin/python3.13', 'bytes': 6536120, 'sha256': 'dc9c6efba6e3583b8a2570140928b5278d8d39858dfcfe3792ca39daba7e045f'}}, 'entry_artifacts': ['scientific/PART_00.bin', 'scientific/PART_01.bin', 'scientific/PART_02.bin', 'scientific/PART_03.bin', 'scientific/PART_04.bin', 'scientific/PART_05.bin', 'scientific/EVENTS.jsonl', 'scientific/INDEX.json', 'scientific/RESULT.json', 'ENTRY_BEFORE.json', 'ENTRY_RESULT.json', 'CLOUD_BEFORE.json'], 'source_artifact_bytes_limit': 25165824, 'source_contract_sha256': '612de02745006a9881e993f36fce635896fa459a5cbbf323308a1aae6feec53f'}
MAX_FILE=4194304

def need(value,message):
    if not value:raise ValueError(message)
def digest(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)+"\n").encode()
def read_regular(path,pin=None):
    path=Path(path);need(path.is_absolute() and not path.is_symlink(),"absolute regular retained file")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        a=os.fstat(f.fileno());need(stat.S_ISREG(a.st_mode) and a.st_nlink==1,"single regular file")
        limit=MAX_FILE if pin is None else pin["bytes"]
        need(a.st_size<=limit,"bounded original file")
        raw=f.read(a.st_size+1);b=os.fstat(f.fileno())
    need(len(raw)==a.st_size and all(getattr(a,k)==getattr(b,k) for k in
         ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")),"stable full original read")
    if pin is not None:
        need(len(raw)==pin["bytes"] and digest(raw)==pin["sha256"],"full original identity")
    return raw
def save_new(path,raw):
    path=Path(path);need(len(raw)<=MAX_FILE,"per-file output cap")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        v=memoryview(raw)
        while v:
            n=os.write(fd,v);need(n>0,"positive file write");v=v[n:]
        os.fsync(fd)
    finally:os.close(fd)
    need(read_regular(path)==raw,"full actual write readback")
    return {"path":str(path),"bytes":len(raw),"sha256":digest(raw)}
def extract_exact(raw,target,expected):
    target=Path(target);target.mkdir(mode=0o700,parents=False,exist_ok=False)
    names=set(expected);total=0
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist()
        need(len(infos)==len(names)==len({x.filename for x in infos}) and
             {x.filename for x in infos}==names,"complete fixed archive namespace")
        for info in infos:
            name=info.filename;rel=PurePosixPath(name)
            need(not rel.is_absolute() and ".." not in rel.parts and "\\" not in name
                 and not info.is_dir(),"safe fixed archive member")
            need(stat.S_IFMT(info.external_attr>>16) in (0,stat.S_IFREG),"regular archive member")
            p=expected[name];need(info.file_size==p["bytes"]<=MAX_FILE,"exact bounded member size")
            data=z.read(info);need(len(data)==p["bytes"] and digest(data)==p["sha256"],"member full original identity")
            dest=target/name
            for parent in reversed(dest.parents):
                if parent==target or target in parent.parents:
                    if not parent.exists():parent.mkdir(mode=0o700,exist_ok=False)
                    need(parent.is_dir() and not parent.is_symlink(),"real created archive parent")
            save_new(dest,data);total+=len(data)
    need(total==sum(p["bytes"] for p in expected.values()),"complete original archive byte count")
    return {"members":len(names),"uncompressed_bytes":total,"all_members_whole_byte_verified":True}
def process_gate():
    limits={resource.RLIMIT_CPU:(45,46),resource.RLIMIT_AS:(1073741824,1073741824),
            resource.RLIMIT_FSIZE:(4194304,4194304),resource.RLIMIT_NOFILE:(64,64),resource.RLIMIT_CORE:(0,0)}
    need(all(resource.getrlimit(k)==v for k,v in limits.items()),"exact normal private process profile")
    affinity=sorted(os.sched_getaffinity(0))
    need(len(affinity)==1 and os.getpriority(os.PRIO_PROCESS,0)==15,"one CPU nice15")
    need(sys.implementation.name=="cpython" and os.uname().sysname=="Linux" and
         os.uname().machine=="x86_64" and sys.byteorder=="little" and
         struct.calcsize("P")==8 and struct.calcsize("L")==8,"frozen LP64 Linux x86_64 parser host")
    for pin in CONFIG["runtime_pins"].values():read_regular(pin["path"],pin)
    need(Path(sys.executable).resolve()==Path(CONFIG["runtime_pins"]["python"]["path"]),"same full Python image")
    return {"actual_rlimits":{str(k):list(resource.getrlimit(k)) for k in limits},
            "affinity":affinity,"nice":15,"specified_runtime_images_verified":True,
            "does_not_yet_claim_fenv_or_native_qualification":True}
def error(stage,e):
    return {"stage":stage,"type":type(e).__name__,"message":str(e)[:3000],
            "traceback":traceback.format_exc()[-12000:]}
def main():
    cpu=time.process_time();wall=time.monotonic();errors=[];entry_code=None
    entry_attempted=False;entry_returned=False;work=None;stage="unbound_gate"
    archives={};decoded={};entry_result=None;artifacts=[];identity_after=False;process=None;missing_markers=[]
    try:
        need("UNBOUND" not in CONFIG and CONFIG["scientific_key"]==KEY,"frozen cloud source required")
        need(digest(canonical({k:v for k,v in CONFIG.items() if k!="source_contract_sha256"}))==
             CONFIG["source_contract_sha256"],"frozen bootstrap configuration identity")
        provider_work=Path.cwd().resolve();need(str(provider_work).startswith("/content/") and
             provider_work.is_dir() and not provider_work.is_symlink(),"normal provider work directory")
        stage="normal_process_and_runtime_images";process=process_gate()
        inputs=Path(os.environ["HEPTA_PRIVATE_INPUT_ROOT"]).resolve()
        need(inputs.is_absolute() and inputs.is_dir() and not inputs.is_symlink(),"normal official private input root")
        stage="all_transport_bytes"
        for name,pin in CONFIG["private_files"].items():
            need(Path(name).name==name,"flat declared transport input")
            archives[name]=read_regular(inputs/name,pin)
        root=Path(STAGING_ROOT);need(not root.exists() and not root.is_symlink(),"original create-only staging claim")
        root.mkdir(mode=0o700,parents=False,exist_ok=False)
        save_new(root/"CLAIM.json",canonical({"scientific_key":KEY,
            "source_contract_sha256":CONFIG["source_contract_sha256"],"pid":os.getpid(),
            "original_private_input_root":str(inputs),"no_replay_allowed":True}))
        work=provider_work/KEY;work.mkdir(mode=0o700,exist_ok=False)
        stage="byte_only_exact_archive_materialization"
        (root/"inputs").mkdir(mode=0o700,exist_ok=False)
        save_new(root/"inputs/OFFICIAL_INPUTS.zip",archives["OFFICIAL_INPUTS.zip"])
        decoded["OFFICIAL_INPUTS.zip"]={"archive_opened_by_bootstrap":False,
            "bytes":len(archives["OFFICIAL_INPUTS.zip"]),"sha256":digest(archives["OFFICIAL_INPUTS.zip"])}
        decoded["SOURCE_PREPARATION.zip"]=extract_exact(archives["SOURCE_PREPARATION.zip"],
            root/"preparation",CONFIG["members"]["SOURCE_PREPARATION.zip"])
        entry=root/"preparation/entry.py"
        body=read_regular(entry,CONFIG["entry_pin"])
        protocol=read_regular(root/"preparation/PROTOCOL_FROZEN.json",CONFIG["protocol_pin"])
        save_new(work/"CLOUD_BEFORE.json",canonical({"scientific_key":KEY,
            "normal_provider_work":str(provider_work),"entry_work":str(work),
            "protocol":CONFIG["protocol_pin"],"entry":CONFIG["entry_pin"],"transport":decoded,
            "process":process,"same_process_entry_execution":True,"new_subprocesses":0,
            "normal_provider_parent_remains_the_independent_watchdog":True}))
        stage="single_scientific_entry";os.chdir(work);sys.argv=[str(entry)]
        entry_attempted=True
        try:exec(compile(body,str(entry),"exec",dont_inherit=True),
                 {"__name__":"__main__","__file__":str(entry),"__package__":None,"__loader__":None})
        except SystemExit as e:
            need(e.code is None or type(e.code) is int,"integer entry exit code")
            entry_code=0 if e.code is None else e.code
        else:entry_code=0
        entry_returned=True
    except BaseException as e:errors.append(error(stage,e))
    finally:
        if work is not None:
            try:
                for name,pin in CONFIG["private_files"].items():read_regular(inputs/name,pin)
                identity_after=True
            except BaseException as e:errors.append(error("original_transport_unchanged_after",e))
            try:
                ep=work/"ENTRY_RESULT.json"
                if ep.exists():entry_result=json.loads(read_regular(ep))
                for rel in CONFIG["entry_artifacts"]:
                    p=work/rel
                    if not p.exists() and not p.is_symlink():
                        for parent in reversed(p.parents):
                            if parent==work or work in parent.parents:
                                if not parent.exists():parent.mkdir(mode=0o700,exist_ok=False)
                                need(parent.is_dir() and not parent.is_symlink(),"real missing-marker parent")
                        marker={"schema":"hepta.missing-original.v1","not_scientific_output":True,
                                "missing_path":rel,"entry_attempted":entry_attempted,
                                "entry_returned":entry_returned,"original_bytes_unavailable":True}
                        save_new(p,canonical(marker));missing_markers.append(rel)
                    b=read_regular(p);artifacts.append({"path":KEY+"/"+rel,"bytes":len(b),"sha256":digest(b)})
                need(sum(x["bytes"] for x in artifacts)<=CONFIG["source_artifact_bytes_limit"]-131072,
                     "fixed source artifact cap with terminal reserve")
            except BaseException as e:errors.append(error("complete_declared_artifact_identity",e))
    completed=bool(entry_attempted and entry_returned and entry_code==0 and entry_result
                   and entry_result.get("entry_completed") is True
                   and entry_result.get("fixed_evaluation_completed") is True
                   and not entry_result.get("errors") and not missing_markers
                   and len(artifacts)==len(CONFIG.get("entry_artifacts",[]))
                   and identity_after and not errors)
    result={"schema":"hepta.corewsp.normal-private-source.v1","scientific_key":KEY,
        "scientific_completed":completed,"entry_attempted":entry_attempted,"entry_returned":entry_returned,
        "entry_exit_code":entry_code,"errors":errors,"all_transport_bytes_unchanged_after":identity_after,
        "complete_declared_artifacts":artifacts,"missing_original_markers":missing_markers,
        "missing_markers_are_not_original_scientific_outputs":True,"same_process_source_entry":True,
        "new_subprocesses_launched_by_source":0,"source_is_independent_watchdog":False,
        "official_input_resource_attestations_and_controller_terminal_required":True,
        "child_process_CPU_snapshot_seconds":time.process_time(),
        "source_process_CPU_increment_seconds":time.process_time()-cpu,"source_wall_seconds":time.monotonic()-wall,
        "raw_prefix_is_below_normal_provider_work":work is not None,
        "hard_kill_may_prevent_finalization_and_requires_original_identity_reconciliation":True,
        "no_automatic_retry_or_secondary_venue":True}
    if work is not None:
        terminal=canonical(result);need(len(terminal)<=131072,"source terminal reserve")
        save_new(work/"CLOUD_SOURCE_RESULT.json",terminal)
    print(json.dumps({"scientific_key":KEY,"scientific_completed":completed,
                      "entry_attempted":entry_attempted,"errors":errors},sort_keys=True),flush=True)
    return 0 if completed else 2
if __name__=="__main__":raise SystemExit(main())
