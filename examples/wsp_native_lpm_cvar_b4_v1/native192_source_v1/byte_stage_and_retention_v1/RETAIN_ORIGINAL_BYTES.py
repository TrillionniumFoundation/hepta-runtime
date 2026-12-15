# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Archive original native192 bytes only after terminal/direct-child evidence."""
from pathlib import Path,PurePosixPath
import argparse,hashlib,io,json,os,re,resource,signal,stat,sys,tarfile,time,traceback
ROOT=Path("/home/qian-qi/wsp_b4_native_lpm_20261215_5177_v1")
OUT=ROOT/"original_retention_v1"
SCIENCE_KEY="wsp-b4-native192-lpm-20261215-5177-v1"
RETENTION_KEY="wsp-b4-native192-original-retention-20261215-5177-v1"
BINDING={"bytes":869,"sha256":"f6edbf9959356310c5dc3ca4e4271483a20e6dc73defeb1fbaeb75d798b34b10"}
REQUEST={"bytes":774,"sha256":"6fd5a346e18639510ca156608c89cabf0fe07f1c24b5b0792ae8cb59100f60cb"}
SEAL={"bytes":3429,"sha256":"cbe78a7d19241a5207358c0b2d9282d5c20489e15942cf1c7f89adc6625c3da1"}
PYTHON={"path":"/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12",
        "bytes":21233840,"sha256":"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"}
OWNER_NAMES={"CLAIM.json","LAUNCH_INTENT.json","child.stdout","child.stderr",
             "OWNER_RECEIPT.json","SCIENCE_READBACK.json"}
TOP_NAMES={"PREPARED.json","RESULTS.json","MANIFEST.json","COMPLETE.json","FAILURE.json"}
def need(ok,why):
    if not ok:raise ValueError(why)
def parse(raw):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,"duplicate JSON key");d[k]=v
        return d
    def bad(_):raise ValueError("nonfinite JSON constant")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)
def enc(o):return (json.dumps(o,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def sid(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def version(s):return ":".join(map(str,(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)))
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def write_new(path,raw):
    need(type(raw) is bytes and len(raw)<=1<<20,"bounded receipt")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(os.dup(fd),"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
    syncdir(path.parent);return ident(raw)
def regular(path,limit=16<<20,pin=None):
    p=Path(path);need(p.is_absolute() and p.resolve(strict=True)==p,"real original path")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_size<=limit,"bounded original regular file")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(limit+1)
        need(len(b)<=limit and sid(a)==sid(os.fstat(fd))==sid(p.lstat()),"stable original file")
        rr=ident(b)
        if pin is not None:need(rr==pin,"original file identity "+str(p))
        return b,{**rr,"version":version(a),"mode":stat.S_IMODE(a.st_mode)}
    finally:os.close(fd)
def response_status(raw):
    x=parse(raw)
    if type(x) is dict and "state" in x:return x
    need(type(x) is dict and x.get("isError") is False,"original successful status response")
    if type(x.get("structuredContent")) is dict and "state" in x["structuredContent"]:
        return x["structuredContent"]
    need(type(x.get("content")) is list and len(x["content"])==1 and
         x["content"][0].get("type")=="text","single original status text")
    return parse(x["content"][0]["text"])
def relative(path):
    p=PurePosixPath(path)
    need(not p.is_absolute() and str(p)==path and ".." not in p.parts and path not in ("","."),
         "relative archive name")
    return p
def list_originals():
    names=[]
    owner=ROOT/"run/owner";evidence=ROOT/"run/evidence"
    need(owner.resolve(strict=True)==owner and stat.S_ISDIR(owner.lstat().st_mode),"original owner dir")
    for p in sorted(owner.iterdir()):
        need(p.name in OWNER_NAMES and stat.S_ISREG(p.lstat().st_mode),"only known original owner files")
        names.append(str(p.relative_to(ROOT)))
    if evidence.exists():
        need(evidence.resolve(strict=True)==evidence and stat.S_ISDIR(evidence.lstat().st_mode),
             "original evidence dir")
        for p in sorted(evidence.iterdir()):
            st=p.lstat()
            if stat.S_ISREG(st.st_mode):
                need(p.name in TOP_NAMES,"only frozen evidence top files")
                names.append(str(p.relative_to(ROOT)));continue
            need(stat.S_ISDIR(st.st_mode) and p.name in ("private","progress","worlds"),
                 "only frozen evidence subdirectories")
            for q in sorted(p.iterdir()):
                need(stat.S_ISREG(q.lstat().st_mode),"flat regular original evidence")
                if p.name=="private":
                    ok=q.name=="PREPARED_CALLS.json"
                    match=re.fullmatch(r"call_([0-9]{3})_(input\.bin|output\.bin|CERTIFICATE\.json|mutated_input\.bin)",q.name)
                elif p.name=="progress":
                    ok=False;match=re.fullmatch(r"call_([0-9]{3})_(INTENT|RETURN|CERTIFIED)\.json",q.name)
                else:
                    ok=False;match=None
                need(ok or (match is not None and int(match.group(1))<192),"only frozen per-call output names")
                names.append(str(q.relative_to(ROOT)))
    names.append("control/ACTUAL_BINDING.json")
    need(len(names)==len(set(names)) and len(names)<=1200,"bounded exact original file list")
    return sorted(names)
def make_archive(label,names,records):
    final=OUT/(label+".tar.xz")
    fd=os.open(final,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(os.dup(fd),"wb") as stream:
            with tarfile.open(fileobj=stream,mode="w:xz",format=tarfile.USTAR_FORMAT,preset=1) as tar:
                for name in names:
                    relative(name);raw,rec=regular(ROOT/name,pin={k:records[name][k] for k in ("bytes","sha256")})
                    need(rec["version"]==records[name]["version"],"same original version while archiving")
                    ti=tarfile.TarInfo(name);ti.size=len(raw);ti.mode=0o600;ti.uid=ti.gid=0
                    ti.uname=ti.gname="";ti.mtime=0
                    tar.addfile(ti,io.BytesIO(raw))
            stream.flush();os.fsync(stream.fileno())
    finally:os.close(fd)
    need(final.stat().st_size<=32<<20,"bounded create-only archive")
    syncdir(OUT)
    archive,record=regular(final,32<<20)
    observed={}
    with tarfile.open(fileobj=io.BytesIO(archive),mode="r:xz") as tar:
        for ti in tar:
            need(ti.isfile() and ti.name in names and ti.name not in observed,"exact regular archive members")
            need(ti.size==records[ti.name]["bytes"],"original member size")
            with tar.extractfile(ti) as f:b=f.read(ti.size+1)
            need(ident(b)=={k:records[ti.name][k] for k in ("bytes","sha256")},
                 "original member readback SHA")
            observed[ti.name]=ident(b)
    need(set(observed)==set(names),"complete original archive member set")
    return {"path":str(final),"bytes":record["bytes"],"sha256":record["sha256"],
            "version":record["version"],"members":len(names),
            "logical_original_bytes":sum(records[n]["bytes"] for n in names),
            "all_original_members_SHA_verified":True,"new_envelope_original_member_bytes":True}
def main():
    start=time.monotonic();created=False
    p=argparse.ArgumentParser()
    p.add_argument("--stdin-sha256",required=True);p.add_argument("--stdin-bytes",type=int,required=True)
    a=p.parse_args()
    resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20))
    resource.setrlimit(resource.RLIMIT_CPU,(30,30))
    resource.setrlimit(resource.RLIMIT_FSIZE,(32<<20,32<<20))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    signal.signal(signal.SIGALRM,lambda *_:(_ for _ in ()).throw(TimeoutError("40s byte-retention alarm")))
    signal.alarm(40)
    try:
        stdin=sys.stdin.buffer.read((1<<20)+1)
        need(ident(stdin)=={"bytes":a.stdin_bytes,"sha256":a.stdin_sha256}
             and len(stdin)<=1<<20,"exact future authority carrier")
        envelope=parse(stdin)
        need(envelope["schema"]=="b4-native192-post-terminal-retention-authority-v1"
             and envelope["science_request"]==REQUEST and envelope["retention_key"]==RETENTION_KEY,
             "same original science request, only retention owner")
        need(sys.orig_argv[1:4]==["-I","-B","-c"],"exact retention program argv")
        source=sys.orig_argv[4].encode()
        need(ident(source)==envelope["retention_program"],"exact retention source")
        status_raw=envelope["original_H_status_raw"].encode()
        need(ident(status_raw)==envelope["original_H_status_identity"],"original H status bytes")
        status=response_status(status_raw)
        need(type(status) is dict and status["job_id"]==envelope["science_job_id"]
             and status["state"] in ("succeeded","failed","cancelled","timed_out")
             and status["terminal_publication_confirmed"] is True
             and status["output_complete"] is True and status["output_durable"] is True,
             "authoritative original terminal H publication")
        need(type(envelope["science_job_id"]) is str and 0<len(envelope["science_job_id"])<=128,
             "bounded original H job identity")
        need(tuple(sys.version_info[:3])==(3,12,16) and
             Path(sys.executable).resolve()==Path(PYTHON["path"]).resolve(),"same byte-copy interpreter")
        regular(PYTHON["path"],32<<20,{k:PYTHON[k] for k in ("bytes","sha256")})
        affinity=sorted(os.sched_getaffinity(0));need(0 in affinity,"CPU0 available");os.sched_setaffinity(0,{0})
        binding_raw,_=regular(ROOT/"control/ACTUAL_BINDING.json",1<<20,BINDING);binding=parse(binding_raw)
        need(binding["source_seal"]==SEAL and binding["request_id"]==SCIENCE_KEY,
             "same frozen science binding")
        owner_raw,_=regular(ROOT/"run/owner/OWNER_RECEIPT.json",1<<20);owner=parse(owner_raw)
        need(owner["request_id"]==SCIENCE_KEY and owner["source_seal_sha256"]==SEAL["sha256"]
             and owner["actual_binding_sha256"]==BINDING["sha256"],"same owned child receipt")
        need(owner["child_reaped"] is True or
             (owner["child_started"] is False and owner["launch_attempted"] is False),
             "direct child quiescence/never launched; unknown stops byte capture")
        names=list_originals();records={};total=0
        for name in names:
            raw,rec=regular(ROOT/name);records[name]=rec;total+=len(raw)
            need(total<=20<<20,"bounded original bytes across owner/evidence")
        complete_name="run/evidence/COMPLETE.json";result_name="run/evidence/RESULTS.json"
        complete_present=complete_name in records;success=False
        summary={"science_complete_present":complete_present,"certificate_status":None,
                 "original_counts":None,"old_science_status":None,
                 "original_link_audit":"NOT_COMPLETE","original_link_error":None}
        if complete_present:
            try:
                cb,_=regular(ROOT/complete_name,1<<20);cc=parse(cb)
                rb,_=regular(ROOT/result_name,1<<20,cc["result"]);rr=parse(rb)
                mb,_=regular(ROOT/"run/evidence/MANIFEST.json",1<<20,cc["manifest"]);mm=parse(mb)
                need(rr["status"]==cc["status"]=="COMPLETE_FIXED_192_NATIVE_MEASUREMENT"
                     and rr["counts"]==cc["counts"] and rr["source_seal"]==SEAL
                     and rr["actual_binding"]==BINDING,"original COMPLETE/result/source links")
                declared={"run/evidence/"+n:p for n,p in mm["files"].items()}
                actual={n:{k:v[k] for k in ("bytes","sha256")} for n,v in records.items()
                        if n.startswith("run/evidence/") and n not in (
                            "run/evidence/MANIFEST.json",complete_name)}
                need(actual==declared and mm["stored_bytes"]==sum(p["bytes"] for p in declared.values()),
                     "all original evidence files exactly equal original manifest")
                expected={"run/evidence/"+n for n in ("PREPARED.json","RESULTS.json","MANIFEST.json","COMPLETE.json")}
                expected.add("run/evidence/private/PREPARED_CALLS.json")
                for i in range(192):
                    expected.update("run/evidence/private/call_%03d_%s"%(i,s)
                        for s in ("input.bin","output.bin","CERTIFICATE.json"))
                    expected.update("run/evidence/progress/call_%03d_%s.json"%(i,s)
                        for s in ("INTENT","RETURN","CERTIFIED"))
                need(rr["counts"]["native_call_intents"]==rr["counts"]["native_call_returns"]==192
                     and rr["counts"]["native_output_states"]==90396
                     and {n for n in records if n.startswith("run/evidence/")}==expected
                     and len(expected)==1157
                     and {n.split("/")[-1] for n in records if n.startswith("run/owner/")}==OWNER_NAMES,
                     "complete predetermined1157 evidence files plus6 original owner files")
                need(owner["accepted"] is True and type(owner["child_exit_code"]) is int
                     and owner["child_exit_code"]==0 and status["state"]=="succeeded"
                     and type(status["exit_code"]) is int and status["exit_code"]==0,
                     "completed scientific owner and H terminal success")
                sr,_=regular(ROOT/"run/owner/SCIENCE_READBACK.json",1<<20);sr=parse(sr)
                need(sr["status"]=="MEASUREMENT_COMPLETE" and sr["RESULTS"]==cc["result"]
                     and sr["child_reaped"] is True,"original post-reap readback")
                summary.update(certificate_status=rr["certificate"]["status"],
                    original_counts=rr["counts"],old_science_status=rr["status"],
                    original_link_audit="PASS")
                success=True
            except TimeoutError:
                raise
            except Exception as exc:
                # Failed scientific linkage is retained, never repaired or promoted.
                # Quiescence and raw-file safety were independently required above.
                summary.update(original_link_audit="FAILED_OR_INDETERMINATE",
                    original_link_error=type(exc).__name__+": "+str(exc)[:1000])
        elif owner["accepted"]:
            summary.update(original_link_audit="FAILED_OR_INDETERMINATE",
                original_link_error="owner accepted but original COMPLETE absent")
        private=[n for n in names if n.startswith("run/evidence/private/")]
        public=[n for n in names if n not in private]
        need(ROOT.resolve(strict=True)==ROOT and not os.path.lexists(OUT),"new exclusive retention path")
        space=os.statvfs(ROOT);free=space.f_bavail*space.f_frsize
        need(free>=64<<20,"observed64MiB storage reserve")
        os.mkdir(OUT,0o700);created=True;syncdir(ROOT)
        source_pin=write_new(OUT/"RETENTION_SOURCE.py",source)
        auth_pin=write_new(OUT/"AUTHORITY_INPUT.json",stdin)
        archives={"PUBLIC_ORIGINALS":make_archive("PUBLIC_ORIGINALS",public,records),
                  "PRIVATE_ORIGINALS":make_archive("PRIVATE_ORIGINALS",private,records)}
        # Final metadata stability of every original, after both archive readbacks.
        for name,rec in records.items():
            need(version((ROOT/name).lstat())==rec["version"],"original changed during retention")
        manifest={"schema":"b4-native192-original-byte-retention-manifest-v1",
            "originals":records,"archives":archives,"original_regular_files":len(records),
            "logical_original_bytes":total,"source":source_pin,"authority_input":auth_pin}
        mp=write_new(OUT/"MANIFEST.json",enc(manifest))
        result={"schema":"b4-native192-original-byte-retention-result-v1",
            "status":"CAPTURED_COMPLETE_ORIGINAL_BYTES" if success else "CAPTURED_FAILED_OR_PARTIAL_TERMINAL_BYTES",
            "retention_key":RETENTION_KEY,"science_key":SCIENCE_KEY,
            "science_job_id":envelope["science_job_id"],"original_H_status":envelope["original_H_status_identity"],
            "summary":summary,"archives":archives,"manifest":mp,"original_files":len(records),
            "original_total_bytes":total,"observed_free_before_bytes":free,
            "elapsed_seconds":time.monotonic()-start,"all_archive_members_SHA_pass":True,
            "new_native":0,"new_model":0,"new_DP":0,"new_solver":0,
            "new_scientific_output_generation":0,"new_checkpoint_or_graph_decode":0,
            "original_files_mutated":0,"new_storage_envelopes_only":True,
            "quiescence_scope":"original directly owned child reaped/never launched; no all-host claim"}
        rp=write_new(OUT/"RESULT.json",enc(result))
        write_new(OUT/"COMPLETE.json",enc({"status":result["status"],"result":rp,"manifest":mp,
                                         "original_bytes_only":True}))
        print(json.dumps({"status":result["status"],"archives":archives,"result":rp,
                          "new_native":0,"new_model":0,"new_DP":0}),flush=True)
        return 0
    except BaseException as exc:
        failure={"status":"RETENTION_FAILED_NO_SCIENCE","error_type":type(exc).__name__,
            "error":str(exc)[:2000],"retention_root_created":created,
            "partial_archives_preserved":True,"automatic_retry":False,
            "new_native":0,"new_model":0,"new_DP":0,"elapsed_seconds":time.monotonic()-start}
        if created:
            try:write_new(OUT/"FAILURE.json",enc(failure))
            except BaseException:pass
        print(json.dumps(failure),flush=True);traceback.print_exc();return 1
    finally:signal.alarm(0)
if __name__=="__main__":raise SystemExit(main())
