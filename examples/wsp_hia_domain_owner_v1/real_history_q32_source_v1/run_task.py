# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Two separate bounded stages: pure48 qualification, then one six-call historical consumption."""
import argparse,os,platform,resource,signal,struct,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from axis1_io import need,parse,canonical,identity,sha,checked_read,read_current,write_new,new_directory,make_parents,MiB
ROOT=Path("/home/qian-qi/wsp_hia_real_history_20261215_5177_v1")
PHASES={"qualify":("qualify_attempt_v1",10),"consume":("consume_attempt_v1",80)}

class Output:
    def __init__(self,root):
        self.root=Path(root);self.files={};self.bytes=0
        need(self.root.is_dir() and not list(self.root.iterdir()),"owner-created empty output")
    def raw(self,name,raw):
        need(name not in self.files and type(name) is str and not name.startswith("/")
             and "\\" not in name and all(x not in ("",".","..") for x in name.split("/")),
             "create-only evidence member")
        need(len(self.files)<256 and self.bytes+len(raw)<=16*MiB,"bounded child evidence")
        path=self.root/name;make_parents(path,self.root)
        pin=write_new(path,raw,4*MiB);self.files[name]=pin;self.bytes+=len(raw);return pin
    def save(self,name,obj):
        return self.raw(name,canonical(obj))

def verify_source(expected):
    raw=read_current(HERE/"SOURCE_SEAL.json",MiB)
    need(sha(raw)==expected,"frozen whole consumer source seal")
    seal=parse(raw);files=seal["files"]
    need(set(files)|{"SOURCE_SEAL.json"}==
         {p.relative_to(HERE).as_posix() for p in HERE.rglob("*") if p.is_file()},"closed consumer source set")
    for name,pin in files.items():checked_read(HERE/name,pin,MiB)
    return identity(raw),seal

def root_go(raw,seal):
    go=parse(raw)
    need(go["schema"]=="wsp-real-history-root-GO-v1" and go["decision"]=="GO_ONCE_SIX_NEW_GATE_CALLS"
         and go["source_seal"]==seal and go["namespace"]==str(ROOT)
         and go["new_native_call_limit"]==6 and go["old_kernel_model_DP_call_limit"]==0
         and go["production_writes"]==0 and go["retry"] is False,"root explicit frozen six-call GO")
    qr=ROOT/"qualify_attempt_v1"
    owner=checked_read(qr/"OWNER_RESULT.json",go["host_qualification_owner"],MiB)
    complete=checked_read(qr/"evidence/COMPLETE.json",go["host_qualification_complete"],MiB)
    o,c=map(parse,(owner,complete))
    need(o["status"]=="SUCCEEDED_AND_REAPED" and o["reaped"] is True
         and type(o["exit_code"]) is int and o["exit_code"]==0 and o["phase"]=="qualify"
         and o["source_seal"]==seal and o["complete"]==identity(complete)
         and o["source_manifest_blob"]==go["source_manifest_blob"],"pure48 reaped owner")
    result=checked_read(qr/"evidence/RESULTS.json",c["results"],MiB)
    r=parse(result)
    need(r["status"]=="PASS_48_EXACT_Q32_BOUNDARY_EXAMPLES" and r["cases"]==48
         and r["native_calls"]==0 and r["historical_evidence_reads"]==0
         and c["source_seal"]==seal,"completed pure48 source-bound qualification")
    from historical_inputs import exact_h_status
    h=go["host_qualification_H_status"]
    exact_h_status(canonical(h),go["host_qualification_H_job"])
    need(go["host_qualification_H_idempotency_key"]=="wsp-real-history-q32-qualify-20261215-5177-v1",
         "same root-qualified H key")
    return go

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--phase",choices=PHASES,required=True)
    p.add_argument("--source-seal-sha256",required=True)
    p.add_argument("--root-go-sha256")
    a=p.parse_args();start=time.monotonic();budget={"attempted":0,"returned":0,"pending":None}
    seal,_=verify_source(a.source_seal_sha256)
    protocol=parse((HERE/"PROTOCOL_FROZEN.json").read_bytes())
    need(protocol["root"]==str(ROOT),"single frozen research audit root")
    phase_dir,deadline=PHASES[a.phase]
    out=Output(ROOT/phase_dir/"evidence")
    def check():
        if time.monotonic()-start>=deadline:raise TimeoutError("fixed child wall deadline")
    def timeout(signum,frame):raise TimeoutError("fixed real-time child deadline")
    signal.signal(signal.SIGALRM,timeout);signal.setitimer(signal.ITIMER_REAL,deadline)
    try:
        need(sys.version_info[:3]==(3,12,16) and sys.byteorder=="little"
             and platform.machine()=="x86_64" and struct.calcsize("P")==8
             and sorted(os.sched_getaffinity(0))==[0],"frozen host interpreter/profile")
        limits=protocol["stages"][a.phase]
        need(limits["child_wall_seconds"]==deadline
             and resource.getrlimit(resource.RLIMIT_CPU)==(limits["CPU_soft"],limits["CPU_hard"])
             and resource.getrlimit(resource.RLIMIT_AS)==(limits["address_space_bytes"],limits["address_space_bytes"])
             and resource.getrlimit(resource.RLIMIT_FSIZE)==(32*MiB,32*MiB)
             and resource.getrlimit(resource.RLIMIT_CORE)==(0,0),"all frozen child CPU/memory/file/core limits active")
        sys.set_int_max_str_digits(10000)
        if a.phase=="qualify":
            need(a.root_go_sha256 is None,"qualification has no scientific GO or data input")
            # Syntax compilation is infrastructure only and executes no module body.
            for name in parse((HERE/"SOURCE_SEAL.json").read_bytes())["files"]:
                if name.endswith(".py"):compile((HERE/name).read_bytes(),name,"exec")
            from boundary_examples import run_examples
            result=run_examples()
        else:
            need(a.root_go_sha256 is not None,"consume requires new root GO after pure48 completion")
            go_raw=sys.stdin.buffer.read(MiB+1)
            need(len(go_raw)<=MiB and sha(go_raw)==a.root_go_sha256,"entire root GO input")
            go=root_go(go_raw,seal)
            out.raw("ROOT_GO.json",go_raw)
            from historical_inputs import original_history
            from raw_native192 import native192_history
            from gate_authority import qualified_gate,bind24
            from real_replay import replay
            pins=parse((HERE/"FROZEN_INPUTS.json").read_bytes())
            history=original_history(HERE,pins,check)
            native=native192_history(history,check)
            gate=qualified_gate(HERE,pins,check)
            ids,encoded,extra=bind24(history,native,gate,seal)
            out.save("BINDINGS.json",{"ids":ids,"real_authority_objects":extra})
            need(not any(k in sys.modules for k in
                 ("numpy","scipy","torch","tensorflow","api","controller","fit53_adapter","lpm_native")),
                 "old model/native execution modules never imported")
            check()
            result=replay(history,native,gate,encoded,ids,seal,out,check,budget)
        check();verify_source(a.source_seal_sha256)
        result["phase"]=a.phase;result["source_seal"]=seal
        result["child_wall_seconds_before_finalization"]=time.monotonic()-start
        result["child_CPU_seconds"]=time.process_time()
        rp=out.save("RESULTS.json",result)
        manifest={"schema":"wsp-real-history-evidence-manifest-v1","files":dict(out.files),"stored_bytes":out.bytes}
        mp=out.save("MANIFEST.json",manifest)
        out.save("COMPLETE.json",{"status":result["status"],"phase":a.phase,"source_seal":seal,
          "results":rp,"manifest":mp,"new_native_calls":budget["attempted"],
          "new_native_returns":budget["returned"],"native_pending":budget["pending"],
          "requires_reaped_owner_and_authoritative_H_success":True})
        print(canonical({"status":result["status"],"phase":a.phase,"new_native_calls":budget["attempted"],
                         "new_native_returns":budget["returned"]}).decode(),flush=True)
        return 0
    except BaseException as exc:
        failed={"status":"FAILED_OR_INDETERMINATE_NO_RETRY","phase":a.phase,
          "error_type":type(exc).__name__,"error":str(exc)[:1000],"source_seal":seal,
          "native_budget":dict(budget),"original_artifacts_unchanged_by_design":True,
          "whole_child_wall_seconds":time.monotonic()-start,"automatic_retry":False}
        try:out.save("FAILURE.json",failed)
        except BaseException:pass
        print(canonical(failed).decode(),flush=True)
        return 1
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
if __name__=="__main__":raise SystemExit(main())
