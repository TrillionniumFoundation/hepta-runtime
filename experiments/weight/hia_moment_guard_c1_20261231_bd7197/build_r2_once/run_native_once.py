"""Future one-shot C=1 guard suite. SOURCE ONLY; no execution has occurred."""
import argparse,hashlib,json,os,platform,resource,signal,struct,sys,time,traceback
from fractions import Fraction
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
EXECUTION_ID="bd719729-moment-guard-c1-native-v1-once"
MAGIC=0x3144524147554d48
ONE=0x3f800000
TARGET,SCRATCH,STATE_BYTES=128,176,224

def need(x,message):
    if not x:raise ValueError(message)
def digest(raw):return hashlib.sha256(raw).hexdigest()
def durable(path,raw):
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    fd=os.open(str(path.parent),os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def write_json(path,value):
    durable(path,(json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode())
def bound(desc):
    rel=Path(desc["path"])
    need(not rel.is_absolute() and ".." not in rel.parts,"Relative path required")
    p=ROOT/rel
    need(p.is_file() and not p.is_symlink(),"Regular frozen file")
    raw=p.read_bytes()
    need(len(raw)==desc["bytes"] and digest(raw)==desc["sha256"],"Frozen byte identity "+str(rel))
    return raw
def from_words(words):return struct.pack("<12I",*(int(w,16) for w in words))
def words(raw):return struct.unpack("<12I",raw)
def ratio(word):
    sign=-1 if word>>31 else 1
    e=(word>>23)&255;mant=word&0x7fffff
    need(e!=255,"Nonfinite reference word")
    if e:n,p=(1<<23)|mant,e-150
    else:n,p=mant,-149
    n*=sign
    return Fraction(n<<p,1) if p>=0 else Fraction(n,1<<(-p))
def difference(a,b):
    aw,bw=words(a),words(b)
    mask=sum((1<<i) for i,(x,y) in enumerate(zip(aw,bw)) if x!=y)
    return mask,sum(x!=y for x,y in zip(aw,bw)),sum(x!=y for x,y in zip(a,b))

def verify_candidate(before,after,header):
    old,new=words(before),words(after[SCRATCH:SCRATCH+48])
    need([new[i] for i in [2,3,10,11]]==[ONE]*4,"Fixed ones")
    need([new[i] for i in [4,5]]==[0,0],"Canonical fixed zeros")
    math_mask=0
    for i in range(2):
        d=ratio(old[i]);f=ratio(old[6+i]);cd=ratio(new[i])
        need(-1<=d<=0 and cd==d,"Preserve mathematical d")
        need(new[i]==(0 if (old[i]&0x7fffffff)==0 else old[i]),"Stored d canonicalization")
        lo,up=header[8+2*i:10+2*i]
        need(0<=lo<=up<=ONE and up==(old[i]&0x7fffffff),"Bound word domain")
        lower,upper=ratio(lo),ratio(up)
        square=d*d
        need(lower>=square and (lo>0 and ratio(lo-1)<square or lo==0 and square==0),"Exact least F32 square enclosure")
        expected=max(lower,min(f,upper))
        need(ratio(new[6+i])==expected,"Exact interval projection")
        need(square<=ratio(new[6+i])<=-d,"Conditional moment feasibility")
        need(ratio(new[8+i])==2*cd,"Shared second row comes from stored d")
        math_mask|=(1<<(2*i)) if f<square else 0
        math_mask|=(1<<(2*i+1)) if f>-d else 0
    need(all(w==0 for w in new if ratio(w)==0),"All candidate zeros canonical")
    mask,count,byte_count=difference(before,after[SCRATCH:SCRATCH+48])
    need((header[4],header[6],header[7])==(mask,count,byte_count),"Actual candidate word/byte changes")
    need(header[5]==math_mask,"Original moment violation mask")
    return {"coordinates":2,"changed_words":count,"changed_bytes":byte_count,
            "exact_full_matrix_L1":str(sum(abs(ratio(x)-ratio(y)) for x,y in zip(old,new)))}

def main():
    started=time.monotonic()
    resource.setrlimit(resource.RLIMIT_CPU,(10,10))
    resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,256*1024**2))
    resource.setrlimit(resource.RLIMIT_FSIZE,(2*1024**2,2*1024**2))
    def alarm(sig,frame):raise TimeoutError("15-second guard worker deadline")
    signal.signal(signal.SIGALRM,alarm);signal.signal(signal.SIGTERM,alarm)
    signal.setitimer(signal.ITIMER_REAL,max(0.001,15-(time.monotonic()-started)))
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--admission",type=Path,required=True)
    parser.add_argument("--admission-sha256",required=True)
    args=parser.parse_args()
    need(platform.system()=="Linux" and platform.machine().lower() in ("x86_64","amd64") and sys.byteorder=="little","Host ABI domain")
    ar=args.admission.read_bytes()
    need(digest(ar)==args.admission_sha256,"Admission digest")
    a=json.loads(ar)
    need(a["schema"]=="hepta.moment-guard-c1.execution-admission.v1" and a["admitted"] is True,"New explicit execution admission")
    need(a["execution_id"]==EXECUTION_ID and a["production_adoption_count"]==0,"Execution identity")
    need(a["native_calls"]==101 and a["worker_seconds"]==15 and a["outer_seconds"]==20 and a["kill_grace_seconds"]==2,"Fixed resource/call contract")
    need(a["python_version"]==sys.version and a["byteorder"]==sys.byteorder,"New actual environment binding")
    fr=(ROOT/"SOURCE_FREEZE.json").read_bytes()
    need(digest(fr)==a["source_freeze_sha256"],"Source freeze")
    freeze=json.loads(fr)
    need(freeze["schema"]=="hepta.moment-guard-c1.draft-source-freeze.v1","Source freeze schema")
    indexed={x["path"]:x for x in freeze["files"]}
    need(len(indexed)==len(freeze["files"]),"Unique frozen paths")
    for desc in freeze["files"]:bound(desc)
    fixtures=json.loads(bound(indexed["PRESPECIFIED_FIXTURES.json"]))
    environment=json.loads(bound(a["environment_metadata"]))
    need(environment["schema"]=="hepta.moment-guard-c1.environment.v1"
         and environment["python_version"]==sys.version and environment["system"]==platform.system()
         and environment["machine"].lower()==platform.machine().lower()
         and environment["byteorder"]==sys.byteorder,"Consumed actual environment metadata")
    library=bound(a["library"])
    need(len(library)<=1024**2,"ELF byte budget")
    review=json.loads(bound(a["final_independent_review"]))
    need(review["schema"]=="hepta.moment-guard-c1.final-source-review.v1" and review["review_pass"] is True and review["source_freeze_sha256"]==digest(fr)
         and review["library_sha256"]==digest(library) and review["execution_id"]==EXECUTION_ID
         and review["environment_metadata_sha256"]==a["environment_metadata"]["sha256"],"Final independent review")
    build=json.loads(bound(a["build_receipt"]))
    need(build["schema"]=="hepta.moment-guard-c1.build-preparation.v1" and build["status"]=="built_not_executed" and build["target_elf_load_attempts"]==0 and build["target_elf_loads_completed"]==0
         and build["artifact"]["sha256"]==digest(library)
         and build["source_freeze_sha256"]==digest(fr),"New no-load build receipt")
    out=ROOT/"actual_once";out.mkdir(exist_ok=False)
    durable(out/"ADMISSION_CONSUMED.json",ar);durable(out/"SOURCE_FREEZE_CONSUMED.json",fr)
    write_json(out/"INTENT.json",{"execution_id":EXECUTION_ID,"native_calls_planned":101,
        "source_freeze_sha256":digest(fr),"library_sha256":digest(library),
        "pid":os.getpid(),"pgid":os.getpgrp(),"production_adoption_count":0})
    result={"schema":"hepta.moment-guard-c1.actual-result.v1","status":"running",
        "execution_id":EXECUTION_ID,"qualification_pass":False,"native_call_attempts":0,
        "native_call_returns":0,"target_elf_load_attempts":0,"target_elf_loads_completed":0,
        "candidate_certificates":0,"coordinate_certificates":0,
        "host_emergency_restores":0,"completed_scenarios":[],"production_adoption_count":0,
        "model_calls":0,"head_dot_calls":0,"ndu_calls":0,"training_steps":0,
        "reference_law_solves":0,"new_samples":0}

    active=None
    try:
        import ctypes
        class Guarded:
            def __init__(self,raw,canary):
                self.raw=raw;self.guard=bytes([canary])*16
                self.initial=self.guard+raw+self.guard
                self.memory=ctypes.create_string_buffer(self.initial,len(self.initial))
                self.allocation=ctypes.addressof(self.memory);self.address=self.allocation+16
            def image(self):return ctypes.string_at(self.allocation,len(self.initial))
            def data(self):return ctypes.string_at(self.address,len(self.raw))
            def intact(self):
                x=self.image();return x[:16]==self.guard and x[-16:]==self.guard
        result["target_elf_load_attempts"]+=1
        dll=ctypes.CDLL(str(ROOT/a["library"]["path"]),mode=ctypes.RTLD_LOCAL)
        result["target_elf_loads_completed"]+=1
        kernel=dll.moment_guard_c1
        kernel.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3
        kernel.restype=ctypes.c_uint64

        def new_context(parent_bytes,target_bytes=None):
            p=Guarded(parent_bytes,0x91)
            s=Guarded(bytes(128)+(parent_bytes if target_bytes is None else target_bytes)+bytes(48),0xB7)
            return {"parent":p,"state":s,"target_address":s.address+TARGET}

        def invoke(ctx,label,mode,budget,expected,command_length=16,alias=False):
            p,s=ctx["parent"],ctx["state"]
            command=Guarded(struct.pack("<2Q",mode,budget),0x73)
            ranges=sorted((x.allocation,x.allocation+len(x.initial)) for x in (p,command,s))
            need(all(x[1]<=y[0] for x,y in zip(ranges,ranges[1:])),"Distinct real guarded allocations")
            before=s.data();before_target=before[TARGET:TARGET+48]
            parent_pointer=ctx["target_address"] if alias else p.address
            sequence=result["native_call_attempts"]
            need(sequence<101,"Hard native call count")
            write_json(out/f"CALL_{sequence:03d}_INTENT.json",{
                "label":label,"mode":mode,"budget_words":budget,"expected_abi_core":list(expected),
                "actual_parent_argument_address":str(parent_pointer),"parent_argument_length":48,
                "command_length":command_length,"alias_test":alias,"target_address":str(ctx["target_address"]),
                "target_before_sha256":digest(before_target),"parent_snapshot_sha256":digest(p.raw)})
            result["native_call_attempts"]+=1
            returned=int(kernel(parent_pointer,48,command.address,command_length,s.address,STATE_BYTES))
            result["native_call_returns"]+=1
            after=s.data();abi,core=returned>>32,returned&0xffffffff
            record={"label":label,"return_u64":str(returned),"abi_status":abi,"core_status":core,
                "target_address":str(s.address+TARGET),"target_same_allocation":ctypes.addressof(s.memory)==s.allocation,
                "target_before_sha256":digest(before_target),"target_after_sha256":digest(after[TARGET:TARGET+48]),
                "parent_unchanged":p.image()==p.initial,"command_unchanged":command.image()==command.initial,
                "state_canaries_intact":s.intact(),"state_output_hex":after.hex()}
            write_json(out/f"CALL_{sequence:03d}_RETURN.json",record)
            need(record["target_same_allocation"] and s.address+TARGET==ctx["target_address"],"Stable target address")
            need(record["parent_unchanged"] and record["command_unchanged"] and record["state_canaries_intact"],"Borrowed-input and canary invariants")
            need((abi,core)==expected,"Unexpected native refusal or result")
            if abi or core in (3,4):
                need(after==before,"ABI/length/command rejection must touch no bytes")
                return None
            h=struct.unpack("<16Q",after[:128])
            need(h[:4]==(MAGIC,1,mode,core) and h[15]==0,"Current intent/header binding")
            need(h[12]==int(before_target==p.raw) and h[13]==int(after[TARGET:TARGET+48]==p.raw),"Parent-match reporting")
            if mode==0 and core in (0,1) or mode==1 and core in (0,7):
                certificate=verify_candidate(before_target,after,h)
                result["candidate_certificates"]+=1;result["coordinate_certificates"]+=2
                write_json(out/f"CALL_{sequence:03d}_CERTIFICATE.json",certificate)
                if mode==0:
                    need(core==(1 if h[6] else 0) and h[14]==0,"Guard status matches exact changed words")
                    need(after[TARGET:TARGET+48]==before_target,"Guard cannot edit target")
                elif core==7:
                    need(h[6]>budget and h[14]==0 and after[TARGET:TARGET+48]==before_target,"Budget refusal unchanged")
                else:
                    need(h[6]<=budget and h[14]==1 and after[TARGET:TARGET+48]==after[SCRATCH:SCRATCH+48],"Committed full candidate")
            elif mode==2 and core==2:
                d=difference(before_target,p.raw)
                need((h[4],h[6],h[7])==d and h[5]==0 and h[8:12]==(0,0,0,0),"Raw restore accounting")
                need(h[14]==1 and after[TARGET:TARGET+48]==p.raw,"Exact native restore including signed zeros")
            else:
                need(core in (5,6) and h[14]==0 and after[TARGET:TARGET+48]==before_target,"Refusal cannot change target")
            return h

        def routine(case,budget=None,suffix=""):
            nonlocal active
            raw=from_words(case["parent"])
            projected=None if case["projected"] is None else from_words(case["projected"])
            active=new_context(raw)
            limit=case["budget_words"] if budget is None else budget
            initial=6 if projected is None else (1 if projected!=raw else 0)
            project=6 if projected is None else (7 if difference(raw,projected)[1]>limit else 0)
            final_after_project=initial if project else 0
            name=case["id"]+suffix
            first=invoke(active,name+"/guard_before",0,limit,(0,initial))
            invoke(active,name+"/project",1,limit,(0,project))
            need(active["state"].data()[TARGET:TARGET+48]==(projected if project==0 else raw),"Prespecified projected/unchanged bytes")
            invoke(active,name+"/guard_after",0,limit,(0,final_after_project))
            invoke(active,name+"/restore",2,limit,(0,2))
            last=invoke(active,name+"/guard_restored",0,limit,(0,initial))
            need(first==last and active["state"].data()[TARGET:TARGET+48]==raw,"Same-target byte and guard-output restore")
            result["completed_scenarios"].append(name)
            active=None

        need(len(fixtures["cases"])==18 and fixtures["schedule"]["total_native_calls_on_full_success"]==101,"Frozen schedule")
        for case in fixtures["cases"]:routine(case)
        first_case=fixtures["cases"][0]
        routine(first_case,budget=0,suffix="/zero_budget")
        raw=from_words(first_case["parent"])
        stale=list(first_case["parent"]);stale[6]="3c23d70b"
        active=new_context(raw,from_words(stale))
        invoke(active,"stale/project",1,8,(0,5))
        invoke(active,"stale/restore",2,8,(0,2))
        invoke(active,"stale/guard_restored",0,8,(0,1))
        need(active["state"].data()[TARGET:TARGET+48]==raw,"Stale-target rollback")
        result["completed_scenarios"].append("stale_target")
        active=None
        active=new_context(raw)
        invoke(active,"boundary/command_length",0,8,(0,3),command_length=15)
        invoke(active,"boundary/unknown_mode",3,8,(0,4))
        invoke(active,"boundary/live_alias",0,8,(4,0),alias=True)
        need(active["state"].data()[TARGET:TARGET+48]==raw,"Boundary target unchanged")
        result["completed_scenarios"].append("boundary_contract")
        active=None

        need(result["target_elf_load_attempts"]==result["target_elf_loads_completed"]==1,"Exactly one prescribed target ELF load")
        need(result["native_call_attempts"]==result["native_call_returns"]==101,"Exactly prescribed native calls")
        need(result["candidate_certificates"]==53 and result["coordinate_certificates"]==106,"Certificate accounting")
        for desc in freeze["files"]:bound(desc)
        need((ROOT/"SOURCE_FREEZE.json").read_bytes()==fr,"Freeze manifest unchanged after native calls")
        result["source_freeze_before_after_identity_pass"]=True
        need(bound(a["library"])==library and digest(args.admission.read_bytes())==args.admission_sha256,"Immutable source/input/library")
        bound(a["final_independent_review"]);bound(a["build_receipt"]);bound(a["environment_metadata"])
        need(time.monotonic()-started<15,"Worker deadline before qualification")
        result["control_flow_derived_success_counts"]={
            "guard_requests":58,"project_requests":20,"restore_requests":20,"boundary_rejections":3,
            "project_target_copies":12,"restore_target_copies":20,
            "target_bytes_written":1536,"scratch_bytes_written":2544,"report_bytes_written":12544,
            "native_payload_bytes_read":21216,"native_payload_bytes_written":16624,
            "domain_inspected_f32_words":924,"ceil_square_c1_calls":106,
            "hardware_instrumented":False}
        result["status"]="completed";result["qualification_pass"]=True
    except BaseException as exc:
        result.update(status="failed",qualification_pass=False,error_type=type(exc).__name__,
                      error=str(exc),traceback=traceback.format_exc())
        raise
    finally:
        # Emergency host cleanup is distinct from planned native RESTORE calls.
        # A killed process cannot promise this path, but never owned production buffers.
        if active is not None:
            p,s=active["parent"],active["state"]
            if s.data()[TARGET:TARGET+48]!=p.raw:
                ctypes.memmove(active["target_address"],p.raw,48)
                result["host_emergency_restores"]+=1
            result["last_live_target_equals_parent_after_cleanup"]=s.data()[TARGET:TARGET+48]==p.raw
        result["elapsed_body_seconds"]=time.monotonic()-started
        usage=resource.getrusage(resource.RUSAGE_SELF)
        result["resource_usage"]={"cpu_user":usage.ru_utime,"cpu_system":usage.ru_stime,"maxrss_kib":usage.ru_maxrss}
        result["scope"]="Only synthetic C=1 F32 guard/projection/restore; no neural or trading efficacy."
        write_json(out/"RESULT.json",result)
    need(time.monotonic()-started<15,"Deadline including durable result")
    signal.setitimer(signal.ITIMER_REAL,0)
    print(json.dumps({"status":result["status"],"native_call_returns":result["native_call_returns"],
                      "qualification_pass":result["qualification_pass"],"production_adoption_count":0}))

if __name__=="__main__":main()
