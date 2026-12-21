"""Prepared existing PRICE F32 apply/undo. No execution without separate release.
Reuses the qualified ELF. Does not compile, run a model, or install a candidate.
"""
from pathlib import Path
import argparse, ctypes, hashlib, json, os, platform, resource, signal, struct, sys, time, traceback

EVENT="wsp4e1f-price-existing-direct-f32-apply-undo-20261221-r1"
EXPORT="hia_f32_scatter_undo_v1"
COUNTS={k:0 for k in [
 "native_ELF_load_intents","native_ELF_loads_returned","native_call_intents","native_calls_returned",
 "apply_intents","undo_intents","reference_evaluate_calls","fenv_reads","runtime_handle_acquisitions",
 "parent_guard_calls","frozen_checkpoint_full_reads","candidate_full_byte_comparisons",
 "restored_source_full_byte_comparisons","private_adapter_outputs_written",
 "compile_calls","fixture27_calls","model_forwards","fit_calls","gradient_updates",
 "production_or_live_checkpoint_writes","quality_evaluations"]}
def need(x,msg):
    if not x: raise ValueError(msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def enc(x):return (json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def save(p,b):
    need(len(b)<=1<<20,"single output byte cap")
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
def jsave(p,x):save(p,enc(x))
def log(out,x):
    with (out/"ATTEMPTS.jsonl").open("ab") as f:f.write(enc(x));f.flush();os.fsync(f.fileno())
def pin(path,spec):
    p=Path(path);a=p.lstat()
    need(p.is_file() and not p.is_symlink() and a.st_nlink==1,"regular singly-linked input")
    need(a.st_size==spec["bytes"] and a.st_size<=32<<20,"input size")
    raw=p.read_bytes();b=p.stat()
    need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==
         (b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns),"stable input stat")
    need(len(raw)==spec["bytes"] and sha(raw)==spec["sha256"],"input SHA256")
    return raw
def check_inputs(p):
    root=Path(p["preparation_root"]);cache={}
    for row in p["source_files"]+p["input_files"]:
        rel=Path(row["path"]);need(not rel.is_absolute() and ".." not in rel.parts,"relative input")
        cache[row["path"]]=pin(root/rel,row)
        if row["path"] in ["inputs/source.safetensors","inputs/direct_unprotected.safetensors"]:
            COUNTS["frozen_checkpoint_full_reads"]+=1
    for row in p["host_files"].values():pin(row["path"],row)
    return cache
def validate_packet(raw,source,candidate,plan):
    off=plan["unchanged_header_bytes"];n=plan["word_count"];k=plan["record_count"]
    need(len(source)==len(candidate)==9988 and off==472 and source[:off]==candidate[:off],"full container header")
    need(sha(source)==plan["source"]["sha256"] and sha(candidate)==plan["candidate"]["sha256"],"complete source/candidate identities")
    h=struct.unpack("<8Q",raw[:64])
    need(h==(int.from_bytes(b"HF32SC01","little"),1,n,k,0,n,0,0),"eight complete u64 fields")
    need(raw[64:96]==bytes.fromhex(sha(source)) and raw[96:128]==bytes.fromhex(sha(candidate)),"host binds both identity fields")
    need(n==2379 and k==769 and len(raw)==128+16*k+4*n,"exact original word and record counts")
    need(raw[128+16*k:]==source[off:],"packet source is exact complete tensor payload")
    sw=struct.unpack("<"+"I"*n,source[off:]);cw=struct.unpack("<"+"I"*n,candidate[off:])
    rows=[struct.unpack_from("<QII",raw,128+16*i) for i in range(k)]
    diff=[(i,a,b) for i,(a,b) in enumerate(zip(sw,cw)) if a!=b]
    need(rows==diff,"all and only actual changed words, sorted, original before values")
    need(all((a&0x7f800000)!=0x7f800000 and (b&0x7f800000)!=0x7f800000 for _,a,b in rows),"selected original and replacement finite bits")
    header=json.loads(source[8:off]);intervals=[]
    for t in plan["tensors"]:
        d=header[t["name"]];need(d["dtype"]=="F32" and d["shape"]==t["shape"],"tensor schema")
        need(d["data_offsets"]==[t["payload_start_bytes"],t["payload_end_bytes"]],"tensor offsets")
        intervals.append((d["data_offsets"][0],d["data_offsets"][1],t["name"]))
    intervals.sort();need(len(intervals)==6 and intervals[0][0]==0 and intervals[-1][1]==4*n and
         all(intervals[i][1]==intervals[i+1][0] for i in range(5)),"six tensors cover original payload exactly")
    changed={name:sum(a//4<=i<b//4 for i,_,_ in rows) for a,b,name in intervals}
    need(changed["model.scorer.3.A"]==768 and changed["model.scorer.3.B"]==1 and
         sum(changed.values())==769,"only declared scorer3 factors changed")
    return rows
class Guarded:
    def __init__(self,raw):
        self.n=len(raw);self.array=(ctypes.c_ubyte*(self.n+64))()
        self.array[:32]=bytes([0x69])*32;self.array[32:32+self.n]=raw;self.array[32+self.n:]=bytes([0x96])*32
        self.pointer=ctypes.cast(ctypes.byref(self.array,32),ctypes.c_void_p)
    def bytes(self):return bytes(self.array[32:32+self.n])
    def valid(self):return bytes(self.array[:32])==bytes([0x69])*32 and bytes(self.array[32+self.n:])==bytes([0x96])*32
def setup(p,parent):
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"isolated no-site bytecode disabled")
    need(os.getppid()==parent and parent>1,"live owned parent before guard")
    COUNTS["runtime_handle_acquisitions"]+=1
    libc=ctypes.CDLL(p["host_files"]["libc"]["path"],use_errno=True)
    COUNTS["parent_guard_calls"]+=1;need(libc.prctl(1,signal.SIGKILL,0,0,0)==0,"parent death guard")
    need(os.getppid()==parent,"same parent after guard")
    need(platform.system()=="Linux" and platform.machine()=="x86_64" and sys.byteorder=="little" and ctypes.sizeof(ctypes.c_void_p)==8,"Linux x86_64 LP64")
    need(str(Path(sys.executable).resolve())==p["host_files"]["python"]["path"],"frozen Python")
    need(os.sched_getaffinity(0)=={p["cpu"]},"single core affinity")
    for name,values in [("CPU",(10,11)),("AS",(256<<20,256<<20)),("FSIZE",(1<<20,1<<20)),("CORE",(0,0))]:
        need(resource.getrlimit(getattr(resource,"RLIMIT_"+name))==values,"worker resource "+name)
    need(str(Path(ctypes.__file__).resolve())==p["host_files"]["ctypes_python"]["path"],"ctypes source")
    for module,key in [("_ctypes","ctypes_extension"),("_struct","struct_extension")]:
        need(str(Path(sys.modules[module].__file__).resolve())==p["host_files"][key]["path"],"ABI extension "+module)
    def alarm(sig,frame):raise TimeoutError("fixed worker wall20")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(20)
def run_core(p,out,cache):
    root=Path(p["preparation_root"]);sys.path.insert(0,str(root/"source"))
    import f32_reference
    need(sha(Path(f32_reference.__file__).read_bytes())==p["reference_sha256"],"original unchanged reference")
    source=cache["inputs/source.safetensors"];candidate=cache["inputs/direct_unprotected.safetensors"]
    raw=cache["inputs/forward.packet.bin"];expected=cache["inputs/forward.expected.bin"]
    plan=json.loads(cache["preparation/EXACT_BYTE_PLAN.json"]);records=validate_packet(raw,source,candidate,plan)
    quality=json.loads(cache["inputs/EXISTING_CANDIDATE_QUALITY.json"])
    need(quality["label"]=="FIXED_EXISTING_CANDIDATE_QUALITY_NOT_ADMITTED" and
         quality["candidate"]["artifact_sha256"]==sha(candidate) and quality["candidate"]["correct"]==28 and
         quality["candidate"]["point_drift"]["PRICE_eps8_failed_rows"]==480,"retain original negative quality label")
    old=json.loads(cache["inputs/ORIGINAL_27CASE_RESULT.json"])
    need(old["status"]=="COMPLETE_ARTIFICIAL_ABI_ONLY" and old["counts"]["native_calls_returned"]==27 and
         old["functional"]["kernel_sha256"]==p["kernel_sha256"],"same previously qualified ELF identity")
    initial=bytes([0xa5])*plan["output_bytes"]
    COUNTS["reference_evaluate_calls"]+=1
    rs,re=f32_reference.evaluate(raw,initial);need(rs==0 and re==expected,"reference exact forward output")
    log(out,{"phase":"ELF_load_intent","sha256":p["kernel_sha256"],"prior_qualification_native_calls_not_repeated":27})
    COUNTS["native_ELF_load_intents"]+=1
    loaded=ctypes.CDLL(str(root/"kernel/f32_sparse_scatter_undo.so"),mode=os.RTLD_NOW|os.RTLD_LOCAL)
    COUNTS["native_ELF_loads_returned"]+=1
    fn=getattr(loaded,EXPORT);fn.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t];fn.restype=ctypes.c_uint64
    COUNTS["runtime_handle_acquisitions"]+=1
    libm=ctypes.CDLL(p["host_files"]["libm"]["path"],mode=os.RTLD_NOW|os.RTLD_LOCAL)
    get_env=libm.fegetenv;get_env.argtypes=[ctypes.c_void_p];get_env.restype=ctypes.c_int
    def fenv():
        buf=Guarded(bytes(p["fenv_bytes"]));need(get_env(buf.pointer)==0 and buf.valid(),"complete fenv read")
        COUNTS["fenv_reads"]+=1;return buf.bytes()
    def native_call(name,packet,expected_output):
        ib=Guarded(packet);ob=Guarded(initial)
        need(ib.pointer.value+ib.n<=ob.pointer.value or ob.pointer.value+ob.n<=ib.pointer.value,"disjoint owned buffers")
        COUNTS[name+"_intents"]+=1
        log(out,{"phase":name+"_native_intent","packet_sha256":sha(packet),"counts":dict(COUNTS)})
        COUNTS["native_call_intents"]+=1
        before=fenv()
        status64=fn(ib.pointer,ib.n,ob.pointer,ob.n)
        COUNTS["native_calls_returned"]+=1
        after=fenv()
        result=ob.bytes();save(out/(name+".actual.bin"),result)
        row={"operation":name,"packed_u64_status":status64,"ABI_status_high32":status64>>32,"core_status_low32":status64&0xffffffff,
             "input_unchanged":ib.bytes()==packet,"input_canaries_intact":ib.valid(),"output_canaries_intact":ob.valid(),
             "complete_fenv_unchanged":before==after,"fenv_before_hex":before.hex(),"fenv_after_hex":after.hex(),
             "actual_equals_reference_and_frozen_expected":result==expected_output,"output_sha256":sha(result),
             "rejection_output_unchanged":None if status64==0 else result==initial}
        row["passed"]=status64==0 and all(row[k] for k in ["input_unchanged","input_canaries_intact","output_canaries_intact","complete_fenv_unchanged","actual_equals_reference_and_frozen_expected"])
        jsave(out/(name+".RESULT.json"),row);log(out,{"phase":name+"_native_return","passed":row["passed"],"counts":dict(COUNTS)})
        need(row["passed"],"first failed actual native call stops, no retry")
        return result,row
    applied,forward_receipt=native_call("apply",raw,expected)
    off=plan["unchanged_header_bytes"];extent=plan["payload_bytes"]
    applied_container=source[:off]+applied[:extent];COUNTS["candidate_full_byte_comparisons"]+=1
    need(applied_container==candidate and sha(applied_container)==plan["candidate"]["sha256"],"all9988 bytes equal exact old candidate")
    save(out/"applied.safetensors",applied_container);COUNTS["private_adapter_outputs_written"]+=1
    inverse=f32_reference.inverse_packet(raw,applied)
    need(inverse[64:128]==raw[64:128] and struct.unpack("<8Q",inverse[:64])[6]==1,"inverse direction and host identity field retention")
    need(inverse[128:128+16*plan["record_count"]]==applied[extent:] and inverse[128+16*plan["record_count"]:]==applied[:extent],"undo uses actual returned records and actual edited bytes")
    save(out/"inverse.packet.bin",inverse)
    COUNTS["reference_evaluate_calls"]+=1
    rs,expected_undo=f32_reference.evaluate(inverse,initial)
    need(rs==0 and expected_undo==source[off:]+cache["inputs/record_table.bin"],"reference exact inverse payload and returned forward records")
    restored,inverse_receipt=native_call("undo",inverse,expected_undo)
    restored_container=source[:off]+restored[:extent];COUNTS["restored_source_full_byte_comparisons"]+=1
    need(restored_container==source and sha(restored_container)==plan["source"]["sha256"],"all9988 bytes restore original SHA")
    save(out/"restored.safetensors",restored_container);COUNTS["private_adapter_outputs_written"]+=1
    need(COUNTS["native_calls_returned"]==2 and COUNTS["native_ELF_loads_returned"]==1 and
         COUNTS["reference_evaluate_calls"]==2 and COUNTS["fenv_reads"]==4,"exact two-call contract")
    need(not any(m.split(".")[0] in {"numpy","torch","scipy","jax","tensorflow"} for m in sys.modules),"no numeric model framework")
    return {"source_sha256":sha(source),"candidate_sha256":sha(candidate),"restored_sha256":sha(restored_container),
        "complete_container_bytes":len(source),"native_payload_words":plan["word_count"],"changed_records":len(records),
        "all9988_candidate_bytes_equal":True,"all9988_source_bytes_restored":True,
        "forward":forward_receipt,"inverse":inverse_receipt,
        "old_quality_not_admitted":True,"new_quality_or_model_evaluation":False,
        "kernel_checks_64_identity_field_semantics":False,"host_binds_full_container_and_record_identities":True,
        "kernel_checks_global_model_structure":False,"full_model_atomic_transaction_qualified":False}
def main(protocol,expected,release,release_sha,parent):
    raw=Path(protocol).read_bytes();need(sha(raw)==expected,"protocol SHA")
    p=json.loads(raw);rb=Path(release).read_bytes();need(sha(rb)==release_sha,"root release SHA")
    r=json.loads(rb);need(p["event_key"]==EVENT and p["status"]=="FROZEN_REQUIRES_SEPARATE_RELEASE","fixed independent event")
    need(r["approved"] is True and r["event_key"]==EVENT and r["protocol_sha256"]==expected,"explicit root release")
    need(str(Path(__file__).resolve().parent)==str(Path(p["preparation_root"])/"source"),"fixed source root")
    out=Path(p["execution_root"])/"worker";out.mkdir(mode=0o700,exist_ok=False)
    wall=time.monotonic();cpu=time.process_time()
    result={"schema":"hepta.price.existing-native-F32-transaction.v1","event_key":EVENT,"protocol_sha256":expected,"status":"INCOMPLETE",
            "automatic_retry":False,"quality_admission":False,"production_eligible":False}
    jsave(out/"RUN_STARTED.json",{"event_key":EVENT,"counts":dict(COUNTS),"original_live_files_will_not_be_written":True})
    try:
        cache=check_inputs(p);setup(p,parent);result["functional"]=run_core(p,out,cache)
        result["status"]="COMPLETE_EXISTING_PRICE_BYTES_ONLY"
    except BaseException as e:
        result["status"]="FAILED_PRESERVED_NO_RETRY";result["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
    finally:
        try:check_inputs(p);result["input_identity_recheck_error"]=None
        except BaseException as e:result["input_identity_recheck_error"]=str(e);result["status"]="FAILED_PRESERVED_NO_RETRY"
        signal.alarm(0);ru=resource.getrusage(resource.RUSAGE_SELF)
        result.update(counts=dict(COUNTS),worker_CPU_before_receipt=time.process_time()-cpu,worker_wall_before_receipt=time.monotonic()-wall,peak_RSS_bytes=ru.ru_maxrss*1024)
        jsave(out/"RESULT.json",result)
    print(json.dumps({"status":result["status"],"counts":COUNTS}),flush=True)
    return 0 if result["status"]=="COMPLETE_EXISTING_PRICE_BYTES_ONLY" else 2
if __name__=="__main__":
    ap=argparse.ArgumentParser()
    for name in ["protocol","expected","release","release-sha"]:ap.add_argument("--"+name,required=True)
    ap.add_argument("--parent",type=int,required=True);a=ap.parse_args()
    sys.exit(main(a.protocol,a.expected,a.release,a.release_sha,a.parent))

