"""One fixed saved-H policy transfer, 7 qualified head +7 argmax calls; no build."""
from pathlib import Path
import ctypes, datetime, json, os, platform, resource, struct, sys, time, traceback
ROOT=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(ROOT))
from io_support import Guarded, canonical, need, parse, pin_read, sha, stable_read, write_new
from transfer_integrity import check_closure
KEY="wsp601614-quantized13452-native-policy-transfer-20261220-v1"
START=time.monotonic()
OUT=None
PROTOCOL=None
COUNTERS={"target_load_intents":0,"target_loads_returned":0,"native_call_intents":0,
          "native_calls_returned":0,"head_calls":0,"argmax_calls":0,"head_rows":0,"argmax_rows":0,
          "fegetenv_intents":0,"fegetenv_returns":0,"fesetenv_intents":0,"fesetenv_returns":0,
          "process_global_handle_acquisitions":0,"compiler_calls":0,"model_body_calls":0,
          "head_reference_calls":0,"host_argmax_calls":0,"H_recomputations":0,"Actor_calls":0,
          "DP_calls":0,"optimizer_calls":0,"training_steps":0,"parameter_roundings":0,
          "weight_patch_calls":0,"owner_publications":0,"MCP_calls":0}
def save(name,value):
    raw=canonical(value)+b"\n";write_new(OUT/name,raw)
    return {"path":name,"bytes":len(raw),"sha256":sha(raw)}
def save_bytes(name,raw):
    write_new(OUT/name,raw);return {"path":name,"bytes":len(raw),"sha256":sha(raw)}
def log(value):
    with (OUT/"ATTEMPTS.jsonl").open("ab") as f:
        f.write(canonical(value)+b"\n");f.flush();os.fsync(f.fileno())
def host_check(p):
    need(platform.system()=="Linux" and platform.machine()=="x86_64" and sys.byteorder=="little","Linux x86_64 little endian")
    need(ctypes.sizeof(ctypes.c_void_p)==ctypes.sizeof(ctypes.c_long)==ctypes.sizeof(ctypes.c_size_t)==8,"LP64")
    need(sys.flags.isolated==sys.flags.no_site==1,"isolated no-site")
    need(str(Path(sys.executable).resolve())==p["host_files"]["python"]["path"],"actual interpreter")
    need(os.sched_getaffinity(0)=={p["cpu"]} and os.getpriority(os.PRIO_PROCESS,0)==p["nice"]==15,"CPU8/nice15")
    need(resource.getrlimit(resource.RLIMIT_CPU)==(30,30),"CPU30")
    need(resource.getrlimit(resource.RLIMIT_AS)==(512<<20,512<<20),"AS512MiB")
    need(resource.getrlimit(resource.RLIMIT_FSIZE)==(8<<20,8<<20) and resource.getrlimit(resource.RLIMIT_CORE)==(0,0),"bounded files/no core")
    need(p["execution_key"]==KEY and p["preparation_root"]==str(ROOT),"fixed task/root")
    need(str(OUT)==str(Path(p["execution_root"])/"worker"),"fixed output")
    need(not any(k.startswith("HEPTA_HIA_") for k in os.environ),"no HIA overrides")
    for name in sys.modules:
        need(not (name in {"numpy","scipy","torch","jax","tensorflow","hepta"} or name.startswith(("numpy.","scipy.","torch.","jax.","tensorflow.","hepta."))),"no scientific/compiler source import")
    return check_closure(p,ROOT)

class FloatEnvironment:
    def __init__(self):
        COUNTERS["process_global_handle_acquisitions"]+=1
        self.handle=ctypes.CDLL(None)
        self.get_function=self.handle.fegetenv;self.set_function=self.handle.fesetenv
        for f in (self.get_function,self.set_function):
            f.argtypes=[ctypes.c_void_p];f.restype=ctypes.c_int
    def get(self):
        need(COUNTERS["fegetenv_intents"]<42,"42 fenv read cap")
        raw=(ctypes.c_ubyte*32)();COUNTERS["fegetenv_intents"]+=1
        rc=self.get_function(ctypes.addressof(raw));COUNTERS["fegetenv_returns"]+=1
        need(rc==0,"fegetenv");value=bytes(raw)
        return value,struct.unpack_from("<I",value,28)[0]
    def restore(self,value):
        need(len(value)==32 and COUNTERS["fesetenv_intents"]<14,"14 fenv restore cap")
        raw=(ctypes.c_ubyte*32).from_buffer_copy(value);COUNTERS["fesetenv_intents"]+=1
        rc=self.set_function(ctypes.addressof(raw));COUNTERS["fesetenv_returns"]+=1;need(rc==0,"fesetenv")

def native_call(kind,batch,raw,output_bytes,function,environment):
    source=Guarded(raw);out=Guarded(b"\xa5"*output_bytes)
    a0,a1=source.pointer-32,source.pointer+source.size+32
    b0,b1=out.pointer-32,out.pointer+out.size+32
    need(a1<=b0 or b1<=a0,"disjoint live native allocations")
    need(COUNTERS["native_call_intents"]<14 and COUNTERS[kind+"_calls"]<7,"fixed7+7 call cap")
    log({"phase":"before_native_call","kind":kind,"batch":batch,"input_sha256":sha(raw),
         "input_bytes":len(raw),"output_bytes":output_bytes,
         "next_intent_number":COUNTERS["native_call_intents"]+1,
         "intent_is_not_a_confirmed_return":True,"counters":dict(COUNTERS)})
    before,bm=environment.get();start=time.monotonic()
    COUNTERS["native_call_intents"]+=1;COUNTERS[kind+"_calls"]+=1
    status=int(function(source.pointer,source.size,out.pointer,out.size));COUNTERS["native_calls_returned"]+=1
    after,am=environment.get();environment.restore(before);restored,rm=environment.get()
    result=out.data();unchanged=source.all()==source.before
    canaries=source.canaries() and out.canaries()
    receipt={"kind":kind,"batch":batch,"status":status,"input_sha256":sha(raw),
             "output":save_bytes("native_outputs/%02d_%s.bin"%(batch,kind),result),
             "readonly_input_unchanged":unchanged,"canaries_unchanged":canaries,
             "mxcsr_before":bm,"mxcsr_after":am,"mxcsr_restored":rm,
             "fenv_before_hex":before.hex(),"fenv_after_hex":after.hex(),"fenv_restored_hex":restored.hex(),
             "fenv_scope":"MXCSR equality, not whole32-byte fenv equality",
             "wall_seconds":time.monotonic()-start}
    receipt["passed"]=bool(status==0 and unchanged and canaries and bm==am==rm)
    log({"phase":"after_native_call","receipt":receipt,"counters":dict(COUNTERS)})
    return result,receipt

def main(p,protocol_raw):
    initial=host_check(p)
    binding=parse(pin_read(ROOT,p["data_binding"],131072))
    need(binding["passed"] is True and binding["key"]==KEY and binding["states"]==13452,"prepared exact saved inputs")
    need(binding["model_sha256"]=="57645267cdc92df5504804a9bfde44fe4debc46688fd70a45c58b8c591624156","one preselected quantized model")
    need(binding["frozen_F32_words_lifted_exactly"]==147 and binding["new_parameter_roundings"]==0,"identity of existing147 F32 words")
    need(binding["same_non_Q_literals"] and binding["same_Belief49_words"] and binding["same_fixed_terminal_words"]==40356,"non-Q/Belief/fixed outputs")
    need(binding["same_saved_fixed_F64_words"]==591888 and binding["fixed_terminal_old_native_domain_passed"],"same fixed law outputs and old domain")
    need(binding["source_state_partition_recomputed"] is False and binding["full_body_H_recomputed"] is False,"prior mapping reused")
    need(p["batches"]==binding["batches"] and len(p["batches"])==7,"frozen seven batches")
    expected_actions=pin_read(ROOT,p["expected_actions"],13452)
    expected_scores=pin_read(ROOT,p["expected_scores"],13452*48)
    expected_masks=pin_read(ROOT,p["expected_masks"],13452*8)
    need(len(expected_actions)==13452 and len(expected_scores)==645696 and len(expected_masks)==107616,"all expected extents")
    handles=[];functions={}
    for role,export in (("head","hia_saved_head_seq48_v1"),("argmax","hia_f64_first_legal_argmax_v1")):
        pin=p["kernels"][role];image=pin_read(ROOT,pin,1048576)
        log({"phase":"before_retained_ELF_load","role":role,"pin":pin,"counters":dict(COUNTERS)})
        need(COUNTERS["target_load_intents"]<2,"two retained ELF loads")
        COUNTERS["target_load_intents"]+=1
        handle=ctypes.CDLL(str(ROOT/pin["path"]),mode=os.RTLD_NOW|os.RTLD_LOCAL)
        COUNTERS["target_loads_returned"]+=1
        f=getattr(handle,export);f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint32
        handles.append(handle);functions[role]=f
    environment=FloatEnvironment();(OUT/"native_outputs").mkdir(mode=0o700)
    reports=[];batch_results=[];all_actions=bytearray();next_first=0
    changed_score_words=0;fixed_words=0
    try:
        for batch in p["batches"]:
            bi,n,first=batch["batch"],batch["rows"],batch["first"]
            need(first==next_first and bi==len(batch_results) and n==min(2048,13452-first),"contiguous frozen batch")
            wire=pin_read(ROOT,batch["head_wire"],1048576)
            need(struct.unpack_from("<8Q",wire)==(int.from_bytes(b"HFHEAD01","little"),1,n,49,3,424,147,0),"old head header")
            need(len(wire)==1240+424*n,"old head full extent")
            head_output,head_receipt=native_call("head",bi,wire,batch["head_output_bytes"],functions["head"],environment)
            reports.append(head_receipt);need(head_receipt["passed"],"native head failed; no retry")
            COUNTERS["head_rows"]+=n
            need(len(head_output)==48+56*n and struct.unpack_from("<6Q",head_output)==(int.from_bytes(b"HFARGM01","little"),1,n,6,56,0),"complete old argmax wire")
            for i in range(n):
                row=48+i*56;global_row=first+i;input_row=1240+i*424
                mask=head_output[row:row+8]
                need(mask==wire[input_row+416:input_row+424]==expected_masks[global_row*8:(global_row+1)*8],"copied exact legal mask")
                for action,source_offset in ((0,392),(4,400),(5,408)):
                    out_word=head_output[row+8+action*8:row+16+action*8]
                    need(out_word==wire[input_row+source_offset:input_row+source_offset+8]
                         ==expected_scores[(global_row*6+action)*8:(global_row*6+action+1)*8],"exact fixed terminal copy")
                    fixed_words+=1
                for action in (1,2,3):
                    changed_score_words+=head_output[row+8+action*8:row+16+action*8]!=expected_scores[(global_row*6+action)*8:(global_row*6+action+1)*8]
            actions,argmax_receipt=native_call("argmax",bi,head_output,batch["argmax_output_bytes"],functions["argmax"],environment)
            reports.append(argmax_receipt);need(argmax_receipt["passed"],"native argmax failed; no retry")
            COUNTERS["argmax_rows"]+=n
            need(len(actions)==n and all(a<6 for a in actions),"complete action bytes")
            for i,a in enumerate(actions):
                mask=struct.unpack_from("<Q",expected_masks,(first+i)*8)[0]
                need(mask&(1<<a),"actual native action remains legal")
            expected=expected_actions[first:first+n]
            mismatch=[first+i for i,(a,b) in enumerate(zip(actions,expected)) if a!=b]
            batch_results.append({"batch":bi,"first":first,"rows":n,"action_mismatch_count":len(mismatch),
                                  "mismatch_global_rows":mismatch,"native_actions_sha256":sha(actions),
                                  "expected_actions_sha256":sha(expected),"same_actions":actions==expected})
            all_actions.extend(actions);next_first+=n
            # A policy mismatch is a completed observation; finish the original
            # fixed seven batches without changing candidate or selecting new rows.
            log({"phase":"fixed_batch_complete","result":batch_results[-1],"counters":dict(COUNTERS)})
    finally:
        call_pin=save("CALL_RESULTS.json",reports)
        batch_pin=save("BATCH_RESULTS.json",batch_results)
    need(COUNTERS["native_call_intents"]==COUNTERS["native_calls_returned"]==14 and COUNTERS["head_calls"]==COUNTERS["argmax_calls"]==7,"exactly14 calls returned")
    need(COUNTERS["head_rows"]==COUNTERS["argmax_rows"]==next_first==len(all_actions)==13452,"all13452 rows exactly once")
    need(COUNTERS["fegetenv_intents"]==COUNTERS["fegetenv_returns"]==42 and COUNTERS["fesetenv_intents"]==COUNTERS["fesetenv_returns"]==14,"42/14 fenv calls")
    need(fixed_words==40356,"all fixed terminal words")
    actions_pin=save_bytes("NATIVE_ACTIONS_U8.bin",bytes(all_actions))
    mismatch=[i for i,(a,b) in enumerate(zip(all_actions,expected_actions)) if a!=b]
    worlds=[]
    for old in binding["worlds"]:
        first,n=old["first"],old["states"];observed=bytes(all_actions[first:first+n]);expected=expected_actions[first:first+n]
        worlds.append({"world":old["world"],"phase":old["phase"],"index":old["index"],"first":first,"states":n,
                       "same_actions":observed==expected,"action_mismatches":sum(a!=b for a,b in zip(observed,expected)),
                       "original_world":old["original_world"],"original_values":old["original_values"],
                       "fixed_output_raw_sha256":old["fixed_output_raw_sha256"]})
    world_pin=save("WORLD_POLICY_RESULTS.json",worlds)
    final=host_check(p);same=not mismatch
    return {"schema":"hepta.quantized13452.native-policy-transfer.result.v1","passed":same,
            "status":"ALL13452_SAVED_ACTIONS_IDENTICAL" if same else "FROZEN_CANDIDATE_NATIVE_POLICY_MISMATCH",
            "execution_key":KEY,"protocol_sha256":sha(protocol_raw),"model_sha256":binding["model_sha256"],
            "candidate_head196_raw_sha256":binding["candidate_head196_raw_sha256"],
            "hidden_raw_sha256":binding["hidden_raw_sha256"],"masks_bool_raw_sha256":binding["masks_bool_raw_sha256"],
            "native_calls":14,"states":13452,"worlds":33,"calls":call_pin,"batches":batch_pin,"world_results":world_pin,
            "all_actions":actions_pin,"expected_actions_sha256":sha(expected_actions),"all_actions_identical":same,
            "mismatch_global_rows":mismatch,"action_mismatch_count":len(mismatch),"fixed_terminal_words_equal":40356,
            "Q_score_word_differences_from_original_BLAS":changed_score_words,
            "all_score_bit_identity_required":False,"head_error_bound_evaluations":0,
            "original_33world_66law_values_inherited_by_policy_identity":same,
            "inherited_values_scope":"same saved H, original fixed outputs, complete masks/world/DAG/laws, preselected model and all-state action identity",
            "new_DP_evaluations":0,"same_non_Q_and_Belief49_bound":True,"existing_F32_words_lifted_exactly_before_run":147,
            "native_arithmetic":"F32 parameters widened exactly,48 sequential F64 mul/add from+0 then separate bias; first legal numeric maximum",
            "source_defined_F64_mul_add_ops":3914532,"source_defined_F32_widen_ops":1977444,
            "operation_counts_are_not_hardware_trace":True,"new_candidate_or_quantization":False,
            "complete_current_platform_body_forward_qualified":False,"actual_typed_weight_patch_executed":False,
            "owner_MCP_publication_qualified":False,"fresh_or_OOS_qualified":False,
            "global_NDU_objective_optimized":False,"NDU_quality_admission":False,"production_admission":False,
            "initial_closure":initial,"final_closure":final}

if __name__=="__main__":
    need(len(sys.argv)==4,"protocol path SHA unique worker output")
    protocol_path,protocol_sha256,output_path=sys.argv[1:]
    OUT=Path(output_path);OUT.mkdir(mode=0o700,exist_ok=False);code=1
    try:
        protocol_raw=stable_read(protocol_path,262144)
        need(sha(protocol_raw)==protocol_sha256,"reviewed protocol identity")
        PROTOCOL=parse(protocol_raw)
        save("WORKER_CLAIM.json",{"key":KEY,"protocol_sha256":protocol_sha256,"pid":os.getpid(),"ppid":os.getppid(),"argv":sys.argv})
        result=main(PROTOCOL,protocol_raw);code=0 if result["passed"] else 2
    except BaseException as error:
        result={"schema":"hepta.quantized13452.native-policy-transfer.result.v1","passed":False,
                "status":"NATIVE_TRANSFER_FAILED","error":repr(error),"traceback":traceback.format_exc(),
                "execution_key":KEY,"protocol_sha256":protocol_sha256,
                "original_33world_66law_values_inherited_by_policy_identity":False,
                "NDU_quality_admission":False,"production_admission":False}
    if PROTOCOL is not None:
        try:result["terminal_input_identity"]=host_check(PROTOCOL)
        except BaseException as error:
            result.update(passed=False,terminal_input_error=repr(error),original_33world_66law_values_inherited_by_policy_identity=False);code=1
    own=resource.getrusage(resource.RUSAGE_SELF);children=resource.getrusage(resource.RUSAGE_CHILDREN)
    if children.ru_utime!=0 or children.ru_stime!=0:
        result.update(passed=False,unexpected_child_CPU=True,original_33world_66law_values_inherited_by_policy_identity=False);code=1
    result.update(counters=dict(COUNTERS),own_CPU_seconds=own.ru_utime+own.ru_stime,
                  completed_child_CPU_seconds=children.ru_utime+children.ru_stime,
                  own_maxrss_KiB=own.ru_maxrss,completed_child_maxrss_KiB=children.ru_maxrss,
                  wall_seconds=time.monotonic()-START,affinity=sorted(os.sched_getaffinity(0)),
                  nice=os.getpriority(os.PRIO_PROCESS,0),automatic_retry=False,
                  completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    save("RESULT.json",result)
    print(json.dumps(result,sort_keys=True),flush=True)
    raise SystemExit(code)
