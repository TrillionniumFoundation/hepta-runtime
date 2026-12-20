"""Four retained native calls for two fixed saved-H Belief-only replacements."""
from pathlib import Path
from fractions import Fraction as F
import ctypes,datetime,json,mmap,os,platform,resource,struct,sys,time,traceback
ROOT=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(ROOT))
from io_support import PREFIX,SUFFIX,canonical,need,parse,sha,stable_read,write_new
from binding_integrity import KEY,N,ONE,EXP64,MAG64,check_closure,load_bound_data,load_references,read_pin
START=time.monotonic();OUT=None;PROTOCOL=None
TOTAL_OUTPUT_CAP=8384712;TERMINAL_RESERVE=262144;OUTPUT_BYTES=0
COUNTERS={"target_ELF_load_intents":0,"target_ELF_loads_returned":0,
 "native_call_intents":0,"native_calls_returned":0,"head_calls":0,"argmax_calls":0,
 "head_rows":0,"argmax_rows":0,"reference_head_intents":0,"reference_head_returns":0,
 "reference_interval_intents":0,"reference_interval_returns":0,
 "reference_error_upper_intents":0,"reference_error_upper_returns":0,
 "exact_saved_numeric_differences":0,"new_action_label_equalities":0,"saved_action_equalities":0,
 "fegetenv_intents":0,"fegetenv_returns":0,"fesetenv_intents":0,"fesetenv_returns":0,
 "anonymous_mappings":0,"mprotect_intents":0,"mprotect_returns":0,
 "process_global_handle_acquisitions":0,"reference_module_imports":0,
 "native_Q147_calls":0,"model_body_calls":0,"H_recomputations":0,"Actor_calls":0,
 "DP_calls":0,"law_evaluations":0,"compiler_calls":0,"source_generation_calls":0,
 "new_candidate_or_parameter_choice":0,"optimizer_calls":0,"training_steps":0,
 "weight_patch_calls":0,"owner_publications":0,"MCP_calls":0,"old_qualification_replays":0,
 "probe_calls":0,"scalar_helper_external_calls":0}

def output_budget(raw,terminal=False):
 global OUTPUT_BYTES
 need(len(raw)<=(131072 if terminal else 2<<20),"bounded complete output file")
 need(OUTPUT_BYTES+len(raw)<=TOTAL_OUTPUT_CAP-(0 if terminal else TERMINAL_RESERVE),"aggregate output with terminal reserve")
 OUTPUT_BYTES+=len(raw)

def save_bytes(name,raw,terminal=False):
 output_budget(raw,terminal);write_new(OUT/name,raw)
 return {"path":name,"bytes":len(raw),"sha256":sha(raw)}

def save(name,value,terminal=False):
 return save_bytes(name,canonical(value)+b"\n",terminal)

def log(value):
 raw=canonical(value)+b"\n";output_budget(raw)
 with (OUT/"ATTEMPTS.jsonl").open("ab") as f:f.write(raw);f.flush();os.fsync(f.fileno())

def fraction_record(value):
 return {"numerator":str(value.numerator),"denominator":str(value.denominator),"approximate":float(value)}

def host_check(p):
 need(platform.system()=="Linux" and platform.machine()=="x86_64" and sys.byteorder=="little","Linux x86_64 LE")
 need(ctypes.sizeof(ctypes.c_void_p)==ctypes.sizeof(ctypes.c_long)==ctypes.sizeof(ctypes.c_size_t)==8,"LP64")
 need(sys.flags.isolated==sys.flags.no_site==1,"isolated no-site")
 need(str(Path(sys.executable).resolve())==p["host_files"]["python"]["path"],"frozen interpreter")
 need(os.sched_getaffinity(0)=={p["cpu"]} and os.getpriority(os.PRIO_PROCESS,0)==p["nice"]==15,"one frozen CPU/nice15")
 need(resource.getrlimit(resource.RLIMIT_CPU)==(29,29) and resource.getrlimit(resource.RLIMIT_AS)==(512<<20,512<<20),"remaining CPU29/AS512MiB")
 need(resource.getrlimit(resource.RLIMIT_FSIZE)==(8<<20,8<<20) and resource.getrlimit(resource.RLIMIT_CORE)==(0,0),"FSIZE8MiB/no core")
 need(p["execution_key"]==KEY and p["preparation_root"]==str(ROOT) and str(OUT)==str(Path(p["execution_root"])/"worker"),"one closed execution")
 need(not any(k.startswith("HEPTA_HIA_") for k in os.environ),"no runtime overrides")
 for name in sys.modules:
  need(not (name in {"numpy","scipy","torch","jax","tensorflow","hepta"} or name.startswith(("numpy.","scipy.","torch.","jax.","tensorflow.","hepta."))),"no scientific body/compiler import")
 return check_closure(p,ROOT)

class HostFunctions:
 def __init__(self):
  need(COUNTERS["process_global_handle_acquisitions"]==0,"one process-global handle")
  COUNTERS["process_global_handle_acquisitions"]+=1
  self.handle=ctypes.CDLL(None)
  self.get_fn=self.handle.fegetenv;self.set_fn=self.handle.fesetenv
  for fn in (self.get_fn,self.set_fn):fn.argtypes=[ctypes.c_void_p];fn.restype=ctypes.c_int
  self.protect_fn=self.handle.mprotect
  self.protect_fn.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];self.protect_fn.restype=ctypes.c_int
 def get(self):
  need(COUNTERS["fegetenv_intents"]<12,"12 fenv reads")
  a=(ctypes.c_ubyte*32)();COUNTERS["fegetenv_intents"]+=1
  rc=self.get_fn(ctypes.addressof(a));COUNTERS["fegetenv_returns"]+=1;need(rc==0,"fegetenv")
  raw=bytes(a);return raw,struct.unpack_from("<I",raw,28)[0]
 def restore(self,raw):
  need(len(raw)==32 and COUNTERS["fesetenv_intents"]<4,"four fenv restores")
  a=(ctypes.c_ubyte*32).from_buffer_copy(raw);COUNTERS["fesetenv_intents"]+=1
  rc=self.set_fn(ctypes.addressof(a));COUNTERS["fesetenv_returns"]+=1;need(rc==0,"fesetenv")
 def readonly(self,base,extent):
  need(COUNTERS["mprotect_intents"]<6,"six readonly input maps")
  COUNTERS["mprotect_intents"]+=1;rc=self.protect_fn(base,extent,mmap.PROT_READ)
  COUNTERS["mprotect_returns"]+=1;need(rc==0,"actual PROT_READ")

class MappedGuarded:
 def __init__(self,payload,host,readonly):
  self.size=len(payload);self.before=PREFIX+payload+SUFFIX
  page=os.sysconf("SC_PAGE_SIZE");self.extent=((len(self.before)+page-1)//page)*page
  need(COUNTERS["anonymous_mappings"]<10,"ten fixed mappings")
  self.mapping=mmap.mmap(-1,self.extent,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,prot=mmap.PROT_READ|mmap.PROT_WRITE)
  COUNTERS["anonymous_mappings"]+=1;self.mapping[:len(self.before)]=self.before
  self.array=(ctypes.c_ubyte*self.extent).from_buffer(self.mapping)
  self.base=ctypes.addressof(self.array);self.pointer=self.base+32
  if readonly:host.readonly(self.base,self.extent)
 def all(self):return bytes(self.array[:len(self.before)])
 def data(self):return self.all()[32:32+self.size]
 def canaries(self):
  raw=self.all();return raw[:32]==PREFIX and raw[-32:]==SUFFIX
 def close(self):self.array=None;self.mapping.close()

def native_call(arm,kind,inputs,output_bytes,function,host):
 need(kind in ("head","argmax") and COUNTERS[kind+"_calls"]<2 and COUNTERS["native_call_intents"]<4,"two head/two argmax only")
 guards=[MappedGuarded(v,host,True) for v in inputs];output=MappedGuarded(b"\xa5"*output_bytes,host,False)
 report=None;ordinal=COUNTERS["native_call_intents"]+1
 try:
  ranges=[(g.base,g.base+g.extent) for g in guards+[output]]
  need(all(a1<=b0 or b1<=a0 for i,(a0,a1) in enumerate(ranges) for b0,b1 in ranges[i+1:]),"separate live mmap extents")
  argv=[]
  for g in guards:argv.extend((g.pointer,g.size))
  argv.extend((output.pointer,output.size))
  log({"phase":"before_native_call","ordinal":ordinal,"arm":arm,"kind":kind,
       "inputs":[{"bytes":len(v),"sha256":sha(v)} for v in inputs],"output_bytes":output_bytes,
       "intent_is_not_confirmed_return":True,"counters":dict(COUNTERS)})
  start=time.monotonic();original,before=host.get();status=None;after_raw=None;after=None
  try:
   COUNTERS["native_call_intents"]+=1;COUNTERS[kind+"_calls"]+=1
   status=int(function(*argv));COUNTERS["native_calls_returned"]+=1
   after_raw,after=host.get()
  finally:
   host.restore(original);restored_raw,restored=host.get()
  result=output.data()
  report={"ordinal":ordinal,"arm":arm,"kind":kind,"full_u64_return":status,
          "ABI_status_high32":status>>32,"Core_status_low32":status&0xffffffff,
          "inputs_physically_readonly":True,"inputs_unchanged":all(g.all()==g.before for g in guards),
          "canaries_unchanged":all(g.canaries() for g in guards+[output]),
          "mxcsr_before":before,"mxcsr_after":after,"mxcsr_restored":restored,
          "fenv_original_hex":original.hex(),"fenv_after_hex":after_raw.hex(),"fenv_restored_hex":restored_raw.hex(),
          "fenv_scope":"MXCSR equality; no whole32-byte fenv equivalence claim",
          "output":save_bytes("native_outputs/%02d_%s_%s.bin"%(ordinal,arm,kind),result),
          "input_readback_sha256":[sha(g.data()) for g in guards],"wall_seconds":time.monotonic()-start}
  report["passed"]=bool(status==0 and report["inputs_unchanged"] and report["canaries_unchanged"] and before==after==restored)
  log({"phase":"after_native_call","receipt":report,"counters":dict(COUNTERS)})
  return result,report
 except BaseException as error:
  snapshot=save_bytes("native_outputs/%02d_exception_snapshot.bin"%ordinal,output.data())
  log({"phase":"native_exception_snapshot","ordinal":ordinal,"arm":arm,"kind":kind,"error":repr(error),"snapshot":snapshot,"counters":dict(COUNTERS)})
  raise
 finally:
  for g in guards+[output]:g.close()

def analyze_arm(arm,rows,model,hidden,data,modules):
 oracle=modules["fp_word_oracle"];accuracy=modules["independent_sigmoid_interval"]
 expected_logits=bytearray();interval_words=bytearray();flags=bytearray()
 bad={"head_bits":0,"probability_bound":0,"minus_bound":0,"plus_bound":0,"trace_domain":0}
 first_bad={k:[] for k in bad}
 maxima={k:(F(-1),None) for k in ("probability_bound","minus_bound","plus_bound")}
 differences={k:(F(-1),None) for k in ("logit","probability","minus_terminal","plus_terminal")}
 word_changes={k:0 for k in differences};pins=None
 fields=("belief_f64_bits","minus_terminal_f64_bits","plus_terminal_f64_bits")
 interval_fields=("probability","minus_terminal","plus_terminal")
 bound_names=("probability_bound","minus_bound","plus_bound")
 try:
  for i,row in enumerate(rows):
   need(COUNTERS["reference_head_intents"]<4576,"4576 head references")
   COUNTERS["reference_head_intents"]+=1
   z=oracle.head_row48(model["B49_words"][:48],model["B49_words"][48],hidden[i])
   COUNTERS["reference_head_returns"]+=1;expected_logits.extend(struct.pack("<Q",z))
   native_z=row["raw_logit_f64_bits"];finite=all(v&EXP64!=EXP64 for k,v in row.items() if k!="range_index_u64")
   need(finite,"finite actual native chain outputs")
   clipped=(native_z&~MAG64)|min(native_z&MAG64,0x4085e00000000000)
   trace_ok=(row["clipped_logit_f64_bits"]==clipped and 0<=row["range_index_u64"]<=1010
       and 0<row["exp_negative_abs_f64_bits"]<=ONE
       and ONE<=row["one_plus_exp_f64_bits"]<=0x4000000000000000
       and 0<=row["belief_f64_bits"]<=ONE
       and row["minus_terminal_f64_bits"]&MAG64<=ONE and row["plus_terminal_f64_bits"]&MAG64<=ONE)
   need(COUNTERS["reference_interval_intents"]<4576,"4576 independent sigmoid enclosures")
   COUNTERS["reference_interval_intents"]+=1
   enclosure=accuracy.interval_for_clipped_logit(native_z);COUNTERS["reference_interval_returns"]+=1
   for endpoint in enclosure["exp_negative_abs"]:
    integer=endpoint*(1<<192);need(integer.denominator==1 and 0<=integer<=1<<192,"complete 192-bit exp bound")
    interval_words.extend(integer.numerator.to_bytes(32,"little"))
   checks=[native_z==z]
   for word_name,interval_name,bound_name,exponent in zip(fields,interval_fields,bound_names,(47,46,46)):
    need(COUNTERS["reference_error_upper_intents"]<13728,"three explicit exact error bounds per row")
    COUNTERS["reference_error_upper_intents"]+=1
    error=accuracy.absolute_error_upper(row[word_name],enclosure[interval_name])
    COUNTERS["reference_error_upper_returns"]+=1
    checks.append(error<F(1,1<<exponent))
    if error>maxima[bound_name][0]:maxima[bound_name]=(error,i)
   checks.append(trace_ok);flags.append(sum(int(v)<<k for k,v in enumerate(checks)))
   for name,ok in zip(bad,checks):
    if not ok:
     bad[name]+=1
     if len(first_bad[name])<32:first_bad[name].append(i)
   old=(struct.unpack_from("<Q",data[arm+"_OUT4"],i*32+24)[0],
        struct.unpack_from("<Q",data[arm+"_P"],i*8)[0],
        struct.unpack_from("<Q",data[arm+"_Q6"],i*48+32)[0],
        struct.unpack_from("<Q",data[arm+"_Q6"],i*48+40)[0])
   for name,a,b in zip(differences,(native_z,*(row[k] for k in fields)),old):
    word_changes[name]+=a!=b
    delta=abs(accuracy.fraction_of_word(a)-accuracy.fraction_of_word(b))
    need(COUNTERS["exact_saved_numeric_differences"]<18304,"18304 saved numeric differences")
    COUNTERS["exact_saved_numeric_differences"]+=1
    if delta>differences[name][0]:differences[name]=(delta,i)
   if (i+1)%128==0 or i+1==N:
    log({"phase":"reference_rows_complete","arm":arm,"complete_rows":i+1,"bad_counts":dict(bad),"counters":dict(COUNTERS)})
 finally:
  pins={"expected_head_logits":save_bytes(arm+"_EXACT_HEAD_REFERENCE.f64le",bytes(expected_logits)),
        "independent_exp_intervals":save_bytes(arm+"_INDEPENDENT_EXP_INTERVALS.u256le",bytes(interval_words)),
        "reference_flags":save_bytes(arm+"_REFERENCE_FLAGS.uint8",bytes(flags))}
 return {"arm":arm,"rows":len(rows),"passed":not any(bad.values()),"bad_counts":bad,"first32_bad_rows":first_bad,
   "all_flags_expected":31,"flag_order":list(bad),"reference_outputs":pins,
   "independent_bounds":{k:{"maximum":fraction_record(v),"row":i} for k,(v,i) in maxima.items()},
   "native_vs_saved_NumPy_word_differences":word_changes,
   "native_vs_saved_NumPy_absolute_differences":{k:{"maximum":fraction_record(v),"row":i} for k,(v,i) in differences.items()},
   "NumPy_error_scope":"observed exact dyadic differences only; no invented NumPy exp bound",
   "independent_reference_scope":"ideal sigmoid of each actual native clipped logit; neither saved NumPy p nor an arbitrary new policy"}

def quality_summary(base_actions,candidate_actions,base_matches,candidate_matches,positions):
 result={"rows":len(positions),"baseline_matches":0,"candidate_matches":0,"corrections":0,
         "regressions":0,"both_incorrect":0,"action_changes":0}
 for i in positions:
  b=bool(base_matches[i]);c=bool(candidate_matches[i])
  result["baseline_matches"]+=b;result["candidate_matches"]+=c
  result["corrections"]+=not b and c;result["regressions"]+=b and not c
  result["both_incorrect"]+=not b and not c;result["action_changes"]+=base_actions[i]!=candidate_actions[i]
 return result

def main(p,protocol_raw):
 initial=host_check(p)
 need(p["native_calls"]==4 and p["head_calls"]==p["argmax_calls"]==2 and p["states"]==N,"fixed4 calls/two arms")
 need(p["saved_Q0_through_Q3_preserved"] and p["native_Q147_calls"]==0,"Belief-only replacement")
 data,models,hidden,masks,identities,same50=load_bound_data(p)
 modules=load_references(p);COUNTERS["reference_module_imports"]=4
 profile=parse(read_pin(p["chain_profile"],65536));artifact=parse(read_pin(p["argmax_artifact"],65536))
 need(profile["kernel_sha256"]==p["kernels"]["head"]["sha256"] and profile["actual_public_exports"]==p["all_chain_exports"],"retained chain qualified identity")
 need(artifact["decoded_sha256"]==p["kernels"]["argmax"]["sha256"] and artifact["exports"]==["hia_f64_first_legal_argmax_v1"],"retained argmax identity")
 need(profile["physical_target_return"]=="u64: upper32 borrowed ABI status; lower32 Core u32 status","complete chain return width")
 save("INPUT_BINDING_RESULT.json",{
  "key":KEY,"states":N,"arms":["BASELINE","CANDIDATE"],"candidate_sha256":p["candidate_sha256"],
  "baseline_sha256":p["baseline_sha256"],"all_non_B_model_bytes_equal":True,
  "original_H48_sha256":p["data"]["H"]["sha256"],"augmented_H49_sha256":p["hidden49_sha256"],
  "identities_sha256":p["data"]["IDENTITIES"]["sha256"],"same50_positions":same50,
  "head_wires":p["head_inputs"],"source_owner_binding":p["source_owner_binding"],
  "owner_field_is_provenance_not_authentication":True,"original_paired_protocol":p["data"]["PAIRED_PROTOCOL"],
  "original_paired_result":p["data"]["PAIRED_RESULT"],"native_Q147_recomputed":False,
  "body_or_recursive_Belief_or_law_recomputed":False,"all_original_mask_row_order_preserved":True})
 (OUT/"native_outputs").mkdir(mode=0o700)
 handles=[];functions={}
 for role,export,arity in (("head","hia_saved_b49_sigmoid_chain_v1",6),("argmax","hia_f64_first_legal_argmax_v1",4)):
  pin=p["kernels"][role];read_pin(pin,1<<20)
  log({"phase":"before_retained_ELF_load","role":role,"pin":pin,"export":export,"counters":dict(COUNTERS)})
  need(COUNTERS["target_ELF_load_intents"]<2,"two retained ELF loads")
  COUNTERS["target_ELF_load_intents"]+=1
  handle=ctypes.CDLL(pin["path"],mode=os.RTLD_NOW|os.RTLD_LOCAL)
  COUNTERS["target_ELF_loads_returned"]+=1
  function=getattr(handle,export);function.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*(arity//2)
  function.restype=ctypes.c_uint64
  handles.append(handle);functions[role]=function
 host=HostFunctions();calls=[];references=[];arm_results=[];actions_by_arm={};matches_by_arm={}
 saved_Q_words=0
 try:
  for arm in ("BASELINE","CANDIDATE"):
   model=models[arm]
   native_head,receipt=native_call(arm,"head",[model["wire"],model["header"]],128+72*N,functions["head"],host)
   calls.append(receipt);need(receipt["passed"],"native head status/memory/fenv failure; no retry")
   COUNTERS["head_rows"]+=N
   decoded=modules["belief_codec"].parse_output(native_head,model["header"])
   rows=decoded["rows"];need(len(rows)==N,"all2288 actual native head rows")
   log({"phase":"before_fixed_reference_rows","arm":arm,"rows":N,"native_head_sha256":sha(native_head),"counters":dict(COUNTERS)})
   numeric=analyze_arm(arm,rows,model,hidden,data,modules);references.append(numeric)
   hybrid=bytearray();wire=bytearray(struct.pack("<6Q",int.from_bytes(b"HFARGM01","little"),1,N,6,56,0))
   for i,row in enumerate(rows):
    fixed=data[arm+"_Q6"][i*48:i*48+32]
    scores=fixed+struct.pack("<2Q",row["minus_terminal_f64_bits"],row["plus_terminal_f64_bits"])
    need(len(scores)==48 and scores[:32]==fixed,"all four saved non-B score words copied exactly")
    saved_Q_words+=4;hybrid.extend(scores);wire.extend(struct.pack("<Q",masks[i]));wire.extend(scores)
   need(len(wire)==128176 and len(hybrid)==109824,"complete same-order argmax wire")
   hybrid_pin=save_bytes(arm+"_BELIEF_ONLY_Q6.f64le",bytes(hybrid))
   argmax_input_pin=save_bytes(arm+"_ARGMAX_INPUT.bin",bytes(wire))
   actions,receipt=native_call(arm,"argmax",[bytes(wire)],N,functions["argmax"],host)
   calls.append(receipt);need(receipt["passed"],"native argmax status/memory/fenv failure; no retry")
   COUNTERS["argmax_rows"]+=N
   need(len(actions)==N and all(a<6 and masks[i]&(1<<a) for i,a in enumerate(actions)),"all actual actions legal")
   expected=data[arm+"_ACTIONS"]
   mismatch=[i for i,(a,b) in enumerate(zip(actions,expected)) if a!=b];COUNTERS["saved_action_equalities"]+=N
   matches=bytes(int(a==b) for a,b in zip(actions,data["LABELS"]));COUNTERS["new_action_label_equalities"]+=N
   match_pin=save_bytes(arm+"_NATIVE_MATCHES.uint8",matches)
   actions_by_arm[arm]=actions;matches_by_arm[arm]=matches
   arm_results.append({"arm":arm,"rows":N,"same_saved_actions":actions==expected,
    "action_mismatch_count":len(mismatch),"action_mismatch_rows":mismatch,
    "same_saved_match_bytes":matches==data[arm+"_MATCHES"],"native_target_matches":sum(matches),
    "native_actions_sha256":sha(actions),"expected_actions_sha256":sha(expected),
    "saved_Q0_Q1_Q2_Q3_words_preserved":N*4,"native_terminal_words_recomputed":N*2,
    "native_numeric_checks_passed":numeric["passed"],"hybrid_scores":hybrid_pin,
    "argmax_input":argmax_input_pin,"native_matches":match_pin})
   # A completed numeric or policy disagreement does not authorize a new row,
   # candidate or retry. Complete only the predeclared other arm, then refuse.
   log({"phase":"fixed_arm_complete","result":arm_results[-1],"counters":dict(COUNTERS)})
 finally:
  call_pin=save("CALL_RESULTS.json",calls);reference_pin=save("REFERENCE_RESULTS.json",references)
  arms_pin=save("ARM_RESULTS.json",arm_results)
 need(COUNTERS["native_call_intents"]==COUNTERS["native_calls_returned"]==4
      and COUNTERS["head_calls"]==COUNTERS["argmax_calls"]==2,"four completed targets")
 need(COUNTERS["head_rows"]==COUNTERS["argmax_rows"]==4576,"4576 head and argmax rows")
 need(COUNTERS["reference_head_intents"]==COUNTERS["reference_head_returns"]==4576
      and COUNTERS["reference_interval_intents"]==COUNTERS["reference_interval_returns"]==4576
      and COUNTERS["reference_error_upper_intents"]==COUNTERS["reference_error_upper_returns"]==13728,"complete finite references")
 need(COUNTERS["exact_saved_numeric_differences"]==18304
      and COUNTERS["saved_action_equalities"]==COUNTERS["new_action_label_equalities"]==4576,"all actual comparisons counted")
 need(COUNTERS["fegetenv_intents"]==COUNTERS["fegetenv_returns"]==12
      and COUNTERS["fesetenv_intents"]==COUNTERS["fesetenv_returns"]==4
      and COUNTERS["mprotect_intents"]==COUNTERS["mprotect_returns"]==6
      and COUNTERS["anonymous_mappings"]==10,"complete host buffer/fenv budget")
 need(saved_Q_words==18304,"all saved non-B words")
 ba,ca=actions_by_arm["BASELINE"],actions_by_arm["CANDIDATE"]
 bm,cm=matches_by_arm["BASELINE"],matches_by_arm["CANDIDATE"]
 summary=quality_summary(ba,ca,bm,cm,range(N))
 domains={"design161":quality_summary(ba,ca,bm,cm,range(1387)),
          "fresh128":quality_summary(ba,ca,bm,cm,range(1387,N)),
          "same50_subset":quality_summary(ba,ca,bm,cm,same50)}
 gates={"zero_baseline_correct_regressions":summary["regressions"]==0,
        "non_decreasing_total_matches":summary["candidate_matches"]>=summary["baseline_matches"],
        "all_original_same50":domains["same50_subset"]["candidate_matches"]==50}
 label_gate=all(gates.values())
 same=all(a["same_saved_actions"] and a["same_saved_match_bytes"] for a in arm_results)
 same_summary=summary==p["expected_saved_quality_summary"]
 quality={"schema":"hepta.saved2288-native-Belief-only-label-result.v1","summary":summary,"domains":domains,
          "gates":gates,"label_gate_passed":label_gate,"same_original_saved_summary":same_summary,
          "original_fixed_candidate_remains_rejected":True,"original_regressions":86,
          "quality_failure_reproduced_by_complete_policy_identity":same and same_summary and not label_gate,
          "original_NDU_or_value_or_fresh_admission":False,"new_DP_calls":0,"production_admission":False}
 quality_pin=save("QUALITY_RESULT.json",quality)
 numeric_good=all(r["passed"] for r in references)
 final=host_check(p)
 passed=bool(numeric_good and same and same_summary and not label_gate)
 return {"schema":"hepta.native-Belief-only-saved2288.result.v1","passed":passed,
  "status":"FINITE_NUMERIC_POLICY_TRANSFER_AND_QUALITY_FAILURE_PRESERVED" if passed else "NATIVE_NUMERIC_OR_POLICY_TRANSFER_REFUSED",
  "execution_key":KEY,"protocol_sha256":sha(protocol_raw),"scope":"saved Q0..3 plus native B49 head/clip/sigmoid/both terminals",
  "states":N,"arms":2,"native_calls":4,"actual_native_B49_rows":4576,
  "all_saved_actions_identical":same,"all_exact_head_and_independent_sigmoid_checks_passed":numeric_good,
  "same_saved_label_summary":same_summary,"quality_failure_preserved":quality["quality_failure_reproduced_by_complete_policy_identity"],
  "native_candidate_label_gate_passed":label_gate,"original_saved_candidate_quality_passed":False,
  "candidate_sha256":p["candidate_sha256"],"baseline_sha256":p["baseline_sha256"],"original_H_sha256":p["data"]["H"]["sha256"],
  "calls":call_pin,"reference_results":reference_pin,"arm_results":arms_pin,"quality":quality_pin,
  "saved_non_B_score_words_preserved":saved_Q_words,"native_terminal_words_recomputed":9152,
  "head_reference_rows":4576,"independent_sigmoid_reference_rows":4576,"exact_error_comparisons":13728,
  "source_defined_native_F32_widens":224224,"source_defined_native_add_mul_operations":649792,
  "source_defined_reference_head_add":224224,"source_defined_reference_head_mul":219648,
  "source_defined_reference_head_widen":224224,"operation_counts_are_not_hardware_or_profile_traces":True,
  "reference_head_gamma97_bound_rederived":False,"reference_dot_error_bound_evaluations":0,
  "NumPy_bit_equivalence_required":False,"NumPy_exp_error_bound_assumed":False,
  "all_HIA_Q147_or_body_or_recursive_Belief_or_law_qualified":False,
  "value_DP_inherited_or_rerun":False,"fresh_or_OOS_admission":False,
  "NDU_quality_admission":False,"production_admission":False,
  "initial_closure":initial,"final_closure":final}

if __name__=="__main__":
 need(len(sys.argv)==4,"protocol SHA and unique worker output")
 protocol_path,protocol_sha,output=sys.argv[1:]
 OUT=Path(output);OUT.mkdir(mode=0o700,exist_ok=False);code=1
 try:
  raw=stable_read(protocol_path,131072);need(sha(raw)==protocol_sha,"reviewed protocol SHA")
  PROTOCOL=parse(raw)
  save("WORKER_CLAIM.json",{"execution_key":KEY,"protocol_sha256":protocol_sha,"pid":os.getpid(),"ppid":os.getppid(),"argv":sys.argv})
  result=main(PROTOCOL,raw);code=0 if result["passed"] else 2
 except BaseException as error:
  result={"schema":"hepta.native-Belief-only-saved2288.result.v1","passed":False,"status":"FAILED_OR_INCOMPLETE",
          "execution_key":KEY,"protocol_sha256":protocol_sha,"error":repr(error),"traceback":traceback.format_exc(),
          "quality_failure_preserved":False,"original_saved_candidate_quality_passed":False,
          "all_saved_actions_identical":False,"NDU_quality_admission":False,"production_admission":False}
 if PROTOCOL is not None:
  try:result["terminal_source_and_input_identity"]=host_check(PROTOCOL)
  except BaseException as error:
   result.update(passed=False,terminal_identity_error=repr(error),all_saved_actions_identical=False);code=1
 own=resource.getrusage(resource.RUSAGE_SELF);children=resource.getrusage(resource.RUSAGE_CHILDREN)
 if children.ru_utime!=0 or children.ru_stime!=0:
  result.update(passed=False,unexpected_child_CPU=True,all_saved_actions_identical=False);code=1
 result.update(counters=dict(COUNTERS),own_CPU_seconds=own.ru_utime+own.ru_stime,
  completed_child_CPU_seconds=children.ru_utime+children.ru_stime,own_maxrss_KiB=own.ru_maxrss,
  completed_child_maxrss_KiB=children.ru_maxrss,wall_seconds=time.monotonic()-START,
  output_bytes_before_terminal=OUTPUT_BYTES,output_total_cap=TOTAL_OUTPUT_CAP,terminal_reserved_bytes=TERMINAL_RESERVE,
  affinity=sorted(os.sched_getaffinity(0)),nice=os.getpriority(os.PRIO_PROCESS,0),
  automatic_retry=False,completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
 save("RESULT.json",result,terminal=True)
 print(json.dumps(result,sort_keys=True),flush=True)
 raise SystemExit(code)
