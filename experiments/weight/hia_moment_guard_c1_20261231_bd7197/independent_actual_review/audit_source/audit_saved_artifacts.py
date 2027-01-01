"""Read-only audit of saved synthetic outputs; no target import/load/call or law solve."""
import time
START=time.monotonic()
import json,hashlib,os,resource,traceback
from pathlib import Path
from fractions import Fraction
from collections import Counter
BASE=Path("/workspace/scratch/bd719729a748/recovery_2243")
ROOT=BASE/"moment_guard_c1_draft_v2"
OUTER=BASE/"moment_guard_c1_external_v2"
HERE=Path(__file__).resolve().parent
RUN="bd719729-moment-guard-c1-native-v1-once"
COUNTS=Counter()
def must(x,message):
    if not x:raise AssertionError(message)
def digest(b):return hashlib.sha256(b).hexdigest()
def raw(p):
    must(p.is_file() and not p.is_symlink(),"regular saved file "+str(p))
    return p.read_bytes()
def doc(p):return json.loads(raw(p))
def desc(p):
    b=raw(p);return {"path":str(p),"bytes":len(b),"sha256":digest(b)}
def packed(ws):return b"".join(int(w,16).to_bytes(4,"little") for w in ws)
def words(b):
    must(len(b)==48,"saved target shape")
    return tuple(int.from_bytes(b[i:i+4],"little") for i in range(0,48,4))
def exact(w):
    COUNTS["saved_F32_fraction_decodes"]+=1
    e=(w>>23)&255;n=w&0x7fffff
    must(e!=255,"finite word in saved mathematical certificate")
    power=-149
    if e:n+=1<<23;power=e-150
    if w>>31:n=-n
    return Fraction(n*(1<<power),1) if power>=0 else Fraction(n,1<<(-power))
def changes(a,b):
    aw,bw=words(a),words(b)
    return (sum(1<<i for i,(x,y) in enumerate(zip(aw,bw)) if x!=y),
            sum(x!=y for x,y in zip(aw,bw)),sum(x!=y for x,y in zip(a,b)))
def durable(p,value):
    b=(json.dumps(value,ensure_ascii=False,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    fd=os.open(p.parent,os.O_RDONLY);os.fsync(fd);os.close(fd)
def verify_saved_candidate(number,before,state,h,certificate,coordinates):
    old=words(before);new=words(state[176:224])
    must(tuple(new[i] for i in (2,3,10,11))==(0x3f800000,)*4,"fixed ones")
    must(new[4:6]==(0,0),"canonical fixed zero words")
    old_exact=[exact(w) for w in old];new_exact=[exact(w) for w in new]
    must(all(w==0 for w,v in zip(new,new_exact) if v==0),"canonical candidate zero")
    math_mask=0
    for z in (0,1):
        d,f=old_exact[z],old_exact[6+z]
        lo,up=h[8+2*z:10+2*z]
        must(-1<=d<=0 and new_exact[z]==d,"preserve exact stored first moment")
        must(new[z]==(0 if (old[z]&0x7fffffff)==0 else old[z]),"stored d word identity")
        must(0<=lo<=up<=0x3f800000 and up==(old[z]&0x7fffffff),"reported bound word ordering")
        low,high=exact(lo),exact(up);square=d*d
        COUNTS["saved_coordinate_square_enclosures_checked"]+=1
        must(low>=square,"square enclosure")
        if lo:
            predecessor=exact(lo-1)
            COUNTS["saved_lower_neighbor_minimality_checks"]+=1
            must(predecessor<square,"least F32 enclosure")
        else:must(square==0,"zero lower endpoint iff exact zero")
        candidate=new_exact[6+z]
        if f<low:must(candidate==low,"below-bound projection")
        elif f>high:must(candidate==high,"above-bound projection")
        else:must(candidate==f,"inside-bound fixed coordinate")
        must(square<=candidate<=-d and high==-d,"bounded conditional moment feasibility")
        must(new_exact[8+z]==2*new_exact[z],"shared d/2d coherence")
        if f<square:math_mask|=1<<(2*z)
        if f>-d:math_mask|=1<<(2*z+1)
        coordinates.append({"call_index":number,"coordinate":z,"d_word":f"{new[z]:08x}",
            "f_word":f"{new[6+z]:08x}","twice_d_word":f"{new[8+z]:08x}",
            "lower_word":f"{lo:08x}","upper_word":f"{up:08x}","d":str(new_exact[z]),
            "f":str(candidate),"d_squared":str(square),"lower":str(low),"upper":str(high),
            "feasible":True,"least_enclosure":True,"coherent":True})
    diff=changes(before,state[176:224])
    must((h[4],h[6],h[7])==diff and h[5]==math_mask,"header word/byte/math masks")
    norm=sum(abs(x-y) for x,y in zip(old_exact,new_exact))
    must(certificate=={"coordinates":2,"changed_words":diff[1],"changed_bytes":diff[2],"exact_full_matrix_L1":str(norm)},"saved certificate exact content")
    COUNTS["saved_candidate_L1_certificates_checked"]+=1
    return diff
def groups(fixtures):
    answer=[]
    cases=[(c,c["budget_words"],"") for c in fixtures["cases"]]+[(fixtures["cases"][0],0,"/zero_budget")]
    for c,budget,suffix in cases:
        parent=packed(c["parent"]);projection=None if c["projected"] is None else packed(c["projected"])
        initial=6 if projection is None else int(projection!=parent)
        project=6 if projection is None else (7 if changes(parent,projection)[1]>budget else 0)
        name=c["id"]+suffix
        seq=[("guard_before",0,initial),("project",1,project),("guard_after",0,initial if project else 0),
             ("restore",2,2),("guard_restored",0,initial)]
        steps=[{"label":name+"/"+label,"mode":mode,"budget":budget,"abi":0,"core":core,"length":16,"alias":False} for label,mode,core in seq]
        answer.append({"name":name,"parent":parent,"initial":parent,"projection":projection,"steps":steps,"routine":True})
    c=fixtures["cases"][0];parent=packed(c["parent"]);stale=list(c["parent"]);stale[6]="3c23d70b"
    answer.append({"name":"stale_target","parent":parent,"initial":packed(stale),"projection":None,"routine":False,
        "steps":[{"label":"stale/"+label,"mode":mode,"budget":8,"abi":0,"core":core,"length":16,"alias":False}
                 for label,mode,core in [("project",1,5),("restore",2,2),("guard_restored",0,1)]]})
    answer.append({"name":"boundary_contract","parent":parent,"initial":parent,"projection":None,"routine":False,
        "steps":[{"label":"boundary/command_length","mode":0,"budget":8,"abi":0,"core":3,"length":15,"alias":False},
                 {"label":"boundary/unknown_mode","mode":3,"budget":8,"abi":0,"core":4,"length":16,"alias":False},
                 {"label":"boundary/live_alias","mode":0,"budget":8,"abi":4,"core":0,"length":16,"alias":True}]})
    return answer

def audit():
    artifact=ROOT/"actual_once"
    man_raw=raw(OUTER/"actual_once/WORKER_ARTIFACT_MANIFEST.json")
    must(digest(man_raw)=="feae350da7e468fc1050010dece160327b0b53e7b937b8cfe0c19eae7a42346d","original manifest identity")
    manifest=json.loads(man_raw)
    names=[d["path"] for d in manifest["files"]]
    must(len(names)==len(set(names))==manifest["file_count"]==259,"original manifest cardinality")
    must(all(Path(n).name==n and n not in (".","..") for n in names),"flat safe original namespace")
    must({p.name for p in artifact.iterdir()}==set(names),"complete actual namespace")
    saved={};inventory=[]
    for d in manifest["files"]:
        p=artifact/d["path"];b=raw(p)
        must(len(b)==d["bytes"] and digest(b)==d["sha256"],"manifest identity "+d["path"])
        saved[d["path"]]=json.loads(b);inventory.append(d)
    must(sum(x["bytes"] for x in inventory)==manifest["total_bytes"]==157239 and manifest["total_bytes"]<=2*1024**2,"artifact total bytes")
    fixtures_raw=raw(ROOT/"PRESPECIFIED_FIXTURES.json")
    must(digest(fixtures_raw)=="168980ecaf9d21ff6bd1ce8dcb739b409bbe08d76b13b4e37b3a045d9b24b350","original fixture identity")
    fixtures=json.loads(fixtures_raw)
    must(len(fixtures["cases"])==18 and fixtures["schedule"]["total_native_calls_on_full_success"]==101,"frozen fixture scope")
    result=saved["RESULT.json"];terminal=doc(OUTER/"actual_once/EXTERNAL_TERMINAL.json");external=doc(OUTER/"ROOT_EXTERNAL_TERMINAL_OBSERVATION.json")
    must(digest(raw(artifact/"RESULT.json"))=="0010ec510fdb693bcb7ee98589f9c4b2b9edaa7b7a73060ff25acaec7b479c68","original result identity")
    must(digest(raw(OUTER/"actual_once/EXTERNAL_TERMINAL.json"))=="a5274a0e9b65c827bc8dc05c7c5f7f64de25ebf6f716b3aa7dcf89cb395aa156","original owner terminal identity")
    must(digest(raw(OUTER/"ROOT_EXTERNAL_TERMINAL_OBSERVATION.json"))=="8130d04a7518a1bd206388daff20a678b5cdbac10e319e3ddc0d6f9fca76a1c1","original external terminal identity")
    must(result["schema"]=="hepta.moment-guard-c1.actual-result.v1" and result["status"]=="completed" and result["qualification_pass"] is True,"actual result qualification")
    for k,v in {"native_call_attempts":101,"native_call_returns":101,"target_elf_load_attempts":1,"target_elf_loads_completed":1,"candidate_certificates":53,"coordinate_certificates":106,"host_emergency_restores":0,"production_adoption_count":0,"model_calls":0,"head_dot_calls":0,"ndu_calls":0,"training_steps":0,"reference_law_solves":0,"new_samples":0}.items():
        must(result[k]==v,"result count "+k)
    must(terminal["schema"]=="hepta.moment-guard-c1.external-terminal.v1" and terminal["status"]=="completed" and terminal["scientific_pass"] is True,"outer qualification")
    for k,v in {"process_launch_attempts":1,"process_return_observations":1,"returncode":0,"final_kill_group_attempts":1,"final_kill_group_delivered":1,"term_group_attempts":0,"direct_kill_requests":1,"native_call_returns":101,"target_elf_loads_completed":1,"supervisor_native_calls":0,"supervisor_target_elf_loads":0,"worker_host_emergency_restores":0}.items():must(terminal[k]==v,"outer count "+k)
    must(terminal["child_reaped"] is True and terminal["cleanup_confirmed"] is True and terminal["cleanup_problems"]==[] and terminal["timeout"] is False,"real cleanup")
    must(external["actual_tool_result"]["exit_code"]==external["actual_external_exit_code"]==0 and external["actual_tool_result"]["chunk_id"]=="1cf197","real wrapper exit")
    printed=json.loads(external["actual_tool_result"]["output"].splitlines()[0])
    must(printed["scientific_pass"] is True and printed["returncode"]==0 and printed["native_call_returns"]==101 and printed["child_reaped"] is True,"final printed post-fsync success")
    must(printed["elapsed_including_terminal_fsync_seconds"]==external["outer_elapsed_including_terminal_fsync_seconds"]<20,"post-fsync timing")
    must(result["elapsed_body_seconds"]<15 and terminal["elapsed_before_terminal_fsync_seconds"]<20,"internal timing")
    worker_admission=raw(ROOT/"EXECUTION_ADMISSION.r2.json");outer_admission=raw(OUTER/"EXTERNAL_ADMISSION.r2.json");freeze=raw(ROOT/"SOURCE_FREEZE.json");outer_freeze=raw(OUTER/"OUTER_SOURCE_FREEZE.json")
    must(raw(artifact/"ADMISSION_CONSUMED.json")==worker_admission and raw(artifact/"SOURCE_FREEZE_CONSUMED.json")==freeze,"worker consumed inputs exact")
    must(raw(OUTER/"actual_once/WORKER_ADMISSION_CONSUMED.json")==worker_admission and raw(OUTER/"actual_once/OUTER_ADMISSION_CONSUMED.json")==outer_admission,"outer consumed admissions exact")
    admission=json.loads(worker_admission);oa=json.loads(outer_admission);env=doc(ROOT/admission["environment_metadata"]["path"])
    must(digest(worker_admission)=="79ec72236557013cb214ad3658bd5524a9151f1ff38795f4d971626f6fddec34" and digest(outer_admission)=="22547ef08083f1d07ee599a08c1cfa9822ecf7c3348532a71427ce0351ad26fb","admission originals")
    for folder,frozen in [(ROOT,json.loads(freeze)),(OUTER,json.loads(outer_freeze))]:
        for d in frozen["files"]:
            b=raw(folder/d["path"]);must(len(b)==d["bytes"] and digest(b)==d["sha256"],"post-execution frozen input "+d["path"])
    for role in ("library","build_receipt","environment_metadata","final_independent_review"):
        d=admission[role];b=raw(ROOT/d["path"]);must(len(b)==d["bytes"] and digest(b)==d["sha256"],"post-execution bound input "+role)
    expected_argv=[oa["os_deadline_guard"]["executable"],"--signal=TERM","--kill-after=2s","20s",env["python_executable"],"-I","-B",str(OUTER/"run_guard_external_once.py"),"--admission",str(OUTER/"EXTERNAL_ADMISSION.r2.json"),"--admission-sha256",digest(outer_admission)]
    must(terminal["actual_os_deadline_parent"]["argv"]==expected_argv and terminal["actual_os_deadline_parent"]["executable_sha256"]==oa["os_deadline_guard"]["sha256"],"actual timeout parent")
    dispatch=doc(OUTER/"actual_once/DISPATCH_INTENT.json");started=doc(OUTER/"actual_once/PROCESS_STARTED.json");intent=saved["INTENT.json"]
    must(dispatch["worker_admission_sha256"]==digest(worker_admission) and dispatch["outer_admission_sha256"]==digest(outer_admission),"actual dispatch admission hashes")
    must(dispatch["source_freeze_sha256"]==intent["source_freeze_sha256"]==digest(freeze) and dispatch["outer_source_freeze_sha256"]==digest(outer_freeze),"actual dispatch freezes")
    must(started["pid"]==started["pgid"]==intent["pid"]==intent["pgid"]==terminal["pid"]==terminal["pgid"],"owned physical worker identity")
    must(started["argv"]==terminal["worker_argv"] and all(x["execution_id"]==RUN for x in [intent,result,terminal,external,dispatch,started]),"physical execution identity")
    must(terminal["worker_artifact_sha256"]==digest(man_raw) and terminal["worker_result_sha256"]==digest(raw(artifact/"RESULT.json")),"terminal original bytes")
    logs=[]
    for name in ("stdout.txt","stderr.txt"):
        p=OUTER/"actual_once"/name;b=raw(p);must(len(b)<=65536,"final saved log bound");logs.append(desc(p))
    root_intent=doc(OUTER/"ROOT_SCIENCE_DISPATCH_INTENT.json")
    must(root_intent["execution_id"]==RUN,"root intent execution identity")
    plan=groups(fixtures);ledger=[];coordinates=[];path_counts=Counter();certificate_names=set();index=0

    for group in plan:
        parent=group["parent"];state=bytes(128)+group["initial"]+bytes(48)
        pointer=None;parent_pointer=None;first_state=None
        for step_in_group,step in enumerate(group["steps"]):
            ip=f"CALL_{index:03d}_INTENT.json";rp=f"CALL_{index:03d}_RETURN.json";cp=f"CALL_{index:03d}_CERTIFICATE.json"
            i=saved[ip];v=saved[rp];before=state;before_target=before[128:176]
            must(i["label"]==v["label"]==step["label"],"per-call ordered label")
            must((i["mode"],i["budget_words"],i["command_length"],i["alias_test"])==(step["mode"],step["budget"],step["length"],step["alias"]),"frozen per-call input")
            must(i["expected_abi_core"]==[step["abi"],step["core"]],"frozen expected status")
            must((v["abi_status"],v["core_status"])==(step["abi"],step["core"]),"actual saved return status")
            must(int(v["return_u64"])==((step["abi"]<<32)|step["core"]),"raw uint64 split")
            must(i["parent_argument_length"]==48 and i["parent_snapshot_sha256"]==digest(parent),"parent input identity")
            must(i["target_before_sha256"]==v["target_before_sha256"]==digest(before_target),"saved state transition chain")
            state=bytes.fromhex(v["state_output_hex"]);must(len(state)==224,"complete saved state bytes")
            after_target=state[128:176];must(v["target_after_sha256"]==digest(after_target),"after-target identity")
            must(all(v[k] is True for k in ("target_same_allocation","parent_unchanged","command_unchanged","state_canaries_intact")),"saved physical checks")
            must(i["target_address"]==v["target_address"],"before/after recorded target pointer")
            if pointer is None:pointer=int(i["target_address"])
            must(int(i["target_address"])==pointer and 0<pointer<2**64,"same target within context")
            argument=int(i["actual_parent_argument_address"])
            if step["alias"]:must(argument==pointer,"live alias argument")
            else:
                if parent_pointer is None:parent_pointer=argument
                must(argument==parent_pointer and 0<argument<2**64,"same original parent pointer")
                must(argument+48<=pointer-128 or pointer+96<=argument,"reported parent/state ranges separate")
            mode,abi,core=step["mode"],step["abi"],step["core"]
            candidate=(abi==0 and ((mode==0 and core in (0,1)) or (mode==1 and core in (0,7))))
            delta=None;h=None
            if abi or core in (3,4):
                must(state==before,"rejected boundary changes no saved byte")
                kind="abi_alias" if abi else "bad_length" if core==3 else "bad_command"
            else:
                h=tuple(int.from_bytes(state[n:n+8],"little") for n in range(0,128,8))
                must(h[:4]==(0x3144524147554d48,1,mode,core) and h[15]==0,"current header identity")
                must(h[12]==int(before_target==parent) and h[13]==int(after_target==parent),"parent match header")
                if candidate:
                    must(cp in saved,"required saved certificate")
                    certificate_names.add(cp)
                    delta=verify_saved_candidate(index,before_target,state,h,saved[cp],coordinates)
                    must(delta[1]<=8 and delta[2]<=32,"theoretical changed-word bounds")
                    if mode==0:
                        must(after_target==before_target and core==int(delta[1]>0) and h[14]==0,"guard leaves target unchanged")
                        kind="valid_guard"
                    elif core==7:
                        must(delta[1]>step["budget"] and h[14]==0 and after_target==before_target,"budget rejection")
                        kind="budget_refusal"
                    else:
                        must(delta[1]<=step["budget"] and h[14]==1 and after_target==state[176:224],"commit copies complete scratch")
                        must(group["projection"] is not None and after_target==group["projection"],"predeclared projected bytes")
                        kind="commit"
                elif mode==2 and core==2:
                    delta=changes(before_target,parent)
                    must(after_target==parent and h[14]==1,"native raw restore")
                    must((h[4],h[6],h[7])==delta and h[5]==0 and h[8:12]==(0,0,0,0),"restore exact difference account")
                    must(state[176:224]==before[176:224],"restore does not rewrite scratch")
                    kind="restore"
                else:
                    must(core in (5,6) and h[14]==0 and after_target==before_target,"rejection target unchanged")
                    must(state[176:224]==before[176:224],"rejection leaves scratch unchanged")
                    kind="stale_refusal" if core==5 else "invalid_domain"
            must((cp in saved)==candidate,"no extraneous certificate")
            path_counts[kind]+=1
            ledger.append({"call_index":index,"context":group["name"],"label":v["label"],"mode":mode,"budget_words":step["budget"],
                "abi_status":abi,"core_status":core,"path_class":kind,"target_address":v["target_address"],
                "target_before_sha256":digest(before_target),"target_after_sha256":digest(after_target),
                "saved_state_sha256":digest(state),"parent_sha256":digest(parent),"certificate_present":candidate,
                "word_mask":None if delta is None else delta[0],"changed_words":None if delta is None else delta[1],
                "changed_bytes":None if delta is None else delta[2],"all_saved_checks_pass":True})
            if group["routine"] and step_in_group==0:first_state=state
            if group["routine"] and step_in_group==4:must(state==first_state,"full restored guard output bytes equal first")
            index+=1
        must(state[128:176]==parent,"every context finishes at exact parent")
    must(index==101 and len(certificate_names)==53 and len(coordinates)==106,"complete independently audited scope")
    fixed_names={f"CALL_{n:03d}_{suffix}.json" for n in range(101) for suffix in ("INTENT","RETURN")}
    fixed_names|={"ADMISSION_CONSUMED.json","SOURCE_FREEZE_CONSUMED.json","INTENT.json","RESULT.json"}
    must(set(names)==fixed_names|certificate_names,"exact independently expected namespace")
    must(result["completed_scenarios"]==[g["name"] for g in plan],"scenario result coverage")
    expected_paths={"valid_guard":40,"commit":12,"budget_refusal":1,"invalid_domain":24,"stale_refusal":1,"restore":20,"bad_length":1,"bad_command":1,"abi_alias":1}
    must(dict(path_counts)==expected_paths,"complete path accounting")
    costs={"valid_guard":(160,176),"commit":(304,224),"budget_refusal":(160,176),"invalid_domain":(160,128),"stale_refusal":(112,128),"restore":(352,176),"bad_length":(0,0),"bad_command":(16,0),"abi_alias":(0,0)}
    payload_read=sum(path_counts[k]*costs[k][0] for k in costs);payload_write=sum(path_counts[k]*costs[k][1] for k in costs)
    derived={"guard_requests":58,"project_requests":20,"restore_requests":20,"boundary_rejections":3,
        "project_target_copies":path_counts["commit"],"restore_target_copies":path_counts["restore"],
        "target_bytes_written":48*(path_counts["commit"]+path_counts["restore"]),
        "scratch_bytes_written":48*len(certificate_names),"report_bytes_written":128*(101-3),
        "native_payload_bytes_read":payload_read,"native_payload_bytes_written":payload_write,
        "domain_inspected_f32_words":12*(40+12+1+24),"ceil_square_c1_calls":len(coordinates),"hardware_instrumented":False}
    must(result["control_flow_derived_success_counts"]==derived,"source/ledger-derived counts match")
    bound_paths=[ROOT/"PRESPECIFIED_FIXTURES.json",ROOT/"SOURCE_FREEZE.json",ROOT/"FINAL_EXECUTION_SOURCE_REVIEW.json",
        ROOT/"EXECUTION_ADMISSION.r2.json",ROOT/"EXECUTION_ENVIRONMENT_METADATA.r2.json",ROOT/"compiled/BUILD_PREPARATION.json",
        ROOT/"compiled/moment_guard_c1.so",OUTER/"OUTER_SOURCE_FREEZE.json",OUTER/"run_guard_external_once.py",
        OUTER/"EXTERNAL_ADMISSION.r2.json",OUTER/"ROOT_SCIENCE_DISPATCH_INTENT.json",OUTER/"ROOT_EXTERNAL_TERMINAL_OBSERVATION.json"]
    outer_paths=sorted((OUTER/"actual_once").iterdir())
    must(all(p.is_file() and not p.is_symlink() for p in outer_paths),"outer artifacts regular")
    must({p.name for p in outer_paths}=={"DISPATCH_INTENT.json","OUTER_ADMISSION_CONSUMED.json","WORKER_ADMISSION_CONSUMED.json","PROCESS_STARTED.json","stdout.txt","stderr.txt","WORKER_ARTIFACT_MANIFEST.json","EXTERNAL_TERMINAL.json"},"complete original outer namespace")
    return {"schema":"hepta.moment-guard-c1.saved-artifact-audit.v1","review_pass":True,"execution_id":RUN,
        "scope":"Post-execution artifact audit only: saved F32 bytes decoded into exact Fractions; no target execution and no policy/law reference solve.",
        "source":desc(Path(__file__)),"original_bindings":[desc(p) for p in bound_paths],"original_worker_inventory":inventory,
        "original_worker_file_count":259,"original_worker_total_bytes":157239,"original_outer_inventory":[desc(p) for p in outer_paths],
        "log_inventory":logs,"root_dispatch_intent":root_intent,"original_worker_result":result,"original_outer_terminal":terminal,
        "original_root_external_observation":external,"saved_call_ledger":ledger,"saved_coordinate_certificates":coordinates,
        "path_counts":dict(path_counts),"control_flow_derived_counts_reconciled":derived,"audit_arithmetic_counters":dict(COUNTS),
        "full_saved_state_restore_comparisons":19,"contexts_finished_at_parent":21,"metadata_and_math_checks_pass":True,
        "new_target_native_calls":0,"new_target_ELF_loads":0,"new_target_worker_runs":0,"new_generator_or_compiler_runs":0,
        "new_model_or_head_calls":0,"new_policy_law_solves":0,"new_candidates_or_fixtures":0,"new_samples":0,
        "production_adoption_count":0,
        "limitations":["Saved target bytes, headers and their chain are independently checked. Live allocation and canary checks are preserved observations from the frozen worker; complete surrounding canary images were not separately saved.",
            "Arithmetic here verifies saved outputs only. It is not another native/reference experiment and creates no new repair candidate.",
            "Payload IO figures are derived from known Core paths and the actual saved call ledger, not hardware counters.",
            "This suite qualifies only the 18 frozen synthetic cases and budget/stale/ABI controls. General-domain source proof is separate; actual neural, trading, policy or NDU improvement is not measured."]}
def main():
    resource.setrlimit(resource.RLIMIT_CPU,(5,5));resource.setrlimit(resource.RLIMIT_AS,(128*1024**2,128*1024**2));resource.setrlimit(resource.RLIMIT_FSIZE,(2*1024**2,2*1024**2))
    out=HERE/"audit_once";out.mkdir(exist_ok=False)
    durable(out/"AUDIT_INTENT.json",{"schema":"hepta.moment-guard-c1.saved-artifact-audit-intent.v1","scope":"read-only saved artifact/Fraction audit","source":desc(Path(__file__)),"target_calls_allowed":0,"production_adoption_count":0})
    try:
        value=audit();value["audit_elapsed_before_result_fsync_seconds"]=time.monotonic()-START
        value["audit_process_resource_usage"]={"user_cpu":resource.getrusage(resource.RUSAGE_SELF).ru_utime,"system_cpu":resource.getrusage(resource.RUSAGE_SELF).ru_stime,"maxrss_kib":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
        durable(out/"AUDIT_RESULT.json",value)
        print(json.dumps({"review_pass":True,"result":desc(out/"AUDIT_RESULT.json"),"saved_calls_checked":101,"saved_coordinates_checked":106,"target_native_calls":0},sort_keys=True))
    except BaseException as exc:
        durable(out/"AUDIT_FAILURE.json",{"review_pass":False,"error_type":type(exc).__name__,"error":str(exc),"traceback":traceback.format_exc(),"audit_arithmetic_counters":dict(COUNTS),"target_native_calls":0})
        raise
if __name__=="__main__":main()
