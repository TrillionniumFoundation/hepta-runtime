# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Independent retained-output arithmetic audit. No producer import, DP or native call."""
import gzip,hashlib,io,json,os,pathlib,resource,signal,stat,struct,time,zipfile
from fractions import Fraction
ROOT=pathlib.Path("/home/qian-qi/wsp_fixed66_rog_direct_20261215_5177_v1")
ARCH=ROOT/"retention_archive_v1"
OUT=ROOT/"independent_output_audit_v2"
PIN={
 "PUBLIC_ORIGINALS.zip":{"bytes":160383,"sha256":"cd87d370e68590a5db5dc21e64ffa8b5652cd9910f127869d7e690e291bfa9d9","version":"66306:27467747:160383:1797346012921723182:1797346012921723182"},
 "PRIVATE_ORIGINALS.zip":{"bytes":1829717,"sha256":"a16cf0dd6beccb4eb026c738b67fab00e691886f27688878b24738225adb9c52","version":"66306:27467748:1829717:1797346013082934895:1797346013082934895"},
 "MANIFEST.json":{"bytes":63953,"sha256":"83c3073a92b89e4b823a633751b75d67650fa488198ed854dcce010e3969a936"},
 "COMPLETE.json":{"bytes":3289,"sha256":"48f3452a3c7dfa38737899b7d6dfde9fb23e07530079077a281f998e53176f2c"},
 "RESULTS.json":{"bytes":7433,"sha256":"c12674717fcc63e662a8dbd3290670a0a93f7cfc46ce1b9245f675d8b48bee53"},
 "private/ROOT_COMPARISON.json":{"bytes":34009,"sha256":"543ccfdfadeeb7222cdb71f53f631a788e3609d199f414bf7d27e570ff20b3ca"}}
K=1<<32
S=16
start=time.monotonic()
count={}
claimed=False
def ck(value,label,n=1):
    if not value:raise ValueError(label)
    count[label]=count.get(label,0)+n
def ident(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def pinraw(raw,p):
    ck(ident(raw)=={k:p[k] for k in ("bytes","sha256")},"pinned_raw_identity")
def sig(s):return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def read_archive(name):
    p=ARCH/name;expect=PIN[name]
    ck(p.resolve()==p,"real_archive_path")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        ck(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.geteuid(),"regular_owned_archive")
        ck(":".join(map(str,sig(st)))==expect["version"],"pinned_archive_version")
        with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(expect["bytes"]+1)
        ck(sig(st)==sig(os.fstat(fd))==sig(p.lstat()),"stable_archive_read")
        pinraw(raw,expect)
        return raw
    finally:os.close(fd)
def decode_json(raw):
    def pairs(items):
        out={}
        for k,v in items:
            if k in out:raise ValueError("duplicate JSON key")
            out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=pairs)
def member_map(raw,private):
    result={}
    with zipfile.ZipFile(io.BytesIO(raw),"r") as z:
        for info in z.infolist():
            name=info.filename
            ck(not info.is_dir() and not name.startswith("/") and ".." not in pathlib.PurePosixPath(name).parts,"safe_regular_archive_member")
            ck(name not in result and name.startswith("private/")==private,"archive_scope_and_unique")
            ck(0<=info.file_size<=16777216,"bounded_member")
            result[name]=z.read(info)
    return result
def fraction(v):
    ck(type(v) is str and len(v)<=20000,"fraction_text")
    return Fraction(v)
def gz_json(raw):
    with gzip.GzipFile(fileobj=io.BytesIO(raw),mode="rb") as g:
        x=g.read(2097153)
    ck(len(x)<=2097152,"bounded_retained_gzip")
    return decode_json(x)
def classify(lo,hi):
    ck(lo<=hi,"ordered_interval")
    if lo>0:return "STRICT_POSITIVE"
    if lo==0:return "NONNEGATIVE"
    if hi<0:return "STRICT_NEGATIVE"
    return "UNRESOLVED_OVERLAP_ZERO"
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def save(name,obj):
    raw=(json.dumps(obj,sort_keys=True,indent=2)+"\n").encode()
    ck(len(raw)<=1048576,"audit_output_bound")
    with (OUT/name).open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    syncdir(OUT);return ident(raw)
def main():
    global claimed
    os.umask(0o077);os.sched_setaffinity(0,{0})
    resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    resource.setrlimit(resource.RLIMIT_CPU,(20,20))
    resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    def alarm(a,b):raise TimeoutError("independent audit 30s")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(30)
    try:
        OUT.mkdir(mode=0o700,exist_ok=False);claimed=True;syncdir(OUT.parent)
        save("STARTED.json",{"schema":"fixed66-independent-output-audit-start-v1","inputs":PIN,"DP":0,"native":0,"model":0,"producer_imports":0,"automatic_retry":False})
        pub=member_map(read_archive("PUBLIC_ORIGINALS.zip"),False)
        pri=member_map(read_archive("PRIVATE_ORIGINALS.zip"),True)
        ck(len(pub)==266 and len(pri)==265,"exact_archive_member_counts")
        for name in ("MANIFEST.json","COMPLETE.json","RESULTS.json"):pinraw(pub[name],PIN[name])
        pinraw(pri["private/ROOT_COMPARISON.json"],PIN["private/ROOT_COMPARISON.json"])
        m=decode_json(pub["MANIFEST.json"]);complete=decode_json(pub["COMPLETE.json"])
        result=decode_json(pub["RESULTS.json"]);comparison=decode_json(pri["private/ROOT_COMPARISON.json"])
        ck(set(pub)|set(pri)==set(m["files"])|{"MANIFEST.json","COMPLETE.json"},"manifest_exact_531_set")
        ck(set(pub).isdisjoint(pri) and len(m["files"])==529,"disjoint_scopes")
        for name,p in m["files"].items():pinraw((pri if name.startswith("private/") else pub)[name],p)
        ck(complete["RESULTS"]==PIN["RESULTS.json"] and complete["MANIFEST"]==PIN["MANIFEST.json"],"complete_identity_chain")
        ck(result["private_root_comparison"]==PIN["private/ROOT_COMPARISON.json"],"comparison_identity_chain")
        worlds=[f"{s}_{i:02d}" for s in ("iid","ood") for i in range(16)]
        schedule=[(w,l) for w in worlds for l in ("learned","independent")]
        roots=comparison["roots"]
        ck(len(roots)==64 and [(x["world"],x["law"]) for x in roots]==schedule,"exact_root_order_and_domain")
        prepared=[]
        for i,(world,law) in enumerate(schedule):
            p=gz_json(pri[f"private/{i:02d}_PREPARED.json.gz"])
            ck((p["world"],p["law"])==(world,law),"prepared_world_law_binding")
            ck(p["quantum"]==K and p["fixed_scale"]==S,"fixed_integer_scale")
            pinraw(pri[f"private/{i:02d}_A_input.bin"],p["A_packet"])
            if i<2:
                pinraw(pri[f"private/{i:02d}_LABEL_input.bin"],p["label_packet"])
                ck(p["source_unchanged_alias"] is False,"two_changed_prepared")
            else:
                ck(p["source_unchanged_alias"] is True and p["A_packet"]==p["label_packet"] and p["A_actions"]==p["label_actions"],"unchanged_policy_packet_alias")
            prepared.append(p)
        outputs={}
        for call in range(66):
            intent=decode_json(pub[f"progress/call_{call:02d}_INTENT.json"])
            ret=decode_json(pub[f"progress/call_{call:02d}_RETURN.json"])
            index=call if call<64 else call-64
            arm="A" if call<64 else "LABEL"
            world,law=schedule[index]
            ck(intent["call"]==ret["call"]==call and (intent["world"],intent["law"],intent["arm"])==(world,law,arm) and (ret["world"],ret["law"],ret["arm"])==(world,law,arm),"all66_call_identity")
            p=prepared[index];packet_id=p["A_packet" if arm=="A" else "label_packet"]
            packet=pri[f"private/{index:02d}_{arm}_input.bin"]
            raw=pri[f"private/call_{call:02d}_output.bin"]
            pinraw(raw,ret["output"])
            ck(ret["input_before"]==ret["input_after"]==intent["input"]==packet_id and ret["input_unchanged"] is True and ret["mutated_input_artifact"] is None,"immutable_call_input")
            magic,n,a,e,res0,res1=struct.unpack_from("<6Q",packet)
            ck(magic==0x3142444e and res0==res1==0 and n==p["states"] and 1<=n<=1024 and len(raw)==24+16*n,"integer_packet_and_output_extent")
            ck(struct.unpack_from("<3Q",raw)==(n,a,e),"raw_output_header")
            ck(ret["full_uint64_status_decimal"]==ret["expected_success_uint64"]==str(len(raw)) and int(ret["full_uint64_status_hex"],16)==len(raw) and ret["full_status_equal_to_extent"] is True and ret["raw_operation_error"] is None,"full_uint64_return_status")
            ck(ret["wrapper_attempted"]==ret["wrapper_returned"]==call+1 and intent["native_intent_upper_bound"]==call+1,"sequential_66_returns")
            W=[];choices=[]
            for j in range(n):
                v,row=struct.unpack_from("<qQ",raw,24+16*j)
                ck(-(1<<41)<v<(1<<41),"raw_signed_value_range")
                ck(row<len(p["source_action_mapping"]) and p["source_action_mapping"][row]==[j,p["A_actions" if arm=="A" else "label_actions"][j]],"chosen_row_fixed_policy_mapping")
                W.append(v);choices.append(row)
            outputs[(index,arm)]=(W,choices)
        A_intervals={};A_values={};all_A=0
        for i in range(64):
            c=gz_json(pri[f"private/{i:02d}_A_CERTIFICATE.json.gz"])
            p=prepared[i];W=outputs[(i,"A")][0]
            ck(c["columns"]==["retained_V","delta_scaled","input_lower_scaled","input_upper_scaled","kernel_abs_bound_scaled","original_value_lower","original_value_upper"],"A_column_contract")
            ck(len(c["states"])==len(W)==len(p["baseline_bounds"]),"A_state_coverage")
            intervals=[];values=[]
            for j,row in enumerate(c["states"]):
                v,di,lo,hi,er,L,U=map(fraction,row)
                ck([di,lo,hi,er]==list(map(fraction,p["baseline_bounds"][j])),"A_error_envelope_binding")
                ck(lo<=hi and 0<=er<=Fraction(1,131072),"A_error_envelope_order")
                lower=S*(Fraction(W[j],K)-hi-er);upper=S*(Fraction(W[j],K)-lo+er)
                ck((L,U)==(lower,upper) and L<=v<=U,"independent_A_interval_arithmetic_and_containment")
                intervals.append((L,U));values.append(v);all_A+=1
            A_intervals[i]=intervals;A_values[i]=values
        changed=[];integer_comparisons=0
        for i in (0,1):
            c=gz_json(pri[f"private/{i:02d}_LABEL_CERTIFICATE.json.gz"])
            p=prepared[i];W0=outputs[(i,"A")][0];W1=outputs[(i,"LABEL")][0]
            ck(c["columns"]==["candidate_abs_bound_original","candidate_lower","candidate_upper","paired_lower","paired_upper","signed_integer_delta"],"changed_column_contract")
            ck(len(c["states"])==len(W0)==len(W1),"changed_state_coverage")
            counts={};strict=0;pairs=[]
            for j,row in enumerate(c["states"]):
                bound,L,U,lo,hi=map(fraction,row[:5]);delta=row[5]
                ck(type(delta) is int and delta==W1[j]-W0[j] and delta>=0,"888_raw_integer_non_drop")
                ck(0<=bound<=Fraction(2105,1073741824),"reported_universal_bound_range")
                al,au=A_intervals[i][j]
                lower=S*Fraction(W1[j],K)-bound;upper=S*Fraction(W1[j],K)+bound
                ck((L,U,lo,hi)==(lower,upper,lower-au,upper-al),"changed_interval_arithmetic")
                cls=classify(lo,hi);counts[cls]=counts.get(cls,0)+1
                strict+=int(delta>0);integer_comparisons+=1;pairs.append((lo,hi))
            ck(counts==c["paired_interval_classes"],"all_changed_interval_class_counts")
            ck(strict==c["strictly_positive_integer_state_count"] and c["integer_root_difference"]==W1[0]-W0[0] and c["all_state_integer_non_drop_observed"] is True,"changed_integer_summary")
            ck(c["candidate_complete_exact_V_available"] is False and c["candidate_complete_V_containment_claim"] is False and c["Q147_realization_risk_production_evaluation"] is False,"fixed_label_scope")
            ck(list(map(fraction,c["paired_root_interval_original"]))==list(pairs[0]) and c["paired_root_class"]==classify(*pairs[0]),"changed_root_certificate_class")
            ck(W1[0]-W0[0]>0,"two_strict_integer_roots")
            changed.append({"world":p["world"],"law":p["law"],"states":len(W0),"strict_integer_states":strict,"zero_integer_states":len(W0)-strict,"root_integer_delta":W1[0]-W0[0],"paired_root_interval":list(map(str,pairs[0])),"paired_classes":counts})
        groups={g:{"n":0,"lo":Fraction(0),"hi":Fraction(0),"integer":Fraction(0),"exact":Fraction(0)} for g in ("iid/learned","iid/independent","ood/learned","ood/independent")}
        for i,x in enumerate(roots):
            v=A_values[i][0];W0=outputs[(i,"A")][0]
            ck(fraction(x["original_A_root_exact"])==v,"root_retained_A_binding")
            candidate=fraction(x["candidate_root_exact_from_alias_or_antichain"]);exact=fraction(x["original_root_delta_exact"])
            ck(candidate-v==exact,"source_scalar_difference")
            if i<2:
                c=gz_json(pri[f"private/{i:02d}_LABEL_CERTIFICATE.json.gz"])
                ck(x["changed_private_certificate"]==m["files"][f"private/{i:02d}_LABEL_CERTIFICATE.json.gz"],"changed_certificate_identity")
                pair=tuple(map(fraction,changed[i]["paired_root_interval"]))
                dint=outputs[(i,"LABEL")][0][0]-W0[0]
                ck(candidate==fraction(c["source_antichain_root_exact"]) and candidate==fraction(c["source_change"]["candidate_root_exact"]) and exact==fraction(c["source_change"]["source_root_delta_exact"]),"source_antichain_scalar_link")
                ck(x["reused_identical_A"] is False,"changed_root_alias_flag")
            else:
                pair=(Fraction(0),Fraction(0));dint=0
                ck(x["reused_identical_A"] is True and x["changed_private_certificate"] is None and exact==0 and candidate==v,"62_zero_alias_roots")
            ck(tuple(map(fraction,x["paired_original_root_interval"]))==pair and x["paired_original_root_class"]==classify(*pair),"root_pair_and_class")
            ck(pair[0]<=exact<=pair[1],"exact_source_delta_inside_pair")
            unit=Fraction(S*dint,K)
            ck(x["native_integer_root_delta"]==dint and fraction(x["native_original_unit_root_delta"])==unit,"native_root_unit_conversion")
            g=groups[x["world"].split("_")[0]+"/"+x["law"]]
            g["n"]+=1;g["lo"]+=pair[0]/16;g["hi"]+=pair[1]/16;g["integer"]+=unit/16;g["exact"]+=exact/16
        for key,g in groups.items():
            ck(g["n"]==16 and (g["lo"],g["hi"])==tuple(map(fraction,comparison["group_paired_original_intervals"][key])),"four_exact_group_means")
            ck(g["integer"]==fraction(comparison["group_native_original_unit_delta"][key]),"four_integer_group_means")
        alo=sum(g["lo"] for g in groups.values())/4;ahi=sum(g["hi"] for g in groups.values())/4
        aint=sum(g["integer"] for g in groups.values())/4;aexact=sum(g["exact"] for g in groups.values())/4
        ck((alo,ahi)==tuple(map(fraction,comparison["equal_four_group_paired_interval"])),"equal_four_group_pair")
        ck(aint==fraction(comparison["equal_four_group_native_original_unit_delta"]) and aexact==fraction(comparison["equal_four_group_exact_source_delta"]),"equal_four_group_scalar_means")
        ck(alo<=aexact<=ahi and classify(alo,ahi)==comparison["equal_four_group_paired_class"]=="STRICT_POSITIVE","aggregate_strict_positive_by_lower_endpoint")
        proof=decode_json(pri["private/SOURCE_ANTICHAIN_PROOF.json"])
        ck(aexact==fraction(proof["equal_four_group_root_delta_exact"]),"retained_source_proof_aggregate_link")
        c=result["counts_at_scientific_acceptance"]
        ck(all_A==30132 and integer_comparisons==888 and sum(len(x[0]) for x in outputs.values())==31020,"exact_state_totals")
        for key,expected in {"A_calls":64,"changed_label_calls":2,"native_call_intents":66,"native_call_returns":66,"unchanged_label_aliases":62,"all_state_A_containment_checks":30132,"all_state_integer_comparisons":888,"changed_label_states":888,"changed_state_interval_rows":888,"native_output_states":31020}.items():
            ck(c[key]==complete["counts_before_COMPLETE"][key]==expected,"producer_count_matches_original_rows")
        summary=result["summary"]
        ck(summary["A_graphs_executed"]==64 and summary["changed_label_graphs_executed"]==2 and summary["identical_source_aliases"]==62 and summary["all_retained_A_values_contained"] is True and summary["both_changed_graphs_integer_all_state_non_drop"] is True and summary["changed_root_integer_strictly_positive_count"]==2 and summary["paired_aggregate_class"]=="STRICT_POSITIVE","producer_summary_matches_audit")
        ck(result["target_is_fixed_labels_not_Q147_weight_candidate"] is True and summary["label_policy_is_weight_realized_or_risk_validated"] is False and result["new_fullforward_Haudit_training_or_weight_edit"] is False,"scope_not_parameter_implementation")
        elapsed=time.monotonic()-start
        report={"schema":"fixed66-independent-output-arithmetic-audit-v1","status":"PASS_RETAINED_OUTPUT_ARITHMETIC","input_archive_and_control_pins":PIN,"source_science_job":"1a27a294798-10ced-1d9d8","checks_by_kind":dict(count),"successful_assertions":sum(count.values()),"groups":{k:{"roots":v["n"],"paired_interval":[str(v["lo"]),str(v["hi"])],"class":classify(v["lo"],v["hi"]),"native_original_unit_delta":str(v["integer"]),"source_exact_delta":str(v["exact"])} for k,v in groups.items()},"equal_four_group":{"roots":64,"paired_interval":[str(alo),str(ahi)],"class":"STRICT_POSITIVE","native_original_unit_delta":str(aint),"source_exact_delta":str(aexact)},"changed_graphs":changed,"derived_counts":{"native_original_receipts":66,"A_graphs":64,"changed_graphs":2,"alias_graphs":62,"A_state_containment":all_A,"integer_non_drop_comparisons":integer_comparisons,"raw_output_states":31020},"new_calls":{"native":0,"DP":0,"model":0,"solver":0,"producer_imports":0,"checkpoint":0},"scope":{"fixed_label_not_parameter_implementation":True,"original_graph_generation_repeated":False,"error_bound_theorem_reproved":False,"original_source_law_transition_recomputed":False,"certificate_arithmetic_and_retained_binary_words_independent":True,"production_or_risk_or_generalization_claim":False},"elapsed_seconds":elapsed}
        rid=save("RESULT.json",report);cid=save("COMPLETE.json",{"status":report["status"],"RESULT":rid,"new_calls":report["new_calls"]})
        signal.alarm(0);print(json.dumps({"status":report["status"],"RESULT":rid,"COMPLETE":cid,"assertions":report["successful_assertions"],"elapsed_seconds":elapsed,"new_native":0,"new_DP":0}),flush=True);return 0
    except BaseException as e:
        signal.alarm(0);failure={"status":"INCOMPLETE","error_type":type(e).__name__,"message":str(e),"checks_by_kind":count,"new_calls":{"native":0,"DP":0,"model":0,"solver":0},"automatic_retry":False,"elapsed_seconds":time.monotonic()-start}
        if claimed:
            try:save("FAILURE.json",failure)
            except BaseException:pass
        print(json.dumps(failure),flush=True);return 1
if __name__=="__main__":raise SystemExit(main())
