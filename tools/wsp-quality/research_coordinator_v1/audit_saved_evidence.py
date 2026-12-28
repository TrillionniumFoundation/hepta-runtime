"""Read-only author audit of the saved new integration; no native execution."""
import json,hashlib,os,time
from pathlib import Path
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def audit(root):
    start=time.process_time();q=root/"qualification_v1"
    result=json.loads((q/"RESULT.public.json").read_bytes());freeze=json.loads((root/"FROZEN_PROTOCOL.private.json").read_bytes())
    for name,expected in freeze["files"].items():assert pin((root/name).read_bytes())==expected,name
    assert result["status"]=="passed" and result["leaf_cases"]==3 and result["CLI_invocations"]==11
    assert result["native_calls"]=={"parameter":2,"quality":0,"model_forward":0}
    ledger=json.loads((q/"COMMAND_LEDGER.private.json").read_bytes())
    assert len(ledger)==11
    calls=[x for x in ledger if x["response"]["native_calls_this_invocation"]["parameter"]]
    assert len(calls)==1 and calls[0]["name"]=="05_apply_missing_quality"
    assert calls[0]["response"]["native_calls_this_invocation"]["parameter"]==2
    parent=(root/"inputs/CURRENT_CANDIDATE.safetensors").read_bytes()
    target=(root/"inputs/ONE_SCORER_BIT_ENGINEERING_TARGET.safetensors").read_bytes()
    changes=[i for i,(a,b) in enumerate(zip(parent,target)) if a!=b]
    assert changes==[736] and parent[736]^target[736]==1
    valid=q/"valid_workspace";state=json.loads((valid/"COORDINATOR_STATE.json").read_bytes())
    assert state["generation"]=="1" and state["pending_trial"] is None and len(state["history"])==1
    row=state["history"][0];assert row["outcome"]=="rolled_back_unproved"
    trial=valid/"trials"/row["trial"]
    planraw=(trial/"PLAN.private.json").read_bytes();plan=json.loads(planraw)
    assert plan["plan_id"]==row["plan_id"] and plan["expected_generation"]=="0"
    word=plan["patch_words"];assert len(word)==1
    assert word[0]=={"payload_word_index":66,"tensor":"model.scorer.1.A","tensor_flat_index":0,
        "old_f32_le_hex":parent[736:740].hex(),"new_f32_le_hex":target[736:740].hex()}
    assert (valid/"CURRENT.safetensors").read_bytes()==parent and (trial/"ACTIVE.safetensors").read_bytes()==parent
    journal=json.loads((trial/"JOURNAL.json").read_bytes())
    for key,expected in (("parent",parent),("candidate",target)):
        f=trial/journal[key]["file"];assert f.read_bytes()==expected and f.stat().st_mode&0o777==0o400
    assert journal["phase"]=="rolled_back"
    decision=json.loads((trial/"QUALITY_DECISION.private.json").read_bytes())
    assert decision["state"]=="unproved_missing_evidence" and decision["quality_proved"] is False
    receipts=[]
    for i,inp,out,operation in ((1,parent,target,"forward"),(2,target,parent,"inverse")):
        p=trial/f"HIA_CALL_{i:04d}.private.json";r=json.loads(p.read_bytes())
        assert r["operation"]==operation and r["packed_status"]==0 and r["native_sha256"]==freeze["inputs"]["PARAMETER_TRANSACTION.so"]["sha256"]
        assert r["input_artifact"]==pin(inp) and r["output_artifact"]==pin(out)
        assert r["argument_words_hex"][1::2]==["0000000000002704","000000000000252c","000000000000252c"]
        receipts.append(pin(p.read_bytes()))
    # 0x2704=9988; 0x252c=9516. Pointer words are retained, not reconstructed.
    stale=next(x for x in ledger if x["name"]=="08_stale_generation")
    wrong=next(x for x in ledger if x["name"]=="11_wrong_model")
    for x,code in ((stale,"StaleGeneration"),(wrong,"WrongModel")):
        assert x["exit_code"]==3 and x["response"]["error"]["code"]==code
        assert x["response"]["native_calls_this_invocation"]=={"parameter":0,"quality":0,"model_forward":0}
    ws=json.loads((q/"wrong_model_workspace/COORDINATOR_STATE.json").read_bytes())
    assert ws["generation"]=="0" and ws["pending_trial"] is None and ws["history"]==[]
    assert (q/"wrong_model_workspace/CURRENT.safetensors").read_bytes()==target
    assert list((q/"wrong_model_workspace/trials").iterdir())==[]
    cost=json.loads((root/"COMPLETE_PROCESS_COST.public.json").read_bytes())
    assert cost["exit_code"]==0 and cost["stderr"]["bytes"]==0
    assert int(freeze["frozen_ns"])<int(cost["started_ns"])<int(cost["finished_ns"])
    return {"schema":"hepta.wsp.research-coordinator-author-review.v1","status":"passed",
        "independent_reviewer":False,"review_kind":"saved evidence and source pins; no native rerun",
        "qualification":pin((q/"RESULT.public.json").read_bytes()),"plan":pin(planraw),
        "native_receipts":receipts,"full_preimage_restored":True,"only_target_file_byte_changed":736,
        "actual_native_calls_reexecuted_by_review":0,"quality_proved":False,
        "host_recovery_source_sha256":freeze["files"]["transaction_recovery.py"]["sha256"],
        "new_coordinator_crash_windows_proved":False,"all_input_machine_or_hardware_proof":False,
        "review_body_CPU_seconds":time.process_time()-start,
        "remaining_limits":["No model forward or scientific utility result","No registration as a HeptaRuntime MCP tool",
            "Only this fixed engineering pair is supported","The native memory contract and host durability assumptions remain separate",
            "New pending-generation crash windows have not been fault-injected",
            "Earlier missing raw evidence is not filled by this integration"]}

if __name__=="__main__":
    import sys
    root=Path(sys.argv[1]);report=audit(root);raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
    with (root/"AUTHOR_REVIEW.public.json").open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    print(json.dumps(report,sort_keys=True))
