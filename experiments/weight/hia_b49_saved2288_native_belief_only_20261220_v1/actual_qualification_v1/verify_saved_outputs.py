"""Saved-byte acceptance only: no ELF load, head, argmax or reference evaluation."""
from pathlib import Path
from decimal import Decimal
import hashlib,json,os
ROOT=Path(__file__).resolve().parent
PREP=ROOT.parent/"belief_saved2288_continuation_preparation_v2"
RUN=Path("/tmp/wsp601614-b49-saved2288-native-belief-only-20261220-v1/continuation_v2")
DURABLE=ROOT.parent/"b49_saved2288_execution_claim_v1/continuation_v2"
def sha(b):return hashlib.sha256(b).hexdigest()
def read_json(p):return json.loads(p.read_bytes())
def pin(p):
    b=p.read_bytes();return {"path":str(p),"bytes":len(b),"sha256":sha(b)}
def write(p,b):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
def main():
    p=read_json(PREP/"PROTOCOL_FROZEN.json")
    worker=read_json(RUN/"worker/RESULT.json");launch=read_json(RUN/"LAUNCH_RESULT.json")
    calls=read_json(RUN/"worker/CALL_RESULTS.json")
    arms=read_json(RUN/"worker/ARM_RESULTS.json");refs=read_json(RUN/"worker/REFERENCE_RESULTS.json")
    quality=read_json(RUN/"worker/QUALITY_RESULT.json")
    assert worker["passed"] and launch["passed"] and launch["child_returncode"]==0
    assert worker["all_saved_actions_identical"] and worker["quality_failure_preserved"]
    assert not worker["original_saved_candidate_quality_passed"] and not quality["label_gate_passed"]
    assert worker["counters"]["native_calls_returned"]==worker["counters"]["native_call_intents"]==4
    assert worker["counters"]["reference_head_returns"]==worker["counters"]["reference_interval_returns"]==4576
    assert len(calls)==4 and [(x["arm"],x["kind"]) for x in calls]==[
        ("BASELINE","head"),("BASELINE","argmax"),("CANDIDATE","head"),("CANDIDATE","argmax")]
    for c in calls:
        assert c["passed"] and c["full_u64_return"]==0
        assert c["inputs_physically_readonly"] and c["inputs_unchanged"] and c["canaries_unchanged"]
        assert c["mxcsr_before"]==c["mxcsr_after"]==c["mxcsr_restored"]
        x=c["output"];b=(RUN/"worker"/x["path"]).read_bytes()
        assert len(b)==x["bytes"] and sha(b)==x["sha256"]
    receipts=[]
    for i,arm in enumerate(("BASELINE","CANDIDATE")):
        info=arms[i];ref=refs[i];assert info["arm"]==ref["arm"]==arm
        head=(RUN/"worker"/calls[2*i]["output"]["path"]).read_bytes()
        actions=(RUN/"worker"/calls[2*i+1]["output"]["path"]).read_bytes()
        assert len(head)==128+2288*72 and len(actions)==2288
        expected=(RUN/"worker"/ref["reference_outputs"]["expected_head_logits"]["path"]).read_bytes()
        assert b"".join(head[128+j*72:136+j*72] for j in range(2288))==expected
        flags=(RUN/"worker"/ref["reference_outputs"]["reference_flags"]["path"]).read_bytes()
        assert flags==b"\x1f"*2288
        assert all(v==0 for v in ref["bad_counts"].values())
        for x in ref["reference_outputs"].values():
            b=(RUN/"worker"/x["path"]).read_bytes();assert len(b)==x["bytes"] and sha(b)==x["sha256"]
        original_actions=Path(p["data"][arm+"_ACTIONS"]["path"]).read_bytes()
        original_matches=Path(p["data"][arm+"_MATCHES"]["path"]).read_bytes()
        assert actions==original_actions
        matches=(RUN/"worker"/info["native_matches"]["path"]).read_bytes();assert matches==original_matches
        hybrid=(RUN/"worker"/info["hybrid_scores"]["path"]).read_bytes()
        savedq=Path(p["data"][arm+"_Q6"]["path"]).read_bytes()
        assert len(hybrid)==len(savedq)==2288*48
        for j in range(2288):
            assert hybrid[j*48:j*48+32]==savedq[j*48:j*48+32]
            assert hybrid[j*48+32:(j+1)*48]==head[128+j*72+56:128+(j+1)*72]
        assert info["action_mismatch_count"]==0 and not info["action_mismatch_rows"]
        receipts.append({"arm":arm,"rows":2288,"raw_head_words_equal_saved_integer_reference":True,
            "all_reference_flags_31":True,"native_action_bytes_equal_original":True,
            "native_match_bytes_equal_original":True,"non_B_scores_and_native_terminal_source_exact":True,
            "head_sha256":sha(head),"actions_sha256":sha(actions),
            "native_matches_sha256":sha(matches),"native_hybrid_Q6_sha256":sha(hybrid)})
    assert quality["summary"]==p["expected_saved_quality_summary"]
    assert quality["summary"]["regressions"]==86 and quality["summary"]["corrections"]==5
    for x in p["predecessor"]["prefix_files"]:
        b=Path(x["path"]).read_bytes();assert len(b)==x["bytes"] and sha(b)==x["sha256"]
    assert launch["predecessor_after_terminal"]["old_prefix_files_verified"]==13
    copied=[]
    for original,label in ((RUN,"runtime"),(DURABLE,"durable")):
        for path in sorted(original.rglob("*")):
            if path.is_file():
                assert not path.is_symlink()
                raw=path.read_bytes();out=ROOT/label/path.relative_to(original)
                write(out,raw);assert out.read_bytes()==raw
                copied.append({"path":str(out.relative_to(ROOT)),"bytes":len(raw),"sha256":sha(raw)})
    previous=p["predecessor"]["spent"]
    def sum_decimal(a,b):return str(Decimal(str(a))+Decimal(str(b)))
    costs={
        "prior":previous,
        "continuation_wait4_CPU_seconds":str(launch["wait4_usage"]["CPU_seconds"]),
        "continuation_worker_self_CPU_seconds":str(worker["own_CPU_seconds"]),
        "continuation_group_wall_seconds":str(launch["child_group_wall_seconds"]),
        "continuation_launcher_self_CPU_seconds":str(launch["launcher_own_usage"]["CPU_seconds"]),
        "continuation_launcher_total_wall_seconds":str(launch["launcher_total_wall_seconds"]),
        "sum_completed_worker_wait4_CPU_seconds":sum_decimal(previous["wait4_CPU_seconds"],launch["wait4_usage"]["CPU_seconds"]),
        "sum_worker_self_CPU_seconds_overlapping_wait4":sum_decimal(previous["worker_CPU_seconds"],worker["own_CPU_seconds"]),
        "sum_disjoint_launcher_self_CPU_seconds":sum_decimal(previous["launcher_own_CPU_seconds"],launch["launcher_own_usage"]["CPU_seconds"]),
        "sum_sequential_group_wall_seconds":sum_decimal(previous["group_wall_seconds"],launch["child_group_wall_seconds"]),
        "sum_sequential_launcher_wall_seconds":sum_decimal(previous["launcher_wall_seconds"],launch["launcher_total_wall_seconds"]),
        "continuation_worker_maxrss_KiB":worker["own_maxrss_KiB"],
        "continuation_sampled_RSS_sum_peak_bytes":launch["sampled_RSS_sum_peak_bytes"],
        "scope":"worker self and wait4 overlap; launcher self is disjoint; no cgroup aggregate peak"}
    result={"schema":"hepta.saved-native-belief2288-byte-acceptance.v1","passed":True,
        "execution_key":p["execution_key"],"protocol_sha256":sha((PREP/"PROTOCOL_FROZEN.json").read_bytes()),
        "worker_result":pin(RUN/"worker/RESULT.json"),"launcher_result":pin(RUN/"LAUNCH_RESULT.json"),
        "arms":receipts,"quality_summary":quality["summary"],"candidate_quality_passed":False,
        "same_original_13_failure_files":True,"copied_actual_files":copied,"costs":costs,
        "new_target_ELF_reference_model_DP_calls":0,
        "scope":"read saved status/flags/bytes and copy immutable original outputs; no reference reevaluation"}
    write(ROOT/"SAVED_OUTPUT_ACCEPTANCE.json",(json.dumps(result,sort_keys=True,indent=2)+"\n").encode())
    print(json.dumps({"passed":True,"actual_files":len(copied),"actual_bytes":sum(x["bytes"] for x in copied),
        "acceptance":pin(ROOT/"SAVED_OUTPUT_ACCEPTANCE.json"),"costs":costs},sort_keys=True))
if __name__=="__main__":main()

