"""Run only the frozen 17-case qualification; never open the retained graph."""
import hashlib,json,os,resource,signal,sys,time
from pathlib import Path

def main():
    started=time.monotonic()
    resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    resource.setrlimit(resource.RLIMIT_CPU,(3,3))
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))});signal.alarm(10)
    root=Path(__file__).resolve().parent
    plan=json.loads((root/"LOCAL_QUALIFICATION_GO.json").read_text())
    assert len(sys.argv)==2 and len(sys.argv[1])==40 and all(c in "0123456789abcdef" for c in sys.argv[1])
    for name,spec in plan["sources"].items():
        raw=(root/name).read_bytes()
        assert len(raw)==spec["bytes"] and hashlib.sha256(raw).hexdigest()==spec["sha256"]
    sys.path.insert(0,str(root))
    from qualify_edge_cases import qualify
    result=qualify()
    assert result["passed"] is True and result["check_count"]==17
    result.update(status="PASS_FROZEN_LOCAL_TINY_ONLY",GO_commit=sys.argv[1],source_identities=plan["sources"],
      native_calls=0,real_graph_decode=0,real_state_projection=0,real_boolean_game_passes=0,
      value_DP=0,training=0,provider_jobs=0,actual_full_graph_audit_executed=False,
      elapsed_seconds=time.monotonic()-started)
    out=root/"local_qualification_actual_v1";out.mkdir(exist_ok=False)
    raw=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode();(out/"RESULT.json").write_bytes(raw)
    print(json.dumps({"status":result["status"],"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"elapsed_seconds":result["elapsed_seconds"]}))

if __name__=="__main__":main()
