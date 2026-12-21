"""Audit saved grader evidence; does not import or execute the grader."""
import argparse, hashlib, json, os, stat
from pathlib import Path

def data(path):
    p=Path(path); s=p.stat()
    if not stat.S_ISREG(s.st_mode) or s.st_size > 128*1024**2:
        raise ValueError("REGULAR_BOUNDED_INPUT_REQUIRED")
    b=p.read_bytes(); t=p.stat()
    if (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)!=(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns):
        raise ValueError("INPUT_CHANGED_DURING_READ")
    return b

def pin(path):
    b=data(path)
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}

def load(path): return json.loads(data(path))

def verify(records):
    for x in records:
        assert pin(x["path"])=={k:x[k] for k in ("bytes","sha256")}, x["path"]
    return {"files":len(records),"bytes":sum(x["bytes"] for x in records)}

def main():
    a=argparse.ArgumentParser()
    a.add_argument("--prepared",type=Path,required=True)
    a.add_argument("--event",type=Path,required=True)
    a.add_argument("--out",type=Path,required=True)
    args=a.parse_args(); c=args.prepared; r=args.event
    f=c/"preparation/fixture_r3"
    protocol=load(f/"PROTOCOL_FIXTURES_FROZEN.json")
    source=verify(load(c/"preparation/SOURCE_MANIFEST.json")["files"])
    inputs=verify(load(f/"INPUT_MANIFEST.json")["files"])
    installed=load(r/"install/INSTALLED_MANIFEST.json")
    target=verify(installed["files"])
    actual=sorted(str(p) for p in (r/"mathverify_pkgs").rglob("*") if p.is_file())
    assert actual==sorted(x["path"] for x in installed["files"])
    assert not any(p.is_symlink() for p in (r/"mathverify_pkgs").rglob("*"))
    assert not any(p.suffix==".pyc" for p in (r/"mathverify_pkgs").rglob("*"))
    expected=load(c/"inputs/FIXTURES.json")["rows"]
    rows=[json.loads(line) for line in data(r/"fixtures/ROWS_RETURNED.jsonl").splitlines()]
    assert len(expected)==len(rows)==24
    for e,v in zip(expected,rows):
        assert e["id"]==v["id"]
        assert e["expected"]==v["expected"]==v["observed"]
        assert v["status"]=="PASS"
    result=load(r/"fixtures/RESULT.json")
    owner=load(r/"fixtures/OWNER_RECEIPT.json")
    outer=load(r/"outer_fixtures/OUTER_RECEIPT.json")
    assert result["fixture_rows_attempted"]==result["fixture_rows_completed"]==result["fixture_passed"]==24
    assert result["fixture_failed"]==0
    assert result["model_calls"]==result["gpu_calls"]==0
    assert owner["returncode"]==outer["returncode"]==0
    assert owner["status"]==outer["status"]=="COMPLETE"
    assert owner["protocol_sha256"]==outer["protocol_sha256"]==pin(f/"PROTOCOL_FIXTURES_FROZEN.json")["sha256"]
    before=load(r/"fixtures/LOADED_BEFORE.private.json")
    after=load(r/"fixtures/LOADED_AFTER.private.json")
    union={}
    for item in before["file_pins"]+after["file_pins"]:
        if item["path"] in union: assert union[item["path"]]==item
        union[item["path"]]=item
    runtime=verify(list(union.values()))
    projection=load(r/"fixtures/AUTHOR_PROJECTION.json")
    assert sum(len(x["nodes"]) for k,x in projection.items() if k in ("mathqa","evaluate"))==18
    assert projection["mathqa"]["body_or_decorator_rewrites"]==projection["evaluate"]["body_or_decorator_rewrites"]==0
    named=[("fixture_expected",c/"inputs/FIXTURES.json"),("fixture_returned",r/"fixtures/ROWS_RETURNED.jsonl"),
           ("fixture_result",r/"fixtures/RESULT.json"),("fixture_owner",r/"fixtures/OWNER_RECEIPT.json"),
           ("fixture_outer",r/"outer_fixtures/OUTER_RECEIPT.json"),("fixture_protocol",f/"PROTOCOL_FIXTURES_FROZEN.json"),
           ("installed_manifest",r/"install/INSTALLED_MANIFEST.json"),("author_projection",r/"fixtures/AUTHOR_PROJECTION.json")]
    report={"schema":"qwen-original-grader-saved-output-audit-v1","status":"ALL_SAVED_EVIDENCE_CHECKS_PASSED",
      "independent_audit_only":True,"new_grader_calls":0,"new_model_calls":0,"source_closure":source,
      "input_closure":inputs,"target_closure":target,"loaded_runtime_union_rehashed":runtime,
      "loaded_before_files":len(before["file_pins"]),"loaded_after_files":len(after["file_pins"]),
      "original_expected_rows_unchanged":24,"matching_returned_rows":24,"original_ast_nodes":18,
      "body_or_decorator_rewrites":0,"original_result_status":result["status"],
      "fixture_full_process_wall_seconds":outer["full_owner_launch_to_exit_wall_seconds"],
      "fixture_full_process_combined_CPU_seconds":outer["combined_cpu_seconds"],
      "peak_worker_RSS_bytes":owner["peak_child_rss_bytes"],
      "nested_costs_not_added":True,"benchmark_accuracy_claim":False,
      "pins":{name:pin(path) for name,path in named}}
    with args.out.open("xb") as out:
        out.write((json.dumps(report,ensure_ascii=False,sort_keys=True,indent=2)+"\n").encode())
        out.flush();os.fsync(out.fileno())
    print(json.dumps(report,sort_keys=True))

if __name__=="__main__":main()

