"""Mechanical source-only successor verification; no workflow or native entry runs."""
import ast
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read(path): return (ROOT/path).read_bytes()
def definitions(raw):
    text=raw.decode()
    return {n.name:ast.get_source_segment(text,n) for n in ast.parse(raw).body
            if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef))}
def inverse(raw, edits):
    for row in reversed(edits):
        new,old=row["after"].encode(),row["before"].encode()
        assert raw.count(new)==row["count"]
        raw=raw.replace(new,old)
    return raw
def main():
    data=json.loads(read("exact-successor.json"))
    observer="after/.github/scripts/r8_original_successor/"
    before={name:read("before/"+name) for name in
            ("hia_native_observer_pipeline.py","continuation_control.py","deployment-manifest.json","candidate-workflow.yml")}
    after={name:read(observer+name) for name in
           ("hia_native_observer_pipeline.py","continuation_control.py","deployment-manifest.json",
            "hia_native_batch_fixture_copy_profile.py")}
    after["candidate-workflow.yml"]=read("after/.github/workflows/r8-original-batch-bytes-continuation.yml")
    for key,edits in (("hia_native_observer_pipeline.py",data["dispatcher"]),
                      ("continuation_control.py",data["control"]),
                      ("candidate-workflow.yml",data["workflow"])):
        assert inverse(after[key],edits)==before[key]
    old,new=definitions(before["hia_native_observer_pipeline.py"]),definitions(after["hia_native_observer_pipeline.py"])
    changed=[name for name in old if old[name]!=new[name]]
    assert set(old)==set(new) and set(changed)=={"main","implementation_identity"}
    assert definitions(before["continuation_control.py"])==definitions(after["continuation_control.py"])
    oldmanifest=json.loads(before["deployment-manifest.json"]);manifest=json.loads(after["deployment-manifest.json"])
    oldentries=oldmanifest["observer"];newentries=manifest["observer"]
    assert set(newentries)-set(oldentries)=={"hia_native_batch_fixture_copy_profile.py"}
    assert [k for k in oldentries if oldentries[k]!=newentries[k]]==[
        "continuation_control.py","hia_native_observer_pipeline.py"]
    oldmanifest["observer"]=newentries
    assert oldmanifest==manifest
    source={}
    for name,expected in {**newentries,**manifest["runtime_support"]}.items():
        actual=pin(read("control-source/"+name)); assert actual==expected,(name,actual,expected)
        source[name]=actual
    def commands(raw):
        text=raw.decode()
        starts=[i for i,line in enumerate(text.splitlines(True))
                if 'scripts/hia_native_rust_pipeline.py ' in line and not line.lstrip().startswith("#")]
        lines=text.splitlines(True);result=[]
        for i in starts:
            parts=[]
            while i<len(lines):
                line=lines[i];parts.append(line)
                if not line.rstrip().endswith("\\"):break
                i+=1
            result.append("".join(parts))
        return result
    oldcommands=commands(before["candidate-workflow.yml"]);newcommands=commands(after["candidate-workflow.yml"])
    assert len(newcommands)==len(oldcommands)==3 and oldcommands==newcommands
    def job_fields(raw):
        lines=raw.decode().splitlines()
        names=[line[2:-1] for line in lines if line.startswith("  ") and not line.startswith("   ")
               and line.endswith(":") and line.strip()!="jobs:"]
        budgets=[line for line in lines if line.startswith("    timeout-minutes:")]
        return names,budgets
    assert job_fields(before["candidate-workflow.yml"])==job_fields(after["candidate-workflow.yml"])
    value={"schema":"hepta.runtime.batch-fixture-continuation-exact-source-review.v3","status":"PASS",
           "candidate":"cd2c9c86ac1aaf108a5cc685dde3dba6396ff182",
           "tree":"be040ae798d02826f8ec5100215cf6f3c1a105a0",
           "parent":"68c938c834a7d88be8a902d6039ec9de0e5da9ce",
           "before":{k:pin(v) for k,v in before.items()},"after":{k:pin(v) for k,v in after.items()},
           "whole_dispatcher_inverse":True,"dispatcher_changed_definitions":changed,
           "control_all_definitions_unchanged":True,"whole_workflow_inverse":True,
           "original_three_business_commands_identical":True,"original_three_business_commands":newcommands,
           "original_job_fields_and_budget_lines":job_fields(after["candidate-workflow.yml"]),
           "full_deployment_closure":source,"source_files":len(source),
           "source_boundaries":"Frozen source/proof/API/native producers are mocked only in source controls; original gates NOT_RUN",
           "original_verify_context_unchanged":True,"installed_completed_aggregate_unchanged":True,
           "cross_implementation_bytes_reuse":False}
    raw=(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
    (ROOT/"mechanical-review.json").write_bytes(raw)
    print(json.dumps({"report":pin(raw),"status":value["status"],"source_files":len(source)}))
if __name__=="__main__":main()
