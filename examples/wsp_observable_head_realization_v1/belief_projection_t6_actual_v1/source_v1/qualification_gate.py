"""Read a just-completed owned qualification; deterministic qualification bytes are prebound."""
from pathlib import Path
import os,stat
from common import need,parse,identity,read,stable
def observe(path,cap=1024*1024):
    p=Path(path);need(p.is_absolute(),"absolute owned metadata")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_size<=cap,"bounded owned metadata")
        with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(cap+1)
        need(len(raw)<=cap and stable(st)==stable(os.fstat(fd))==stable(p.lstat()),
             "stable owned metadata")
        return raw
    finally:os.close(fd)
def qualification_gate(r,here):
    q=r["qualification"];root=Path(q["run_root"])
    need(root==Path(r["run_root"]).parent/"qualification_attempt_v1","fixed earlier phase root")
    expected=(here/"QUALIFICATION_EXPECTED.json").read_bytes()
    need(identity(expected)==q["expected_qualification"],"predeclared qualification expected bytes")
    raw=read(str(root/"evidence/QUALIFICATION.json"),q["expected_qualification"],16384)
    need(raw==expected,"actual once-only qualification output bytes")
    owner_raw=observe(root/"OWNER_RESULT.json");owner=parse(owner_raw)
    need(owner["status"]=="CHILD_SUCCEEDED" and owner["phase"]=="QUALIFY"
         and owner["request"]==q["request"] and owner["reaped"]
         and owner["child_started"] and owner["exit_code"]==0 and owner["error"] is None
         and owner["new_key_retry"] is False,"earlier phase single child succeeded and reaped")
    complete_raw=observe(root/"evidence/COMPLETE.json");complete=parse(complete_raw)
    result_raw=read(str(root/"evidence/RESULTS.json"),complete["results"],1024*1024)
    manifest_raw=read(str(root/"evidence/MANIFEST.json"),complete["manifest"],1024*1024)
    result=parse(result_raw);manifest=parse(manifest_raw)
    need(result["status"]==complete["status"]=="PASS_15_DETERMINISTIC_COMPONENT_QUALIFICATIONS"
         and result["request"]==q["request"] and result["source_seal"]==r["source_seal"]
         and manifest["files"]["QUALIFICATION.json"]==q["expected_qualification"]
         and manifest["files"]["RESULTS.json"]==complete["results"]
         and result["counts"]["qualification_cases"]==15
         and result["counts"]["original_input_reads"]==0
         and result["counts"]["head_forward_calls"]==0,"complete pure qualification receipt chain")
    return {"qualification":q["expected_qualification"],"request":q["request"],
      "owner_result":identity(owner_raw),"complete":identity(complete_raw),
      "results":identity(result_raw),"manifest":identity(manifest_raw),
      "owner_reaped":True,"source_seal":r["source_seal"],
      "owner_metadata_hash_observed_after_actual_qualification":True,
      "qualification_H_terminal_status_review_required_of_root_before_ACTUAL_dispatch":True}
