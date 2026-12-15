"""Metadata-only exact request construction. No process or scientific dispatch."""
from pathlib import Path
import argparse,json,os
from common import need,parse,identity,canonical,read,source_verify,qualification_link,stage_a_link,syncdir
HERE=Path(__file__).resolve().parent
def main():
    p=argparse.ArgumentParser();p.add_argument("--stage",choices=["A","B","QUALIFY"],required=True)
    p.add_argument("--context",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();c=parse(a.context.read_bytes());stage=a.stage
    need(c.get("schema")=="matched-three-bias-execution-context-v1" and c.get("stage")==stage,
         "completed stage-specific metadata context")
    need(type(c.get("numeric_profile")) is dict and
         c["numeric_profile"].get("kind")=="root-observed-runtime-manifest" and
         type(c["numeric_profile"].get("numerical_contract")) is dict,
         "observed numerical contract required, never fill missing values")
    seal=identity((HERE/"SOURCE_SEAL.json").read_bytes());source_verify(HERE,seal)
    req={"schema":"matched-three-bias-phase-request-v1","stage":stage,"source_directory":str(HERE),
      "source_seal":seal,"protocol":identity((HERE/"PROTOCOL_FROZEN.json").read_bytes()),
      "execution_context":c["execution_context"],
      "python":c["python"],"cpu_affinity":c["cpu_affinity"],"dependency_paths":c["dependency_paths"],
      "numeric_profile":c["numeric_profile"],
      "run_root":c["run_root"],"evidence_directory":str(Path(c["run_root"])/"evidence")}
    if stage!="QUALIFY":
        qualification_link(c["qualification"],seal);req["qualification"]=c["qualification"]
        pins=parse((HERE/("STAGE_"+stage+"_ROLE_PINS.json")).read_bytes())
        need(set(pins["roles"])<=set(c["original_role_paths"]),"all original role mappings present")
        req["original_paths"]={k:c["original_role_paths"][k] for k in pins["roles"]}
    if stage=="B":
        result,_,_,_,_=stage_a_link(c["stage_a"])
        need(result["source_seal"]==seal and result["selected_ordinals"],"complete selected Stage A, otherwise B not required")
        owner=parse(read(c["stage_a"]["owner_result_path"],c["stage_a"]["owner_result"],1024*1024))
        need(owner["stage"]=="A" and owner["status"]=="CHILD_SUCCEEDED" and owner["reaped"]
             and owner["exit_code"]==0,"observed unique Stage A owner")
        req.update(stage_a=c["stage_a"],actor_source_paths=c["actor_source_paths"],numeric_profile=c["numeric_profile"])
    raw=canonical(req)+b"\n";a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    syncdir(a.output.parent)
    print(json.dumps({"request":str(a.output),"identity":identity(raw),"dispatch_performed":False}))
if __name__=="__main__":main()
