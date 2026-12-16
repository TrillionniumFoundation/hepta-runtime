"""Bounded metadata-only request construction. No child or provider dispatch."""
from pathlib import Path
import argparse,json,os
from common import need,read,parse,identity,canonical,source_verify,qualification_link,readiness_link,syncdir
HERE=Path(__file__).resolve().parent

def main():
    p=argparse.ArgumentParser();p.add_argument("--stage",choices=["QUALIFY","VALIDATE"],required=True)
    p.add_argument("--context",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    p.add_argument("--context-bytes",type=int,required=True);p.add_argument("--context-sha256",required=True)
    a=p.parse_args();c=parse(read(str(a.context),{"bytes":a.context_bytes,"sha256":a.context_sha256},2*1024*1024))
    seal=identity((HERE/"SOURCE_SEAL.json").read_bytes());source_verify(HERE,seal)
    fixed=parse((HERE/"RUNTIME_BINDING.json").read_bytes())
    root=Path(c["run_root"]);need(root.is_absolute() and not root.exists(),"new exclusive owned attempt")
    req={"schema":"joint-three-bias-finite12-phase-request-v1","stage":a.stage,"source_directory":str(HERE),
      "source_seal":seal,"protocol":identity((HERE/"PROTOCOL_FROZEN.json").read_bytes()),
      "execution_context":c["execution_context"],"python":fixed["python"],
      "cpu_affinity":fixed["cpu_affinity"],"dependency_paths":fixed["dependency_paths"],
      "run_root":str(root),"evidence_directory":str(root/"evidence")}
    need(c["execution_context"]["kind"]=="H-managed-host" and
         c["execution_context"]["production_adoption"] is False,"explicit local research ownership")
    if a.stage=="VALIDATE":
        qualification_link(c["qualification"],seal);req["qualification"]=c["qualification"]
        req["original_paths"]=parse((HERE/"ORIGINAL_ROLE_PATHS.json").read_bytes())
        req["input_readiness"]=c["input_readiness"]
        readiness_link(c["input_readiness"],parse((HERE/"INPUT_PINS.json").read_bytes()),req["original_paths"],seal)
        for k in ("numeric_profile","actor_source_paths"):req[k]=fixed[k]
        need(c["actual_validation_readiness"]=="QUALIFIED_SOURCE_AND_ALL273_FIXED_ROLE_BYTES",
             "actual request preparation requires qualified source and fixed inputs")
        req["dispatch_authorization"]="separate root exact-request GO required; materialization is not dispatch"
    raw=canonical(req)+b"\n";a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    syncdir(a.output.parent)
    print(json.dumps({"request":str(a.output),"identity":identity(raw),"dispatch_performed":False}))
if __name__=="__main__":main()
