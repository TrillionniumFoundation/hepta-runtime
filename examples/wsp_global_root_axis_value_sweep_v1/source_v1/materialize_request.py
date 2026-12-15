"""Only materialize an exact request. Does not launch or read scientific spools."""
from pathlib import Path
import argparse,json,os
from common import need,parse,identity,canonical,source_verify,syncdir
from run_phase import qualification
HERE=Path(__file__).resolve().parent

def main():
    p=argparse.ArgumentParser();p.add_argument("--stage",choices=("QUALIFY","SWEEP"),required=True)
    p.add_argument("--context",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();c=parse(a.context.read_bytes())
    seal=identity((HERE/"SOURCE_SEAL.json").read_bytes());source_verify(HERE,seal)
    r={"schema":"global-axis-root-value-request-v1","stage":a.stage,
        "source_directory":str(HERE),"source_seal":seal,
        "protocol":identity((HERE/"PROTOCOL_FROZEN.json").read_bytes()),
        "execution_context":c["execution_context"],"python":c["python"],
        "cpu_affinity":c["cpu_affinity"],"dependency_paths":[],
        "run_root":c["run_roots"][a.stage],
        "evidence_directory":str(Path(c["run_roots"][a.stage])/"evidence")}
    need(all(Path(r[k]).is_absolute() for k in ("source_directory","run_root","evidence_directory")),
         "absolute separate owned paths")
    if a.stage=="SWEEP":
        need(type(c["qualification"]) is dict,"actual qualification is required, not a placeholder")
        qualification(c["qualification"],seal)
        pins=parse((HERE/"INPUT_PINS.json").read_bytes())
        need(set(c["original_paths"])==set(pins["roles"]),"all76 original paths and no extras")
        need(all(type(x) is str and Path(x).is_absolute() for x in c["original_paths"].values()),
            "absolute original paths")
        r.update(original_paths=c["original_paths"],qualification=c["qualification"],
                 stage_a_evidence_directory=c["stage_a_evidence_directory"],
                 cost_evidence_directory=c["cost_evidence_directory"])
    b=canonical(r)+b"\n"
    with a.output.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    syncdir(a.output.parent)
    print(json.dumps({"request":str(a.output),"identity":identity(b),"dispatch":False,
        "real_spools_read":0,"actual_values_or_candidates":0}),flush=True)
if __name__=="__main__":main()
