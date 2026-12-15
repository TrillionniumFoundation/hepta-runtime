"""Construct one exact post-qualification request, never dispatch a child."""
from pathlib import Path
import argparse,json,os
from common import need,parse,read,identity,canonical,source_verify,syncdir
from subset_qualification import qualification_link
from limits import THREAD_KEYS
HERE=Path(__file__).resolve().parent
def put(p,b):
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    syncdir(p.parent)
    need(p.read_bytes()==b,"materialized metadata byte readback")
    return identity(b)
def main():
    ap=argparse.ArgumentParser()
    for n in ("context","context-sha256","context-bytes","qualification-complete-sha256",
              "qualification-complete-bytes","qualification-owner-sha256","qualification-owner-bytes"):
        ap.add_argument("--"+n,required=True)
    a=ap.parse_args()
    c=parse(read(a.context,{"bytes":int(a.context_bytes),"sha256":a.context_sha256},2*1024**2))
    need(c["schema"]=="pg3-subsets-fixed-execution-context-v1" and c["stage"]=="SUBSETS","fixed source-only context")
    seal=source_verify(HERE,c["source_seal"])
    need(c["source_directory"]==str(HERE),"context source directory")
    q=dict(c["qualification"])
    q["complete"]={"bytes":int(a.qualification_complete_bytes),"sha256":a.qualification_complete_sha256}
    q["owner_result"]={"bytes":int(a.qualification_owner_bytes),"sha256":a.qualification_owner_sha256}
    qualification_link(q,seal)
    base=parse((HERE/"STAGE_B_ROLE_PINS.json").read_bytes())
    end=parse((HERE/"ENDPOINT_PINS.json").read_bytes())
    act=parse((HERE/"ACTOR_SOURCE_PINS.json").read_bytes())
    need(set(c["original_paths"])==set(base["roles"]) and set(c["endpoint_paths"])==set(end["roles"])
         and set(c["actor_source_paths"])==set(act["files"]),"complete exact role mappings")
    req={k:c[k] for k in ("stage","source_directory","source_seal","protocol","execution_context","python",
       "cpu_affinity","dependency_paths","numeric_profile","run_root","evidence_directory",
       "original_paths","endpoint_paths","actor_source_paths")}
    req.update(schema="pg3-ordinal4-subset-phase-request-v1",qualification=q)
    need(req["protocol"]==identity((HERE/"PROTOCOL_FROZEN.json").read_bytes()),"fixed protocol identity")
    out=Path(c["request_path"]);need(out.parent.is_dir() and out.is_absolute(),"existing fixed control directory")
    raw=canonical(req)+b"\n";pin=put(out,raw)
    boot="import sys;sys.path.insert(0,sys.argv[1]);sys.argv=['owner','--request',sys.argv[2],'--sha256',sys.argv[3],'--bytes',sys.argv[4]];from owner import main;main()"
    h={"host":"rog","executable":req["python"]["path"],
       "args":["-I","-B","-c",boot,str(HERE),str(out),pin["sha256"],str(pin["bytes"])],
       "cwd":str(HERE.parent),"env":{"PYTHONDONTWRITEBYTECODE":"1",**{k:"1" for k in THREAD_KEYS}},
       "cpu_quota_percent":100,"memory_max_bytes":1024**3,"timeout_seconds":260,
       "idempotency_key":c["idempotency_key"]}
    hp=put(Path(c["H_request_path"]),canonical(h)+b"\n")
    print(json.dumps({"request_path":str(out),"request":pin,"H_request_path":c["H_request_path"],
          "H_request":hp,"dispatch_performed":False,"next":"root reviews exact request then unique explicit GO"}))
if __name__=="__main__":main()
