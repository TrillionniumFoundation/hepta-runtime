"""Read-only archive integrity verifier; never imports a model, NumPy, or DP."""
from pathlib import Path
import argparse,hashlib,json
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--root",default=str(Path(__file__).resolve().parent));a=ap.parse_args()
    root=Path(a.root).resolve();fb=(root/"FREEZE.json").read_bytes();freeze=json.loads(fb)
    original=Path(freeze["event_root"]);count=0;total=0
    for rec in freeze["files"]:
        relative=Path(rec["path"]).relative_to(original);p=root/relative;b=p.read_bytes()
        if len(b)!=rec["bytes"] or hashlib.sha256(b).hexdigest()!=rec["sha256"]:raise ValueError("frozen mismatch: "+str(relative))
        count+=1;total+=len(b)
    print(json.dumps({"status":"FROZEN_BYTES_VERIFIED","freeze_sha256":hashlib.sha256(fb).hexdigest(),
       "files":count,"bytes":total,"model_calls":0,"DP_calls":0,"RNG_calls":0,
       "relocation_does_not_authorize_execution":str(root)!=str(original)},sort_keys=True))
if __name__=="__main__":main()

