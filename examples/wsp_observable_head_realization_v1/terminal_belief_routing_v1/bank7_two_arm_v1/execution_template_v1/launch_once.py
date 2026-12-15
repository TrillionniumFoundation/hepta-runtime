"""Original single-child owner entry; concrete config must be separately frozen."""
from pathlib import Path
import argparse,hashlib,json,sys
HERE=Path(__file__).resolve().parent
OWNER_SHA="ed7af049134db4a16a3fa9a5abbd7fe2457cfd0f9c784d75466daa0feee8736b"
def checked(path,digest):
    raw=path.read_bytes()
    if len(raw)>1048576 or hashlib.sha256(raw).hexdigest()!=digest:
        raise ValueError("frozen actual owner control identity")
    return raw
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--owner-config-sha256",required=True)
    p.add_argument("--binding-sha256",required=True)
    a=p.parse_args()
    checked(HERE/"owner90.py",OWNER_SHA)
    config=json.loads(checked(HERE/"OWNER_CONFIG.json",a.owner_config_sha256))
    checked(HERE/"ACTUAL_BINDING.json",a.binding_sha256)
    if config["actual_binding_sha256"]!=a.binding_sha256:
        raise ValueError("owner binding identity link")
    sys.path.insert(0,str(HERE))
    from owner90 import run
    result=run(config)
    print(json.dumps(result,sort_keys=True),flush=True)
    return 0 if result["accepted"] else 2
if __name__=="__main__":
    raise SystemExit(main())
