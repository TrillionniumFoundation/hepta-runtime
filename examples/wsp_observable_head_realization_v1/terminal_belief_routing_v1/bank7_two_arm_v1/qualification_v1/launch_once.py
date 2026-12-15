"""Frozen delegate launch: one existing owner call, no numerical replay."""
from pathlib import Path
import hashlib,json,sys
ROOT=Path(__file__).resolve().parent
def check(p,sha):
    b=p.read_bytes()
    if hashlib.sha256(b).hexdigest()!=sha:raise ValueError("frozen launch identity")
    return b
check(ROOT/"owner10.py","bf3b11060dc65a99d397853a2d266cf20a648636858a4abf8d098454fbaf20f6")
config=json.loads(check(ROOT/"OWNER_CONFIG.json","08d566385970141d3ecc6207cd4d16c24e3a06ffa6bb412d83539e82ecdfb5bd"))
check(ROOT/"ACTUAL_BINDING.json","5d7817623556f8f18c8f84c3db9553eca54047a45598c7487b8c1a5aaead838f")
sys.path.insert(0,str(ROOT))
from owner10 import run
result=run(config)
print(json.dumps(result,sort_keys=True),flush=True)
raise SystemExit(0 if result["accepted"] else 2)
