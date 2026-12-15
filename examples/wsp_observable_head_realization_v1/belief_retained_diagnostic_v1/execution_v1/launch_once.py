"""Frozen delegate launch: one existing owner call, no numerical replay."""
from pathlib import Path
import hashlib,json,sys
ROOT=Path(__file__).resolve().parent
def check(p,sha):
    b=p.read_bytes()
    if hashlib.sha256(b).hexdigest()!=sha:raise ValueError("frozen launch identity")
    return b
check(ROOT/"owner60.py","d2f26981c88db4ef5d7b753273ea77365737253e34a31d19ffcf807292c099d9")
config=json.loads(check(ROOT/"OWNER_CONFIG.json","ae1de18231fe9a970098159af2468df016a46f26e9d3ea0ad3fbd04d9a45d5b3"))
check(ROOT/"ACTUAL_BINDING.json","7bec6cdc966404e8bb9af48502d818c1d567d57c746654b960605f52811c96df")
sys.path.insert(0,str(ROOT))
from owner60 import run
result=run(config)
print(json.dumps(result,sort_keys=True),flush=True)
raise SystemExit(0 if result["accepted"] else 2)
