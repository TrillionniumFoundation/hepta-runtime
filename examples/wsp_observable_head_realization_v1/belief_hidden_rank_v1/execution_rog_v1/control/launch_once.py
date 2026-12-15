"""Frozen retained-H rank launch: one original owner, no automatic retry."""
from pathlib import Path
import hashlib,json,sys
ROOT=Path(__file__).resolve().parent
def check(p,sha):
    b=p.read_bytes()
    if hashlib.sha256(b).hexdigest()!=sha:raise ValueError("frozen launch identity")
    return b
check(ROOT/"owner60.py","d2f26981c88db4ef5d7b753273ea77365737253e34a31d19ffcf807292c099d9")
config=json.loads(check(ROOT/"OWNER_CONFIG.json","43270ebb8c8c00031527b82d1d10497bdf7a74153ecbca7cb2474902808e38fc"))
check(ROOT/"ACTUAL_BINDING.json","5bfff1953503528bf68c245945c0d90400c943a19c44a5625be7a2e7a707cc22")
sys.path.insert(0,str(ROOT))
from owner60 import run
result=run(config)
print(json.dumps(result,sort_keys=True),flush=True)
raise SystemExit(0 if result["accepted"] else 2)
