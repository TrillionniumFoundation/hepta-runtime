"""Frozen delegate launch: one existing owner call, no numerical replay."""
from pathlib import Path
import hashlib,json,sys
ROOT=Path(__file__).resolve().parent
def check(p,sha):
    b=p.read_bytes()
    if hashlib.sha256(b).hexdigest()!=sha:raise ValueError("frozen launch identity")
    return b
check(ROOT/"owner60.py","d2f26981c88db4ef5d7b753273ea77365737253e34a31d19ffcf807292c099d9")
config=json.loads(check(ROOT/"OWNER_CONFIG.json","2c1566035ddce7a79b60dec0af2464e477ae0437df8cb240d26b27a98d7fc403"))
check(ROOT/"ACTUAL_BINDING.json","019856eba7f6bb145b4016c8074192d2a9b6c5e8a5aaf624728f0cc96df49eb9")
sys.path.insert(0,str(ROOT))
from owner60 import run
result=run(config)
print(json.dumps(result,sort_keys=True),flush=True)
raise SystemExit(0 if result["accepted"] else 2)
