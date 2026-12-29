"""Install only the reviewed local payload into its fresh prepared tmpfs root."""
import hashlib,json,os
from pathlib import Path
R=Path(__file__).resolve().parent;src=R/'payload'
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
m=json.loads((src/'PAYLOAD_MANIFEST.json').read_bytes());target=Path(m['target'])
assert target==Path('/dev/shm/e044_f64_linear_local_v1/payload') and not target.exists()
assert target.parent.resolve(strict=True)==target.parent
assert set(x.name for x in src.iterdir())==set(m['files'])|{'PAYLOAD_MANIFEST.json'}
for n,v in m['files'].items():assert Path(n).name==n and pin((src/n).read_bytes())==v
os.umask(0o077);target.mkdir(mode=0o700)
for f in sorted(src.iterdir()):
 data=f.read_bytes()
 with (target/f.name).open('xb') as out:out.write(data);out.flush();os.fsync(out.fileno())
 (target/f.name).chmod(0o600);assert (target/f.name).read_bytes()==data
result={'prepared':True,'target':str(target),'files':len(m['files'])+1,'native_calls':0,'Core_calls':0,'protocol':pin((target/'NATIVE_PROTOCOL.json').read_bytes())}
with (R/'PAYLOAD_PREPARATION.json').open('x') as out:out.write(json.dumps(result,sort_keys=True,indent=2)+'\n')
print(json.dumps(result,sort_keys=True))
