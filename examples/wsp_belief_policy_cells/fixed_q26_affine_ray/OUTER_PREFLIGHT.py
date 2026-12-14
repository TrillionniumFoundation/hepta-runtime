"""Only materialize exact published source, then enter its exclusive claim."""
import base64,gzip,hashlib,json,os,re,sys
from pathlib import Path
P=Path('/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12')
S=Path('/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/belief_policy_cells_source_v1')
PS='e37de9d4232688d4940a132e2b846c29f459addd18c2f5b6b8b12fb7137babd0'
LS='2c7651899c64ed808b7dc604b535756e4344a560d1e5fc6e43f61ee82fef24b3'
def sha(b):return hashlib.sha256(b).hexdigest()
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
if len(sys.argv)!=2 or not re.fullmatch('[0-9a-f]{40}',sys.argv[1]):raise ValueError('exact published commit')
if sha(P.read_bytes())!='869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff':raise ValueError('Python identity')
encoded=sys.stdin.buffer.read(100000)
if sha(encoded)!='adb4a4b60e4d09d97cb89f1733bdbfc9f4b0b0242ec1b130895af5989b7d4c3d':raise ValueError('transport payload identity')
compressed=base64.b85decode(encoded.strip())
if len(compressed)!=43428 or sha(compressed)!='619443d157fdbd07642ed213a3242615ffe27c57f05430a4cfb4e6e68598c1cb':raise ValueError('compressed source identity')
raw=gzip.decompress(compressed)
if len(raw)!=126465 or sha(raw)!='85080847216d6c18cbfd42a0fc0ca992a5f92765deb92b70a39cc6aa101dcd5a':raise ValueError('source payload identity')
texts=json.loads(raw);protocol=json.loads(texts['PROTOCOL_FROZEN.json'])
if sha(texts['PROTOCOL_FROZEN.json'].encode())!=PS or sha(texts['host_launcher.py'].encode())!=LS:raise ValueError('published entry identity')
specs=dict(protocol['source_files']);specs['PROTOCOL_FROZEN.json']=dict(bytes=15762,sha256=PS)
specs['TOY_QUALIFICATION.json']={k:protocol['qualification'][k] for k in ('bytes','sha256')}
if set(texts)!=set(specs):raise ValueError('exact source set')
for name,text in texts.items():
    b=text.encode()
    if Path(name).name!=name or dict(bytes=len(b),sha256=sha(b))!=specs[name]:raise ValueError('sealed source member')
if not S.exists():
    S.mkdir(exist_ok=False);syncdir(S.parent)
    for name,text in texts.items():
        with (S/name).open('xb') as f:f.write(text.encode());f.flush();os.fsync(f.fileno())
    syncdir(S)
if S.is_symlink() or {p.name for p in S.iterdir()}!=set(specs):raise ValueError('source directory identity')
for name,wanted in specs.items():
    p=S/name
    if p.is_symlink() or not p.is_file():raise ValueError('regular source file')
    b=p.read_bytes()
    if dict(bytes=len(b),sha256=sha(b))!=wanted:raise ValueError('materialized source identity')
env=os.environ.copy();env.pop('PYTHONPATH',None);env.pop('PYTHONHOME',None)
os.execve(P,[str(P),'-B',str(S/'host_launcher.py'),'--publication-commit',sys.argv[1],'--protocol-sha256',PS],env)
