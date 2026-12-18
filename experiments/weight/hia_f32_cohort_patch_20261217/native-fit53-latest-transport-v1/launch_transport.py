from pathlib import Path,PurePosixPath
import base64,hashlib,io,json,os,resource,runpy,sys,zipfile
ROOT=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-mcp-fit53-latest-transport-20261217-v1')
sha=lambda b:hashlib.sha256(b).hexdigest()
blob=base64.b64decode(json.load(sys.stdin)['zip_base64'],validate=True)
assert len(blob)==230418 and sha(blob)=='d611451cde907376a34023625cc7cdd04b2c7f4d750ed6ae3c30f75001d7292a'
z=zipfile.ZipFile(io.BytesIO(blob));raw=z.read('PROTOCOL_FROZEN.json')
assert sha(raw)=='962d44806a5b0e30c40095e6230117b22e766e31b00ac57b4b698c0a88b18e00'
protocol=json.loads(raw);expected=set(protocol['input_and_source_pins'])|{'PROTOCOL_FROZEN.json'}
assert len(z.namelist())==len(expected) and set(z.namelist())==expected
os.umask(0o077);ROOT.mkdir(mode=0o700,exist_ok=False)
for name in z.namelist():
 rel=PurePosixPath(name);assert not rel.is_absolute() and '..' not in rel.parts
 data=z.read(name)
 if name!='PROTOCOL_FROZEN.json':assert sha(data)==protocol['input_and_source_pins'][name]
 path=ROOT/name;path.parent.mkdir(parents=True,exist_ok=True)
 with path.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())
resource.setrlimit(resource.RLIMIT_CPU,(60,60))
resource.setrlimit(resource.RLIMIT_AS,(2<<30,2<<30))
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
sys.dont_write_bytecode=True;sys.path.insert(0,str(ROOT))
runpy.run_path(str(ROOT/'run_transport.py'),run_name='__main__')
