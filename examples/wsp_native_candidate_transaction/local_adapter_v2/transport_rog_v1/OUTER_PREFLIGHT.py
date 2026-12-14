"""Fixed public-source transport, then one host-only finalization qualification."""
import ast,hashlib,json,os,re,stat,sys
from pathlib import Path
BASE=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/txn_local_adapter_20261214_5177_v2")
SOURCE=BASE/'source_v2'
PYTHON=Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12")
PYTHON_SHA="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
PROTOCOL_SHA="6e409bcbcb8cbf1588c512e2b1b35bea5bbe1859556ad0cc5463fb5557d5a7c4"
PAYLOAD_SHA="b3a4e65ef43616888718b1e2fdcb64afba55646b88b7d438c47432efc4cac9c3"
PAYLOAD_BYTES=132075
INNER_SHA="1a2f51d93ee8572708a43262dbf4d4a1b3a8c90736e4f3ad9330e08af6ed4b43"
EXTRAS={"SOURCE_PROTOCOL.json":{"bytes":2761,"sha256":"6e409bcbcb8cbf1588c512e2b1b35bea5bbe1859556ad0cc5463fb5557d5a7c4"},"HOST_QUALIFICATION_REQUEST_UNEXECUTED.json":{"bytes":1181,"sha256":"ea31de3340121eb0b046167023fc3ff8e6c91a84adad161cb2964a6f8a2165ff"},"SOURCE_PREPARATION.json":{"bytes":1004,"sha256":"b655c95a0faf243ac21d0be59f87d9eb96968aec1025c9c6157121e0f1cadc51"},"V2_AMENDMENT_PLAN.json":{"bytes":2211,"sha256":"b22f9d863e54b2aef270374ea1bd7d21a5860e29a97839a935d4771caa3b0e2e"},"ROG_HOST_QUALIFICATION_REQUEST.json":{"bytes":1315,"sha256":"1a2f51d93ee8572708a43262dbf4d4a1b3a8c90736e4f3ad9330e08af6ed4b43"}}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def write(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as stream:
        if stream.write(raw)!=len(raw):raise OSError('short exact source write')
        stream.flush();os.fsync(stream.fileno())
    syncdir(path.parent)
if len(sys.argv)!=2 or not re.fullmatch('[0-9a-f]{40}',sys.argv[1]):raise ValueError('exact root-published commit')
if (PYTHON.is_symlink() or sha(PYTHON.read_bytes())!=PYTHON_SHA
        or Path(sys.executable).resolve()!=PYTHON.resolve()):raise ValueError('fixed ROG Python ELF')
raw=sys.stdin.buffer.read(262145)
if len(raw)!=PAYLOAD_BYTES or sha(raw)!=PAYLOAD_SHA:raise ValueError('exact public source payload')
packet=json.loads(raw)
if set(packet)!={'schema','source_protocol_sha256','inner_request_sha256','files'}:raise ValueError('transport packet')
if (packet['schema']!='wsp-local-hia-source-transport-v2'
        or packet['source_protocol_sha256']!=PROTOCOL_SHA
        or packet['inner_request_sha256']!=INNER_SHA):raise ValueError('transport identities')
items=packet['files']
if len(items)!=19:raise ValueError('exact nineteen source/metadata members')
names=[x['name'] for x in items]
if len(set(names))!=19 or any(Path(n).name!=n for n in names):raise ValueError('flat unique source names')
texts={x['name']:x['content'].encode('utf-8') for x in items}
protocol=json.loads(texts['SOURCE_PROTOCOL.json'])
if sha(texts['SOURCE_PROTOCOL.json'])!=PROTOCOL_SHA:raise ValueError('final unchanged source protocol')
specs=dict(protocol['files']);specs.update(EXTRAS)
if len(protocol['files'])!=14 or set(specs)!=set(texts):raise ValueError('sealed source set')
for item in items:
    b=texts[item['name']]
    if dict(bytes=len(b),sha256=sha(b))!={k:item[k] for k in ('bytes','sha256')}:raise ValueError('packet member bytes')
    if dict(bytes=len(b),sha256=sha(b))!=specs[item['name']]:raise ValueError('sealed member bytes')
inner=json.loads(texts['ROG_HOST_QUALIFICATION_REQUEST.json'])
if (sha(texts['ROG_HOST_QUALIFICATION_REQUEST.json'])!=INNER_SHA
        or inner['source_root']!=str(SOURCE) or inner['attempt']!=str(BASE/'attempt_v2')
        or inner['python']!=dict(path=str(PYTHON),sha256=PYTHON_SHA)):raise ValueError('ROG inner request')
ast_count=0
for name in protocol['files']:
    if name.endswith('.py'):ast.parse(texts[name],filename=name);ast_count+=1
if ast_count!=13:raise ValueError('fixed syntax-check count')
parent=BASE.parent.lstat()
if not stat.S_ISDIR(parent.st_mode) or stat.S_ISLNK(parent.st_mode):raise ValueError('stable task parent')
os.umask(0o077)
BASE.mkdir(mode=0o700,exist_ok=False);syncdir(BASE.parent)
SOURCE.mkdir(mode=0o700,exist_ok=False);syncdir(BASE)
for name,b in sorted(texts.items()):write(SOURCE/name,b)
write(BASE/'SOURCE_PAYLOAD.json',raw)
binding=dict(schema='wsp-local-hia-ROG-host-transport-binding-v2',
    publication_commit=sys.argv[1],source_protocol_sha256=PROTOCOL_SHA,
    payload_sha256=PAYLOAD_SHA,inner_request_sha256=INNER_SHA,
    python_sha256=PYTHON_SHA,python_ast_parses=ast_count,
    source_members=19,host_checks_started=False,native_model_solver_DP_calls=0,
    original_local_v2_request_executed=False,
    only_transport_runtime_paths_and_interpreter_identity_changed=True)
write(BASE/'TRANSPORT_BINDING.json',(json.dumps(binding,sort_keys=True,indent=2)+'\n').encode())
for name,b in texts.items():
    p=SOURCE/name
    if p.is_symlink() or p.read_bytes()!=b:raise ValueError('final exact materialized source readback')
env=os.environ.copy()
for name in ('PYTHONPATH','PYTHONHOME'):env.pop(name,None)
env['PYTHONNOUSERSITE']='1';env['PYTHONDONTWRITEBYTECODE']='1'
os.execve(PYTHON,[str(PYTHON),'-B',str(SOURCE/'launch_host_qualification.py'),
    '--request',str(SOURCE/'ROG_HOST_QUALIFICATION_REQUEST.json'),'--request-sha256',INNER_SHA],env)
