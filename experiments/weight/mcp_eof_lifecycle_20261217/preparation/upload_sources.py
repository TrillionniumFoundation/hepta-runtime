"""Install only reviewed EOF source bytes; never import or run the probe."""
from pathlib import Path
import base64,hashlib,json,os,sys,time
beg=time.monotonic()
root=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-mcp-eof-lifecycle-20261217-v1')
raw=sys.stdin.buffer.read()
assert hashlib.sha256(raw).hexdigest()==sys.argv[1], 'transfer payload digest'
payload=json.loads(raw)
assert payload['schema']=='hepta.eof.frozen-source-transfer.v1'
assert payload['git_commit']=='9083713c07b3fb9dac52d0e6e858bcd717fa05cf'
assert payload['protocol_sha256']=='f1c4ddb059e743f5b9ec4fd4573c8432e57139a1f0a50676a9ec8d298f810cfb'
expected={'mcp_fixture_client.py','run_eof_probe.py','CONFIG_ISOLATED.json','UPSTREAM_BINDING.json','PROTOCOL_FOR_REVIEW.json','EXECUTION_FOR_REVIEW.json','README.md','LOCAL_STATIC_CHECK.json'}
assert len(payload['files'])==8 and {r['path'] for r in payload['files']}==expected
assert hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()=='665275d9e92ca17f6d04903b20c235ff1071d121c0a920ce1e08b6f234c7091a'
decoded=[]
for row in payload['files']:
 data=base64.b64decode(row['data_base64'],validate=True)
 assert len(data)==row['bytes'] and hashlib.sha256(data).hexdigest()==row['sha256']
 decoded.append((row,data))
assert not root.exists(), 'create-only research directory already exists'
root.mkdir(mode=0o700)
manifest=[]
for row,data in decoded:
 path=root/row['path']
 with path.open('xb') as f:
  f.write(data);f.flush();os.fsync(f.fileno())
 path.chmod(0o444)
 observed=path.read_bytes()
 assert observed==data
 manifest.append({k:row[k] for k in ('path','bytes','sha256')})
report={'passed':True,'root':str(root),'payload_sha256':hashlib.sha256(raw).hexdigest(),
 'git_commit':payload['git_commit'],'files':manifest,'elapsed_seconds':time.monotonic()-beg,
 'runtime_processes_started':0,'HIA_compile_calls':0,'HIA_native_calls':0,'model_calls':0}
with (root/'UPLOAD_RESULT.json').open('x') as f:
 json.dump(report,f,sort_keys=True,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
print(json.dumps(report,sort_keys=True),flush=True)
