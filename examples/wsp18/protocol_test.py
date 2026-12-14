"""Run the actual isolated MCP stdio JSON-RPC route on the frozen archive bundle.

The original three files are copied into a fresh offline workspace. The server
configuration permits no host execution or writes. Only the private test server
is started, and it is closed in the finally block. The source service is untouched.
"""
from pathlib import Path
import json,sys,struct,hashlib,shutil,subprocess,selectors,time,copy,os
cfg=json.load(sys.stdin);root=Path(sys.argv[1]).resolve();binary=Path(sys.argv[2]).resolve()if len(sys.argv)>2 else root/'main/target/debug/hepta-runtime'
work=root/'mcp_fixture';work.mkdir(mode=0o700,exist_ok=True)
sha=lambda b:hashlib.sha256(b).hexdigest()
def digest(p):
 h=hashlib.sha256()
 with p.open('rb')as f:
  while b:=f.read(1024*1024):h.update(b)
 return h.hexdigest()
for source,name in [(Path(cfg['base']),'base.safetensors'),(Path(cfg['adapter']),'adapter.safetensors'),(root/'panel02.bin','panel.bin')]:
 dest=work/name
 if not dest.exists():shutil.copyfile(source,dest)
 assert digest(source)==digest(dest)
sources={name:digest(work/name)for name in ['base.safetensors','adapter.safetensors','panel.bin']}
forecast=None
if 'profile'in cfg and 'metadata'in cfg:
 for key,name in [('profile','source-profile.json'),('metadata','source-metadata.json')]:
  shutil.copyfile(cfg[key],work/name);sources[name]=digest(work/name)
 forecast={key:dict(kind='path',path=str(work/name),expected_sha256=sources[name])for key,name in [('profile','source-profile.json'),('metadata','source-metadata.json')]}
packet=(work/'panel.bin').read_bytes();n=struct.unpack('<Q',packet[8:16])[0];meta=json.loads(packet[16:16+n]);payload=packet[16+n:]
def emit(name,meta,x):
 meta=copy.deepcopy(meta);meta['x_sha256']=sha(x);header=json.dumps(meta,separators=(',',':')).encode()
 b=b'W18NDU01'+struct.pack('<Q',len(header))+header+x;(work/name).write_bytes(b);return dict(kind='path',path=str(work/name),expected_sha256=sha(b))
future=copy.deepcopy(meta);future['records'][0]['quotes'][-1][0]=1;future_source=emit('future-clock.bin',future,payload)
keep=[j for j,r in enumerate(meta['records'])if not(meta['hours'][r['slot']//4]['phase']=='B'and r['slot']%4==0)]
missing=copy.deepcopy(meta);missing['records']=[meta['records'][j]for j in keep]
stride=7*768*4;missing_x=b''.join(payload[j*stride:(j+1)*stride]for j in keep);late_error=emit('missing-B-origins.bin',missing,missing_x)
bad=bytearray((work/'adapter.safetensors').read_bytes());bad[0]^=1;(work/'bad-abi.safetensors').write_bytes(bad)
base=dict(kind='path',path=str(work/'base.safetensors'),expected_sha256=sources['base.safetensors'])
adapter=dict(kind='path',path=str(work/'adapter.safetensors'),expected_sha256=sources['adapter.safetensors'])
panel=dict(kind='path',path=str(work/'panel.bin'),expected_sha256=sources['panel.bin'])
params=dict(base=base,adapter=adapter,panel=panel,objective='preclipped_cash_instant',include_audit=False)
state=root/'mcp_state';state.mkdir(mode=0o700,exist_ok=True)
config=dict(state_dir=str(state),controller_workspace_roots=[str(work)],hosts={'offline':dict(ssh_target='offline-unused',remote_state_dir=str(state/'unused-host'),allow_execute=False,allow_write=False,allow_pty=False)})
conf=root/'mcp-config.json';conf.write_text(json.dumps(config));conf.chmod(0o600)
stderr=(root/'mcp-stderr.log').open('w');proc=subprocess.Popen([str(binary),'mcp','--runtime-config',str(conf)],cwd=work,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=stderr,text=True,env={**os.environ,'RUST_LOG':'warn'})
selector=selectors.DefaultSelector();selector.register(proc.stdout,selectors.EVENT_READ)
def send(value):proc.stdin.write(json.dumps(value,separators=(',',':'))+'\n');proc.stdin.flush()
def request(i,method,args):
 send(dict(jsonrpc='2.0',id=i,method=method,params=args));end=time.monotonic()+120
 while time.monotonic()<end:
  if not selector.select(1):
   if proc.poll()is not None:raise RuntimeError('test server exited')
   continue
  line=proc.stdout.readline()
  if not line:raise RuntimeError('test server closed stdout')
  value=json.loads(line)
  if value.get('id')==i:return value
 raise TimeoutError(method)
def call(i,p,name='weight_neuron_plan'):return request(i,'tools/call',dict(name=name,arguments=p))
def text(r):return '\n'.join(x.get('text','')for x in r.get('result',{}).get('content',[]))
def failed(r):return 'error'in r or r.get('result',{}).get('isError',False)
receipts=[]
try:
 init=request(1,'initialize',dict(protocolVersion='2025-06-18',capabilities={},clientInfo=dict(name='native18-protocol-check',version='1')))
 assert 'result'in init;send(dict(jsonrpc='2.0',method='notifications/initialized'))
 listing=request(2,'tools/list',{});assert any(t['name']=='weight_neuron_plan'for t in listing['result']['tools'])
 start=time.perf_counter();ok=call(3,params);assert not failed(ok),text(ok)
 result=json.loads(text(ok));assert result['source_modified']is False and result['production_eligible']is False
 assert result['scorer_output_kind']=='raw'and result['result']['scorer_output_kind']=='raw'
 assert result['result']['selection']['promotable']is False and result['proposal']['deployment_profile_inherited']is False
 (root/'mcp-success.json').write_text(json.dumps(result,separators=(',',':')))
 receipts.append(dict(case='frozen-bundle',accepted=True,seconds=time.perf_counter()-start,receipt=result['result']['receipt_sha256'],source_modified=False))
 cases=[]
 wrong=copy.deepcopy(params);wrong['base']['expected_sha256']='0'*64;cases.append(('source-hash',wrong,'source'))
 wrong=copy.deepcopy(params);wrong['panel']=future_source;cases.append(('future-clock',wrong,'quote'))
 wrong=copy.deepcopy(params);wrong['adapter']=dict(kind='path',path=str(work/'bad-abi.safetensors'),expected_sha256=sha(bad));cases.append(('adapter-abi',wrong,'adapter'))
 wrong=copy.deepcopy(params);wrong['panel']=late_error;cases.append(('failure-after-candidate-previews',wrong,'available B origin'))
 wrong=copy.deepcopy(params);wrong['scorer_output_kind']='deployed_v8';cases.append(('deployed-request-cannot-use-raw-plan',wrong,'raw scorer research only'))
 for i,(name,p,needle)in enumerate(cases,4):
  start=time.perf_counter();r=call(i,p);assert failed(r),(name,r);msg=text(r)or json.dumps(r.get('error'));assert needle.lower()in msg.lower(),(name,msg)
  receipts.append(dict(case=name,rejected=True,message=msg,seconds=time.perf_counter()-start))
 if forecast is not None:
  assert any(t['name']=='weight_neuron_source_forecast'for t in listing['result']['tools'])
  bound=dict(params,source_forecast=forecast);bound_result=call(10,bound);assert not failed(bound_result),text(bound_result)
  bv=json.loads(text(bound_result));assert bv['forecast_dependency']['source_receipt_identity_verified']is True
  assert bv['proposal']['deployment_profile_inherited']is False
  receipts.append(dict(case='raw-plan-binds-source-forecast-dependency',accepted=True,plan_receipt=bv['plan_receipt_sha256']))
  fp=dict(base=base,adapter=adapter,panel=panel,source_forecast=forecast)
  start=time.perf_counter();fr=call(11,fp,'weight_neuron_source_forecast');assert not failed(fr),text(fr)
  fv=json.loads(text(fr));assert fv['scorer_output_kind']=='deployed_v8'and fv['profile_refitted']is False and fv['production_eligible']is False
  assert fv['binding']['source_forecast_dependency']['source_receipt_identity_verified']is True
  (root/'mcp-forecast-success.json').write_text(json.dumps(fv,separators=(',',':')))
  receipts.append(dict(case='bound-original-source-forecast',accepted=True,receipt=fv['receipt_sha256'],seconds=time.perf_counter()-start))
  stale=bytearray((work/'adapter.safetensors').read_bytes());old=struct.unpack('<f',stale[6912:6916])[0]
  stale[6912:6916]=struct.pack('<f',0. if old==1. else 1.);(work/'stale-adapter.safetensors').write_bytes(stale)
  wrong=copy.deepcopy(fp);wrong['adapter']=dict(kind='path',path=str(work/'stale-adapter.safetensors'),expected_sha256=sha(stale))
  rejected=call(12,wrong,'weight_neuron_source_forecast');assert failed(rejected)and 'source adapter binding'in text(rejected)
  receipts.append(dict(case='edited-adapter-refuses-old-source-profile',rejected=True,message=text(rejected)))
  changed=json.loads((work/'source-metadata.json').read_bytes());changed['trained_until_ms']+=1
  raw=json.dumps(changed,separators=(',',':')).encode();(work/'changed-metadata.json').write_bytes(raw)
  wrong=copy.deepcopy(fp);wrong['source_forecast']['metadata']=dict(kind='path',path=str(work/'changed-metadata.json'),expected_sha256=sha(raw))
  rejected=call(13,wrong,'weight_neuron_source_forecast');assert failed(rejected)and 'cutoff binding'in text(rejected)
  receipts.append(dict(case='source-training-cutoff-binding',rejected=True,message=text(rejected)))
  changed=json.loads((work/'source-profile.json').read_bytes());changed['training_rows']=33
  raw=json.dumps(changed,separators=(',',':')).encode();(work/'oversized-population.json').write_bytes(raw)
  wrong=copy.deepcopy(fp);wrong['source_forecast']['profile']=dict(kind='path',path=str(work/'oversized-population.json'),expected_sha256=sha(raw))
  rejected=call(14,wrong,'weight_neuron_source_forecast');assert failed(rejected)and '16..32'in text(rejected)
  receipts.append(dict(case='original-production-population-not-widened',rejected=True,message=text(rejected)))
 assert all(digest(work/name)==value for name,value in sources.items())
 evidence=dict(schema='hepta.wsp.mcp.protocol-check.v1',transport='stdio JSON-RPC',binary_sha256=digest(binary),sources=sources,source_identity_after=sources,server_terminated=True,production_service_changed=False,cases=receipts)

finally:
 if proc.stdin:proc.stdin.close()
 try:proc.wait(timeout=15)
 except subprocess.TimeoutExpired:
  proc.terminate();proc.wait(timeout=15)
 stderr.close();selector.close()

evidence['server_terminated']=proc.returncode is not None
(root/'mcp-protocol-result.json').write_text(json.dumps(evidence,indent=2)+'\n')
print(json.dumps(evidence))
