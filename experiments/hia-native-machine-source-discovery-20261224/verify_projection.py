from pathlib import Path
import json,sys,tempfile,copy,hashlib
from tool_projection import cli,dispatch,TOOL
root,mf,out=map(Path,sys.argv[1:4]);m=json.loads(mf.read_bytes())
q={'name':TOOL['name'],'arguments':{'purpose':'raw_simd','target':'aarch64-unknown-linux-gnu','scope':'source_emulated_observed'}}
actual=dispatch(m,q);assert actual['status']=='SOURCE_CANDIDATES_ONLY' and [p['profile'] for p in actual['result']['profiles']]==['neon_mul4u16','neon_uqadd4u16']
neg=[]
for name,edit in [('unknown',lambda q:q.update(name='hia_run')),('extra',lambda q:q['arguments'].update(run=True)),('physical',lambda q:q['arguments'].update(scope='physical')),('missing',lambda q:q['arguments'].pop('target')),('type',lambda q:q['arguments'].update(purpose=[])),('host_path',lambda q:q['arguments'].update(path='/tmp/ignored')),('wrong_os',lambda q:q['arguments'].update(target='aarch64-linux-android'))]:
 n=copy.deepcopy(q);edit(n);r=dispatch(m,n);assert r['status']=='REFUSED';neg.append({'case':name,'result':r})
with tempfile.TemporaryDirectory() as tmp:
 p=Path(tmp)/'query.json';p.write_text(json.dumps(q));assert cli(root,mf,p)==actual;descr=cli(root,mf,'--describe');assert descr=={'tools':[TOOL],'registered_or_installed':False}
 p.write_text('{"name":"hia_source_machine_profiles","name":"hia_run","arguments":{}}')
 try:cli(root,mf,p)
 except ValueError:neg.append({'case':'duplicate_key','result':'REFUSED'})
 else:raise AssertionError('duplicates')
 p.write_bytes(mf.read_bytes()+b' ')
 try:cli(root,p,'--describe')
 except AssertionError:neg.append({'case':'changed_manifest','result':'REFUSED'})
 else:raise AssertionError('mutated bytes')
out.write_text(json.dumps({'schema':'hepta.runtime.audit.finite-machine-source-tool-projection.v1','actual_describe':descr,'actual_request':q,'actual_result':actual,'actual_negatives':neg,'registered_mcp_tool':False,'manifest_sha256':hashlib.sha256(mf.read_bytes()).hexdigest()},indent=2,sort_keys=True)+'\n');print(len(neg),'actual negative scope/shape controls; no live tools')
