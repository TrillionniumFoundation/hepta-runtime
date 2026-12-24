from pathlib import Path
import copy,hashlib,json,sys,tempfile
from tool_projection import TOOL,dispatch,cli
root,manifest,out=map(Path,sys.argv[1:4]);m=json.loads(manifest.read_bytes());a={'name':'hia_source_data_profiles','arguments':{'operation':'canonical_bytes','target':'aarch64-unknown-linux-gnu','scope':'source_emulated_observed','wire_bytes':10,'stage_bytes':264}}
result=dispatch(m,a);assert result['status']=='SOURCE_CANDIDATES_ONLY';assert [x['profile'] for x in result['result']['choices']]==['full_writer','quarter','word','sort'];controls=[]
for name,edit in [('unknown',lambda x:x.update(name='hia_run')),('extra_field',lambda x:x['arguments'].update(run=True)),('physical',lambda x:x['arguments'].update(scope='physical')),('bool_value',lambda x:x['arguments'].update(wire_bytes=True)),('null_stage',lambda x:x['arguments'].update(stage_bytes=None)),('missing_target',lambda x:x['arguments'].pop('target')),('host_path',lambda x:x['arguments'].update(path='/tmp/ignored'))]:
 v=copy.deepcopy(a);edit(v);r=dispatch(m,v);assert r['status']=='REFUSED';controls.append({'name':name,'result':r})
with tempfile.TemporaryDirectory() as t:
 path=Path(t)/'request.json';path.write_text(json.dumps(a));assert cli(root,manifest,str(path))==result;describe=cli(root,manifest,'--describe');assert describe=={'tools':[TOOL],'registered_or_installed':False}
 path.write_text('{"name":"hia_source_data_profiles","name":"hia_run","arguments":{}}')
 try:cli(root,manifest,str(path))
 except ValueError:controls.append({'name':'duplicate_keys','result':'REFUSED'})
 else:raise AssertionError('duplicate request admitted')
 bad=Path(t)/'manifest.json';bad.write_bytes(manifest.read_bytes()+b' ')
 try:cli(root,bad,'--describe')
 except ValueError:controls.append({'name':'modified_manifest_bytes','result':'REFUSED'})
 else:raise AssertionError('modified manifest accepted')
out.write_text(json.dumps({'actual_describe':describe,'actual_request':a,'actual_result':result,'actual_negative_controls':controls,'registered_mcp_tool':False,'manifest_sha256':hashlib.sha256(manifest.read_bytes()).hexdigest()},sort_keys=True,indent=2)+'\n')
print('actual tool-shaped describe and call,',len(controls),'refusals')
