from pathlib import Path
import json,sys,hashlib,tempfile,copy
from discover import make,query,X,A,LOCAL,GUEST
from tool_projection import TOOL,dispatch,cli
root,rt,mf,out=map(Path,sys.argv[1:5]);m=make(root,rt);assert m==json.loads(mf.read_bytes());rows=[]
tests=[
('front_end',X,LOCAL,['native_descriptor'],{'source_bytes':4096,'identifier_bytes':128},['named_v2_raw_two_function']),
('front_end',X,LOCAL,[],{'source_bytes':4097},[]),
('front_end',A,GUEST,[],{},[]),
('machine_plan',X,LOCAL,['caller_registers'],{'operations':32},['x64_stream_register_32']),
('machine_plan',X,LOCAL,['private_stack'],{'operations':32},['x64_stream_stack_32']),
('machine_plan',A,GUEST,['caller_registers'],{'operations':32},['a64_stream_register_32']),
('machine_plan',A,GUEST,[],{'operations':33},[]),
('container',X,LOCAL,['arbitrary_ordinary_ascii_names'],{'export_count':16,'identifier_bytes':128},['x64_named_elf']),
('container',X,LOCAL,['arbitrary_ordinary_ascii_names'],{'export_count':17},[]),
('container',X,LOCAL,['internal_plt32_e8'],{'relocation_count':2},['x64_local_plt32']),
('container',X,LOCAL,['internal_plt32_e8'],{'relocation_count':3},[]),
('container',A,GUEST,['fixed_decimal_names'],{'export_count':16},['a64_fixed_multi_elf']),
('container',A,GUEST,['arbitrary_ordinary_ascii_names'],{'export_count':2},[]),
('numeric',X,LOCAL,['f32','nonfused_arithmetic'],{'operations':5},['detached_f32_x64']),
('numeric',A,GUEST,['f64','nonfused_arithmetic'],{'operations':5},['detached_f64_a64']),
('numeric',A,GUEST,['raw_total_cmp'],{},['detached_compare_a64']),
('macro',X,LOCAL,['stock_vm_tick_metric'],{'tasks_per_group':8},['semantic_work_portfolio']),
('macro',X,LOCAL,['stock_vm_tick_metric'],{'tasks_per_group':9},[])]
for purpose,target,scope,requires,limits,expected in tests:
 q={'name':TOOL['name'],'arguments':dict(purpose=purpose,target=target,scope=scope,requires=requires,limits=limits)};actual=dispatch(m,q);assert actual['status']=='FINITE_SOURCE_CANDIDATES_ONLY' and [x['profile'] for x in actual['profiles']]==expected and actual['default_selection'] is None
 rows.append({'request':q,'actual_profiles':expected})
bad=[]
for args in [
 dict(purpose='numeric',target=X,scope=LOCAL,requires=['ordinary_type_admission']),
 dict(purpose='machine_plan',target='x86_64-pc-windows-msvc',scope=LOCAL),
 dict(purpose='machine_plan',target=A,scope='physical'),
 dict(purpose='machine_plan',target=A,scope=LOCAL),
 dict(purpose='machine_plan',target=X,scope=LOCAL,limits={'operations':True}),
 dict(purpose='machine_plan',target=X,scope=LOCAL,requires=[[]]),
 dict(purpose='machine_plan',target=X,scope=LOCAL,requires=['pure_u64','pure_u64']),
 dict(purpose='machine_plan',target=X,scope=LOCAL,run=True),
 dict(purpose='container',target=X,scope=LOCAL,requires=['undefined_external_symbol']),
 dict(purpose='numeric',target=A,scope=GUEST,limits={'actual_physical_device':1})]:
 q={'name':TOOL['name'],'arguments':args};result=dispatch(m,q);assert result['status']=='REFUSED';bad.append({'request':q,'result':result})
with tempfile.TemporaryDirectory() as tmp:
 f=Path(tmp)/'q.json';f.write_text(json.dumps(rows[0]['request']));assert cli(root,rt,mf,str(f))==dispatch(m,rows[0]['request']);descr=cli(root,rt,mf,'--describe');assert descr=={'tools':[TOOL],'registered_or_installed':False}
 f.write_text('{"name":"hia_source_workflow_profiles","name":"other","arguments":{}}')
 try:cli(root,rt,mf,str(f))
 except ValueError:bad.append({'case':'duplicate','result':'REFUSED'})
 else:raise AssertionError('duplicate')
 f.write_bytes(mf.read_bytes()+b' ')
 try:cli(root,rt,f,'--describe')
 except AssertionError:bad.append({'case':'changed_manifest','result':'REFUSED'})
 else:raise AssertionError('manifest mutation')
result={'schema':'hepta.runtime.audit.detached-native-workflow-catalogue-check.v2','actual_catalogue_sha256':hashlib.sha256(mf.read_bytes()).hexdigest(),'actual_profiles':len(m['profiles']),'actual_path_checks':sum(len(p['artifacts']) for p in m['profiles'])+1,'actual_queries':rows,'actual_empty':sum(not x['actual_profiles'] for x in rows),'actual_refusals':bad,'actual_offline_describe':descr,'registered_mcp_tool':False}
out.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(len(m['profiles']),len(rows),len(bad),result['actual_empty'],result['actual_path_checks'])
