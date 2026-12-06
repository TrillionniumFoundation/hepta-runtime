#!/usr/bin/env python3
"""Compile all90 available original components, retaining three absent originals."""
import os,sys,json,hashlib,importlib.util,traceback
from pathlib import Path
CFG=json.loads("{\"P\":\"/home/qq/HeptaRuntimeTasks/hia-native-continuation-4e3a-v262\",\"entry\":\"/home/qq/HeptaRuntimeTasks/hia-native-continuation-4e3a-v262/run_original196_recovery_fixed_metadata_v264_r2.py\",\"entry_pin\":{\"bytes\":30426,\"sha256\":\"31134b205436a6815e84421618855e657b648087eb709c433281977c46368e65\",\"git_blob_oid\":\"58c9e56ebf5c6c46f8aa2d98307dbf3f89b5c66f\"},\"authors\":\"/home/qq/HeptaRuntimeTasks/hia-native-continuation-4e3a-v262/component-build/original196-recovered-authors-v264-r3\",\"authors_result_pin\":{\"bytes\":280770,\"sha256\":\"e0caea562358382aa5f51adce86826c4b53dda5859db9f32b9f96f8b783d46a5\",\"git_blob_oid\":\"4f9c010bd69d13f00b4d9207e99cc2a0ef70c015\"},\"plan\":\"/home/qq/HeptaRuntimeTasks/hia-native-continuation-4e3a-v262/checkout-transfer/original196-source-v264-r2/source/RECOVERY-PLAN.json\",\"plan_pin\":{\"bytes\":314181,\"sha256\":\"51dde75808f884c46fa27cf15b89e7a84c6dabed93bbccda826d0c5131ab774b\",\"git_blob_oid\":\"b4c9e7988716a52a2964a6b7805763c1af278eef\"},\"builder_pin\":{\"bytes\":3693,\"git_blob_oid\":\"fff966de740fd8b92e39a5b4409783090ea90845\",\"sha256\":\"e5f1c6d6c096c95748e08369d33651c6a8510e73a161e1abfc8993eed54eaaf7\"},\"hepta\":\"/home/qq/hia-rewrite-20261205-2c241863-runtime-review/compiler6056-source\",\"cold\":\"/home/qq/hia-rewrite-20261205-2c241863-runtime-review/service6056-cold-ai395-v1/cold.json\",\"output\":\"/home/qq/HeptaRuntimeTasks/hia-native-continuation-4e3a-v262/component-build/original196-available90-v264-r1\",\"missing\":[\"capture_result\",\"native_prepare\",\"projection_driver\"]}")
def pin(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_oid=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
assert sys.flags.isolated and sys.flags.dont_write_bytecode and sys.flags.no_site
entry=Path(CFG['entry']);raw=entry.read_bytes();assert pin(raw)==CFG['entry_pin']
spec=importlib.util.spec_from_file_location('retained_original196_normal',entry);m=importlib.util.module_from_spec(spec);exec(compile(raw,str(entry),'exec',dont_inherit=True),m.__dict__)
A=Path(CFG['authors']);O=Path(CFG['output']);assert not os.path.lexists(O);O.mkdir(mode=0o700)
c=m.Custody();c.root(A);c.read(entry,CFG['entry_pin']);c.read(Path(__file__).resolve())
r={'schema':'hia.original196-available90-normal.v264-r1','status':'RUNNING','commands':[],'groups':{},'unavailable_original_components':CFG['missing'],'complete_original196_claimed':False,'public_route_qualified':False,'applications_executed':0,'original_inner_flags_and_limits_preserved':True,'source_bookends_unchanged':False}
runner=m.Commands(O/'commands',r);runner.root.mkdir();status=1
try:
 ar=json.loads(c.read(A/'RESULT.json',CFG['authors_result_pin']));assert ar['status']=='AUTHORS_REPRODUCED'and ar['source_bookends_unchanged']and ar['original1849_source_check_equal_actual_baseline']and not ar['accepted_child_remaining']
 assert sum(x['status']=='PASS'for x in ar['authors'])==57 and sum(x['status']=='UNAVAILABLE'for x in ar['authors'])==3
 books=json.loads(c.read(A/'SOURCE-BOOKENDS.json'));assert books['whole_equal']and not books['errors']
 for path,row in books['after_files'].items():
  c.read(path,row,False);assert c.files[str(Path(path).absolute())]==row
 for path,row in books['after_roots'].items():c.root(path);assert c.directories[str(Path(path).absolute())]==row
 plan=json.loads(c.read(CFG['plan'],CFG['plan_pin']));runtime=A/'source/runtime';builder=runtime/m.BUILDER;c.read(builder,CFG['builder_pin'])
 v={'runtime':str(runtime),'pool_runtime':str(A/'source/pool-author-runtime'),'hepta':CFG['hepta'],'cold':CFG['cold'],'generation':str(A/'generation'),'global_root':str(A/'global23')}
 total=0
 for group,all_sources in plan['native_groups'].items():
  missing={k:item for k,item in all_sources.items()if group=='global23'and k in CFG['missing']}
  sources={k:item for k,item in all_sources.items()if k not in missing};assert (set(missing)==set(CFG['missing']))if group=='global23'else not missing
  build=O/'components'/('global20-available'if group=='global23'else group)
  argv=[sys.executable,'-I','-B','-S',str(builder),'--runtime',str(runtime),'--hepta',CFG['hepta'],'--cold',CFG['cold'],'--output',str(build)]
  for key,item in sources.items():
   path=Path(m.expand(item['path'],v));c.read(path,item['body']);argv+=['--source',key+'='+str(path)]
  command=runner.run('native-'+group,argv);nr=m.admit_native(build,sources,c)
  r['groups'][group]={'build':str(build),'component_count':len(sources),'construction':pin(c.read(build/'CONSTRUCTION.json')),'components':nr['components'],'explicit_missing':missing,'original_source_and_image_contracts_admitted':True}
  total+=len(sources);print(json.dumps({'group':group,'status':'PASS','components':len(sources),'total_compiled':total}),flush=True)
 assert total==90 and len(r['groups'])==10;r['components_compiled']=total;r['status']='AVAILABLE90_CONSTRUCTED';status=0
except BaseException:r['status']='FAIL';r['error']=traceback.format_exc();print(r['error'],file=sys.stderr,flush=True)
finally:
 books=c.finish();r['source_bookends_unchanged']=books['whole_equal'];m.write_new(O/'SOURCE-BOOKENDS.json',m.encode(books))
 r['accepted_child_remaining']=runner.active is not None
 if not books['whole_equal']or r['accepted_child_remaining']:r['status']='FAIL';status=1
 m.write_new(O/'RESULT.json',m.encode(r));print(json.dumps({'status':r['status'],'result_path':str(O/'RESULT.json'),'result':pin((O/'RESULT.json').read_bytes()),'components':r.get('components_compiled'),'source_bookends_unchanged':r['source_bookends_unchanged']}),flush=True)
raise SystemExit(status)
