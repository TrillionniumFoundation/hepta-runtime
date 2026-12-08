#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run every original read/catalog control against the complete current native graph."""
import argparse,hashlib,importlib.util,json,os,pathlib,subprocess,sys,time,traceback
os.umask(0o022)
parser=argparse.ArgumentParser(description=__doc__)
for name in ("source","build","native-invocation","output"):
 parser.add_argument("--"+name,type=pathlib.Path,required=True)
args=parser.parse_args()
assert sys.flags.isolated==1 and sys.flags.optimize==0 and sys.dont_write_bytecode
root=args.source.resolve(strict=True)
area=args.output.absolute()
assert area.parent.resolve(strict=True)==area.parent
author_root=pathlib.Path(__file__).resolve(strict=True).parents[3]
author_folder=pathlib.Path(__file__).resolve(strict=True).parent
def author_git(*args):
 return subprocess.check_output(['/usr/bin/git','--no-replace-objects','-C',str(author_root),*args],timeout=30)
author_prefix=author_git('rev-parse','--show-prefix').decode().strip()
author_identity={'commit':author_git('rev-parse','HEAD').decode().strip(),'tree':author_git('rev-parse','HEAD^{tree}').decode().strip()}
assert not author_git('status','--porcelain=v1','--untracked-files=all')
def file_input(path):
 path=pathlib.Path(path).resolve(strict=True)
 assert not path.is_symlink() and path.stat().st_nlink==1
 raw=path.read_bytes()
 return {'path':str(path),'pin':{'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}}
def author_input(relative):
 path=author_root/relative
 row=file_input(path)
 raw=path.read_bytes()
 blob=author_git('rev-parse','HEAD:'+author_prefix+relative).decode().strip()
 assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==blob
 return {**row,'git_blob':blob}
static=json.loads((author_folder/'PROFILE.json').read_bytes())
assert static['schema']=='hepta.runtime.public-read.current-control-inputs.v1'
assert static['original_stage_limit_seconds']==180 and static['original_lifecycle_limit_seconds']==30
for key in ('full_136_handlers_qualified','whole_runtime_replaced','production_activated'):
 assert static[key] is False
authors={name:author_input('tests/hia_native/public_read_current/'+name) for name in ('run.py','admission.py','PROFILE.json')}
build_input=file_input(args.build)
native_input=file_input(args.native_invocation)
build=json.loads(pathlib.Path(build_input['path']).read_bytes())
native=json.loads(pathlib.Path(native_input['path']).read_bytes())
profile={
 'build':build_input,'invocation':native_input,'manifest':file_input(build['manifest']),
 'elf':file_input(build['elf']),'source_binding':file_input(root/'native/runtime_mcp_sources.json')['pin'],
 'runtime_identity':{k:native['before'][k] for k in ('commit','tree')},
 'original_transport_fixture':{
  'historical_source':static['historical_source'],
  'helper_copies':[{**row,'source_path':str(author_root/row['source_relative']),'path':str(area/'fixtures'/row['name'])}
                   for row in static['transport_helpers']],
  'bootstrap':{k:v for k,v in static['transport_bootstrap'].items() if k!='relative'},
  'native_loader':{k:v for k,v in static['native_loader'].items() if k!='relative'},
  'full_original_helper_modules_preserved':True,'helper_test_suites_executed':False,
  'purpose':'Original owned-loopback OpenSSH fixture import closure only'},
 'original_read_oracle':{
  'historical_source':static['historical_source'],'root':str(area/'reference'),
  'files':[{**row,'source_path':str(author_root/row['source_relative']),'path':str(area/'reference'/row['relative'])}
           for row in static['read_oracles']],
  'all_three_complete_original_files_preserved':True,'reference_only_not_runtime_fallback':True}
}
profile['original_transport_fixture']['bootstrap']['path']=str(root/static['transport_bootstrap']['relative'])
profile['original_transport_fixture']['native_loader']['path']=str(root/static['native_loader']['relative'])
for row in (*static['transport_helpers'],*static['read_oracles']):
 observed=author_input(row['source_relative'])
 assert observed['pin']==row['pin'] and observed['git_blob']==row['git_blob']
 authors[row['source_relative']]=observed
payload={'profile':profile,'helper':(author_folder/'admission.py').read_text()}
source=root/'tests/hia_native/public_read_default'
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def git(*args):return subprocess.check_output(['/usr/bin/git','--no-replace-objects','-C',str(root),*args],timeout=30)
identity={'commit':git('rev-parse','HEAD').decode().strip(),'tree':git('rev-parse','HEAD^{tree}').decode().strip()}
assert identity==payload['profile']['runtime_identity'] and not git('status','--porcelain=v1','--untracked-files=all')
runtime_prefix=git('rev-parse','--show-prefix').decode().strip()
assert not area.exists()
area.mkdir(mode=0o700)
view=area/'controls';view.mkdir(mode=0o700)

fixtures=area/'fixtures';fixtures.mkdir(mode=0o700)
fixture_profile=payload['profile']['original_transport_fixture']
for row in fixture_profile['helper_copies']:
 p=pathlib.Path(row['source_path'])
 assert p.is_file() and not p.is_symlink() and p.stat().st_nlink==1
 raw=p.read_bytes()
 assert pin(raw)==row['pin']
 assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
 assert author_git('rev-parse','HEAD:'+author_prefix+row['source_relative']).decode().strip()==row['git_blob']
 target=pathlib.Path(row['path'])
 assert target.parent==fixtures
 target.write_bytes(raw);target.chmod(0o644)

oracle_profile=payload['profile']['original_read_oracle']
reference=pathlib.Path(oracle_profile['root'])
(reference/'src/mcp/runtime').mkdir(mode=0o700,parents=True)
for row in oracle_profile['files']:
 p=pathlib.Path(row['source_path'])
 assert p.is_file() and not p.is_symlink() and p.stat().st_nlink==1
 raw=p.read_bytes()
 assert pin(raw)==row['pin']
 assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
 assert author_git('rev-parse','HEAD:'+author_prefix+row['source_relative']).decode().strip()==row['git_blob']
 target=pathlib.Path(row['path'])
 assert target==reference/row['relative']
 target.write_bytes(raw);target.chmod(0o644)

names=['catalog_component.py','catalog_wire.py','common.py','lifecycle.py','network.py','run.py']
assert sorted(p.name for p in source.glob('*.py'))==names
original={}
original_pins={}
for name in names:
 path=source/name
 assert path.is_file() and not path.is_symlink() and path.stat().st_nlink==1
 raw=path.read_bytes()
 expected=git('rev-parse','HEAD:'+runtime_prefix+'tests/hia_native/public_read_default/'+name).decode().strip()
 assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==expected
 original[name]=raw
 original_pins[name]={'git_blob':expected,**pin(raw)}
 assert original_pins[name]==static['original_controls'][name]
common=original['common.py'].decode()
old_root='ROOT=Path(__file__).resolve().parents[3]'
new_root='ROOT=Path('+repr(str(root))+').resolve(strict=True)'
old_guard='    if (document["physical_images"]!=130 or document["runtime_hia_images"]!=162\n            or len(document["members"])!=127):\n        raise ValueError("qualified public read/catalog graph differs")\n'
new_guard='    _admit_current_public_graph(document, manifest)\n'
marker='def load(label,*,create=True):\n'
extension='_CURRENT_ADMISSION = '+repr(payload['profile'])+'\n'+payload['helper']+'\n'
assert common.count(old_root)==common.count(old_guard)==common.count(marker)==1
derived=common.replace(old_root,new_root,1).replace(old_guard,new_guard,1).replace(marker,extension+marker,1)
inverse=derived.replace(extension,'',1).replace(new_guard,old_guard,1).replace(new_root,old_root,1)
assert inverse.encode()==original['common.py']
oracle_projections={}
for name,raw in original.items():
 target=view/name
 if name=='common.py':
  data=derived.encode()
 elif name in ('network.py','lifecycle.py'):
  before="R/'src/mcp/runtime'"
  after="Path("+repr(str(reference/'src/mcp/runtime'))+")"
  text=raw.decode()
  assert text.count(before)==1
  projected=text.replace(before,after,1)
  assert projected.replace(after,before,1).encode()==raw
  oracle_projections[name]={'original_expression':before,'projected_expression':after,'whole_original_inverse_exact':True,'business_assertions_and_deadlines_unchanged':True}
  data=projected.encode()
 else:data=raw
 target.write_bytes(data)
 target.chmod(0o644)
relation={'schema':'hepta.runtime.current-public-read-control-source-relation.v1','qualification_author':author_identity,'qualification_author_inputs':authors,'runtime_source':identity,'runtime_root':str(root),'original_sources':original_pins,'derived_sources':{name:pin((view/name).read_bytes()) for name in names},'whole_original_common_inverse_exact':True,'three_business_and_runner_sources_byte_exact':True,'two_original_oracle_path_projections':oracle_projections,'all_business_assertions_and_deadlines_unchanged':True,'full_original_read_oracle':oracle_profile,'full_original_transport_fixture_closure':fixture_profile,'current_graph_admission':payload['profile'],'retained_original_per_stage_limit_seconds':180,'full_136_handlers_qualified':False,'whole_runtime_replaced':False}
(area/'SOURCE_RELATION.json').write_text(json.dumps(relation,sort_keys=True,indent=2)+'\n')
spec=importlib.util.spec_from_file_location('_hia403_current_read_common',view/'common.py')
module=importlib.util.module_from_spec(spec)
exec(compile((view/'common.py').read_bytes(),str(view/'common.py'),'exec',dont_inherit=True),module.__dict__)
manifest=pathlib.Path(payload['profile']['manifest']['path'])
module._admit_current_public_graph(json.loads(manifest.read_bytes()),manifest)
assert module.source_check(root)['manifest_sha256']==payload['profile']['source_binding']['sha256']
command=[sys.executable,'-I','-B',str(view/'run.py'),'--manifest',str(manifest),'--output',str(area/'results')]
record={'schema':'hepta.runtime.current-public-read-invocation.v1','qualification_author':author_identity,'command':command,'source_relation':pin((area/'SOURCE_RELATION.json').read_bytes()),'original_stage_limits_seconds':180,'supervisor_limit_seconds':760,'status':'RUNNING','whole_runtime_replaced':False}
(area/'INVOCATION.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
started=time.monotonic()
try:
 with (area/'stdout').open('xb') as out,(area/'stderr').open('xb') as err:
  result=subprocess.run(command,cwd=root,stdin=subprocess.DEVNULL,stdout=out,stderr=err,timeout=760,check=False)
 record.update(returncode=result.returncode,status='PASS' if result.returncode==0 else 'FAIL')
except BaseException:
 record.update(status='ERROR',error=traceback.format_exc())
 raise
finally:
 record['elapsed_seconds']=time.monotonic()-started
 record['observer_sources_unchanged']={name:pin((view/name).read_bytes()) for name in names}==relation['derived_sources']
 record['original_sources_unchanged']=all((source/name).read_bytes()==raw for name,raw in original.items())
 record['original_transport_fixture_sources_unchanged']=all(pin(pathlib.Path(row['path']).read_bytes())==row['pin'] and pin(pathlib.Path(row['source_path']).read_bytes())==row['pin'] for row in fixture_profile['helper_copies'])
 record['original_read_oracle_sources_unchanged']=all(pin(pathlib.Path(row['path']).read_bytes())==row['pin'] and pin(pathlib.Path(row['source_path']).read_bytes())==row['pin'] for row in oracle_profile['files'])
 record['qualification_author_unchanged']=all(file_input(row['path'])=={k:row[k] for k in ('path','pin')} for row in authors.values()) and not author_git('status','--porcelain=v1','--untracked-files=all')
 record['source_still_clean']=not git('status','--porcelain=v1','--untracked-files=all')
 for name in ('stdout','stderr'):
  p=area/name
  if p.exists():record[name]=pin(p.read_bytes())
 p=area/'results/result.json'
 if p.exists():
  record['result']=pin(p.read_bytes())
  record['result_status']=json.loads(p.read_bytes())['status']
 (area/'INVOCATION.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
 print(json.dumps(record,sort_keys=True),flush=True)
assert record['observer_sources_unchanged'] and record['original_sources_unchanged'] and record['source_still_clean'] and record['original_transport_fixture_sources_unchanged'] and record['original_read_oracle_sources_unchanged'] and record['qualification_author_unchanged']
sys.exit(0 if record['status']=='PASS' else 1)
