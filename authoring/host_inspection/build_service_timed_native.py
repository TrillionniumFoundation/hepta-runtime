#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reproduce the full timed service source closure and all thirteen native inputs."""
from pathlib import Path
from hashlib import sha256
import argparse,importlib.util,json,subprocess,sys
sys.dont_write_bytecode=True
def pin(p):
 b=p.read_bytes();return{'bytes':len(b),'sha256':sha256(b).hexdigest()}
def module(path,name):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();h=a.hepta.resolve();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
 observation=module(r/'authoring/host_observation/build_native.py','timed_service_complete_observation_build')
 before=observation.snapshot(r);(out/'source-before.json').write_text(json.dumps(before,sort_keys=True,indent=2)+'\n')
 observation.build(r,h,out/'native-build',out/'observation')
 inherited=json.loads((out/'observation/component.json').read_bytes());authored=[]
 for author,stem in[('author_service_collector.py','host_service_collector'),('author_python_command.py','host_python_command'),('author_service_python_collector.py','host_service_python_collector')]:
  destination=out/(stem+'-author')
  subprocess.run([sys.executable,'-B',str(r/'authoring/host_inspection'/author),'--runtime',str(r),'--hepta',str(h),'--output',str(destination)],check=True)
  for suffix in['.hepta','_composition.json']:assert(destination/(stem+suffix)).read_bytes()==(r/'native'/(stem+suffix)).read_bytes()
  authored.append({'author':author,'stem':stem,'complete_source_and_composition_reproduced':True})
 sys.path.insert(0,str(r/'scripts'));from hia_native_build import NativeBuild
 b=NativeBuild(h,out/'native-build');b.bootstrap();added={}
 for role,stem in[('legacy_collector','host_service_collector'),('command','host_python_command'),('root','host_service_python_collector'),('linux_result','host_service_status_result'),('mac_result','host_service_launchd_result')]:
  path=r/'native'/(stem+'.hepta');manifest=Path(b.compile('timed-service-'+role,path,standalone=None,buffer_profile='batch-plan.v1'));document=json.loads(manifest.read_bytes());image=Path(document['image'])
  if not image.is_absolute():image=manifest.parent/image
  assert pin(image)['sha256']==document['image_sha256']
  added[role]={'manifest':str(manifest),'sha256':pin(manifest)['sha256'],'source_pin':pin(path),'image_pin':pin(image),'image':str(image)}
 rows={}
 for role,old in[('system_io','system_io'),('text','text'),('fields','fields'),('lexeme','number_lexeme'),('value','number_value'),('canonical','canonical'),('sha','sha'),('namespace','namespace'),('errno','errno')]:
  value=inherited['modules'][old];rows[role]={'manifest':value['manifest'],'sha256':value['manifest_sha256'],'source_pin':value['source_pin'],'image_pin':value['image_pin'],'image':value['image']}
 for role in['root','command','linux_result','mac_result']:rows[role]=added[role]
 assert len(rows)==13
 mechanical={}
 for key,script,aliases in[('legacy_service','host_service_collector_build_pump.py',False),('timed_service','host_service_timed_collector_build_pump.py',False),('qualification_aliases','host_service_timed_collector_build_pump.py',True)]:
  directory=out/key;cmd=[sys.executable,'-B',str(r/'scripts'/script),'--runtime',str(r),'--output',str(directory)]
  if aliases:cmd.append('--retained-test-aliases')
  subprocess.run(cmd,check=True);mechanical[key]=json.loads((directory/'BUILD.json').read_bytes())
 b._recheck();after=observation.snapshot(r);assert after==before
 fixed={role:{'manifest':row['manifest'],'sha256':row['sha256']}for role,row in rows.items()};(out/'fixed-thirteen-modules.json').write_text(json.dumps(fixed,sort_keys=True,indent=2)+'\n')
 result={'schema':'hepta.runtime.host-service-timed.normal-build.v1','passed':True,'complete_current_source_files':len(before),'all_source_bytes_modes_inodes_and_mtimes_unchanged':True,'all_normal_authors_full_source_and_compositions_reproduced':True,'normal_fixed_native_inputs':13,'modules':rows,'additional_retained_collector':added['legacy_collector'],'mechanical':mechanical,'original_compiler_limits_and_buffers_unchanged':True,'arbitrary_locale_startup_native_remote_deployment_and_public_Host_qualified':False}
 (out/'report.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'passed':True,'source_files':len(before),'fixed_native_inputs':len(rows),'report':str(out/'report.json')}),flush=True)
if __name__=='__main__':main()
