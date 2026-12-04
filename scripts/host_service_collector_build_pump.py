#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the syscall-only service collector carrier from normal generated source."""
from pathlib import Path
from hashlib import sha256
import argparse,json,subprocess,sys
def pin(p):raw=p.read_bytes();return{'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--runtime',type=Path,required=True);p.add_argument('--bundle-runtime',type=Path);p.add_argument('--output',type=Path,required=True);p.add_argument('--retained-test-aliases',action='store_true');a=p.parse_args();r=a.runtime;out=a.output;out.mkdir(parents=True,exist_ok=False)
 cmd=[sys.executable,'-B',str(r/'authoring/host_inspection/author_service_collector_pump.py'),'--runtime',str(r),'--output',str(out/'normal-author')]
 if a.bundle_runtime:cmd+=['--bundle-runtime',str(a.bundle_runtime)]
 run=subprocess.run(cmd,capture_output=True);assert run.returncode==0,run.stderr.decode()
 for name in['host_service_collector_pump.S','host_service_collector_pump_composition.json']:
  directory='asm'if name.endswith('.S')else'native'
  assert(r/directory/name).read_bytes()==(out/'normal-author'/name).read_bytes()
 assembly=r/'asm/host_service_collector_pump.S';aliases=''
 if a.retained_test_aliases:
  for name in['create','invoke','output','release','destroy']:
   aliases+='.global host_observation_bundle_'+name+'\n.set host_observation_bundle_'+name+',host_service_retained_'+name+'\n'
   aliases+='.global jobs_audit_'+name+'\n.set jobs_audit_'+name+',host_service_retained_base_'+name+'\n'
  original=assembly.read_bytes();assembly=out/'qualification-symbol-aliases.S';assembly.write_bytes(original+b'\n.section .text\n'+aliases.encode())
  assert assembly.read_bytes()[:len(original)]==original
 obj=out/'host-service-collector.o';library=out/'host-service-collector.so';commands=[]
 for argv in[
  ['as','--64','-o',str(obj),str(assembly)],
  ['ld','-shared','-Bsymbolic','--no-undefined','--fatal-warnings','--build-id=none','-z','noexecstack','-o',str(library),str(obj)]]:
  run=subprocess.run(argv,capture_output=True);commands.append({'argv':argv,'exit_code':run.returncode});assert run.returncode==0,run.stderr.decode()
 assert b'NEEDED'not in subprocess.check_output(['readelf','-d',str(library)])
 report={'schema':'hepta.runtime.host-service-collector.carrier-build.v1','normal_author_reproduces_all_files':True,'sources':{'asm/host_service_collector_pump.S':pin(r/'asm/host_service_collector_pump.S'),'native/host_service_collector_pump_composition.json':pin(r/'native/host_service_collector_pump_composition.json')},'library':str(library),'library_pin':pin(library),'runtime_library_dependencies':[],'test_only_effect_probes':False,'qualification_only_symbol_aliases':aliases,'whole_production_carrier_unchanged':True,'commands':commands,'public_host_qualified':False}
 (out/'BUILD.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'library':str(library),'pin':report['library_pin']}),flush=True)
if __name__=='__main__':main()
