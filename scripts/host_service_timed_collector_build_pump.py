#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally reproduce and assemble the complete service carrier plus absolute sleep."""
from pathlib import Path
from hashlib import sha256
import argparse,json,re,subprocess,sys
def pin(raw):return{'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--runtime',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--retained-test-aliases',action='store_true');a=p.parse_args();r=a.runtime;out=a.output;out.mkdir(parents=True,exist_ok=False)
 run=subprocess.run([sys.executable,'-B',str(r/'authoring/host_inspection/author_service_timed_collector_pump.py'),'--runtime',str(r),'--output',str(out/'normal-author')],capture_output=True);assert run.returncode==0,run.stderr.decode()
 for name in['host_service_timed_collector_pump.S','host_service_timed_collector_pump_composition.json']:
  path=r/('asm'if name.endswith('.S')else'native')/name;assert path.read_bytes()==(out/'normal-author'/name).read_bytes()
 path=r/'asm/host_service_timed_collector_pump.S';source=path.read_bytes();aliases=''
 if a.retained_test_aliases:
  for suffix in['create','invoke','output','release','destroy']:
   for public,actual in[('host_service_collector_','host_service_timed_collector_'),('host_observation_bundle_','host_service_timed_retained_'),('host_observation_command_','host_service_timed_retained_base_'),('jobs_audit_','host_service_timed_retained_base_')]:
    assert(actual+suffix+':').encode()in source;aliases+='.global '+public+suffix+'\n.set '+public+suffix+','+actual+suffix+'\n'
  assert b'host_service_timed_retained_base_borrow:'in source
  aliases+='.global host_observation_command_borrow\n.set host_observation_command_borrow,host_service_timed_retained_base_borrow\n'
  path=out/'qualification-symbol-aliases.S';path.write_bytes(source+b'\n.section .text\n'+aliases.encode());assert path.read_bytes()[:len(source)]==source
 obj=out/'host-service-timed-collector.o';library=out/'host-service-timed-collector.so';commands=[]
 for argv in[['as','--64','-o',str(obj),str(path)],['ld','-shared','-Bsymbolic','--no-undefined','--fatal-warnings','--build-id=none','-z','noexecstack','-o',str(library),str(obj)]]:
  run=subprocess.run(argv,capture_output=True);commands.append({'argv':argv,'returncode':run.returncode});assert run.returncode==0,run.stderr.decode()
 dynamic=subprocess.check_output(['readelf','-W','-d',str(library)]);relocations=subprocess.check_output(['readelf','-W','-r',str(library)])
 assert b'(NEEDED)'not in dynamic and not re.search(rb'\bR_X86_64_',relocations)
 report={'schema':'hepta.runtime.host-service-timed-carrier.build.v1','normal_author_complete_outputs_identical':True,'source':pin(source),'library':str(library),'library_pin':pin(library.read_bytes()),'relocations':False,'runtime_library_dependencies':[],'qualification_only_symbol_aliases':aliases,'commands':commands,'public_host_qualified':False}
 (out/'BUILD.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'library':str(library),'pin':report['library_pin']}),flush=True)
if __name__=='__main__':main()
