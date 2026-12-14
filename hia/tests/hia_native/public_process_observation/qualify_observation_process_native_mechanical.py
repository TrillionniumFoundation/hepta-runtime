#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute the private process factory against explicit test-only children.

The real factory and availability anchor execute their ordinary mmap, guard,
gettid and close paths. Child services are testing callbacks. No installed HIA,
SSH or public-route qualification is inferred from this mechanical boundary.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import traceback

P='authoring/public_process_v1/'
T='tests/hia_native/public_process_observation/'
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--runtime',type=Path,required=True)
 p.add_argument('--availability',type=Path,required=True)
 p.add_argument('--output',type=Path,required=True)
 a=p.parse_args();root=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir()
 bound={};commands=[];started=time.monotonic_ns()
 report={'schema':'hepta.runtime.observation-process-native-mechanical.v1','status':'FAIL',
  'actual_hia_images_executed':False,'installed_owner_qualified':False,'public_route_qualified':False,
  'actual_factory_syscalls':True,'actual_availability_anchor':True,'child_owners_are_test_stubs':True}
 def capture(path):
  path=Path(path).resolve(strict=True);raw=path.read_bytes();key=str(path)
  if key in bound and bound[key]!=raw:raise ValueError('Input changed: '+key)
  bound[key]=raw;return path
 def run(label,argv,timeout=60):
  start=time.monotonic_ns();r=subprocess.run(argv,cwd=out,capture_output=True,timeout=timeout)
  stdout=out/(label+'.stdout');stderr=out/(label+'.stderr');stdout.write_bytes(r.stdout);stderr.write_bytes(r.stderr)
  capture(stdout);capture(stderr)
  row={'label':label,'argv':list(map(str,argv)),'cwd':str(out),'timeout_seconds':timeout,
   'returncode':r.returncode,'elapsed_ns':time.monotonic_ns()-start,
   'stdout':{'path':str(stdout),**pin(r.stdout)},'stderr':{'path':str(stderr),**pin(r.stderr)}}
  commands.append(row)
  if r.returncode:raise ValueError('Command failed: '+label)
  return r.stdout
 try:
  sources=[capture(root/(P+'observation_process_native_bridge.S')),
   capture(root/(P+'observation_process_native_bridge.h')),
   capture(root/(T+'observation_process_native_test.c')),
   capture(Path(__file__))]
  availability=capture(a.availability)
  if pin(bound[str(availability)])!={'bytes':3783,'sha256':'c35da90361e0658f5a53959f0b4aeea03d4a3a8770e10b75afd8e490f46bab1a'}:
   raise ValueError('Complete admitted availability text differs')
  cc=capture(shutil.which('cc'))
  version=run('compiler-version',[str(cc),'--version'])
  for tool in ('cc1','as','ld'):
   raw=run('compiler-tool-'+tool,[str(cc),'-print-prog-name='+tool]).decode().strip()
   path=Path(raw) if '/' in raw else Path(shutil.which(raw) or raw)
   capture(path)
  executable=out/'process-mechanical'
  run('build',[str(cc),'-O2','-g','-Wall','-Wextra','-Werror','-pthread',
   '-fno-omit-frame-pointer','-no-pie','-I',str(root/P),str(sources[2]),str(sources[0]),
   str(availability),'-o',str(executable)],120)
  capture(executable)
  raw=run('controls',[str(executable)],30)
  result=json.loads(raw.splitlines()[-1]);report['controls']=result
  if result.get('status')!='PASS' or any(result.get(k) is not False for k in
      ('actual_hia_images','installed_owner','public_route')):
   raise ValueError('Mechanical scope or result differs')
  report.update(status='PASS',compiler={'path':str(cc),**pin(bound[str(cc)]),'version':version.decode()})
 except BaseException as exc:
  report.update(error=repr(exc),traceback=traceback.format_exc())
 finally:
  changed=[path for path,raw in bound.items() if not Path(path).is_file() or Path(path).read_bytes()!=raw]
  report.update(commands=commands,inputs={path:pin(raw) for path,raw in sorted(bound.items())},
   all_captured_inputs_terminal_reread=not changed,changed_inputs=changed,
   elapsed_ns=time.monotonic_ns()-started)
  if changed:report['status']='FAIL'
  (out/'RESULT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
  print(json.dumps({'status':report['status'],'output':str(out),'cases':report.get('controls',{}).get('cases'),
   'actual_hia_images_executed':False,'installed_owner_qualified':False,'public_route_qualified':False}),flush=True)
 raise SystemExit(0 if report['status']=='PASS' else 1)
if __name__=='__main__':main()
