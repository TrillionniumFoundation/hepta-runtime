#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reproduce both Python-time HIA sources and build both with the normal compiler."""
from pathlib import Path
from hashlib import sha256
import argparse,json,subprocess,sys
sys.dont_write_bytecode=True
def pin(p):
 b=p.read_bytes();return{'bytes':len(b),'sha256':sha256(b).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
 paths=subprocess.run(['git','ls-files','-z','--cached','--others','--exclude-standard'],cwd=r,check=True,stdout=subprocess.PIPE).stdout.split(b'\0')
 before={x.decode():pin(r/x.decode())for x in paths if x and(r/x.decode()).is_file()}
 rows=[]
 for label,author,stem in[('scalar','author_python_timing.py','host_python_timing'),('wait','author_python_wait_timing.py','host_python_wait_timing')]:
  dst=out/(label+'-author')
  subprocess.run([sys.executable,'-B',str(r/'authoring/host_inspection'/author),'--runtime',str(r),'--hepta',str(a.hepta),'--output',str(dst)],check=True)
  for suffix in['.hepta','_composition.json']:
   assert(dst/(stem+suffix)).read_bytes()==(r/'native'/(stem+suffix)).read_bytes()
  rows.append({'label':label,'stem':stem,'complete_HIA_and_composition_reproduced':True,'source':pin(r/'native'/(stem+'.hepta'))})
 sys.path.insert(0,str(r/'scripts'))
 from hia_native_build import NativeBuild
 from hia_native_loader import NativeModule
 b=NativeBuild(a.hepta,out/'native-build');b.bootstrap()
 for row in rows:
  manifest=b.compile('python-time-'+row['label'],r/'native'/(row['stem']+'.hepta'),standalone=None,buffer_profile='batch-plan.v1')
  m=NativeModule(manifest,manifest_sha256=sha256(Path(manifest).read_bytes()).hexdigest())
  row.update(manifest=str(manifest),manifest_pin=pin(Path(manifest)),image_sha256=m.metadata['image_sha256']);m.close()
 b._recheck()
 after={name:pin(r/name)for name in before};assert after==before
 report={'schema':'hepta.runtime.host-python-timing.normal-build.v1','passed':True,'modules':rows,'complete_current_runtime_source_files':len(before),'all_current_source_bytes_unchanged':True,'original_compiler_limits_and_batch_plan_buffers_unchanged':True}
 (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report),flush=True)
if __name__=='__main__':main()
