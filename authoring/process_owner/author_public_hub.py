#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind the complete qualified native executor to the process-owned hub."""
from pathlib import Path
import argparse,hashlib,json,subprocess,time
PIN=lambda p:dict(bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest())
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','executor-build','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();b=a.executor_build.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 meta=json.loads((b/'BUILD.json').read_bytes());assert meta['schema']=='hepta.runtime.process-controller-capture.binding.v1'
 assert meta['whole_predecessor_inverse_exact'] and meta['retained_submit_fd_entire_bytes_exact']
 before=(b/'owner.S').read_bytes();assert PIN(b/'owner.S')==meta['production_assembly']
 boundary=r/'asm/process_public_hub.S';added=boundary.read_bytes();complete=before+b'\n'+added
 assert complete[:len(before)]==before and complete[len(before)+1:]==added
 (out/'owner.S').write_bytes(complete)
 (out/'images.S').write_bytes((b/'images.S').read_bytes())
 for label,row in meta['members'].items():
  q=b/(label+'.bin');assert PIN(q)==row['image'];(out/q.name).write_bytes(q.read_bytes())
 assert PIN(b/'controller-io.bin')==meta['controller_io']['image']
 (out/'controller-io.bin').write_bytes((b/'controller-io.bin').read_bytes())
 commands=[]
 def run(name,argv):
  t=time.monotonic();q=subprocess.run(argv,cwd=out,capture_output=True)
  (out/(name+'.stdout')).write_bytes(q.stdout);(out/(name+'.stderr')).write_bytes(q.stderr)
  commands.append(dict(argv=argv,exit_code=q.returncode,seconds=time.monotonic()-t))
  assert q.returncode==0,(name,q.stderr.decode());return q.stdout
 run('assemble-owner',['as','--64','--fatal-warnings','-o','owner.o','owner.S'])
 run('assemble-images',['as','--64','--fatal-warnings','-o','images.o','images.S'])
 run('link-object',['ld','-r','-o','process-public-hub.o','owner.o','images.o'])
 run('link-qualification-carrier',['ld','-shared','-Bsymbolic','--no-undefined','--fatal-warnings','--build-id=none','-z','noexecstack','-o','process-public-hub.so','owner.o','images.o'])
 dynamic=run('dynamic',['readelf','-d','process-public-hub.so']);reloc=run('relocations',['readelf','-r','process-public-hub.so'])
 assert b'NEEDED' not in dynamic and b'There are no relocations' in reloc
 symbols=run('symbols',['nm','-D','--defined-only','process-public-hub.so']).decode()
 exports=[line.split()[-1] for line in symbols.splitlines() if line.split()[-1].startswith('runtime_process_')]
 assert set(exports)=={'runtime_process_hub_create','runtime_process_hub_ready','runtime_process_hub_shutdown','runtime_process_hub_destroy','runtime_process_request_start','runtime_process_request_poll','runtime_process_request_drop','runtime_process_request_reset'}
 report=dict(schema='hepta.runtime.process-public-hub.binding.v1',status='CONSTRUCTED',predecessor={'path':str(b/'BUILD.json'),**PIN(b/'BUILD.json')},whole_executor_source=PIN(b/'owner.S'),whole_executor_inverse_bytes_exact=True,boundary={'path':'asm/process_public_hub.S',**PIN(boundary)},author={'path':'authoring/process_owner/author_public_hub.py',**PIN(Path(__file__))},exports=exports,members=meta['members'],controller_io=meta['controller_io'],production_assembly=PIN(out/'owner.S'),mechanical_object=PIN(out/'process-public-hub.o'),qualification_library=PIN(out/'process-public-hub.so'),commands=commands,complete_native_product_packing=False,public_process_business=False,production_python=False,production_rust=False)
 (out/'BUILD.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(json.dumps({k:report[k]for k in ['status','mechanical_object','qualification_library','exports']}),flush=True)
if __name__=='__main__':main()
