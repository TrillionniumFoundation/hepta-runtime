#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Replay the complete hub gate through the production mapper and native ELF."""
from pathlib import Path
import argparse,ctypes,hashlib,importlib.util,json,struct,sys,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
SHA=lambda b:hashlib.sha256(b).hexdigest()
def q(p,n):return ctypes.c_uint64.from_address(p+n).value
class Function:
 def __init__(self,callback):self.callback=callback
 def __call__(self,*args):return self.callback(*args)
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--component',type=Path,required=True);parser.add_argument('--loader-build',type=Path,required=True)
 a,rest=parser.parse_known_args();out=Path(rest[rest.index('--output')+1])
 meta=json.loads((a.component/'component.json').read_bytes());elf=(a.component/meta['file']).read_bytes();assert SHA(elf)==meta['executable']['sha256']
 lb=json.loads((a.loader_build/'BUILD.json').read_bytes());so=a.loader_build/'process-component-loader.so';assert SHA(so.read_bytes())==lb['qualification_library']['sha256']
 original=ctypes.CDLL;lib=original(str(so))
 def bind(name,n):
  f=getattr(lib,'runtime_process_'+name);f.argtypes=[ctypes.c_void_p]*n;f.restype=ctypes.c_long;return f
 capture=bind('image_capture',2);create=bind('public_hub_create',6);ready=bind('public_hub_ready',1);close=bind('public_hub_close',1);destroy=bind('public_hub_destroy',1);retain=bind('public_hub_retain',1);release=bind('public_hub_release',1)
 start=bind('public_request_start',6);poll=bind('public_request_poll',1);drop=bind('public_request_drop',1);reset=bind('public_request_reset',1)
 report=dict(schema='hepta.runtime.process-native-component.actual.v1',status='RUNNING',whole_component=meta['executable'],complete_hub_gate_source=dict(bytes=(ROOT/'tests/hia_native/process_public_hub_native.py').stat().st_size,sha256=SHA((ROOT/'tests/hia_native/process_public_hub_native.py').read_bytes())),public_process_business=False,new_remote_launches=0)
 # All fixed producer header bytes are exact; sampled complete ELF fields and
 # every original writable global word are independently corrupted.
 negatives=[]
 for at in [0,6,16,18,24,32,52,56,64,68,80,96,104,112,120,124,128,136,152,160,168,176,180,224,232,238,239,243,251]+[meta['rw_offset']+i for i in (0,8,16,24)]:
  raw=bytearray(elf);raw[at]^=1;buffer=ctypes.create_string_buffer(bytes(raw));code=capture(ctypes.addressof(buffer),len(raw));assert code==-22,(at,code);negatives.append(at)
 base=ctypes.create_string_buffer(elf)
 for extent in [0,len(elf)-1,len(elf)+1]:
  assert capture(ctypes.addressof(base),extent)==-22
 assert capture(0,len(elf))==-22
 report['physical_refusals']=len(negatives)+4
 cells={};mappings=[];completed=[]
 class Hook:
  def __getattr__(self,name):
   prefix='runtime_process_';assert name.startswith(prefix);method=name[len(prefix):]
   def call(*args):
    if method=='hub_create':
     ptr,size=args;assert size==128
     cell=create(q(ptr,48),q(ptr,56),q(ptr,64),q(ptr,72),q(ptr,40),ctypes.addressof(base))
     assert cell>0
     hub=q(cell,24);mapping=q(cell,16);assert mapping!=4194304 and q(cell,32)==0 and retain(cell)==0 and q(cell,32)==1
     assert release(cell)==0 and retain(cell)==0
     maps=Path('/proc/self/maps').read_text().splitlines()
     def permissions(at):
      for line in maps:
       fields=line.split();low,high=[int(v,16)for v in fields[0].split('-')]
       if low<=at<high:return fields[1]
      return None
     assert permissions(mapping)=='r-xp' and permissions(mapping+meta['rw_offset'])=='rw-p'
     assert ctypes.string_at(mapping,meta['rw_offset'])==elf[:meta['rw_offset']]
     ctypes.memset(ctypes.addressof(base),0xa5,len(elf))
     cells[hub]=cell;mappings.append(mapping);report['arbitrary_base_RX_RW_mapping']=True;report['entire_immutable_component_captured']=True
     return hub
    if method=='hub_ready':return ready(cells[args[0]])
    if method=='hub_shutdown':return close(cells[args[0]])
    if method=='hub_destroy':
     cell=cells[args[0]]
     if q(cell,40)==2:
      assert q(cell,32)==1 and release(cell)==0;completed.append((args[0],cell));return destroy(cell)
     return destroy(cell)
    if method=='request_start':
     future,hub,input_,extent,owner,legacy=args
     return start(future,cells[hub],input_,extent,owner,legacy)
    return {'request_poll':poll,'request_drop':drop,'request_reset':reset}[method](*args)
   return Function(call)
 hook=Hook()
 def replacement(name,*args,**kwargs):
  if str(name).endswith('/process-public-hub.so'):return hook
  return original(name,*args,**kwargs)
 try:
  ctypes.CDLL=replacement
  spec=importlib.util.spec_from_file_location('retained_hub_actual_component',ROOT/'tests/hia_native/process_public_hub_native.py');prior=importlib.util.module_from_spec(spec);spec.loader.exec_module(prior)
  sys.argv=[str(ROOT/'tests/hia_native/process_public_hub_native.py')]+rest;prior.main()
  assert len(completed)==len(cells)==1
  maps=Path('/proc/self/maps').read_text().splitlines()
  for mapping in mappings:
   assert not any(int(line.split()[0].split('-')[0],16)<=mapping<int(line.split()[0].split('-')[1],16)for line in maps)
  report.update(status='PASS',actual_original_whole_hub_gate=True,all_component_mappings_unmapped=True,all_inner_children_and_threads_joined=True,whole_original_report=str(out/'report.json'))
 except BaseException as ex:
  report.update(status='FAILED',error=repr(ex),traceback=traceback.format_exc());raise
 finally:
  ctypes.CDLL=original
  out.mkdir(parents=True,exist_ok=True);(out/'component-report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
  print(json.dumps({k:v for k,v in report.items()if k!='traceback'}),flush=True)
if __name__=='__main__':main()
