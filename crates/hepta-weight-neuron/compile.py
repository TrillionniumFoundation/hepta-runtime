"""Rebuild embedded HIA ELF from pinned compiler source inputs and verify bytes.

Every Git blob identity is checked before importing compiler modules. Ordinary
Cargo builds verify and decode the same ELF without the developer compiler.
"""
from pathlib import Path
from hashlib import sha1,sha256
import argparse,json,sys,tempfile
ROOT=Path(__file__).resolve().parent
def build(toolchain):
 toolchain=toolchain.resolve(strict=True)
 source_pins=json.loads((ROOT/'hia/compiler_inputs.json').read_bytes())
 pins=json.loads((ROOT/'hia/manifest.json').read_bytes())
 assert source_pins['commit']==pins['compiler_commit']
 for name,expected in source_pins['blobs'].items():
  content=(toolchain/name).read_bytes()
  actual=sha1(b'blob '+str(len(content)).encode()+b'\0'+content).hexdigest()
  if actual!=expected:raise ValueError('compiler input mismatch '+name)
 sys.path.insert(0,str(toolchain))
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import build_program_machine
 reports=[]
 for name,pin in pins['kernels'].items():
  src=(ROOT/'hia'/f'{name}.hepta').read_bytes()
  assert sha256(src).hexdigest()==pin['source']
  with tempfile.TemporaryDirectory()as temp:
   path=Path(temp)/f'{name}.o'
   r=build_program_machine(assemble_program(src),path,kind='object',foreign_buffer_exports=((name,1<<20),))
   b=path.read_bytes()
   assert r['claims']['direct_machine_code']and not r['claims']['fallback_used']
   assert sha256(b).hexdigest()==r['artifact_sha256']==pin['object']
   assert r['machine_text_sha256']==pin['machine_text']and len(b)==pin['size']
   assert b==bytes.fromhex((ROOT/'hia'/f'{name}.elf.hex').read_text())
   reports.append(dict(kernel=name,source=pin['source'],object=pin['object'],bytes=len(b)))
 print(json.dumps(dict(compiler_commit=pins['compiler_commit'],target=pins['target'],reproduced=reports),indent=2))
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('toolchain',type=Path);a=p.parse_args();build(a.toolchain)
