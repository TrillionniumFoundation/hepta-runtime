#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind the production Process segment mapper to one whole HIA component."""
from pathlib import Path
import argparse,hashlib,json,subprocess,time
SHA=lambda b:hashlib.sha256(b).hexdigest()
PIN=lambda p:dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes()))
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','component','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 meta=json.loads((a.component/'component.json').read_bytes());elf=(a.component/meta['file']).read_bytes()
 assert meta['status']=='ACTUAL_HIA_LINK_PASS' and SHA(elf)==meta['executable']['sha256'] and len(elf)==meta['executable']['bytes']
 assert meta['all_internal_relocations_PC32_or_PLT32'] and meta['rw_bytes']==32
 constants={f'PHX_{n}':row['offset']for n,row in meta['exports'].items()}
 constants.update(PHX_IMAGE_BYTES=len(elf),PHX_MAPPING_BYTES=meta['mapping_bytes'],PHX_RW_OFFSET=meta['rw_offset'],PHX_RW_BYTES=meta['rw_bytes'])
 source=r/'scripts/runtime_mcp_process_component.S';raw=source.read_bytes()
 prefix=('\n'.join('.equ '+k+', '+str(v)for k,v in constants.items())+'\n').encode()
 suffix=b'\n.section .rodata\nprocess_component_expected_header:\n'+b''.join(b'.byte '+b','.join(str(x).encode()for x in elf[i:i+16])+b'\n'for i in range(0,256,16))+b'.section .note.GNU-stack,"",@progbits\n'
 complete=prefix+raw+suffix
 assert complete[len(prefix):len(prefix)+len(raw)]==raw
 (out/'loader.S').write_bytes(complete)
 rows=[]
 for name,argv in [('assemble',['as','--64','--fatal-warnings','-o','loader.o','loader.S']),('qualification-carrier',['ld','-shared','-Bsymbolic','--no-undefined','--build-id=none','-z','noexecstack','-o','process-component-loader.so','loader.o']),('relocations',['readelf','-r','process-component-loader.so']),('dynamic',['readelf','-d','process-component-loader.so'])]:
  t=time.monotonic();q=subprocess.run(argv,cwd=out,capture_output=True);(out/(name+'.stdout')).write_bytes(q.stdout);(out/(name+'.stderr')).write_bytes(q.stderr);rows.append(dict(argv=argv,returncode=q.returncode,seconds=time.monotonic()-t));assert q.returncode==0,(name,q.stderr)
 assert b'There are no relocations' in (out/'relocations.stdout').read_bytes() and b'NEEDED' not in (out/'dynamic.stdout').read_bytes()
 v=dict(schema='hepta.runtime.process-component-loader.binding.v1',status='CONSTRUCTED',component={'path':str(a.component/'component.json'),**PIN(a.component/'component.json')},component_elf=meta['executable'],source={'path':'scripts/runtime_mcp_process_component.S',**PIN(source)},author={'path':'authoring/process_owner/author_component_loader.py',**PIN(Path(__file__))},constants=constants,whole_source_exact=True,assembly=PIN(out/'loader.S'),qualification_library=PIN(out/'process-component-loader.so'),commands=rows,production_qualified=False)
 (out/'BUILD.json').write_text(json.dumps(v,sort_keys=True,indent=2)+'\n');print(json.dumps(v),flush=True)
if __name__=='__main__':main()
