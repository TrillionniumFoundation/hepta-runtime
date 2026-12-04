#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Produce the complete Linux signal ELF with the retained native HIA packer."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,os,shutil,struct,subprocess,sys
sys.dont_write_bytecode=True
def sha(raw):return hashlib.sha256(raw).hexdigest()
def enc(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
def run(out,name,argv):
 p=subprocess.run(argv,capture_output=True,timeout=120,env=dict(os.environ,LC_ALL='C',LANG='C'))
 (out/(name+'.stdout')).write_bytes(p.stdout);(out/(name+'.stderr')).write_bytes(p.stderr)
 assert p.returncode==0,(name,p.stderr.decode(errors='replace'));return p.stdout.decode()
def load(path,name):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['runtime','hepta','build','policy','output']:p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();h=a.hepta.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 sys.path.insert(0,str(r/'scripts'))
 from hia_native_build import NativeBuild
 from hia_native_loader import NativeModule
 manifest=a.policy.resolve();meta=json.loads(manifest.read_bytes());raw=(manifest.parent/meta['image']).read_bytes()
 assert meta['compiler_commit']=='d3e2c90173cf733e42b299d0c4274df4b593a12f' and meta['compiler_sha256']=='bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
 assert sha(raw)==meta['image_sha256'] and sha((manifest.parent/meta['source']).read_bytes())==meta['source_sha256']
 mechanical=(r/'asm/host_linux_signal_owner.S').read_bytes()
 assembly=mechanical.decode()+'\n.section .text\n.p2align 4,0\n.global host_signal_policy\nhost_signal_policy:\n.incbin "'+str(manifest.parent/meta['image'])+'"\n'
 (out/'assembled.S').write_text(assembly)
 tools={n:str(Path(shutil.which(n)).resolve()) for n in ['as','ld','objcopy','nm','readelf']}
 pins={n:{'path':v,'sha256':sha(Path(v).read_bytes()),'version':run(out,n+'-version',[v,'--version']).splitlines()[0]} for n,v in tools.items()}
 run(out,'assemble',[tools['as'],'--64',str(out/'assembled.S'),'-o',str(out/'signal.o')])
 run(out,'link',[tools['ld'],'--build-id=none','-e','_start','-Ttext=0x4000b0','-o',str(out/'linked.elf'),str(out/'signal.o')])
 run(out,'flat',[tools['objcopy'],'-O','binary','--only-section=.text',str(out/'linked.elf'),str(out/'flat.bin')])
 symbols={row[0]:int(row[2],16) for line in run(out,'symbols',[tools['nm'],'-n','-P',str(out/'linked.elf')]).splitlines() if len(row:=line.split())>=3 and row[1].lower() in ['a','t']}
 flat=(out/'flat.bin').read_bytes();extent=176+len(flat)
 header=b'\x7fELF\x02\x01\x01'+bytes(9)+struct.pack('<HHIQQQIHHHHHH',2,62,1,0x4000b0,64,0,0,64,56,2,0,0,0)
 header+=struct.pack('<IIQQQQQQ',1,5,0,0x400000,0x400000,extent,extent,4096)+struct.pack('<IIQQQQQQ',0x6474e551,6,0,0,0,0,0,16)
 assert len(header)==176
 expected=header+flat;offset=symbols['host_signal_policy']-0x400000;prefix=expected[:offset]
 assert expected[offset:]==raw and extent==offset+len(raw)
 members={'policy':{'image_bytes':len(raw),'offset':offset}}
 original=r/'tests/hia_native/bellman_call_ci/worker-source/tests/hia_native/blocking_worker/author_worker_bridge.py'
 assert sha(original.read_bytes())=='0e1af1bdb3d52e00d56fc517e9303c5ef313b5642113a0e18d761e262b5881d5'
 old=load(original,'signal_whole_original_packer_author');authored=out/'packer-author';(authored/'native').mkdir(parents=True)
 old.make_packer(authored,h,prefix,members,[],extent)
 s=load(r/'authoring/public_publication_v1/source_support.py','signal_packer_source_support');api=s.tools(h)
 prior=(authored/'native/bellman_worker_packer.hepta').read_bytes();doc=api[3](prior).as_dict()
 pseudo='def entry(s:readbuf,o:mutbuf,w:mutbuf) -> u32:\n    if length(s)<48 or read64(s,16)!=0 or read64(s,24)!=0 or read64(s,32)!=0 or read64(s,40)!=0:\n        return 4294967295\n    return qualified(s,o,w)\n'
 packer,aliases,proof=s.compile_new(api,prior,{'qualified':'f0','read64':'f'+str(len(doc['functions'])-2)},pseudo,{},'runtime_host_linux_signal_packer')
 source=out/'host_linux_signal_packer.hepta';source.write_bytes(packer)
 builder=NativeBuild(h,a.build.resolve());packed=builder.compile('host-linux-signal-packer-'+out.name,source,standalone=None)
 frame=b'HBPWPK01'+struct.pack('<5Q',len(raw),0,0,0,0)+raw
 controls=[]
 with NativeModule(packed,manifest_sha256=sha(packed.read_bytes())) as module:
  code,output,work=module.invoke_raw(frame,output_capacity=extent+4096,workspace_capacity=64,output_fill=0xA5,workspace_fill=0x5A)
  assert code==extent and output[:code]==expected and output[code:]==b'\xA5'*4096 and work==b'\x5A'*64
  product=output[:code]
  for cap in [0,1,175,extent-1,extent]:
   result,obuf,wbuf=module.invoke_raw(frame,output_capacity=cap,workspace_capacity=64,output_fill=0xA5,workspace_fill=0x5A)
   assert result==(extent if cap==extent else 0xFFFFFFFE)
   assert obuf==(expected if cap==extent else b'\xA5'*cap) and wbuf==b'\x5A'*64
   controls.append({'kind':'capacity','capacity':cap,'return':result,'whole_output_sha256':sha(obuf)})
  invalid=[frame[:n] for n in range(48)]+[frame[:-1],frame+b'\x00']
  for off,value in [(0,0),(8,0),(8,len(raw)-1),(8,len(raw)+1),(16,1),(24,1),(32,1),(40,1)]:
   bad=bytearray(frame);struct.pack_into('<Q',bad,off,value);invalid.append(bytes(bad))
  for i,bad in enumerate(invalid):
   result,obuf,wbuf=module.invoke_raw(bad,output_capacity=extent+4096,workspace_capacity=64,output_fill=0xA5,workspace_fill=0x5A)
   assert result==0xFFFFFFFF and obuf==b'\xA5'*(extent+4096) and wbuf==b'\x5A'*64,(i,result)
   controls.append({'kind':'refusal','index':i,'input_sha256':sha(bad),'full_buffers_unchanged':True})
  receipt={'status':'ACTUAL_HIA_PACK_PASS','input_sha256':sha(frame),'manifest_sha256':sha(packed.read_bytes()),'packer_image_sha256':module.metadata['image_sha256'],'whole_output_sha256':sha(output)}
 executable=out/'host-linux-signal.elf';executable.write_bytes(product);executable.chmod(0o500)
 elf=run(out,'readelf',[tools['readelf'],'-aW',str(executable)]);assert 'INTERP' not in elf and 'NEEDED' not in elf
 (out/'producer-input.bin').write_bytes(frame)
 component={'schema':'hepta.runtime.host-linux-signal.component.v1','status':'ACTUAL_HIA_PACK_PASS','executable_bytes':extent,'executable_sha256':sha(product),'policy':{'source_sha256':meta['source_sha256'],'image_sha256':sha(raw),'image_bytes':len(raw),'offset':offset,'manifest_sha256':sha(manifest.read_bytes())},'mechanical_asm_sha256':sha(mechanical),'prefix_bytes':len(prefix),'prefix_sha256':sha(prefix),'prefix_hex':prefix.hex(),'packer':proof,'pack_receipt':receipt,'controls':controls,'assembler_tools':pins,'runtime_python_required':False,'runtime_rust_required':False,'public_handler_qualified':False,'actual_kernel_qualified':False}
 (out/'component.json').write_bytes(enc(component))
 print(json.dumps({k:component[k] for k in ['status','executable_bytes','executable_sha256','policy','pack_receipt']}),flush=True)
if __name__=='__main__':main()
