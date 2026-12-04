#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the complete original configuration fixture, then one explicit query extension."""
from pathlib import Path
from hashlib import sha256
import argparse,copy,importlib.util,json,shutil,struct,subprocess,sys,time
sys.dont_write_bytecode=True
def sha(raw):return sha256(raw).hexdigest()
def pin(path):
 raw=path.read_bytes();return {'bytes':len(raw),'sha256':sha(raw)}
def load(path,name):
 spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
def encode(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['runtime','retained-source','hepta','owner-manifest','bootstrap','output']:p.add_argument('--'+name,type=Path,required=True)
 p.add_argument('--current-config-leaves',action='store_true')
 a=p.parse_args();r=a.runtime.resolve();q=a.retained_source.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);start=time.monotonic()
 producer=r/'scripts/hia_native_config_span_build.py'
 assert pin(producer)['sha256']=='95ce28672acb629e8d02cc5d21ae8380b7d1fc3c95abe03ca567b33fed1f5276'
 original=load(producer,'host_complete_original_config_build')
 prior=out/'retained';(prior/'build').mkdir(parents=True);shutil.copytree(a.bootstrap,prior/'build/bootstrap')
 original_manifest=original.build_config_span(a.hepta,prior,source_root=q)
 built=json.loads(original_manifest.read_bytes());assert built['status']=='PASS' and len(built['members'])==19
 root=out/'projection';root.mkdir()
 manifest=a.owner_manifest.resolve();owner=json.loads(manifest.read_bytes());image=manifest.parent/owner['image']
 assert owner['compiler_commit']=='d3e2c90173cf733e42b299d0c4274df4b593a12f' and owner['compiler_sha256']=='bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
 assert owner['source_sha256']=='5178893b8acf0e366f89118c5a9b03d03af8ba6f3103d8f1ebe4e67419177116' and sha(image.read_bytes())==owner['image_sha256']
 declarations=json.loads((q/'tests/hia_native/config_span/graph_sources.json').read_bytes());configuration={};images={};members=[]
 for row in built['members']:
  m=copy.deepcopy(row);mp=Path(m['manifest']);md=json.loads(mp.read_bytes());ip=mp.parent/md['image']
  assert sha(mp.read_bytes())==m['manifest_sha256'] and sha(ip.read_bytes())==m['image_sha256']
  if m['name'].startswith('config-'):
   name=m['name'][7:];configuration[name]=ip
   if name=='owner':
    m.update(source=str(manifest.parent/owner['source']),source_sha256=owner['source_sha256'],manifest=str(manifest),manifest_sha256=sha(manifest.read_bytes()),image_sha256=owner['image_sha256'],private_projection_replacement=True)
  else:images[m['slot']]=ip
  members.append(m)
 configuration['owner']=image;images[11]=image
 replacements=[]
 if a.current_config_leaves:
  current=json.loads("[{\"name\":\"json\",\"manifest\":\"/home/qq/hia-final-48c699-20261204/runtime-certificate-work/evidence/packaging/certificate-native-build/modules/process-config-json-v1/manifest.json\",\"manifest_sha256\":\"256ddacbe589c44bd7a48bbbbf874da25b682a5d3103af7acd1a1e52204f19eb\",\"source_sha256\":\"e63cb7e6807c1d5d3d3b330f105780735d68830cdfc74ad1c74ffa2537345040\",\"image_sha256\":\"4004b445532c69f2b9d80098756fcf7a92fd59b20280095779c07ef4c280115a\"},{\"name\":\"validation\",\"manifest\":\"/home/qq/hia-final-48c699-20261204/runtime-certificate-work/evidence/packaging/certificate-native-build/modules/process-config-validation-v1/manifest.json\",\"manifest_sha256\":\"d8e5c0b3baa7367f3326d0849e78168342d0dc41da358112817d3df25cae54fa\",\"source_sha256\":\"e974f7e12de4ea093c8ec44d2c01435c88eee8b44188bfec45f974846825070a\",\"image_sha256\":\"fa54af697575d7bd4670c9be7ee362ecda80a6da533fd753307675f2c90ec411\"},{\"name\":\"identity\",\"manifest\":\"/home/qq/hia-final-48c699-20261204/runtime-certificate-work/evidence/packaging/certificate-native-build/modules/process-config-identity-v1/manifest.json\",\"manifest_sha256\":\"d4385bf72eba9801c582ebac110d4028164f3c0d4f6bd383242ecdf11c91480b\",\"source_sha256\":\"7fd2065667fbd95299b84ebae97a1377d1e31ab63289eb1b5b9d322bf213bba7\",\"image_sha256\":\"7194b653350161216887e016dfcea34b90fefff39477d7b3faecd80d1722d993\"}]")
  builder=original.NativeBuild(a.hepta,prior/'build')
  for declared in current:
   mp=Path(declared['manifest']);assert sha(mp.read_bytes())==declared['manifest_sha256']
   md=json.loads(mp.read_bytes());source=mp.parent/md['source'];assert sha(source.read_bytes())==declared['source_sha256']
   fresh=builder.compile('host-current-config-'+declared['name'],source,standalone=None,buffer_profile='history.v1')
   fm=json.loads(fresh.read_bytes());fi=fresh.parent/fm['image'];assert sha(fi.read_bytes())==declared['image_sha256']
   configuration[declared['name']]=fi
   index=next(i for i,row in enumerate(members) if row['name']=='config-'+declared['name'])
   replacements.append({'before':members[index],'qualified_input':declared})
   members[index]=dict(members[index],source=str(source),source_sha256=fm['source_sha256'],manifest=str(fresh),manifest_sha256=sha(fresh.read_bytes()),image_sha256=fm['image_sha256'],current_host20_leaf=True)
 combined,allocator=original.boundary_source(q,declarations,images,configuration)
 old='    mov rax, [rdx + 8]\n    cmp rax, 7\n    jb runtime_grow_bad\n    cmp rax, 8\n    ja runtime_grow_bad\n'
 new='    mov rax, [rdx + 8]\n    cmp rax, 1\n    jb runtime_grow_bad\n    cmp rax, 18\n    ja runtime_grow_bad\n'
 assert combined.count(old)==1
 extended=combined.replace(old,new);assert extended.replace(new,old)==combined
 (root/'combined.S').write_text(extended)
 assembled=subprocess.run(['as','--64','-o',str(root/'bridge.o'),str(root/'combined.S')],capture_output=True,timeout=60)
 (root/'assemble.stdout').write_bytes(assembled.stdout);(root/'assemble.stderr').write_bytes(assembled.stderr);assert assembled.returncode==0,assembled.stderr.decode()
 obj=(root/'bridge.o').read_bytes();entry=b'_start';frame=b'HIALNK01'+struct.pack('<3Q',1,len(entry),0)+entry+struct.pack('<Q',len(obj))+obj
 (root/'link.input.bin').write_bytes(frame)
 sys.path.insert(0,str(r/'scripts'));from hia_native_loader import NativeModule
 linker=Path(built['link']['manifest']);assert sha(linker.read_bytes())==built['link']['manifest_sha256']
 with NativeModule(linker,manifest_sha256=sha(linker.read_bytes())) as module:
  elf=module.invoke(frame,output_capacity=8<<20,workspace_capacity=32<<20)
 binary=root/'bridge.elf';binary.write_bytes(elf);binary.chmod(0o500)
 header=subprocess.run(['readelf','-lW',str(binary)],capture_output=True,check=True,timeout=30);(root/'readelf.stdout').write_bytes(header.stdout);assert b'INTERP' not in header.stdout and b'RWE' not in header.stdout and b'GNU_STACK' in header.stdout
 result={'schema':'hepta.runtime.host-config-projection-fixture.v3','status':'PASS','source_root':str(q),'author_source_root':str(r),'build_root':str(root),'binary':str(binary),'binary_sha256':sha(elf),'members':members,'retained_full_build_manifest':str(original_manifest),'retained_full_build_sha256':sha(original_manifest.read_bytes()),'owner_manifest':str(manifest),'owner_manifest_sha256':sha(manifest.read_bytes()),'whole_original_boundary_inverse':True,'private_query_bounds_delta':{'before':[7,8],'after':[1,18]},'original_allocator_sha256':allocator,'native_linker_manifest':str(linker),'native_linker_sha256':sha(linker.read_bytes()),'whole_old_sources_unchanged':original.source_check(q)==built['source_binding'],'configuration_successor_replacements':replacements,'current_host20_leaf_profile':a.current_config_leaves,'actual_startup_qualified':False,'public_handler_qualified':False,'elapsed_seconds':time.monotonic()-start}
 (root/'result.json').write_bytes(encode(result));print(json.dumps({'constructed':str(binary),'sha256':sha(elf),'original_members':len(members),'elapsed_seconds':result['elapsed_seconds']}),flush=True)
 gate=original.execute(q,out,'complete-retained-gate',[sys.executable,'-I','-B',str(q/'tests/hia_native/config_span/run.py'),'--manifest',str(original_manifest),'--output',str(out/'retained-gate'),'--source-root',str(q)],760)
 lease=original.execute(r,out,'complete-projection-old-lease',[sys.executable,'-I','-B',str(r/'tests/hia_native/config_span/lease.py'),'--build',str(root),'--build-sha256',sha((root/'result.json').read_bytes()),'--output',str(out/'projection-old-lease')],180)
 (out/'terminal.json').write_bytes(encode({'passed':True,'retained_gate':gate,'new_owner_original_lease_gate':lease,'new_queries_tested':False,'original_control_budgets_unchanged':True}))
 print(json.dumps({'passed':True,'complete_retained_gate':True,'new_owner_original_lease_gate':True,'new_queries_tested':False}),flush=True)
if __name__=='__main__':main()
