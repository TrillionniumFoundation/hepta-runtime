#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the health-only capture actor with complete source inverses."""
from pathlib import Path
import argparse,ast,copy,hashlib,importlib.util,json,shutil,subprocess,sys,time
sys.dont_write_bytecode=True
parser=argparse.ArgumentParser(description=__doc__)
for name in ['runtime','hepta','output','io-manifest']:
 parser.add_argument('--'+name,type=Path,required=True)
parser.add_argument('--io-manifest-sha256',required=True)
parser.add_argument('--bootstrap',type=Path)
args=parser.parse_args()
SOURCE=args.runtime.resolve(strict=True)
HEPTA=args.hepta.resolve(strict=True)
OUT=args.output.absolute()
OUT.mkdir(mode=0o700,exist_ok=False)
ORIGINALS=[{"path":"native/ssh_original_child.hepta","git_blob":"747194b434c4fca413631997b49b4674c3913420"},{"path":"native/ssh_original_child_composition.json","git_blob":"06e9a3ecefebeae1433f16904053eb0d01462243"},{"path":"native/ssh_request_admission.hepta","git_blob":"8e16f8a5361189cbd9d8f4aa9dfbbe387a80e4c0"},{"path":"native/ssh_request_admission_composition.json","git_blob":"3c844e65c875aeb914080eaf6d6deab5ddf42a32"},{"path":"native/ssh_shared_owner.hepta","git_blob":"cba7141ebf3cbf01d6c7f1ea393aaaf3592285be"},{"path":"native/ssh_shared_owner_composition.json","git_blob":"7bc3bed60865ea141fc6e4a954c613cd716f6b6e"},{"path":"native/ssh_capture_future.hepta","git_blob":"9d6e0adb443266a464e96fd133b260a8afdff75e"},{"path":"native/ssh_capture_future_composition.json","git_blob":"6f310df601471f890a1c8ceba91e5506bc7ea24e"},{"path":"asm/ssh_direct/core.S","git_blob":"b30f96663757bac0d4bb2173dc6ffdfdf93a5103"},{"path":"asm/ssh_direct/api.S","git_blob":"1e36f6af6c92c4efae270ce3e72751357d35a29e"},{"path":"asm/ssh_direct/spawn.S","git_blob":"153edef465949ab4d699f33aae1e4c5209c1cc3e"},{"path":"asm/ssh_direct/ownership.S","git_blob":"357051d8f1470fffb62e468de9ed80db2200bc66"},{"path":"asm/ssh_direct/io.S","git_blob":"10df73953d270d6a316b0658ef5377ef2243c74c"},{"path":"asm/ssh_direct/owner.S","git_blob":"1806f656a0fed8abaefb212deeab61f57de6b431"},{"path":"asm/ssh_direct/future.S","git_blob":"3c386c24ed088bdaf28598d2d7538d86fe21fa85"},{"path":"asm/ssh_public_exec_path.S","git_blob":"60f7d956c83df84051400c6f4dde3bf94b5e9d4c"}]
def sha(b):return hashlib.sha256(b).hexdigest()
def pin(p):
 b=p.read_bytes();return dict(bytes=len(b),sha256=sha(b))
copies=[]
for row in ORIGINALS:
 raw=(SOURCE/row['path']).read_bytes()
 blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
 assert blob==row['git_blob'],(row['path'],blob)
 target=SOURCE/row['path'];target.parent.mkdir(parents=True,exist_ok=True)
 if target.exists():assert target.read_bytes()==raw
 else:
  with target.open('xb') as f:f.write(raw)
  target.chmod(0o644)
 copies.append(dict(**row,**pin(target)))
(OUT/'ORIGINALS.json').write_text(json.dumps(copies,sort_keys=True,indent=2)+'\n')
spec=importlib.util.spec_from_file_location('health_actor_support',SOURCE/'authoring/public_publication_v1/source_support.py')
support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
api=support.tools(HEPTA);Builder,compact,total_functions,assemble,render=api
original_child=(SOURCE/'native/ssh_original_child.hepta').read_bytes()
child_before=assemble(original_child).as_dict()
mapping={f['name']:'f'+str(i+1) for i,f in enumerate(child_before['functions'])}
inverse={v:k for k,v in mapping.items()}
old_names=json.loads((SOURCE/'native/ssh_original_child_composition.json').read_text())['names']
child_pseudo="""def health_child(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    result=u64(original(s,o,w))
    if result!=576:
        return result
    if get(w,64)==1:
        put(w,72,MAXIMUM)
        put(w,80,MAXIMUM)
        put(o,136,MAXIMUM)
        put(o,144,MAXIMUM)
    return result
"""
nodes=support.parsed_nodes(child_pseudo,{'MAXIMUM':(1<<64)-1})
old_by_name={f['name']:f for f in child_before['functions']}
names={'health_child':'f0','original':mapping['f0'],
 'get':mapping[old_names['get']],'put':mapping[old_names['put']]}
signatures={'health_child':(['readbuf','mutbuf','mutbuf'],'u32'),
 'original':support.signature(old_by_name['f0']),
 'get':support.signature(old_by_name[old_names['get']]),
 'put':support.signature(old_by_name[old_names['put']])}
class ChildBuilder(Builder):
 def expr(self,node):
  if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='u64':
   assert len(node.args)==1
   return self.cast(self.expr(node.args[0]),'u64')
  return super().expr(node)
b=ChildBuilder(nodes[0],names,signatures,total_functions(nodes));b.statements(nodes[0].body)
wrapper=dict(name='f0',params=[b.param(p) for p in b.params],returns=[b.returns],effects=['read','write','trap'],entry='b0',blocks=b.blocks)
imports=[];proofs={}
for old in child_before['functions']:
 f=copy.deepcopy(old);f['name']=mapping[old['name']]
 for block in f['blocks']:
  for op in block['ops']:
   if op['op']=='call':op['attrs']['function']=mapping[op['attrs']['function']]
 restored=copy.deepcopy(f);restored['name']=inverse[f['name']]
 for block in restored['blocks']:
  for op in block['ops']:
   if op['op']=='call':op['attrs']['function']=inverse[op['attrs']['function']]
 assert restored==old
 proofs[old['name']]=dict(destination=f['name'],ast_sha256=sha(support.CANON(restored)))
 imports.append(f)
doc=compact(dict(schema='hepta.hia.program.v8',module='runtime_host_health_probe_child',functions=[wrapper]+imports))
doc['functions']=doc['functions'][:1]+imports
child_raw,stats=support.checked_program(api,doc)
(OUT/'host_health_probe_child.hepta').write_bytes(child_raw)
(OUT/'child.pseudo').write_text(child_pseudo)
(OUT/'host_health_probe_child_composition.json').write_bytes(support.ENCODE(dict(
 schema='hepta.runtime.host-health-child.author.v1',source=support.identity(child_raw),**stats,
 original_source=support.identity(original_child),imports_inverse_ast_exact=proofs,
 original_imports_unchanged=True,
 change='original health awaits kill/wait without the separate SSH owner three-second reap deadline',
 no_fake_clock=True,deadline_only_after_original_kill_transition=True,public_route_qualified=False)))
sys.path.insert(0,str(SOURCE/'scripts'))
from hia_native_build import NativeBuild
if args.bootstrap is not None:
 shutil.copytree(args.bootstrap.resolve(strict=True),OUT/'native-build/bootstrap')
builder=NativeBuild(HEPTA,OUT/'native-build')
images={};members={}
for name,label in [('ssh_original_child','child-original'),('ssh_request_admission','admission'),('ssh_shared_owner','core'),('ssh_capture_future','future')]:
 manifest=builder.compile('host-health-probe-'+label+'-v1',SOURCE/('native/'+name+'.hepta'),standalone=None,buffer_profile='history.v1')
 meta=json.loads(manifest.read_bytes());image=manifest.parent/meta['image']
 composition=json.loads((SOURCE/('native/'+name+'_composition.json')).read_bytes())
 assert pin(image)==composition['qualified_image'],(name,pin(image),composition['qualified_image'])
 images[label]=image;members[label]=dict(manifest=str(manifest),manifest_pin=pin(manifest),image=pin(image),original_image_exact=True)
child_manifest=builder.compile('host-health-probe-child-v1',OUT/'host_health_probe_child.hepta',standalone=None,buffer_profile='history.v1')
child_meta=json.loads(child_manifest.read_bytes());images['child']=child_manifest.parent/child_meta['image']
members['child']=dict(manifest=str(child_manifest),manifest_pin=pin(child_manifest),image=pin(images['child']),original_functions_inverse_exact=True)
io_manifest=args.io_manifest.resolve(strict=True)
assert pin(io_manifest)['sha256']==args.io_manifest_sha256
io_meta=json.loads(io_manifest.read_bytes());images['io']=io_manifest.parent/io_meta['image']
assert pin(images['io'])['sha256']==io_meta['image_sha256']
assert pin(io_manifest.parent/io_meta['source'])['sha256']==io_meta['source_sha256']=='94df18b03b3578a4ac63cd1500e117cb7e675aa892310e8494d9ece16fd95430'
members['io']=dict(manifest=str(io_manifest),manifest_pin=pin(io_manifest),image=pin(images['io']))
parts=['core.S','api.S','spawn.S','ownership.S','io.S','owner.S','future.S']
sources={name:(SOURCE/'asm/ssh_direct'/name).read_text() for name in parts}
edits=[]
def edit(name,old,new):
 assert sources[name].count(old)==1,(name,old)
 sources[name]=sources[name].replace(old,new)
 edits.append(dict(path='asm/ssh_direct/'+name,before=old,after=new))
edit('core.S','.equ R_PROGRESS, 440\n','.equ R_PROGRESS, 440\n.equ R_HEALTH_TIMEOUT, 496\n')
edit('core.S',""".Lio_deadline:
    mov rax, QWORD PTR [r12+R_DEADLINE_LO]
    mov QWORD PTR [rsp+56], rax
    mov rax, QWORD PTR [r12+R_DEADLINE_HI]
    mov QWORD PTR [rsp+64], rax
""",""".Lio_deadline:
    # The health timeout begins after the original successful spawn.
    call ssh_now
    cmp rdx, -1
    je .Lio_clock_failed
    add rax, QWORD PTR [r12+R_HEALTH_TIMEOUT]
    adc rdx, 0
    jc .Lio_clock_failed
    mov QWORD PTR [rsp+56], rax
    mov QWORD PTR [rsp+64], rdx
""")
edit('api.S',"""    cmp QWORD PTR [r14+48], 0
    jne .Lsubmit_invalid
""","""    # Private health profile: admission has no pre-spawn deadline.
    cmp QWORD PTR [r14], -1
    jne .Lsubmit_invalid
    cmp QWORD PTR [r14+8], -1
    jne .Lsubmit_invalid
""")
edit('api.S',"""    mov QWORD PTR [r13+R_DEADLINE_HI], rax
    mov rax, QWORD PTR [r14+16]
""","""    mov QWORD PTR [r13+R_DEADLINE_HI], rax
    mov rax, QWORD PTR [r14+48]
    mov QWORD PTR [r13+R_HEALTH_TIMEOUT], rax
    mov rax, QWORD PTR [r14+16]
""")
edit('spawn.S',""".Lexec_now:
    mov edi, 2
""",""".Lexec_now:
    # Rust Command resets SIGPIPE in the child before exec.
    # This is private to the health profile; the source inverse is verified.
    sub rsp, 32
    mov QWORD PTR [rsp], 0
    mov QWORD PTR [rsp+8], 0
    mov QWORD PTR [rsp+16], 0
    mov QWORD PTR [rsp+24], 0
    mov edi, 13
    mov rsi, rsp
    xor edx, edx
    mov r10d, 8
    mov eax, 13
    syscall
    add rsp, 32
    test rax, rax
    js .Lexec_errno
    mov edi, 2
""")
edit('spawn.S',"""    mov rdi, QWORD PTR [r13+R_COMMAND]
    add rdi, 64
    mov rsi, QWORD PTR [r13+R_ARGV]
    mov rdx, QWORD PTR [r13+R_ENVP]
    mov eax, 59
    syscall
""","""    mov rdi, QWORD PTR [r13+R_COMMAND]
    add rdi, 64
    mov rsi, QWORD PTR [r13+R_ARGV]
    mov rdx, QWORD PTR [r13+R_ENVP]
    call ssh_public_execvp
""")
for name in parts:
 restored=sources[name]
 for change in reversed(edits):
  if change['path']=='asm/ssh_direct/'+name:
   assert restored.count(change['after'])==1
   restored=restored.replace(change['after'],change['before'])
 assert restored==(SOURCE/'asm/ssh_direct'/name).read_text(),name
combined='\n'.join(sources[name] for name in parts)+'\n'+(SOURCE/'asm/ssh_public_exec_path.S').read_text()+'\n.section .note.GNU-stack,"",@progbits\n'
(OUT/'owner.S').write_text(combined)
embedded=['.intel_syntax noprefix','.section .text']
for label in ['child','admission','core','io','future']:
 target=OUT/(label+'.bin');shutil.copyfile(images[label],target)
 embedded+=['.balign 16','.global ssh_hia_'+label,'ssh_hia_'+label+':','.incbin "'+target.name+'"']
embedded+=['.section .note.GNU-stack,"",@progbits']
(OUT/'images.S').write_text('\n'.join(embedded)+'\n')
tools=[]
def run(label,argv):
 t=time.monotonic()
 with (OUT/(label+'.stdout')).open('xb') as out,(OUT/(label+'.stderr')).open('xb') as err:
  r=subprocess.run(argv,cwd=OUT,stdout=out,stderr=err,timeout=90)
 row=dict(label=label,argv=argv,returncode=r.returncode,seconds=time.monotonic()-t,stdout=pin(OUT/(label+'.stdout')),stderr=pin(OUT/(label+'.stderr')))
 tools.append(row);print(json.dumps(row),flush=True)
 assert r.returncode==0,label
run('assemble-owner',['as','--64','-o','owner.o','owner.S'])
run('assemble-images',['as','--64','-o','images.o','images.S'])
run('link-health-carrier',['ld','-shared','-Bsymbolic','--no-undefined','--fatal-warnings','--build-id=none','-z','noexecstack','-o','health-probe-actor.so','owner.o','images.o'])
run('readelf',['readelf','-d','health-probe-actor.so'])
assert 'NEEDED' not in (OUT/'readelf.stdout').read_text()
run('readelf-relocations',['readelf','-r','health-probe-actor.so'])
assert 'There are no relocations' in (OUT/'readelf-relocations.stdout').read_text()
report=dict(schema='hepta.runtime.host-health-probe-actor.build.v1',
 originals=copies,members=members,library=str(OUT/'health-probe-actor.so'),library_pin=pin(OUT/'health-probe-actor.so'),
 exact_source_edits=edits,whole_original_assembly_inverse_exact=True,
 exec_path_source=pin(SOURCE/'asm/ssh_public_exec_path.S'),original_public_exec_path_unchanged=True,
 kernel_boundary_runtime_dependencies=[],health_timeout_parameter_private=True,
 production_timeout_ns=10000000000,stdio_flags=42,actual_probe_qualified=False,public_route_qualified=False,tools=tools)
(OUT/'BUILD.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(dict(library=report['library'],library_pin=report['library_pin'],original_images_verified=4,health_policies=2)),flush=True)

