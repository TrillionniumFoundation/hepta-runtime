#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the general Host SSH binding with the five unchanged native policies."""
from pathlib import Path
from hashlib import sha256,sha1
import argparse,json,subprocess,sys,time
sys.dont_write_bytecode=True
def pin(p):
 b=p.read_bytes();return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','build','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 sources=json.loads((r/'native/ssh_direct_sources.json').read_bytes())
 for row in sources['files']:
  q=r/row['path'];raw=q.read_bytes()
  assert pin(q)=={k:row[k]for k in ['bytes','sha256']}and sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob'],row['path']
 sys.path.insert(0,str(r/'scripts'));from hia_native_build import NativeBuild
 b=NativeBuild(a.hepta,a.build);members={};images={}
 layout=[('ssh_original_child','child'),('ssh_request_admission','admission'),('ssh_shared_owner','core'),('ssh_capture_io','io'),('ssh_capture_future','future')]
 for name,label in layout:
  manifest=b.compile('host-general-ssh-'+label+'-v1',r/('native/'+name+'.hepta'),standalone=None,buffer_profile='history.v1')
  meta=json.loads(manifest.read_bytes());image=manifest.parent/meta['image'];original=json.loads((r/('native/'+name+'_composition.json')).read_bytes())
  assert pin(image)==original['qualified_image'],name
  images[label]=image;members[label]={'manifest':str(manifest),'manifest_pin':pin(manifest),'original_source':pin(r/('native/'+name+'.hepta')),'image':pin(image),'original_image_byte_exact':True}
 parts=['core.S','api.S','spawn.S','ownership.S','io.S','owner.S','future.S'];assembly={name:(r/'asm/ssh_direct'/name).read_text()for name in parts};changes=[]
 def edit(name,before,after):
  assert assembly[name].count(before)==1;assembly[name]=assembly[name].replace(before,after);changes.append({'path':'asm/ssh_direct/'+name,'before':before,'after':after})
 edit('spawn.S',""".Lexec_now:
    mov edi, 2
""",""".Lexec_now:
    # Match the original Rust Command child SIGPIPE reset.
    sub rsp, 32
    mov qword ptr [rsp], 0
    mov qword ptr [rsp+8], 0
    mov qword ptr [rsp+16], 0
    mov qword ptr [rsp+24], 0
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
  restored=assembly[name]
  for row in reversed(changes):
   if row['path']=='asm/ssh_direct/'+name:assert restored.count(row['after'])==1;restored=restored.replace(row['after'],row['before'])
  assert restored==(r/'asm/ssh_direct'/name).read_text()
 exec_path=r/'asm/ssh_public_exec_path.S';raw=exec_path.read_bytes();assert sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='60f7d956c83df84051400c6f4dde3bf94b5e9d4c'
 (out/'owner.S').write_text('\n'.join(assembly[name]for name in parts)+'\n'+raw.decode()+'\n.section .note.GNU-stack,"",@progbits\n')
 embedded=['.intel_syntax noprefix','.section .text']
 for name,label in layout:
  q=out/(label+'.bin');q.write_bytes(images[label].read_bytes());embedded+=['.balign 16','.global ssh_hia_'+label,'ssh_hia_'+label+':','.incbin "'+q.name+'"']
 embedded+=['.section .note.GNU-stack,"",@progbits'];(out/'images.S').write_text('\n'.join(embedded)+'\n')
 commands=[]
 for label,argv in [('assemble-owner',['as','--64','-o','owner.o','owner.S']),('assemble-images',['as','--64','-o','images.o','images.S']),('link-owner',['ld','-r','-o','host-ssh-owner.o','owner.o','images.o']),('link-carrier',['ld','-shared','-Bsymbolic','--no-undefined','--fatal-warnings','--build-id=none','-z','noexecstack','-o','host-ssh-owner.so','owner.o','images.o']),('readelf-dynamic',['readelf','-d','host-ssh-owner.so']),('readelf-relocations',['readelf','-r','host-ssh-owner.so']),('symbols',['nm','-D','--defined-only','host-ssh-owner.so'])]:
  start=time.monotonic();run=subprocess.run(argv,cwd=out,capture_output=True,timeout=180);(out/(label+'.stdout')).write_bytes(run.stdout);(out/(label+'.stderr')).write_bytes(run.stderr);commands.append({'argv':argv,'exit_code':run.returncode,'elapsed_seconds':time.monotonic()-start});assert run.returncode==0,run.stderr.decode()
 assert 'NEEDED'not in(out/'readelf-dynamic.stdout').read_text()and'There are no relocations'in(out/'readelf-relocations.stdout').read_text()
 for row in sources['files']:assert pin(r/row['path'])=={k:row[k]for k in ['bytes','sha256']}
 report={'schema':'hepta.runtime.host-general-ssh-binding.build.v1','compiler_commit':'d3e2c90173cf733e42b299d0c4274df4b593a12f','compiler_sha256':b.compiler_sha256,'members':members,'source_manifest':pin(r/'native/ssh_direct_sources.json'),'complete_original_sources':sources['files'],'exact_assembly_changes':changes,'whole_original_assembly_inverse_byte_exact':True,'original_five_policy_images_byte_exact':True,'original_deadline_and_three_second_reap_unchanged':True,'original_eight_MiB_per_stream_unchanged':True,'exec_path':pin(exec_path),'library':pin(out/'host-ssh-owner.so'),'object':pin(out/'host-ssh-owner.o'),'commands':commands,'dynamic_runtime_dependencies':[],'actual_public_host_qualification':False}
 (out/'BUILD.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'passed':True,'library':report['library'],'five_original_images_byte_exact':True}),flush=True)
if __name__=='__main__':main()
