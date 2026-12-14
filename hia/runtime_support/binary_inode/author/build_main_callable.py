#!/usr/bin/env python3
"""Build the fixed native inode graph through the original HIA linker/packer.

No Python is part of the resulting executable. Three retained flat native
images and three retained syscall adapters are included byte-for-byte.
"""
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
SHA=lambda b:hashlib.sha256(b).hexdigest()
NAMES=['outer','acquire','finally','transaction','status','replay','recover','apply','digest',
       'bytes','policy','result_ir','final_json','value_ir','metadata_decode','base64','pread_offset',
       'request_json','codec','error','stat','metadata_encode','prepared_value','parent','hash','overlay','write_owner','write_offset']
TAGS=[('HINMAQ01','HINMAR01',1),('HINACQ01','HINACR01',1),('HINFQ001','HINFR001',1),
      ('HINTQ001','HINTR001',1),('HINSQ001','HINSR001',1),('HINBQ001','HINBR001',3),
      ('HINBQ001','HINBR001',2),('HINBQ001','HINBR001',4),('HINDCQ01','HINDCR01',1)]
ROUTES={
 0:{1:256,2:1,3:2,4:11,5:12},1:{1:256,2:18,3:260,4:3,5:2},2:{},
 3:{1:9,2:10,3:4,4:6,5:5,6:7},4:{1:10,2:257},
 5:{1:8,2:10,3:257,4:258,5:13,6:14,7:259,8:19},
 6:{2:10,3:257,5:13,6:14,7:259,8:19,9:15,10:16,11:261,12:18,13:260},
 7:{1:8,3:257,4:258,7:259,8:19,9:15,11:261,12:18,13:260,14:20,15:21,16:22},8:{1:17,2:18}}
RETAINED={
 'parent':('inode_parent_transfer_callable.S','81d2f1bcbf814a376150f826f4318f357cc8ff50ff29e7ed0d0781d02d7a18f2'),
 'hash':('inode_hash_callable.S','6687967cfc182f33f4a5fee1a7b6724f1b550b8d5b8c814d709fef7e6ae16b4b'),
 'write':('inode_write_callable.S','573c67ab6ff7964cfa7d3500e75d240e96bfdeee633826615ebe940a2a391b81')}

def identity(p):
    raw=Path(p).read_bytes();return dict(bytes=len(raw),sha256=SHA(raw))
def imported(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def put(path,raw):
    path.write_bytes(raw if isinstance(raw,bytes) else raw.encode())

def capabilities():
    text=['.section .text\n']
    for kind,slot in [('parent',88),('hash',96),('writer',104),('capture',72),('rights',80),('journal',64)]:
        fn={'parent':'inode_parent_transfer','hash':'inode_hash','writer':'inode_write','capture':'im_capture','rights':'im_rights','journal':'im_journal'}[kind]
        start=f'''.Lim_cap_{kind}:
    IM_ENTER
    mov r13,[r12+56]
    mov rbx,[r12+104]
'''
        if kind=='parent':
            start+='''    lea rdi,[rip+.Lim_entry_parent]
    lea rsi,[rip+.Lim_observer_five]
    mov rdx,r13
    mov rcx,[r13+32]
'''
        elif kind=='hash':
            start+='''    lea rdi,[rip+.Lim_entry_hash]
    lea rsi,[rip+.Lim_entry_codec]
    lea rdx,[rip+.Lim_entry_overlay]
    mov rcx,[rbx+32]
    lea r8,[rip+.Lim_observer_six]
    mov r9,r13
'''
        elif kind=='writer':
            start+='''    lea rdi,[rip+.Lim_entry_write_owner]
    lea rsi,[rip+.Lim_entry_write_offset]
    mov rdx,[rbx+32]
    lea rcx,[rip+.Lim_observer_six]
    mov r8,r13
'''
        else:
            if kind=='journal':
                start+=f'''    mov r14,[r13+{slot}]
    test r14,r14
    jnz .Lim_cap_journal_ready
'''
            start+='''    lea rdi,[rip+.Lim_observer_five]
    mov rsi,r13
'''
            if kind=='journal':start+='''    mov rdx,[r13+32]
    mov rcx,[r13+40]
'''
        start+=f'''    call {fn}_create
    mov edx,0xffffffff
    cmp rax,rdx
    jbe .Lim_cap_{kind}_bad
    mov r14,rax
    mov [r13+{slot}],rax
.Lim_cap_{kind}_ready:
    mov rdi,r14
'''
        if kind in ('capture','rights'):
            start+='''    mov rsi,[rbx+32]
    mov rdx,[rbx+40]
    lea rcx,[rbx+64]
    mov r8,[rbx+56]
'''
        elif kind=='journal':
            start+='''    mov rsi,[rbx+32]
    lea rdx,[rbx+64]
    mov rcx,[rbx+56]
'''
        else:start+='''    lea rsi,[rbx+64]
    mov rdx,[rbx+56]
'''
        start+=f'    call {fn}_'+('invoke_at' if kind=='journal' else 'invoke')+'\n'
        if kind in ('hash','writer'):
            start+=f'''    cmp rax,64
    jb .Lim_cap_{kind}_bad
    mov edx,0xffff0000
    cmp rax,rdx
    jae .Lim_cap_{kind}_bad
    mov r15,rax
'''
        else:start+=f'''    cmp rax,64
    jne .Lim_cap_{kind}_bad
'''
        if kind in ('capture','rights'):
            start+='''    mov rsi,[r14+104]
    mov rdx,[r14+168]
'''
        else:
            start+=f'''    mov rdi,r14
    call {fn}_output
    mov rsi,rax
'''
            if kind in ('hash','writer'):start+='    mov rdx,r15\n'
            elif kind=='parent':start+='    mov rdx,[r14+168]\n'
            else:start+='''    mov r15,rax
    mov rdi,r14
    call im_journal_output_length
    mov rsi,r15
    mov rdx,rax
'''
        start+=f'''    call .Lim_copy_reply
    test eax,eax
    jnz .Lim_cap_{kind}_end
'''
        if kind=='parent':
            start+='''    mov rax,[r12+136]
    cmp qword ptr [rax+8],0
    jne .Lim_cap_parent_no_take
    mov r15,[rax+16]
    mov rdi,r14
    call inode_parent_transfer_take
    cmp rax,r15
    jne .Lim_cap_parent_bad
    mov rdi,r13
    mov rsi,r15
    mov rdx,r12
    call .Lim_fd_add
    test eax,eax
    jz .Lim_cap_parent_no_take
    mov rdi,r15
    mov eax,3
    syscall
    jmp .Lim_cap_parent_bad
.Lim_cap_parent_no_take:
'''
        start+=f'''    mov rdi,r14
    call {fn}_release
    test eax,eax
    jnz .Lim_cap_{kind}_bad
'''
        if kind!='journal':start+=f'''    mov rdi,r14
    call {fn}_destroy
    test eax,eax
    jnz .Lim_cap_{kind}_bad
    mov qword ptr [r13+{slot}],0
'''
        start+=f'''    xor eax,eax
    jmp .Lim_cap_{kind}_end
.Lim_cap_{kind}_bad:
    mov eax,IM_FAULT
.Lim_cap_{kind}_end:
    IM_LEAVE
'''
        text.append(start)
    text.append('''.Lim_cleanup_capabilities:
    IM_ENTER
    xor r13d,r13d
''')
    for kind,slot,fn in [('parent',88,'inode_parent_transfer'),('hash',96,'inode_hash'),('writer',104,'inode_write'),('capture',72,'im_capture'),('rights',80,'im_rights'),('journal',64,'im_journal')]:
        text.append(f'''    mov rdi,[r12+{slot}]
    test rdi,rdi
    jz .Lim_cleanup_cap_{kind}_next
    call {fn}_release
    mov rdi,[r12+{slot}]
    call {fn}_destroy
    test eax,eax
    jnz .Lim_cleanup_cap_{kind}_fail
    mov qword ptr [r12+{slot}],0
    jmp .Lim_cleanup_cap_{kind}_next
.Lim_cleanup_cap_{kind}_fail:
    mov r13d,eax
.Lim_cleanup_cap_{kind}_next:
''')
    text.append('    mov eax,r13d\n    IM_LEAVE\n')
    return ''.join(text)

def main():
    p=argparse.ArgumentParser()
    for key in ('config','output'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();cfg=json.loads(a.config.read_bytes());a.output.mkdir(parents=True,exist_ok=False);started=time.monotonic()
    runtime=Path(cfg['runtime']);bindings={};images=[];patch_names=[];assembly=[];source_bindings={}
    for file in ('main_callable.S','main_effects.S'):
        path=HERE/file;source_bindings[file]=dict(path=str(path),**identity(path));assembly.append(path.read_text())
    assembly.append(capabilities())
    retained=[]
    for key in ('parent','hash','write'):
        path=Path(cfg[key+'_carrier']).parent/RETAINED[key][0]
        raw=path.read_text();pin=RETAINED[key][1]
        if pin is not None:assert SHA(raw.encode())==pin
        retained.append(dict(name=key,path=str(path),**identity(path)))
        assembly.append('\n.section .text\n'+raw)
        if key=='write':
            first=raw.index('.Liw_grow:');end=raw.index('/* Validates creator PID',first)
            grow=raw[first:end];derived=grow.replace('.Liw_grow','.Lim_grow').replace('IW_ENTER','IM_ENTER').replace('IW_LEAVE','IM_LEAVE').replace('IW_INVALID','IM_INVALID').replace('IW_RESOURCE','IM_RESOURCE')
            inverse=derived.replace('.Lim_grow','.Liw_grow').replace('IM_ENTER','IW_ENTER').replace('IM_LEAVE','IW_LEAVE').replace('IM_INVALID','IW_INVALID').replace('IM_RESOURCE','IW_RESOURCE')
            assert inverse==grow;assembly.append('\n.section .text\n'+derived)
    modules=[]
    for name in NAMES:
        path=Path(cfg['manifests'][name]);m=json.loads(path.read_bytes());sp=path.parent/m['source'];ip=path.parent/m['image']
        assert identity(sp)['sha256']==m['source_sha256'] and identity(ip)['sha256']==m['image_sha256']
        assert m['compiler_commit']=='d3e2c90173cf733e42b299d0c4274df4b593a12f'
        assert m['compiler_sha256']=='bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
        row={k:dict(path=str(v),**identity(v)) for k,v in [('manifest',path),('source',sp),('image',ip)]};row['name']=name;modules.append(row)
        bindings[name]=m;images.append(ip.read_bytes());patch_names.append('inode_main_'+name+'_call_displacement')
        assembly.append(f'''\n.section .text
.Lim_entry_{name}:
    .byte 0xe9
.global inode_main_{name}_call_displacement
inode_main_{name}_call_displacement:
    .long 0
''')
    wrapper_map={
      'capture':('capture_build','file-metadata.elf',{'im_capture_'+n:'file_metadata_'+n for n in ('create','invoke','release','destroy')}),
      'rights':('rights_build','inode-rights.elf',{'im_rights_'+n:'inode_rights_'+n for n in ('create','invoke','release','destroy')}),
      'journal':('journal_build','binary-upload-graph.elf',dict(
          **{'im_journal_'+n:'binary_upload_meta_'+n for n in ('create','invoke_at','output','output_length','release','destroy')},
          hia_process_orphans_append='hia_process_orphans_append',
          inode_main_process_orphans_create='hia_process_orphans_create',
          inode_main_entropy_create='binary_entropy_create'))}
    embeds={}
    for label,(key,elfname,wrappers) in wrapper_map.items():
        folder=Path(cfg[key]);build=json.loads((folder/'BUILD.json').read_bytes());path=folder/elfname
        assert identity(path)==build['elf' if label=='journal' else 'native_elf'];images.append(path.read_bytes());patch_names.append('inode_main_'+label+'_blob_displacement')
        embeds[label]=dict(build=dict(path=str(folder/'BUILD.json'),**identity(folder/'BUILD.json')),elf=dict(path=str(path),**identity(path)),symbols=build['symbols'])
        assembly.append(f'''\n.section .text
    .byte 0xe9
.global inode_main_{label}_blob_displacement
inode_main_{label}_blob_displacement:
.Lim_{label}_blob_displacement:
    .long 0
''')
        for public,original in wrappers.items():
            offset=256+build['symbols'][original]
            assembly.append(f'''\n.global {public}
.type {public},@function
{public}:
    lea r11,[rip+.Lim_{label}_blob_displacement]
    movsxd rax,dword ptr [r11]
    lea r11,[r11+rax+4]
    lea r11,[r11+{offset}]
    jmp r11
.size {public},.-{public}
''')
    assembly.append('\n.section .text\n.Lim_module_entries:\n'+''.join('    .long .Lim_entry_'+n+'-.Lim_module_entries\n' for n in NAMES))
    assembly.append('.Lim_module_limits:\n'+''.join('    .quad '+','.join(str(bindings[n][key]) for key in ('input_capacity','output_capacity','workspace_capacity'))+',0\n' for n in NAMES))
    assembly.append('.Lim_actor_tags:\n'+''.join('    .ascii "'+q+'"\n    .ascii "'+r+'"\n    .quad '+str(op)+'\n' for q,r,op in TAGS))
    assembly.append('.Lim_routes:\n'+''.join('    .long '+','.join(str(ROUTES[i].get(j,-1)) for j in range(17))+'\n' for i in range(9)))
    assembly.append('''\n.global _start
.type _start,@function
_start:
    mov eax,60
    mov edi,64
    syscall
    ud2
.size _start,.-_start
.section .note.GNU-stack,"",@progbits
''')
    original=''.join(assembly);globals_=re.findall(r'^\.global ([A-Za-z_][A-Za-z_0-9]*)$',original,re.M);assert len(globals_)==len(set(globals_))
    flat=original
    for name in globals_:
        flat=flat.replace('\n'+name+':','\n'+name+':\n'+name+'_flat:')
        flat=re.sub(r'\b(call|jmp) '+re.escape(name)+r'\b',lambda m:m[1]+' '+name+'_flat',flat)
    inverse=flat
    for name in reversed(globals_):
        inverse=inverse.replace('\n'+name+'_flat:','')
        inverse=re.sub(r'\b(call|jmp) '+re.escape(name)+r'_flat\b',lambda m:m[1]+' '+name,inverse)
    assert inverse==original
    put(a.output/'combined.S',flat);put(a.output/'unflattened.S',original)
    commands=[]
    for name,argv in [('assemble',['as','--64','-o',str(a.output/'carrier.o'),str(a.output/'combined.S')]),('relocations',['readelf','-r',str(a.output/'carrier.o')])]:
        start=time.monotonic();r=subprocess.run(argv,capture_output=True,timeout=30,env=dict(os.environ,LC_ALL='C',LANG='C'))
        put(a.output/(name+'.stdout'),r.stdout);put(a.output/(name+'.stderr'),r.stderr)
        commands.append(dict(argv=argv,returncode=r.returncode,seconds=time.monotonic()-start))
        assert r.returncode==0 and not r.stderr,(name,r.stderr.decode())
    assert b'There are no relocations' in (a.output/'relocations.stdout').read_bytes()
    base=runtime/'runtime_support/binary_write/source/parent'
    link=imported('inode_main_original_object_layout',base/'scripts/link_callable.py');obj=(a.output/'carrier.o').read_bytes();code,symbols=link.object_layout(obj)
    capture=imported('inode_main_original_hia_build_pins',HERE/'build_capture.py');loader=imported('inode_main_build_loader',runtime/'scripts/hia_native_loader.py')
    native=[];buildmods={}
    image_root=Path(cfg['manifests']['stat']).parent.parent
    for name in ('linker','packer'):
        path=image_root/('binary-parent-'+name)/'manifest.json';pin=capture.PINS[name];m=json.loads(path.read_bytes())
        assert identity(path)['sha256']==pin[0] and m['source_sha256']==pin[1] and m['image_sha256']==pin[2]
        buildmods[name]=path
    def call(name,wire,oc,wc,fill=0):
        with loader.NativeModule(buildmods[name],manifest_sha256=capture.PINS[name][0]) as m:
            rc,out,work=m.invoke_raw(wire,output_capacity=oc,workspace_capacity=wc,output_fill=fill,workspace_fill=0xc7)
        streams={}
        for suffix,data in [('input',wire),('output',out),('workspace',work)]:
            path=a.output/(name+'.'+suffix+'.bin.gz');put(path,gzip.compress(data,compresslevel=1,mtime=0));assert gzip.decompress(path.read_bytes())==data
            streams[suffix]=dict(raw_bytes=len(data),raw_sha256=SHA(data),gzip=identity(path))
        native.append(dict(module=name,returncode=rc,streams=streams));return rc,out
    wire=b'HIALNK01'+struct.pack('<3Q',1,6,0)+b'_start'+struct.pack('<Q',len(obj))+obj
    rc,out=call('linker',wire,8<<20,32<<20);assert rc==(256+len(code)+4095)&~4095
    assert out[256:256+len(code)]==code;prefix=out[:rc]
    patches=[(2,256+symbols[name],i) for i,name in enumerate(patch_names)]
    for _,at,_ in patches:assert prefix[at-1:at+4]==b'\xe9\0\0\0\0'
    wire=b'HIAIMG02'+struct.pack('<4Q',len(prefix),len(images),len(patches),0)+prefix+b''.join(struct.pack('<Q',len(x)) for x in images)+b''.join(struct.pack('<3Q',*x) for x in patches)+b''.join(images)
    expected=bytearray(prefix);offsets=[]
    for image in images:expected+=bytes(-len(expected)%16);offsets.append(len(expected));expected+=image
    end=len(expected);expected+=bytes(-len(expected)%4096)
    for _,at,i in patches:struct.pack_into('<i',expected,at,offsets[i]-at-4)
    struct.pack_into('<QQ',expected,96,end,end);struct.pack_into('<QQQ',expected,128,len(expected),4194304+len(expected),4194304+len(expected))
    rc,out=call('packer',wire,32+len(expected),4096,0xb3);assert rc==32 and out==b'HIAIMR02'+struct.pack('<3Q',0,len(expected),0)+expected
    elf=a.output/'inode-main.elf';put(elf,out[32:]);elf.chmod(0o500)
    report=dict(schema='hepta.runtime.inode-complete-native-link.v1',status='ACTUAL_HIA_LINK_AND_PACK_PASS',
        source_bindings=source_bindings,modules=modules,retained_carriers=retained,embedded_native=embeds,
        entire_flattening_inverse_exact=True,retained_grow_inverse_exact=True,
        symbols=symbols,patches=patches,image_offsets=offsets,commands=commands,native_build_calls=native,native_elf=identity(elf),
        seconds=time.monotonic()-started,application_executions=0,production_callable_qualified=False,
        public_route_qualified=False,whole_inode_patch_qualified=False)
    for row in modules:
        for name in ('manifest','source','image'):
            item=row[name];assert identity(item['path'])=={k:item[k] for k in ('bytes','sha256')}
    put(a.output/'BUILD.json',json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','native_elf','seconds')}))

if __name__=='__main__':
    sys.dont_write_bytecode=True;main()
