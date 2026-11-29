#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Link the unchanged qualified metadata owner and its unchanged capability."""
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

PINS={
 'metadata':('36c4cd7a28908728092e34bb1999e83bd18877e9605679460457a3e1a7849257','aca656e4c5dfa69cb4269e6b586802f9088aff4d5d1141c7e35b6d097311acf0','ed621f409b82c7fa2c11f2f710f1d0e77864e930317eefa4fe5e6e3982db9906'),
 'codec':('3e3e979f182489b52e51bc8fab340b2b8d309433b4674ce1e351259b92afe431','f58ab824ecb47545f19cd1d0daded9e41fca5457110693677d84e393e3098f23','469f2b555224499b2d9d3c95cc3d772f65fcbe6705fb79804f31fa7c473debe2'),
 'linker':('eebfd68aa001a4288c5f325c026dca9f2fcac3e6ef52712aafcc1c03e0c0324d','66063b0e8d9b244a8ccec27a31554fe8e77f309ac1fc981286e63befa7559cef','677887fed3cfd797315b0fb0049c843990642a99ce49935bf4ec3fefd5f78d3b'),
 'packer':('2f99100eba74130d611191192feac84327cf20f0ed3ee271d9a0c264a089f369','db45ecd1a0e52bb5410ce45106f90b0e2a032f553b5b816cb9388b4e45c2286b','f7154aef99bc8927cec3d47c12e674c359979b7a6ac4a47fa0907c3302a3b145')}
SHA=lambda b:hashlib.sha256(b).hexdigest()

def identity(p):
    raw=p.read_bytes();return dict(bytes=len(raw),sha256=SHA(raw))

def imported(name,p):
    spec=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def main():
    p=argparse.ArgumentParser()
    for key in ('runtime','images','output'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic()
    source=a.runtime/'runtime_support/binary_write/source/parent'
    assembly=(source/'dependency/asm/file_metadata_callable.S').read_text()
    assert SHA(assembly.encode())=='dc6e9956417a4fee89d95796e430bf53f5f18bf905778e92b324e8bdfbcfb870'
    manifests={};bindings={}
    for name,(manifest_sha,source_sha,image_sha) in PINS.items():
        path=a.images/('binary-parent-'+name)/'manifest.json';assert identity(path)['sha256']==manifest_sha
        meta=json.loads(path.read_bytes());sp=path.parent/meta['source'];ip=path.parent/meta['image']
        assert identity(sp)['sha256']==meta['source_sha256']==source_sha
        assert identity(ip)['sha256']==meta['image_sha256']==image_sha
        manifests[name]=path;bindings[name]={k:dict(path=str(v),**identity(v)) for k,v in (('manifest',path),('source',sp),('image',ip))}
    assert (source/'dependency/native/file_metadata.hepta').read_bytes()==Path(bindings['metadata']['source']['path']).read_bytes()
    value=assembly;names=re.findall(r'^\.global ([A-Za-z_][A-Za-z_0-9]*)$',value,re.M);assert len(names)==len(set(names))
    for name in names:
        value=value.replace('\n'+name+':','\n'+name+':\n'+name+'_flat:')
        value=re.sub(r'\b(call|jmp) '+re.escape(name)+r'\b',lambda m:m[1]+' '+name+'_flat',value)
    inverse=value
    for name in reversed(names):
        inverse=inverse.replace('\n'+name+'_flat:','')
        inverse=re.sub(r'\b(call|jmp) '+re.escape(name)+r'_flat\b',lambda m:m[1]+' '+name,inverse)
    assert inverse==assembly
    value+='\n.section .text\n.global _start\n.type _start,@function\n_start:\n    mov eax,60\n    mov edi,64\n    syscall\n    ud2\n.size _start,.-_start\n'
    (a.output/'combined.S').write_text(value);processes=[]
    for name,argv in [('assemble',['as','--64','-o',str(a.output/'carrier.o'),str(a.output/'combined.S')]),('relocations',['readelf','-r',str(a.output/'carrier.o')])]:
        before=time.monotonic();r=subprocess.run(argv,capture_output=True,timeout=30,env=dict(os.environ,LC_ALL='C',LANG='C'))
        (a.output/(name+'.stdout')).write_bytes(r.stdout);(a.output/(name+'.stderr')).write_bytes(r.stderr)
        processes.append(dict(argv=argv,returncode=r.returncode,seconds=time.monotonic()-before,stdout=identity(a.output/(name+'.stdout')),stderr=identity(a.output/(name+'.stderr'))))
        assert r.returncode==0 and not r.stderr
    assert b'There are no relocations' in (a.output/'relocations.stdout').read_bytes()
    link=imported('inode_capture_original_object_layout',source/'scripts/link_callable.py')
    obj=(a.output/'carrier.o').read_bytes();code,symbols=link.object_layout(obj)
    loader=imported('inode_capture_native_loader',a.runtime/'scripts/hia_native_loader.py')
    calls=[]
    def native(name,wire,oc,wc,fill=0):
        with loader.NativeModule(manifests[name],manifest_sha256=PINS[name][0]) as module:
            rc,out,work=module.invoke_raw(wire,output_capacity=oc,workspace_capacity=wc,output_fill=fill,workspace_fill=0xc7)
        spans={}
        for suffix,data in [('input',wire),('output',out),('workspace',work)]:
            path=a.output/(name+'.'+suffix+'.bin.gz');path.write_bytes(gzip.compress(data,compresslevel=1,mtime=0))
            assert gzip.decompress(path.read_bytes())==data;spans[suffix]=dict(raw_bytes=len(data),raw_sha256=SHA(data),gzip=identity(path))
        calls.append(dict(module=name,returncode=rc,spans=spans));return rc,out
    wire=b'HIALNK01'+struct.pack('<3Q',1,6,0)+b'_start'+struct.pack('<Q',len(obj))+obj
    rc,out=native('linker',wire,8<<20,32<<20);assert rc==(256+len(code)+4095)&~4095
    assert out[256:256+len(code)]==code and out[256+len(code):]==bytes(len(out)-256-len(code))
    prefix=out[:rc];images=[Path(bindings[k]['image']['path']).read_bytes() for k in ('metadata','codec')]
    patches=[(2,256+symbols['file_metadata_'+k+'_call_displacement'],i) for i,k in enumerate(('body','codec'))]
    for _,at,_ in patches:assert prefix[at-1:at+4]==b'\xe9\0\0\0\0'
    wire=b'HIAIMG02'+struct.pack('<4Q',len(prefix),len(images),len(patches),0)+prefix+b''.join(struct.pack('<Q',len(x)) for x in images)+b''.join(struct.pack('<3Q',*x) for x in patches)+b''.join(images)
    expected=bytearray(prefix);offsets=[]
    for image in images:expected+=bytes(-len(expected)%16);offsets.append(len(expected));expected+=image
    end=len(expected);expected+=bytes(-len(expected)%4096)
    for _,at,i in patches:struct.pack_into('<i',expected,at,offsets[i]-at-4)
    struct.pack_into('<QQ',expected,96,end,end);struct.pack_into('<QQQ',expected,128,len(expected),4194304+len(expected),4194304+len(expected))
    rc,out=native('packer',wire,32+len(expected),4096,0xb3);assert rc==32 and out==b'HIAIMR02'+struct.pack('<3Q',0,len(expected),0)+expected
    elf=a.output/'file-metadata.elf';elf.write_bytes(out[32:]);elf.chmod(0o500)
    for row in bindings.values():
        for item in row.values():assert identity(Path(item['path']))=={k:item[k] for k in ('bytes','sha256')}
    report=dict(schema='hepta.runtime.inode-original-metadata-link.v1',status='ACTUAL_HIA_LINK_AND_PACK_PASS',bindings=bindings,
        assembly=dict(bytes=len(assembly.encode()),sha256=SHA(assembly.encode())),entire_carrier_inverse_exact=True,all_original_hia_and_asm_bytes_unchanged=True,
        symbols=symbols,patches=patches,image_offsets=offsets,processes=processes,native_build_calls=calls,native_elf=identity(elf),seconds=time.monotonic()-start,
        application_executions=0,public_route_qualified=False,whole_inode_patch_qualified=False)
    (a.output/'BUILD.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({k:report[k] for k in ('status','native_elf','seconds')}))

if __name__=='__main__':
    sys.dont_write_bytecode=True;main()
