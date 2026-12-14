#!/usr/bin/env python3
"""Compose the stdin byte entry and complete unchanged native main with HIA."""
import argparse,gzip,hashlib,importlib.util,json,os,re,struct,subprocess,sys,time
from pathlib import Path
SHA=lambda b:hashlib.sha256(b).hexdigest()
PINS={
 'linker':('eebfd68aa001a4288c5f325c026dca9f2fcac3e6ef52712aafcc1c03e0c0324d','66063b0e8d9b244a8ccec27a31554fe8e77f309ac1fc981286e63befa7559cef','677887fed3cfd797315b0fb0049c843990642a99ce49935bf4ec3fefd5f78d3b'),
 'packer':('2f99100eba74130d611191192feac84327cf20f0ed3ee271d9a0c264a089f369','db45ecd1a0e52bb5410ce45106f90b0e2a032f553b5b816cb9388b4e45c2286b','f7154aef99bc8927cec3d47c12e674c359979b7a6ac4a47fa0907c3302a3b145')}
def pin(p):
    b=p.read_bytes();return dict(bytes=len(b),sha256=SHA(b))
def imported(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
    p=argparse.ArgumentParser()
    for k in ('config','stdio_author','main_build','output'):p.add_argument('--'+k.replace('_','-'),type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);started=time.monotonic();cfg=json.loads(a.config.read_bytes());runtime=Path(cfg['runtime'])
    raw=(a.stdio_author/'inode_main_stdio.S').read_text();proof=json.loads((a.stdio_author/'AUTHOR.json').read_bytes())
    assert pin(a.stdio_author/'inode_main_stdio.S')==proof['source'] and proof['whole_original_stdio_inverse']
    main_image=(a.main_build/'inode-main.elf').read_bytes();assert dict(bytes=len(main_image),sha256=SHA(main_image))==proof['embedded_native']
    flat=raw;names=re.findall(r'^\.global ([A-Za-z_][A-Za-z_0-9]*)$',raw,re.M);assert len(names)==len(set(names))
    for name in names:
        flat=flat.replace('\n'+name+':','\n'+name+':\n'+name+'_flat:')
        flat=re.sub(r'\b(call|jmp) '+re.escape(name)+r'\b',lambda m:m[1]+' '+name+'_flat',flat)
    restored=flat
    for name in reversed(names):
        restored=restored.replace('\n'+name+'_flat:','')
        restored=re.sub(r'\b(call|jmp) '+re.escape(name)+r'_flat\b',lambda m:m[1]+' '+name,restored)
    assert restored==raw;(a.output/'combined.S').write_text(flat)
    commands=[]
    for name,argv in [('assemble',['as','--64','-o',str(a.output/'stdio.o'),str(a.output/'combined.S')]),('relocations',['readelf','-r',str(a.output/'stdio.o')])]:
        start=time.monotonic();r=subprocess.run(argv,capture_output=True,timeout=30,env={**os.environ,'LC_ALL':'C','LANG':'C'})
        (a.output/(name+'.stdout')).write_bytes(r.stdout);(a.output/(name+'.stderr')).write_bytes(r.stderr)
        commands.append(dict(argv=argv,returncode=r.returncode,seconds=time.monotonic()-start));assert r.returncode==0 and not r.stderr,(name,r.stderr)
    assert b'There are no relocations' in (a.output/'relocations.stdout').read_bytes()
    base=runtime/'runtime_support/binary_write/source/parent'
    layout=imported('inode_stdio_retained_object_layout',base/'scripts/link_callable.py')
    obj=(a.output/'stdio.o').read_bytes();code,symbols=layout.object_layout(obj)
    loader=imported('inode_stdio_original_native_loader',runtime/'scripts/hia_native_loader.py')
    images=Path(cfg['manifests']['stat']).parent.parent;modules={};bindings={}
    for name,(msha,ssha,isha) in PINS.items():
        path=images/('binary-parent-'+name)/'manifest.json';m=json.loads(path.read_bytes())
        assert pin(path)['sha256']==msha and m['source_sha256']==ssha and m['image_sha256']==isha
        assert pin(path.parent/m['source'])['sha256']==ssha and pin(path.parent/m['image'])['sha256']==isha
        modules[name]=path;bindings[name]=dict(manifest=pin(path),source=pin(path.parent/m['source']),image=pin(path.parent/m['image']))
    calls=[]
    def invoke(name,wire,oc,wc,fill=0):
        with loader.NativeModule(modules[name],manifest_sha256=PINS[name][0]) as m:
            rc,out,work=m.invoke_raw(wire,output_capacity=oc,workspace_capacity=wc,output_fill=fill,workspace_fill=0xc7)
        streams={}
        for suffix,b in [('input',wire),('output',out),('workspace',work)]:
            p=a.output/(name+'.'+suffix+'.bin.gz');p.write_bytes(gzip.compress(b,compresslevel=1,mtime=0));assert gzip.decompress(p.read_bytes())==b
            streams[suffix]=dict(bytes=len(b),sha256=SHA(b),gzip=pin(p))
        calls.append(dict(module=name,returncode=rc,streams=streams));return rc,out
    wire=b'HIALNK01'+struct.pack('<3Q',1,6,0)+b'_start'+struct.pack('<Q',len(obj))+obj
    rc,out=invoke('linker',wire,8<<20,32<<20);assert rc==(256+len(code)+4095)&~4095
    assert out[256:256+len(code)]==code;prefix=out[:rc];at=256+symbols['inode_stdio_main_blob_displacement']
    assert prefix[at-1:at+4]==b'\xe9\0\0\0\0'
    wire=b'HIAIMG02'+struct.pack('<4Q',len(prefix),1,1,0)+prefix+struct.pack('<Q',len(main_image))+struct.pack('<3Q',2,at,0)+main_image
    expected=bytearray(prefix);expected+=bytes(-len(expected)%16);offset=len(expected);expected+=main_image;end=len(expected);expected+=bytes(-len(expected)%4096)
    struct.pack_into('<i',expected,at,offset-at-4);struct.pack_into('<QQ',expected,96,end,end)
    struct.pack_into('<QQQ',expected,128,len(expected),4194304+len(expected),4194304+len(expected))
    rc,out=invoke('packer',wire,32+len(expected),4096,0xb3);assert rc==32 and out==b'HIAIMR02'+struct.pack('<3Q',0,len(expected),0)+expected
    elf=a.output/'inode-main-stdio.elf';elf.write_bytes(out[32:]);elf.chmod(0o500)
    report=dict(status='ACTUAL_HIA_LINK_AND_PACK_PASS',schema='hepta.runtime.inode-main-stdio-build.v1',source=pin(a.stdio_author/'inode_main_stdio.S'),
                author=pin(a.stdio_author/'AUTHOR.json'),all_original_main_elf_bytes_retained=True,entire_flattening_inverse=True,
                embedded_main=proof['embedded_native'],image_offset=offset,relocations=0,commands=commands,native_build_calls=calls,
                bindings=bindings,symbols=symbols,native_elf=pin(elf),seconds=time.monotonic()-started,application_executions=0,
                public_route_qualified=False,whole_inode_patch_qualified=False)
    (a.output/'BUILD.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','native_elf','seconds')}))
if __name__=='__main__':
    sys.dont_write_bytecode=True;main()
