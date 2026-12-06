#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normal cold HIA construction and dual-base pure-text std entropy carrier."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sys
import time
import traceback
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
COMPILER='9855d8deb83301fd6486addfd21469c30e7af268048ad5610a69c9c6c8910576'

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source','runtime','hepta','cold','rust-library','support','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    for name,value in vars(a).items():setattr(a,name,value.absolute() if name=='output' else value.resolve(strict=True))
    a.output.mkdir(mode=0o700);os.umask(0o022)
    temp=a.output/'tmp';temp.mkdir(mode=0o700);os.environ['TMPDIR']=str(temp)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
    s=ModuleType('pool_std_entropy_construction_support');s.__file__=str(a.support)
    exec(compile(raw,str(a.support),'exec',dont_inherit=True),s.__dict__)
    guard=s.Guard();commands=s.Commands(a.output,guard);started=time.monotonic()
    result=dict(schema='hepta.runtime.pool-std-entropy-construction.v1',status='FAIL',
        behavior_qualified=False,panic_unwinding_qualified=False,public_pool_qualified=False,
        whole_scheduler_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(a.support);guard.capture(Path(__file__));guard.tree(a.source)
        guard.capture(Path(sys.executable).resolve(strict=True))
        author_path=a.source/'author_pool_std_entropy.py'
        author=s.module('pool_std_entropy_normal_author',author_path,guard.capture(author_path))
        first=author.derive(a.runtime,a.hepta,a.rust_library)
        assert first==author.derive(a.runtime,a.hepta,a.rust_library)
        proof=json.loads(first[1])
        for path,expected in proof['input_pins'].items():guard.capture(Path(path),expected)
        authored=a.output/'authored';authored.mkdir()
        for suffix,raw in zip(('.hepta','_composition.json','.pseudo'),first):
            path=authored/(author.PREFIX+suffix);path.write_bytes(raw);guard.capture(path)
        source=authored/(author.PREFIX+'.hepta')
        compiler_path=a.runtime/'scripts/public_hia_service_compiler.py'
        raw=guard.capture(compiler_path);assert s.pin(raw)['sha256']==COMPILER
        cm=s.module('pool_std_entropy_full_cold',compiler_path,raw)
        compiler=cm.CurrentServiceCompiler(a.runtime,a.hepta,a.cold,a.output)
        manifest=compiler.compile('pool-std-entropy',source)
        meta=json.loads(guard.capture(manifest));image=manifest.parent/meta['image']
        assert guard.capture(source)==guard.capture(manifest.parent/meta['source'])
        assert meta['source_sha256']==s.pin(guard.capture(source))['sha256']
        assert meta['image_sha256']==s.pin(guard.capture(image))['sha256']
        assert json.loads(guard.capture(manifest.parent/'build.json'))['compiler_dependency']==compiler.identity
        guard.tree(manifest.parent)
        component=dict(manifest=str(manifest.relative_to(a.output)),
            manifest_identity=s.pin(guard.capture(manifest)),source=s.pin(guard.capture(source)),
            image_identity=s.pin(guard.capture(image)))
        tools={name:Path(shutil.which(name)).resolve(strict=True) for name in ('cc','as','ld','readelf','nm','objcopy','ldd')}
        for name,path in tools.items():commands.run('version-'+name,[path,'--version'],timeout=30)
        c=a.source/'pool_std_entropy_native_bridge.c';guard.capture(c)
        flags=['-std=c11','-O2','-Wall','-Wextra','-Werror','-ffreestanding','-fno-builtin',
            '-fvisibility=hidden','-fPIC','-fno-stack-protector','-fno-asynchronous-unwind-tables',
            '-fno-unwind-tables','-fno-tree-slp-vectorize','-fno-jump-tables','-fcf-protection=none']
        dependencies=commands.run('actual-C-headers',[tools['cc'],*flags,'-M','-MT','hia_input','-I',a.source,c],timeout=30)
        dep=dependencies.decode().replace('\\\n',' ');assert dep.startswith('hia_input:')
        for name in shlex.split(dep.split(':',1)[1]):guard.capture(Path(name).resolve(strict=True))
        internal_tools={}
        for name in ('cc1','collect2'):
            path=commands.run('actual-'+name,[tools['cc'],'-print-prog-name='+name],timeout=30).decode().strip()
            internal_tools[name]=Path(path).resolve(strict=True);guard.capture(internal_tools[name])
        for name,path in (tools|internal_tools).items():
            if name=='ldd':continue
            libs=commands.run('libraries-'+name,[tools['ldd'],path],timeout=30).decode()
            for library in re.findall(r'/[^\s()]+',libs):guard.capture(Path(library).resolve(strict=True))
        assembly=a.output/'pool-std-entropy-production.S'
        commands.run('compile-production-C',[tools['cc'],*flags,'-S',c,'-o',assembly],timeout=60)
        original_assembly=guard.capture(assembly)
        replay=a.output/'pool-std-entropy-replay.S'
        commands.run('compile-production-C-replay',[tools['cc'],*flags,'-S',c,'-o',replay],timeout=60)
        assert guard.capture(replay)==original_assembly
        obj=a.output/'pool-std-entropy.o'
        commands.run('assemble-production',[tools['as'],'--64','-o',obj,assembly],timeout=30);guard.capture(obj)
        links=[]
        for base in (0x100000,0x200000):
            suffix=hex(base);elf=a.output/('pool-std-entropy-'+suffix+'.elf')
            commands.run('link-'+suffix,[tools['ld'],'-nostdlib','-static','--no-dynamic-linker','-z','noexecstack',
                '-e','runtime_pool_std_entropy_native','-Ttext='+suffix,'-o',elf,obj],timeout=30)
            raw=guard.capture(elf);allocated=s.elf_domain(raw)
            headers=commands.run('headers-'+suffix,[tools['readelf'],'-lW',elf],timeout=30)
            relocs=commands.run('relocations-'+suffix,[tools['readelf'],'-rW',elf],timeout=30)
            dynamic=commands.run('dynamic-'+suffix,[tools['readelf'],'-dW',elf],timeout=30)
            undefined=commands.run('undefined-'+suffix,[tools['nm'],'-u',elf],timeout=30)
            assert b'INTERP' not in headers and b'RWE' not in headers and b'GNU_STACK' in headers
            assert b'There are no relocations' in relocs and b'There is no dynamic section' in dynamic and not undefined
            flat=a.output/('pool-std-entropy-'+suffix+'.text')
            commands.run('extract-'+suffix,[tools['objcopy'],'--only-section=.text','-O','binary',elf,flat],timeout=30)
            flat_raw=guard.capture(flat)
            syms=commands.run('symbols-'+suffix,[tools['nm'],'-n',elf],timeout=30).decode()
            table=commands.run('typed-symbols-'+suffix,[tools['readelf'],'-sW',elf],timeout=30).decode()
            functions={}
            for line in table.splitlines():
                pieces=line.split()
                if len(pieces)==8 and pieces[0].endswith(':') and pieces[3]=='FUNC':
                    address=int(pieces[1],16);size=int(pieces[2])
                    assert pieces[6]!='UND' and size>0 and base<=address<base+len(flat_raw)
                    assert size<=base+len(flat_raw)-address
                    functions[pieces[7]]=address-base
            symbols={};linker_boundaries={}
            for line in syms.splitlines():
                pieces=line.split()
                if len(pieces)==3 and pieces[1] in ('T','t'):
                    address=int(pieces[0],16);name=pieces[2]
                    if name in functions:
                        assert functions[name]==address-base;symbols[name]=address-base
                    else:
                        assert name in ('__bss_start','_edata','_end') and address>=base+len(flat_raw)
                        linker_boundaries[name]=address-base
            assert symbols==functions and set(linker_boundaries)=={'__bss_start','_edata','_end'}
            for name in ('runtime_pool_std_entropy_anchor_init_native',
                'runtime_pool_std_entropy_anchor_validate_native','runtime_pool_std_entropy_native'):assert name in symbols
            links.append(dict(base=base,elf=dict(path=str(elf),**s.pin(raw)),
                text=dict(path=str(flat),**s.pin(flat_raw)),symbols=symbols,allocated=allocated))
        assert guard.capture(Path(links[0]['text']['path']))==guard.capture(Path(links[1]['text']['path']))
        assert links[0]['symbols']==links[1]['symbols']
        compiler._recheck()
        s.write(a.output/'CONSTRUCTION.json',dict(schema='hepta.runtime.pool-std-entropy-native.v1',
            status='PASS',public_route_qualified=False,components={'entropy':component},
            compiler_admission=s.pin(guard.capture(a.output/'COMPILER_ADMISSION.json'))))
        guard.capture(a.output/'CONSTRUCTION.json')
        for module in tuple(sys.modules.values()):
            filename=getattr(module,'__file__',None)
            if filename and Path(filename).is_file():guard.capture(Path(filename).resolve(strict=True))
        s.write(a.output/'COMMANDS.json',commands.rows);guard.capture(a.output/'COMMANDS.json');guard.recheck()
        result.update(status='PASS',normal_complete_cold_admission=True,author_replay_exact=True,
            compiler_C_replay_exact=True,alternate_link_base_text_identical=True,
            no_interpreter_no_dynamic_no_relocations_no_writable_static=True,
            components={'entropy':component},production_links=links,author_proof=proof,
            inputs=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:result['traceback']=traceback.format_exc();raise
    finally:
        result['elapsed_seconds']=time.monotonic()-started
        if not (a.output/'COMMANDS.json').exists():s.write(a.output/'COMMANDS.json',commands.rows)
        s.write(a.output/'RESULT.json',result)
        print(json.dumps(dict(status=result['status'],elapsed_seconds=result['elapsed_seconds'])),flush=True)

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
