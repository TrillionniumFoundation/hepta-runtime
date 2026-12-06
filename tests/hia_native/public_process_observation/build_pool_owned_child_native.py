#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normal cold HIA construction of complete OwnedChild method continuations."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import sys
import time
import traceback
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
PREFLIGHT='3fd9a1550d6095b291e8961ca3428218f9779dd7c05ada9c6cf147b22e49ea99'
RETAINED={
 'authoring/public_process_v1/staged/public_process_statx_metadata_v1.hepta':'8d4660f2b017f690baee18e1908efc54e6247460dbfad3d9e64edd6c2715b53f',
 'native/public_process_original_errno_v1.hepta':'47932421785118ce245079ae00572a8ef4fa393666774a0268cb31bf93462daa',
 'authoring/public_process_v1/statx_metadata_native_bridge.S':'05bc2608466ac86c3ca547240eeaedc213f28d3c5a0d29270cedf49faf929f5e',
 'authoring/public_process_v1/statx_availability_native_bridge.S':'c35da90361e0658f5a53959f0b4aeea03d4a3a8770e10b75afd8e490f46bab1a',
}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('source','support','runtime','hepta','cold','rust-library','cargo-registry','authored','identity-source','identity-authored','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args()
    for n,v in vars(a).items():setattr(a,n,v.absolute() if n=='output' else v.resolve(strict=True))
    a.output.mkdir(mode=0o700);tmp=a.output/'tmp';tmp.mkdir(mode=0o700);os.environ['TMPDIR']=str(tmp)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
    support=ModuleType('identity_build_custody');support.__file__=str(a.support)
    exec(compile(raw,str(a.support),'exec',dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard);started=time.monotonic();images={}
    result=dict(schema='hia.pool-owned-child.native-build.v1',status='FAIL',identity_behavior_qualified=False,
        public_pool_qualified=False,owned_child_qualified=False,whole_runtime_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        for path in (Path(__file__),a.support,Path(sys.executable).resolve(strict=True)):guard.capture(path)
        guard.tree(a.source)
        for name in ('LD_PRELOAD','LD_LIBRARY_PATH','CPATH','C_INCLUDE_PATH','GCC_EXEC_PREFIX','COMPILER_PATH'):assert not os.environ.get(name),name
        path=a.runtime/'tests/hia_native/public_process_observation/preflight_native_support.py'
        raw=guard.capture(path);assert support.pin(raw)['sha256']==PREFLIGHT
        preflight=support.module('identity_build_preflight',path,raw)
        closure=preflight.python_closure(a.runtime,[a.runtime/'scripts/public_hia_service_compiler.py'],guard)
        scope,loader_proof=preflight.loader(a.runtime,guard)
        path=a.source/'author_pool_owned_child.py'
        author=support.module('identity_build_author',path,guard.capture(path))
        for n,h in author.PINS.items():assert support.pin(guard.capture(a.runtime/n))['sha256']==h
        for item in json.loads(guard.capture(a.source/'pool_owned_child_reference_pins.json')):
            kind,relative=item['name'].split('/',1)
            root={'runtime':a.runtime/'src/mcp/runtime','library':a.rust_library,'cargo':a.cargo_registry}[kind]
            assert support.pin(guard.capture(root/relative))=={'bytes':item['bytes'],'sha256':item['sha256']}
        for n,h in RETAINED.items():assert support.pin(guard.capture(a.runtime/n))['sha256']==h
        expected={author.PREFIX+s for s in ('.hepta','_composition.json','.pseudo')}
        assert {p.name for p in a.authored.iterdir()}==expected
        authored=a.output/'authored';authored.mkdir()
        first=author.derive(a.runtime,a.hepta,a.rust_library,a.cargo_registry);assert first==author.derive(a.runtime,a.hepta,a.rust_library,a.cargo_registry)
        for suffix,raw in zip(('.hepta','_composition.json','.pseudo'),first,strict=True):
            path=authored/(author.PREFIX+suffix);path.write_bytes(raw);assert guard.capture(path)==guard.capture(a.authored/path.name)
        path=a.runtime/'scripts/public_hia_service_compiler.py'
        cm=support.module('identity_actual_compiler',path,guard.capture(path))
        native=a.output/'native';native.mkdir();compiler=cm.CurrentServiceCompiler(a.runtime,a.hepta,a.cold,native)
        guard.tree(a.identity_source)
        identity_source=a.identity_authored/'public_process_pool_process_identity_v1.hepta'
        assert support.pin(guard.capture(identity_source))['sha256']=='a2d420405049eca835377921db4b8560eb4386bb45c8fe1d121046b52e6dc729'
        identity_composition=a.identity_authored/'public_process_pool_process_identity_v1_composition.json'
        assert json.loads(guard.capture(identity_composition))['source']==support.pin(guard.capture(identity_source))
        sources=dict(methods=authored/(author.PREFIX+'.hepta'),identity=identity_source,metadata=a.runtime/'authoring/public_process_v1/staged/public_process_statx_metadata_v1.hepta',error_text=a.runtime/'native/public_process_original_errno_v1.hepta')
        components={}
        for name,path in sources.items():
            source=guard.capture(path);manifest=compiler.compile('pool-owned-child-'+name,path)
            meta_raw=guard.capture(manifest);meta=json.loads(meta_raw);image=guard.capture(manifest.parent/meta['image'])
            assert guard.capture(manifest.parent/meta['source'])==source
            assert meta['source_sha256']==support.pin(source)['sha256'] and meta['image_sha256']==support.pin(image)['sha256']
            assert json.loads(guard.capture(manifest.parent/'build.json'))['compiler_dependency']==compiler.identity
            guard.tree(manifest.parent)
            components[name]=dict(source=support.pin(source),source_path=str(path),manifest=str(manifest.relative_to(native)),manifest_identity=support.pin(meta_raw),image_identity=support.pin(image))
        construction=dict(schema='hia.pool-owned-child.construction.v1',status='PASS',public_route_qualified=False,
            components=components,compiler_admission=support.pin(guard.capture(native/'COMPILER_ADMISSION.json')))
        support.write(native/'CONSTRUCTION.json',construction);guard.capture(native/'CONSTRUCTION.json')
        compiler._recheck();guard.recheck();images=scope['load_images'](a.runtime,native)
        assert set(images)==set(components)
        for name,image in images.items():assert support.pin(ctypes.string_at(image._address,image._size))==components[name]['image_identity']
        tools={n:Path(shutil.which(n)).resolve(strict=True) for n in ('cc','as','ld','nm','readelf','objcopy')}
        for n,path in tools.items():guard.capture(path);commands.run('version-'+n,[path,'--version'],timeout=30)
        for n in ('cc1','collect2'):
            raw=commands.run('actual-'+n,[tools['cc'],'-print-prog-name='+n],timeout=30);guard.capture(Path(raw.decode().strip()).resolve(strict=True))
        c=a.source/'pool_owned_child_native_bridge.c'
        identity_c=a.identity_source/'pool_process_identity_native_bridge.c'
        assert support.pin(guard.capture(identity_c))['sha256']=='6cc45908bbb5bd4700272acc7409017db734f41005f190b92125a7c4d8be1ed8'
        for label,source_c in (('methods',c),('identity',identity_c)):
            deps=commands.run('headers-'+label,[tools['cc'],'-I'+str(a.source),'-I'+str(a.identity_source),'-M','-MT','hia_input',source_c],timeout=30).decode().replace('\\\n',' ')
            assert deps.startswith('hia_input:')
            for n in shlex.split(deps.split(':',1)[1]):guard.capture(Path(n).resolve(strict=True))
        flags=['-I'+str(a.source),'-I'+str(a.identity_source),'-std=c11','-O2','-ffreestanding','-fno-builtin','-fPIC','-fno-stack-protector',
            '-fno-asynchronous-unwind-tables','-fno-unwind-tables','-fno-ident','-fno-tree-loop-distribute-patterns',
            '-fno-tree-vectorize','-fno-tree-slp-vectorize','-fno-jump-tables','-fno-tree-switch-conversion','-fcf-protection=none',
            '-Wall','-Wextra','-Werror','-Wno-unused-function']
        assemblies=[a.output/('owned-child-'+s+'.S') for s in ('production','replay')]
        for i,path in enumerate(assemblies):commands.run('compile-'+str(i),[tools['cc'],*flags,'-S',c,'-o',path],timeout=60);guard.capture(path)
        assert guard.capture(assemblies[0])==guard.capture(assemblies[1])
        identity_assemblies=[a.output/('retained-identity-'+s+'.S') for s in ('production','replay')]
        for i,path in enumerate(identity_assemblies):commands.run('compile-retained-identity-'+str(i),[tools['cc'],*flags,'-S',identity_c,'-o',path],timeout=60);guard.capture(path)
        assert guard.capture(identity_assemblies[0])==guard.capture(identity_assemblies[1])
        objects=[]
        retained_assembly=[a.runtime/n for n in RETAINED if n.endswith('.S')]
        asm_inputs=[assemblies[0],identity_assemblies[0],*retained_assembly]
        for i,path in enumerate(asm_inputs):
            obj=a.output/('production-'+str(i)+'.o');commands.run('assemble-'+str(i),[tools['as'],'--64','-o',obj,path],timeout=30);guard.capture(obj);objects.append(obj)
        linker=a.output/'text.ld'
        linker.write_text('SECTIONS { . = 0x100000; .text : { *(.text .text.*) *(.rodata .rodata.*) *(.note.gnu.property) } /DISCARD/ : { *(.comment) *(.note.GNU-stack) } }\n')
        guard.capture(linker);elf=a.output/'owned-child-production.elf'
        commands.run('link-production',[tools['ld'],'-nostdlib','-static','--no-dynamic-linker','-z','noexecstack','-e','runtime_pool_owned_child_new_native','-T',linker,'-o',elf,*objects],timeout=30)
        allocated=support.elf_domain(guard.capture(elf))
        header=commands.run('elf-headers',[tools['readelf'],'-lW',elf],timeout=30)
        reloc=commands.run('elf-relocations',[tools['readelf'],'-rW',elf],timeout=30)
        dynamic=commands.run('elf-dynamic',[tools['readelf'],'-dW',elf],timeout=30)
        undefined=commands.run('elf-undefined',[tools['nm'],'-u',elf],timeout=30)
        assert b'INTERP' not in header and b'RWE' not in header and b'GNU_STACK' in header and not undefined
        assert b'There are no relocations' in reloc and b'There is no dynamic section' in dynamic
        text=a.output/'owned-child-production.text';commands.run('extract-text',[tools['objcopy'],'--only-section=.text','-O','binary',elf,text],timeout=30);guard.capture(text)
        exports=a.output/'test-exports.S'
        exports.write_text('.text\n.global identity_test_anchor_init\nidentity_test_anchor_init:\n jmp hia_runtime_statx_native_init\n.global identity_test_anchor_load\nidentity_test_anchor_load:\n jmp hia_runtime_statx_native_load\n.global identity_test_anchor_store\nidentity_test_anchor_store:\n jmp hia_runtime_statx_native_store\n.section .note.GNU-stack,"",@progbits\n')
        guard.capture(exports);libraries={}
        for mode in ('production','observed'):
            library=a.output/('owned-child-'+mode+'-test.so')
            macro=['-DHIA_POOL_PROCESS_IDENTITY_OBSERVED'] if mode=='observed' else []
            commands.run('test-library-'+mode,[tools['cc'],*flags,*macro,'-shared','-nostdlib','-Wl,-z,noexecstack','-Wl,-Bsymbolic','-o',library,c,identity_c,*retained_assembly,exports],timeout=60)
            guard.capture(library)
            assert not commands.run('test-undefined-'+mode,[tools['nm'],'-u',library],timeout=30)
            assert b'NEEDED' not in commands.run('test-dynamic-'+mode,[tools['readelf'],'-dW',library],timeout=30)
            libraries[mode]=dict(path=str(library),**support.pin(guard.capture(library)))
        for name,image in images.items():assert support.pin(ctypes.string_at(image._address,image._size))==components[name]['image_identity']
        compiler._recheck()
        for imported in tuple(sys.modules.values()):
            filename=getattr(imported,'__file__',None)
            if filename and Path(filename).is_file():
                path=Path(filename).resolve(strict=True)
                if path.is_relative_to(a.runtime) or path.is_relative_to(a.hepta) or path.is_relative_to(a.source):guard.capture(path)
        for n,path in tools.items():assert Path(shutil.which(n)).resolve(strict=True)==path
        support.write(a.output/'COMMANDS.json',commands.rows);assert json.loads(guard.capture(a.output/'COMMANDS.json'))==commands.rows
        guard.recheck()
        result.update(status='PASS',construction=construction,native=str(native),compiler_admission=construction['compiler_admission'],
            source=str(a.source),identity_source=str(a.identity_source),author_regenerated_twice=True,child_capability_is_borrowed=True,native_child_spawn_qualified=False,native_child_reaper_qualified=False,assembly=dict(path=str(assemblies[0]),**support.pin(guard.capture(assemblies[0]))),
            C_to_assembly_double_reproduction_exact=True,retained_identity_assembly=dict(path=str(identity_assemblies[0]),**support.pin(guard.capture(identity_assemblies[0]))),libraries=libraries,elf=dict(path=str(elf),**support.pin(guard.capture(elf))),
            text=dict(path=str(text),**support.pin(guard.capture(text))),allocated=allocated,
            production_no_libc_TLS_static_RW_INTERP_dependencies_or_relocations=True,original_metadata_retained=RETAINED,
            original_loader=loader_proof,compiler_import_closure=closure,inputs=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:
        result['traceback']=traceback.format_exc();raise
    finally:
        for image in images.values():image.close()
        result['elapsed_seconds']=time.monotonic()-started;support.write(a.output/'RESULT.json',result)
        print(json.dumps(dict(status=result['status'],elapsed_seconds=result['elapsed_seconds'])),flush=True)

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
