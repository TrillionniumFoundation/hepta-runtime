#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normal cold compiler and single-text construction of the std spawn carrier."""
import argparse,ctypes,hashlib,json,os,shlex,shutil,sys,time,traceback
from pathlib import Path
from types import ModuleType
SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
PREFLIGHT='3fd9a1550d6095b291e8961ca3428218f9779dd7c05ada9c6cf147b22e49ea99'
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source','support','runtime','hepta','cold','rust-library','authored','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    for name,value in vars(a).items():
        setattr(a,name,value.absolute() if name=='output' else value.resolve(strict=True))
    a.output.mkdir(mode=0o700)
    temp=a.output/'tmp';temp.mkdir(mode=0o700);os.environ['TMPDIR']=str(temp)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
    support=ModuleType('pool_command_spawn_build_support');support.__file__=str(a.support)
    exec(compile(raw,str(a.support),'exec',dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard);images={}
    start=time.monotonic()
    result=dict(schema='hia.pool-command-spawn.native-build.v1',status='FAIL',
        native_behavior_qualified=False,Tokio_build_child_qualified=False,Core_spawn_qualified=False,
        public_pool_qualified=False,whole_runtime_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        for path in (Path(__file__),a.support,Path(sys.executable).resolve(strict=True)):guard.capture(path)
        guard.tree(a.source)
        for name in ('LD_PRELOAD','LD_LIBRARY_PATH','CPATH','C_INCLUDE_PATH','GCC_EXEC_PREFIX','COMPILER_PATH'):
            assert not os.environ.get(name),name
        path=a.runtime/'tests/hia_native/public_process_observation/preflight_native_support.py'
        raw=guard.capture(path);assert support.pin(raw)['sha256']==PREFLIGHT
        preflight=support.module('spawn_preflight',path,raw)
        closure=preflight.python_closure(a.runtime,[a.runtime/'scripts/public_hia_service_compiler.py'],guard)
        scope,loader_proof=preflight.loader(a.runtime,guard)
        path=a.source/'author_pool_command_spawn.py'
        author=support.module('spawn_author',path,guard.capture(path))
        for name,sha in author.PINS.items():assert support.pin(guard.capture(a.runtime/name))['sha256']==sha
        for name,(n,sha) in author.STD.items():
            assert support.pin(guard.capture(a.rust_library/name))==dict(bytes=n,sha256=sha)
        expected={author.PREFIX+suffix for suffix in ('.hepta','_composition.json','.pseudo')}
        assert {path.name for path in a.authored.iterdir()}==expected
        authored=a.output/'authored';authored.mkdir()
        first=author.derive(a.runtime,a.hepta,a.rust_library)
        assert first==author.derive(a.runtime,a.hepta,a.rust_library)
        for suffix,raw in zip(('.hepta','_composition.json','.pseudo'),first,strict=True):
            path=authored/(author.PREFIX+suffix);path.write_bytes(raw)
            assert guard.capture(path)==guard.capture(a.authored/path.name)
        path=a.runtime/'scripts/public_hia_service_compiler.py'
        cm=support.module('spawn_actual_compiler',path,guard.capture(path))
        native=a.output/'native';native.mkdir()
        compiler=cm.CurrentServiceCompiler(a.runtime,a.hepta,a.cold,native)
        source_path=authored/(author.PREFIX+'.hepta');source=guard.capture(source_path)
        manifest=compiler.compile('pool-command-spawn',source_path)
        meta_raw=guard.capture(manifest);meta=json.loads(meta_raw)
        image=guard.capture(manifest.parent/meta['image'])
        assert guard.capture(manifest.parent/meta['source'])==source
        assert meta['source_sha256']==support.pin(source)['sha256'] and meta['image_sha256']==support.pin(image)['sha256']
        assert json.loads(guard.capture(manifest.parent/'build.json'))['compiler_dependency']==compiler.identity
        guard.tree(manifest.parent)
        components=dict(spawn=dict(source=support.pin(source),source_path=str(source_path),
            manifest=str(manifest.relative_to(native)),manifest_identity=support.pin(meta_raw),image_identity=support.pin(image)))
        construction=dict(schema='hia.pool-command-spawn.construction.v1',status='PASS',public_route_qualified=False,
            components=components,compiler_admission=support.pin(guard.capture(native/'COMPILER_ADMISSION.json')))
        support.write(native/'CONSTRUCTION.json',construction);guard.capture(native/'CONSTRUCTION.json')
        compiler._recheck();guard.recheck();images=scope['load_images'](a.runtime,native)
        assert set(images)=={'spawn'}
        for name,image in images.items():
            assert support.pin(ctypes.string_at(image._address,image._size))==components[name]['image_identity']
        tools={name:Path(shutil.which(name)).resolve(strict=True) for name in ('cc','as','ld','nm','readelf','objcopy')}
        for name,path in tools.items():guard.capture(path);commands.run('version-'+name,[path,'--version'],timeout=30)
        for name in ('cc1','collect2'):
            raw=commands.run('actual-'+name,[tools['cc'],'-print-prog-name='+name],timeout=30)
            guard.capture(Path(raw.decode().strip()).resolve(strict=True))
        c=a.source/'pool_command_spawn_native_bridge.c'
        deps=commands.run('headers',[tools['cc'],'-I'+str(a.source),'-M','-MT','hia_input',c],timeout=30).decode().replace('\\\n',' ')
        assert deps.startswith('hia_input:')
        for path in shlex.split(deps.split(':',1)[1]):guard.capture(Path(path).resolve(strict=True))
        flags=['-I'+str(a.source),'-std=c11','-O2','-ffreestanding','-fno-builtin','-fPIC','-fno-stack-protector',
            '-fno-asynchronous-unwind-tables','-fno-unwind-tables','-fno-ident','-fno-tree-loop-distribute-patterns',
            '-fno-tree-vectorize','-fno-tree-slp-vectorize','-fno-jump-tables','-fno-tree-switch-conversion',
            '-fcf-protection=none','-Wall','-Wextra','-Werror','-Wno-unused-function']
        assemblies=[a.output/('pool-command-spawn-'+name+'.S') for name in ('production','replay')]
        for index,path in enumerate(assemblies):
            commands.run('compile-'+str(index),[tools['cc'],*flags,'-S',c,'-o',path],timeout=60);guard.capture(path)
        assert guard.capture(assemblies[0])==guard.capture(assemblies[1])
        obj=a.output/'production.o';commands.run('assemble',[tools['as'],'--64','-o',obj,assemblies[0]],timeout=30);guard.capture(obj)
        linker=a.output/'text.ld'
        linker.write_text('SECTIONS { . = 0x100000; .text : { *(.text .text.*) *(.rodata .rodata.*) *(.note.gnu.property) } /DISCARD/ : { *(.comment) *(.note.GNU-stack) } }\n')
        guard.capture(linker);elf=a.output/'pool-command-spawn.elf'
        commands.run('link',[tools['ld'],'-nostdlib','-static','--no-dynamic-linker','-z','noexecstack',
            '-e','runtime_pool_command_spawn_new_native','-T',linker,'-o',elf,obj],timeout=30)
        allocated=support.elf_domain(guard.capture(elf))
        headers=commands.run('elf-headers',[tools['readelf'],'-lW',elf],timeout=30)
        reloc=commands.run('elf-relocations',[tools['readelf'],'-rW',elf],timeout=30)
        dynamic=commands.run('elf-dynamic',[tools['readelf'],'-dW',elf],timeout=30)
        undefined=commands.run('elf-undefined',[tools['nm'],'-u',elf],timeout=30)
        assert b'INTERP' not in headers and b'RWE' not in headers and b'GNU_STACK' in headers and not undefined
        assert b'There are no relocations' in reloc and b'There is no dynamic section' in dynamic
        text=a.output/'pool-command-spawn.text'
        commands.run('extract-text',[tools['objcopy'],'--only-section=.text','-O','binary',elf,text],timeout=30);guard.capture(text)
        library=a.output/'pool-command-spawn-test.so'
        commands.run('test-library',[tools['cc'],*flags,'-shared','-nostdlib','-Wl,-z,noexecstack','-Wl,-Bsymbolic','-o',library,c],timeout=60)
        guard.capture(library)
        assert not commands.run('test-undefined',[tools['nm'],'-u',library],timeout=30)
        assert b'NEEDED' not in commands.run('test-dynamic',[tools['readelf'],'-dW',library],timeout=30)
        for name,image in images.items():
            assert support.pin(ctypes.string_at(image._address,image._size))==components[name]['image_identity']
        compiler._recheck()
        for imported in tuple(sys.modules.values()):
            filename=getattr(imported,'__file__',None)
            if filename and Path(filename).is_file():
                path=Path(filename).resolve(strict=True)
                if path.is_relative_to(a.runtime) or path.is_relative_to(a.hepta) or path.is_relative_to(a.source):guard.capture(path)
        for name,path in tools.items():assert Path(shutil.which(name)).resolve(strict=True)==path
        support.write(a.output/'COMMANDS.json',commands.rows);assert json.loads(guard.capture(a.output/'COMMANDS.json'))==commands.rows
        guard.recheck()
        result.update(status='PASS',construction=construction,native=str(native),source=str(a.source),
            author_regenerated_twice=True,C_to_assembly_double_reproduction_exact=True,
            assembly=dict(path=str(assemblies[0]),**support.pin(guard.capture(assemblies[0]))),
            library=dict(path=str(library),**support.pin(guard.capture(library))),
            elf=dict(path=str(elf),**support.pin(guard.capture(elf))),
            text=dict(path=str(text),**support.pin(guard.capture(text))),allocated=allocated,
            original_loader=loader_proof,compiler_import_closure=closure,
            production_no_libc_TLS_static_RW_INTERP_dependencies_or_relocations=True,
            inputs=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:
        result['traceback']=traceback.format_exc();raise
    finally:
        for image in images.values():image.close()
        result['elapsed_seconds']=time.monotonic()-start
        support.write(a.output/'RESULT.json',result)
        print(json.dumps(dict(status=result['status'],elapsed_seconds=result['elapsed_seconds'])),flush=True)
if __name__=='__main__':main()
