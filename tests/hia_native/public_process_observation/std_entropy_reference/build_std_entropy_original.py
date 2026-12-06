#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the actual installed std oracle with an explicit test dependency fixture."""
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

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source','native-source','rust-toolchain','support','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    for name,value in vars(a).items():setattr(a,name,value.absolute() if name=='output' else value.resolve(strict=True))
    a.output.mkdir(mode=0o700);os.umask(0o022)
    temp=a.output/'tmp';temp.mkdir(mode=0o700);os.environ['TMPDIR']=str(temp)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
    s=ModuleType('std_entropy_original_custody');s.__file__=str(a.support)
    exec(compile(raw,str(a.support),'exec',dont_inherit=True),s.__dict__)
    guard=s.Guard();commands=s.Commands(a.output,guard);began=time.monotonic()
    result=dict(schema='hepta.runtime.std-entropy-original-construction.v1',status='FAIL',
        original_std_functions_edited=False,libc_call_fixture_explicit=True,
        fixture_library_is_production=False,behavior_qualified=False,public_pool_qualified=False,
        whole_scheduler_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(a.support);guard.capture(Path(__file__));guard.tree(a.source);guard.tree(a.native_source)
        guard.capture(Path(sys.executable).resolve(strict=True))
        rustc=(a.rust_toolchain/'bin/rustc').resolve(strict=True);guard.capture(rustc)
        version=commands.run('rustc-version',[rustc,'-vV'],timeout=30)
        assert b'release: 1.95.0\n' in version and b'host: x86_64-unknown-linux-gnu\n' in version
        library=a.rust_toolchain/'lib/rustlib/src/rust/library';guard.tree(library)
        target=Path(commands.run('rustc-target-libdir',[rustc,'--print','target-libdir'],timeout=30).decode().strip())
        assert target.is_relative_to(a.rust_toolchain);guard.tree(target)
        # Rust's default linker may live beside target/lib, including symlinked
        # gcc-ld frontends. Bind the complete actual target-bin selection too.
        rust_tools=[]
        tool_root=target.parent/'bin';assert tool_root.is_dir()
        for path in sorted(tool_root.rglob('*')):
            if not path.is_file():assert path.is_dir();continue
            resolved=path.resolve(strict=True);guard.capture(resolved)
            rust_tools.append(dict(path=str(path),resolved=str(resolved),
                symlink=os.readlink(path) if path.is_symlink() else None))
        assert any(Path(row['resolved']).name=='rust-lld' for row in rust_tools)
        cc=Path(shutil.which('cc')).resolve(strict=True);ldd=Path(shutil.which('ldd')).resolve(strict=True)
        nm=Path(shutil.which('nm')).resolve(strict=True)
        for name,path in (('cc',cc),('ldd',ldd),('nm',nm)):commands.run('version-'+name,[path,'--version'],timeout=30)
        tools={'rustc':rustc,'cc':cc,'nm':nm}
        for name in ('cc1','collect2','as','ld'):
            value=commands.run('actual-'+name,[cc,'-print-prog-name='+name],timeout=30).decode().strip()
            selected=Path(value) if '/' in value else Path(shutil.which(value))
            tools[name]=selected.resolve(strict=True);guard.capture(tools[name])
        for name,path in tools.items():
            libs=commands.run('libraries-'+name,[ldd,path],timeout=30).decode()
            for lib in re.findall(r'/[^\s()]+',libs):guard.capture(Path(lib).resolve(strict=True))
        fixture=a.source/'std_entropy_fixture.c';driver=a.source/'std_entropy_original.rs'
        native=a.native_source/'pool_std_entropy_native_bridge.c'
        flags=['-std=c11','-O2','-Wall','-Wextra','-Werror','-fPIC']
        for label,path,extra in (('fixture',fixture,[]),('observed-native',native,['-DHIA_POOL_STD_ENTROPY_OBSERVED'])):
            dep=commands.run('headers-'+label,[cc,*flags,*extra,'-M','-MT','hia_input','-I',a.native_source,path],timeout=30).decode().replace('\\\n',' ')
            assert dep.startswith('hia_input:')
            for name in shlex.split(dep.split(':',1)[1]):guard.capture(Path(name).resolve(strict=True))
        obj=a.output/'std-entropy-fixture.o'
        commands.run('compile-fixture',[cc,*flags,'-c',fixture,'-o',obj],timeout=60);guard.capture(obj)
        binary=a.output/'original-std-entropy'
        commands.run('compile-actual-std-reference',[rustc,'--edition=2024','-C','opt-level=0','-C','debuginfo=0',
            '-C','link-arg='+str(obj),'-C','link-arg=-Wl,--export-dynamic',driver,'-o',binary],timeout=120)
        guard.capture(binary)
        symbols=commands.run('original-dynamic-symbols',[nm,'-D','--defined-only',binary],timeout=30).decode()
        for name in ('getrandom','open64','read'):
            assert len(re.findall(r'^\S+ T '+name+r'$',symbols,re.MULTILINE))==1,name
        observed=a.output/'observed-std-entropy.so'
        commands.run('compile-observed-library',[cc,*flags,'-shared','-DHIA_POOL_STD_ENTROPY_OBSERVED',
            '-Wl,-z,noexecstack','-I',a.native_source,native,fixture,'-o',observed],timeout=60)
        guard.capture(observed)
        for name,path in (('original',binary),('observed',observed)):
            libs=commands.run('libraries-'+name,[ldd,path],timeout=30).decode()
            for lib in re.findall(r'/[^\s()]+',libs):guard.capture(Path(lib).resolve(strict=True))
        for module in tuple(sys.modules.values()):
            name=getattr(module,'__file__',None)
            if name and Path(name).is_file():guard.capture(Path(name).resolve(strict=True))
        assert sorted(str(p) for p in tool_root.rglob('*') if p.is_file())==[row['path'] for row in rust_tools]
        for row in rust_tools:
            path=Path(row['path']);assert str(path.resolve(strict=True))==row['resolved']
            assert (os.readlink(path) if path.is_symlink() else None)==row['symlink']
        s.write(a.output/'COMMANDS.json',commands.rows);guard.capture(a.output/'COMMANDS.json');guard.recheck()
        result.update(status='PASS',binary=dict(path=str(binary),**s.pin(guard.capture(binary))),
            observed_library=dict(path=str(observed),**s.pin(guard.capture(observed))),
            compiler=dict(path=str(rustc),**s.pin(guard.capture(rustc))),compiler_version=version.decode(),
            actual_std_RandomState_new_and_hash_one=True,original_std_layout_introspection=False,
            fixture_interposition_symbols=['getrandom','open64','read'],
            actual_target_linker_tool_closure=rust_tools,
            inputs=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:result['traceback']=traceback.format_exc();raise
    finally:
        result['elapsed_seconds']=time.monotonic()-began
        if not (a.output/'COMMANDS.json').exists():s.write(a.output/'COMMANDS.json',commands.rows)
        s.write(a.output/'RESULT.json',result)
        print(json.dumps(dict(status=result['status'],elapsed_seconds=result['elapsed_seconds'])),flush=True)

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
