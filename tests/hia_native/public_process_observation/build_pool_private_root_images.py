#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normal cold construction of PrivateRoot and its same-process entropy owner."""
import argparse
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

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source','support','runtime','hepta','cold','ring','getrandom','root-authored','entropy-authored','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    for name,value in vars(a).items():setattr(a,name,value.absolute() if name=='output' else value.resolve(strict=True))
    a.output.mkdir(mode=0o700);os.umask(0o022)
    tmp=a.output/'tmp';tmp.mkdir(mode=0o700);os.environ['TMPDIR']=str(tmp)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
    support=ModuleType('root_image_custody');support.__file__=str(a.support)
    exec(compile(raw,str(a.support),'exec',dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard);started=time.monotonic()
    result=dict(schema='hepta.runtime.pool-private-root-images.v1',status='FAIL',
        private_root_behavior_qualified=False,public_pool_qualified=False,whole_runtime_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(Path(__file__));guard.capture(a.support);guard.capture(Path(sys.executable).resolve(strict=True))
        guard.tree(a.source)
        for key in ('LD_PRELOAD','LD_LIBRARY_PATH','CPATH','C_INCLUDE_PATH','GCC_EXEC_PREFIX','COMPILER_PATH'):
            assert not os.environ.get(key),key
        compiler_path=a.runtime/'scripts/public_hia_service_compiler.py'
        module=support.module('root_current_compiler',compiler_path,guard.capture(compiler_path))
        native=a.output/'native';native.mkdir()
        compiler=module.CurrentServiceCompiler(a.runtime,a.hepta,a.cold,native)
        authored=a.output/'authored';authored.mkdir()
        components={}
        for role,stem,original in (('root','pool_private_root',a.root_authored),('entropy','pool_entropy',a.entropy_authored)):
            path=a.source/('author_'+stem+'.py')
            author=support.module('root_author_'+role,path,guard.capture(path))
            pins=author.PINS if role=='root' else author.RUNTIME_PINS
            for name,digest in pins.items():assert support.pin(guard.capture(a.runtime/name))['sha256']==digest,name
            args=(a.runtime,a.hepta) if role=='root' else (a.runtime,a.hepta,a.ring,a.getrandom)
            if role=='entropy':
                for name,digest in author.DEPENDENCY_PINS.items():
                    root,relative=name.split('/',1)
                    assert support.pin(guard.capture(getattr(a,root)/relative))['sha256']==digest,name
            first=author.derive(*args);assert first==author.derive(*args)
            names={author.PREFIX+x for x in ('.hepta','_composition.json','.pseudo')}
            assert {x.name for x in original.iterdir()}==names
            for suffix,raw in zip(('.hepta','_composition.json','.pseudo'),first,strict=True):
                target=authored/(author.PREFIX+suffix);target.write_bytes(raw)
                assert guard.capture(target)==guard.capture(original/target.name)
            source=authored/(author.PREFIX+'.hepta')
            manifest=compiler.compile('pool-private-'+role,source)
            meta_raw=guard.capture(manifest);meta=json.loads(meta_raw)
            image_path=manifest.parent/meta['image'];image=guard.capture(image_path)
            assert guard.capture(manifest.parent/meta['source'])==first[0]
            assert meta['source_sha256']==support.pin(first[0])['sha256']
            assert meta['image_sha256']==support.pin(image)['sha256']
            assert json.loads(guard.capture(manifest.parent/'build.json'))['compiler_dependency']==compiler.identity
            guard.tree(manifest.parent)
            components[role]=dict(source=str(source),source_identity=support.pin(first[0]),manifest=str(manifest),
                manifest_identity=support.pin(meta_raw),image=str(image_path),image_identity=support.pin(image))
        tools={name:Path(shutil.which(name)).resolve(strict=True) for name in ('cc','as','ld','nm','readelf','objcopy')}
        for name,path in tools.items():
            guard.capture(path);commands.run('version-'+name,[path,'--version'],timeout=30)
        for name in ('cc1','collect2'):
            raw=commands.run('actual-'+name,[tools['cc'],'-print-prog-name='+name],timeout=30)
            guard.capture(Path(raw.decode().strip()).resolve(strict=True))
        flags=['-std=c11','-O2','-ffreestanding','-fno-builtin','-fPIC','-fno-stack-protector',
            '-fno-asynchronous-unwind-tables','-fno-unwind-tables','-fno-ident',
            '-fno-tree-loop-distribute-patterns','-fno-tree-vectorize','-fno-jump-tables',
            '-fno-tree-switch-conversion','-fcf-protection=none','-Wall','-Wextra','-Werror','-Wno-unused-function']
        translations={}
        for stem in ('pool_private_root_native_bridge','pool_entropy_native_bridge'):
            path=a.source/(stem+'.c')
            deps=commands.run(stem+'-headers',[tools['cc'],'-M','-MT','hia_input',path],timeout=30).decode().replace('\\\n',' ')
            assert deps.startswith('hia_input:')
            for name in shlex.split(deps.split(':',1)[1]):guard.capture(Path(name).resolve(strict=True))
            outputs=[a.output/(stem+suffix) for suffix in ('.compiler.S','.replay.S')]
            for ordinal,target in enumerate(outputs):
                commands.run(stem+'-compile-'+str(ordinal),[tools['cc'],*flags,'-S',path,'-o',target],timeout=60)
                guard.capture(target)
            assert guard.capture(outputs[0])==guard.capture(outputs[1])
            translations[stem]=dict(source=support.pin(guard.capture(path)),assembly=str(outputs[0]),
                compiler_output=support.pin(guard.capture(outputs[0])),replay_identical=True)
        compiler._recheck()
        for imported in tuple(sys.modules.values()):
            filename=getattr(imported,'__file__',None)
            if filename and Path(filename).is_file():
                path=Path(filename).resolve(strict=True)
                if path.is_relative_to(a.runtime) or path.is_relative_to(a.hepta) or path.is_relative_to(a.source):guard.capture(path)
        for name,path in tools.items():assert Path(shutil.which(name)).resolve(strict=True)==path
        support.write(a.output/'COMMANDS.json',commands.rows)
        assert json.loads(guard.capture(a.output/'COMMANDS.json'))==commands.rows
        guard.capture(native/'COMPILER_ADMISSION.json');guard.recheck()
        result.update(status='PASS',components=components,translations=translations,
            runtime=str(a.runtime),compiler=str(a.hepta),cold=str(a.cold),source=str(a.source),
            compiler_admission=support.pin(guard.capture(native/'COMPILER_ADMISSION.json')),
            tools={k:dict(path=str(v),identity=support.pin(guard.capture(v))) for k,v in tools.items()},
            inputs=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:
        result['traceback']=traceback.format_exc();raise
    finally:
        result['elapsed_seconds']=time.monotonic()-started
        support.write(a.output/'RESULT.json',result)
        print(json.dumps(dict(status=result['status'],elapsed=result['elapsed_seconds'])),flush=True)

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
