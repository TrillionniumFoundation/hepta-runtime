# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Admit both complete original source domains and build retained I/O from its own bytes.

The combined graph has a new source binding. Historical source checks execute
unchanged in separate, complete physical views; their results never qualify the
combined graph. Retained I/O still performs every original author reproduction,
module compilation, fixed ELF comparison, padding check and source bookend.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time

AUTHOR = 'authoring/public_filebytes_combined_v1'
PROFILE = AUTHOR + '/ORIGINAL_DOMAINS.json'
EXPECTED = {
    'current': {'commit': '0bf0c48a19ddbf53f5784da008ef475d4c82b4bb',
                'tree': '7ec3900b953ebf40d75066dc31190cebe2ac9628', 'source_count': 1539,
                'binding': {'bytes': 324359, 'sha256': 'a890e50040e5101278cae6323cff43bb76f8a1d297459c5d3affb0efaa54745b'}},
    'filebytes': {'commit': '9ebe0f5281eb44559b3ec30b0bfdf184df71ef4d',
                  'tree': 'c1b75771df509bdcfe650849e6c75ebb649e9fdd', 'source_count': 615,
                  'binding': {'bytes': 142500, 'sha256': '4dd4b69087e1f152227e9fe1e872131944de1e9d9bfd30d7b54144dbb4db6e5a'}},
}
MAX_SOURCE_BYTES = 64 * 1024 * 1024
def pin(raw): return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
def encoded(value): return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
def require(condition, message):
    if not condition: raise ValueError(message)
def canonical(name):
    p=Path(name)
    require(type(name) is str and not p.is_absolute() and str(p)==name
            and all(part not in ('', '.', '..') for part in name.split('/')), 'noncanonical source path')
    return name
def read_source(root, name):
    """No-follow descriptor reads, with byte/mode identity from the same inode."""
    parts=canonical(name).split('/')
    directory=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|getattr(os,'O_CLOEXEC',0)
    ordinary=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|getattr(os,'O_CLOEXEC',0)
    fd=os.open(root,directory)
    try:
        for part in parts[:-1]:
            child=os.open(part,directory,dir_fd=fd);os.close(fd);fd=child
        source=os.open(parts[-1],ordinary,dir_fd=fd)
        with os.fdopen(source,'rb',buffering=0) as stream:
            before=os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_nlink==1, 'source is not an ordinary owned file: '+name)
            require(before.st_size<=MAX_SOURCE_BYTES,'source exceeds original 64 MiB intake cap')
            raw=stream.read(MAX_SOURCE_BYTES+1);after=os.fstat(stream.fileno())
            fields=('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
            require(all(getattr(before,k)==getattr(after,k) for k in fields) and len(raw)==after.st_size,
                    'source changed during descriptor read: '+name)
            return raw, '100755' if after.st_mode & 0o111 else '100644'
    finally: os.close(fd)

def profiles(root):
    root=Path(root).resolve(strict=True)
    raw,_=read_source(root,PROFILE);data=json.loads(raw)
    require(data.get('schema')=='hepta.runtime.complete-original-domains.v1'
            and set(data.get('domains',{}))==set(EXPECTED),'original domains profile differs')
    for domain,expected in EXPECTED.items():
        profile=data['domains'][domain]
        require(all(profile.get(k)==v for k,v in expected.items()),'fixed original domain differs: '+domain)
        binding_path=AUTHOR+'/'+domain+'_base/native/runtime_mcp_sources.json'
        require(profile['binding_path']==binding_path,'original binding physical path differs')
        binding_raw,_=read_source(root,binding_path)
        require(pin(binding_raw)==expected['binding'],'complete original source binding bytes differ')
        binding=json.loads(binding_raw)
        require(binding.get('schema')=='hepta.runtime.public-source-closure.v2'
                and len(binding['sources'])==expected['source_count'],'original source extent differs')
        logical={**binding['sources'],'native/runtime_mcp_sources.json':expected['binding']}
        require(set(profile['files'])==set(logical),'physical inverse omits or adds an original source')
        for name,identity in logical.items():
            canonical(name);selected=profile['files'][name]
            require(selected['physical'] in (name,AUTHOR+'/'+domain+'_base/'+name)
                    and selected['mode'] in ('100644','100755')
                    and {k:selected[k] for k in ('bytes','sha256')}==identity,
                    'original source mapping or bytes differ: '+name)
        require(profile['files']['native/runtime_mcp_sources.json']['physical']==binding_path,
                'original binding cannot resolve to the combined binding')
    return data

def inventory(root,profile):
    result={}
    for name,row in sorted(profile['files'].items()):
        raw,mode=read_source(root,row['physical'])
        require(pin(raw)=={k:row[k] for k in ('bytes','sha256')} and mode==row['mode'],
                'complete physical inverse differs: '+name)
        result[name]={'physical':row['physical'],'mode':mode,**pin(raw)}
    return result

def materialize(root,domain,destination):
    root=Path(root).resolve(strict=True);destination=Path(destination)
    require(destination.is_absolute() and destination.parent.resolve(strict=True)==destination.parent,
            'source-view destination parent is not physical')
    data=profiles(root);profile=data['domains'][domain];before=inventory(root,profile)
    destination.mkdir(mode=0o700,exist_ok=False)
    for name,row in sorted(profile['files'].items()):
        raw,mode=read_source(root,row['physical'])
        require(pin(raw)=={k:row[k] for k in ('bytes','sha256')} and mode==row['mode'],
                'source changed before physical copy')
        path=destination/name;path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('xb') as stream: stream.write(raw)
        path.chmod(0o755 if mode=='100755' else 0o644)
    require(inventory(root,profile)==before,'source domain changed during physical copying')
    verify_view(destination,profile)
    return {'domain':domain,'source_commit':profile['commit'],'source_tree':profile['tree'],
            'binding':profile['binding'],'source_count':profile['source_count'],
            'complete_source_and_mode_inverse':True,'physical_view':str(destination),
            'native_compiled':False,'combined_graph_qualified':False}

def verify_view(view,profile):
    for name,row in profile['files'].items():
        raw,mode=read_source(view,name)
        require(pin(raw)=={k:row[k] for k in ('bytes','sha256')} and mode==row['mode'],
                'original physical source view changed: '+name)

CHECK_SCRIPT = r'''
import hashlib,json,sys
from pathlib import Path
root=Path(sys.argv[1]).resolve(strict=True)
sys.path.insert(0,str(root/'scripts'))
from public_nine_build import source_check
result=source_check(root)
raw=(root/'native/runtime_mcp_sources.json').read_bytes()
assert result['manifest_sha256']==hashlib.sha256(raw).hexdigest()
print(json.dumps({'binding_sha256':result['manifest_sha256'],'source_count':len(result['files']),
                  'unchanged_original_source_check_executed':True,'native_executed':False},sort_keys=True))
'''

def original_source_check(view,profile):
    before={name:row for name,row in profile['files'].items()}
    verify_view(view,profile)
    result=subprocess.run([sys.executable,'-I','-B','-c',CHECK_SCRIPT,str(view)],cwd=view,
                          stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False)
    require(result.returncode==0 and not result.stderr,
            'unchanged original source check failed: '+result.stderr.decode(errors='replace')[-4000:])
    report=json.loads(result.stdout)
    require(report['binding_sha256']==profile['binding']['sha256']
            and report['source_count']==profile['source_count'],'original source check returned different authority')
    verify_view(view,profile)
    require(profile['files']==before,'source profile changed during original check')
    return report

def verify_base(root):
    root=Path(root).resolve(strict=True);data=profiles(root);result={}
    for domain in ('current','filebytes'):
        profile=data['domains'][domain];before=inventory(root,profile)
        with tempfile.TemporaryDirectory(prefix='hia-runtime-original-'+domain+'-') as scratch:
            view=Path(scratch)/'source';materialize(root,domain,view)
            result[domain]=original_source_check(view,profile)
        require(inventory(root,profile)==before,'original domain changed during admission')
    return result

def source_paths(root):
    data=profiles(root)
    paths={PROFILE,'scripts/public_filebytes_build.py',
           *(row['physical'] for profile in data['domains'].values() for row in profile['files'].values())}
    for name in (AUTHOR,'authoring/public_current_filebytes_config',
                 'authoring/public_current_filebytes_frontend','authoring/public_current_filebytes_build',
                 'authoring/runtime_filebytes_mechanical_v1'):
        directory=Path(root)/name
        require(directory.is_dir() and directory.resolve()==directory,'combined author directory is not physical')
        paths.update(path.relative_to(root).as_posix() for path in directory.rglob('*')
                     if path.is_file() and '__pycache__' not in path.parts)
    return sorted(paths)

def constants(root):
    from public_inode_build import constants as previous_constants
    return previous_constants(root)

def reproduce_sources(root,hepta,folder):
    script=Path(root)/AUTHOR/'rebuild_all.py'
    output=Path(folder)/'combined-source-reproduction'
    command=[sys.executable,'-I','-B',str(script),'--source',str(root),'--hepta',str(hepta),'--output',str(output)]
    started=time.monotonic()
    with (Path(folder)/'combined-source-author.stdout').open('xb') as stdout,(Path(folder)/'combined-source-author.stderr').open('xb') as stderr:
        process=subprocess.run(command,cwd=root,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,check=False)
    receipt={'command':command,'returncode':process.returncode,'seconds':time.monotonic()-started,
             'stdout':pin((Path(folder)/'combined-source-author.stdout').read_bytes()),
             'stderr':pin((Path(folder)/'combined-source-author.stderr').read_bytes())}
    with (Path(folder)/'combined-source-author.process.json').open('xb') as stream:stream.write(encoded(receipt))
    require(process.returncode==0 and receipt['stderr']['bytes']==0,'combined source author reproduction failed')
    raw=(output/'REPRODUCTION.json').read_bytes();result=json.loads(raw)
    require(result['status']=='PASS' and result['all_installed_product_bytes_equal']
            and result['source_before_after_equal'] and result['original_source_views_verified'],
            'combined source author did not reproduce every installed product')
    return {'path':str(output/'REPRODUCTION.json'),**pin(raw),'process':receipt}

def canonical_linker_environment(folder):
    """Make the qualified GNU hash default explicit without editing old sources.

    The retained health actor is compared against every original ELF byte.
    Ubuntu's host linker defaults to both hash tables, whereas that artifact
    was authored with the GNU table alone. Keep all original linker arguments
    and deadlines, and supply the original default through the build environment.
    """
    selected=shutil.which('ld')
    require(selected is not None,'original GNU linker is unavailable')
    linker=Path(selected).resolve(strict=True)
    require(linker.is_file() and os.access(linker,os.X_OK),'original linker is not executable')
    before=linker.stat();linker_raw=linker.read_bytes();after=linker.stat()
    fields=('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
    require(all(getattr(before,key)==getattr(after,key) for key in fields)
            and len(linker_raw)==after.st_size,'original linker changed during capture')
    version=subprocess.run([str(linker),'--version'],stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False)
    require(version.returncode==0 and not version.stderr and version.stdout.startswith(b'GNU ld '),
            'retained I/O requires the original GNU linker')
    directory=Path(folder)/'retained-current-tools';directory.mkdir(mode=0o700,exist_ok=False)
    launcher=directory/'ld'
    raw=('#!/bin/sh\nexec '+shlex.quote(str(linker))+' --hash-style=gnu "$@"\n').encode()
    with launcher.open('xb') as stream:stream.write(raw)
    launcher.chmod(0o700)
    environment=dict(os.environ)
    environment['PATH']=str(directory)+os.pathsep+environment.get('PATH',os.defpath)
    receipt={'schema':'hepta.runtime.retained-io.canonical-linker.v1',
             'linker':{'path':str(linker),**pin(linker_raw)},
             'linker_identity':{key:getattr(after,key) for key in fields},
             'version':version.stdout.decode('utf-8'),
             'launcher':{'path':str(launcher),**pin(raw),'source':raw.decode('utf-8')},
             'explicit_original_default':['--hash-style=gnu'],
             'original_arguments_preserved':True,'original_sources_edited':False,
             'fixed_original_elf_comparison_unchanged':True,'original_deadlines_unchanged':True}
    with (Path(folder)/'retained-current-linker.json').open('xb') as stream:stream.write(encoded(receipt))
    return environment,receipt

def recheck_canonical_linker(folder,receipt):
    linker=Path(receipt['linker']['path']);info=linker.stat()
    actual={'linker':{'path':str(linker),**pin(linker.read_bytes())},
            'linker_identity':{key:getattr(info,key) for key in receipt['linker_identity']},
            'launcher':pin(Path(receipt['launcher']['path']).read_bytes())}
    unchanged=(actual['linker']==receipt['linker']
               and actual['linker_identity']==receipt['linker_identity']
               and actual['launcher']=={key:receipt['launcher'][key] for key in ('bytes','sha256')})
    with (Path(folder)/'retained-current-linker-after.json').open('xb') as stream:
        stream.write(encoded({'unchanged':unchanged,**actual}))
    require(unchanged,'original linker or canonical-default launcher changed during I/O build')

IO_SCRIPT = r'''
import hashlib,json,sys
from pathlib import Path
view=Path(sys.argv[1]).resolve(strict=True);hepta=Path(sys.argv[2]);build_root=Path(sys.argv[3]);folder=Path(sys.argv[4])
sys.path.insert(0,str(view/'scripts'))
from hia_native_build import NativeBuild
from public_nine_build import source_check
from public_inode_build import build_images
before=source_check(view)
expected=json.loads((folder/'retained-current-io-compiler.json').read_bytes())
build=NativeBuild(hepta,build_root);build.bootstrap()
assert build.identity==expected['identity'] and build.compiler_sha256==expected['compiler_sha256']
images,report=build_images(view,build,folder)
build._recheck()
assert source_check(view)==before
result={'images':{k:str(p) for k,p in images.items()},'report':report,
        'source_binding_sha256':before['manifest_sha256'],'source_count':len(before['files']),
        'original_io_builder_unchanged':True,'complete_original_source_before_after_equal':True,
        'compiler_identity':build.identity,'compiler_sha256':build.compiler_sha256}
with (folder/'retained-current-io-result.json').open('x') as out:
 json.dump(result,out,indent=2,sort_keys=True);out.write('\n')
'''

def build_images(root,build,folder):
    root=Path(root).resolve(strict=True);folder=Path(folder).resolve(strict=True)
    data=profiles(root);profile=data['domains']['current'];before=inventory(root,profile)
    view=folder/'retained-current-source';inverse=materialize(root,'current',view)
    original_before=original_source_check(view,profile)
    compiler={'identity':build.identity,'compiler_sha256':build.compiler_sha256}
    with (folder/'retained-current-io-compiler.json').open('xb') as stream:stream.write(encoded(compiler))
    command=[sys.executable,'-I','-B','-c',IO_SCRIPT,str(view),str(build.hepta),str(build.root),str(folder)]
    environment,linker_receipt=canonical_linker_environment(folder)
    started=time.monotonic()
    with (folder/'retained-current-io.stdout').open('xb') as stdout,(folder/'retained-current-io.stderr').open('xb') as stderr:
        process=subprocess.run(command,cwd=view,env=environment,stdin=subprocess.DEVNULL,
                               stdout=stdout,stderr=stderr,check=False)
    receipt={'command':command,'returncode':process.returncode,'seconds':time.monotonic()-started,
             'stdout':pin((folder/'retained-current-io.stdout').read_bytes()),
             'stderr':pin((folder/'retained-current-io.stderr').read_bytes()),
             'new_aggregate_timeout':False,'original_native_limits_unchanged':True}
    with (folder/'retained-current-io.process.json').open('xb') as stream:stream.write(encoded(receipt))
    recheck_canonical_linker(folder,linker_receipt)
    require(process.returncode==0 and receipt['stderr']['bytes']==0,'complete original I/O build failed; full streams retained')
    result_raw=(folder/'retained-current-io-result.json').read_bytes();result=json.loads(result_raw)
    require(result['compiler_identity']==build.identity and result['compiler_sha256']==build.compiler_sha256
            and result['source_count']==1539 and result['source_binding_sha256']==profile['binding']['sha256']
            and result['original_io_builder_unchanged'] and result['complete_original_source_before_after_equal'],
            'retained original I/O evidence differs')
    require(original_source_check(view,profile)==original_before,'original I/O source check changed')
    require(inventory(root,profile)==before,'combined source inverse changed during original I/O construction')
    build._recheck()
    images={}
    for name,filename in result['images'].items():
        path=Path(filename)
        require(path.is_relative_to(folder) and path.resolve(strict=True)==path and path.is_file(),
                'retained I/O image escaped its build')
        read_source(folder,path.relative_to(folder).as_posix());images[name]=path
    report={**result['report'],'combined_source_inverse':{**inverse,
            'original_source_check':original_before,'original_io_process':receipt,
            'canonical_original_linker':linker_receipt,
            'result':{'path':str(folder/'retained-current-io-result.json'),**pin(result_raw)},
            'complete_source_before_after_equal':True,'combined_graph_qualified':False}}
    with (folder/'RETAINED_CURRENT_IO.json').open('xb') as stream:stream.write(encoded(report))
    return images,report
