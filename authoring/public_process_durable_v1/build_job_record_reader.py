#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind two admitted HIA images to the fixed descriptor syscall adapter.

The executable is an explicit directory-fixture transport. It is not an
installed public route and does not establish controller or registry authority.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys


def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def build(args):
    root=args.runtime.resolve(strict=True)
    source=args.owner_source.resolve(strict=True)
    adapter=Path(__file__).resolve().with_name('job_record_reader_syscalls.S')
    loader=root/'scripts/hia_native_loader.py'
    captured={p:p.read_bytes() for p in (source,adapter,loader,Path(__file__).resolve())}
    spec=importlib.util.spec_from_file_location('_process_job_record_native_loader',loader)
    module=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=module
    spec.loader.exec_module(module)
    rows={}
    for name,manifest,current in [('owner',args.owner_manifest,source),
                                  ('record',args.record_manifest,root/'native/process_record.hepta')]:
        manifest=manifest.resolve(strict=True)
        raw=manifest.read_bytes();captured[manifest]=raw
        meta=json.loads(raw)
        expected=(134217728,134217728,268435456)
        if meta['buffer_profile']!='history.v1' or tuple(meta[k] for k in
                ('input_capacity','output_capacity','workspace_capacity'))!=expected:
            raise ValueError('original history profile changed')
        with module.NativeModule(manifest,manifest_sha256=pin(raw)['sha256']) as admitted:
            if admitted.metadata!=meta:
                raise ValueError('admitted metadata changed')
        parts={}
        for field in ('image','source'):
            relative=Path(meta[field])
            if relative.name!=str(relative):
                raise ValueError('module path is not a basename')
            path=manifest.parent/relative
            value=path.read_bytes();captured[path]=value
            if pin(value)['sha256']!=meta[field+'_sha256']:
                raise ValueError('admitted component changed')
            parts[field]=value
        actual=current.read_bytes();captured[current]=actual
        if actual!=parts['source']:
            raise ValueError('complete current HIA source differs')
        if name=='record' and pin(actual)!={'bytes':269394,
                'sha256':'b5e3b417efafb5fd1f8fc539e22559f589f5ba7ece8af759fb92a4f3ae9cc55b'}:
            raise ValueError('original complete decoder changed')
        rows[name]={'manifest':{'path':str(manifest),**pin(raw)},
                    'image':pin(parts['image']),'source':pin(actual),
                    'compiler_commit':meta['compiler_commit'],
                    'compiler_sha256':meta['compiler_sha256'],
                    'compiler_qualification':meta['qualification'],
                    'image_bytes':parts['image']}
    if len({(r['compiler_commit'],r['compiler_sha256']) for r in rows.values()})!=1:
        raise ValueError('component compiler identities differ')
    output=args.output.absolute();output.mkdir(mode=0o700,parents=True,exist_ok=False)
    (output/'adapter.S').write_bytes(captured[adapter])
    for name,row in rows.items():
        (output/(name+'.image.bin')).write_bytes(row.pop('image_bytes'))
    commands=[['as','--64','--fatal-warnings','-o','adapter.o','adapter.S'],
              ['ld','--build-id=none','-z','noexecstack','-o','hia-process-job-record-reader','adapter.o']]
    results=[]
    for index,argv in enumerate(commands):
        with (output/f'{index}.stdout').open('xb') as out,(output/f'{index}.stderr').open('xb') as err:
            result=subprocess.run(argv,cwd=output,stdout=out,stderr=err,timeout=30)
        results.append({'argv':argv,'returncode':result.returncode})
        if result.returncode:
            raise RuntimeError('native mechanical adapter failed: '+str(output/f'{index}.stderr'))
    binary=output/'hia-process-job-record-reader';raw=binary.read_bytes()
    if raw[:6]!=b'\x7fELF\x02\x01':
        raise ValueError('not a little-endian ELF64 executable')
    values=struct.unpack_from('<HHIQQQIHHHHHH',raw,16)
    kind,machine,_,entry,phoff,_,_,_,phsize,phnum,*_=values
    if (kind,machine,phsize)!=(2,62,56):
        raise ValueError('unexpected native ELF ABI')
    segments=[struct.unpack_from('<IIQQQQQQ',raw,phoff+i*phsize) for i in range(phnum)]
    if any(p[0] in (2,3) or (p[1]&3)==3 for p in segments):
        raise ValueError('dynamic/interpreted or writable executable segment')
    if not any(p[0]==1 and p[1]&1 and p[3]<=entry<p[3]+p[6] for p in segments):
        raise ValueError('entry is not in a bound executable segment')
    if not any(p[0]==0x6474e551 and not p[1]&1 for p in segments):
        raise ValueError('nonexecutable stack declaration missing')
    if any(p.read_bytes()!=b for p,b in captured.items()):
        raise ValueError('native build input changed')
    report={'schema':'hepta.runtime.process-job-record-reader.build.v1',
        'components':rows,'inputs':{str(p):pin(b) for p,b in captured.items()},
        'commands':results,'binary':{'path':str(binary),**pin(raw)},
        'no_interpreter_or_dynamic_dependencies':True,'no_writable_executable_segment':True,
        'directory_fixture_transport':True,'public_route_qualified':False,
        'new_cold_started':False,'input_terminal_stable':True}
    (output/'BUILD.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','owner-source','owner-manifest','record-manifest','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    print(json.dumps(build(parser.parse_args()),sort_keys=True))
