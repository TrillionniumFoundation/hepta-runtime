#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the published pure Worker-profile component with fixed development B3.

No installer, selected compiler composition, service, syscall owner or public
route is built. The ordinary compiler observer and its 1 MiB buffers are kept.
"""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')
import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
INPUTS_SHA='cc65fb455a09eb6fb725b9156fc4a447ec8dff6953067c2a4d7e87b6df26ba9c'
SOURCE_SHA='6540846ba7de65e27d02544e706be907aca8d6ceed4524aafb98f1618d95d74a'
COMPILER_SHA='6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3'
HEPTA_BLOBS={
    'tools/qualify_hia_selfhost.py':'e9ea15318e3df509bfee428c89c3a53ae5d330f6',
    'tools/hia_selfhost_child.py':'3669c64d3262b24cf82ca85fedd6d934876da2da',
    'hepta/hia_agent_assembly.py':'2abf20d39bad748500a1a0fab462761c9cd099c1'}

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def blob(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def require(ok,message):
    if not ok:raise ValueError(message)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('hepta','runtime','compiler','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode,'isolated -I -B is required')
    args.output.mkdir(parents=True,exist_ok=False)
    for name in ('hepta','runtime','compiler','output'):
        setattr(args,name,getattr(args,name).resolve(strict=True))
    captured={}
    def read(path):
        path=path.resolve(strict=True);raw=path.read_bytes()
        require(path not in captured or captured[path]==raw,'source changed while capturing')
        captured[path]=raw;return raw
    inputs_raw=read(HERE/'SOURCE_INPUTS.json');inputs=json.loads(inputs_raw)
    require(pin(inputs_raw)['sha256']==INPUTS_SHA,'source input table differs')
    require(inputs['component_commit']=='e79b6939239952d0a945714ac5de9ecc9b24020f' and len(inputs['files'])==35,
            'published component source set differs')
    for item in inputs['files']:
        raw=read(args.runtime/item['path'])
        require(pin(raw)=={key:item[key] for key in ('bytes','sha256')} and blob(raw)==item['git_blob_sha1'],
                'published source differs: '+item['path'])
    source_path=args.runtime/inputs['component_directory']/'generated/worker_profile_v1.hepta'
    source=read(source_path);compiler=read(args.compiler)
    require(pin(source)==dict(bytes=240031,sha256=SOURCE_SHA),'pure component source differs')
    require(pin(compiler)==dict(bytes=646696,sha256=COMPILER_SHA),'fixed development B3 differs')
    for name,expected in HEPTA_BLOBS.items():
        require(blob(read(args.hepta/name))==expected,'retained compile input differs: '+name)
    read(Path(__file__))
    report=dict(schema='hepta.runtime.current-worker-profile.development-native-build.v1',
        status='RUNNING',component_commit=inputs['component_commit'],source=pin(source),source_path=str(source_path),
        compiler=pin(compiler),compiler_path=str(args.compiler),source_inputs=pin(inputs_raw),frozen_files=35,
        compiler_development_only=True,compiler_workspace_bytes=1048576,compiler_output_bytes=1048576,
        component_executed=False,public_route_registered=False,installed_qualified=False,
        full_runtime_loader_qualified=False,production_qualified=False,old_stack_removal_qualified=False,
        complete_transitive_dependency_seal=False,inputs={str(path):pin(raw) for path,raw in captured.items()})
    (args.output/'BUILD.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    try:
        sys.path.insert(0,str(args.hepta))
        from tools import qualify_hia_selfhost as retained
        require(retained.CAPACITY==1048576 and retained.NATIVE_OBSERVER is None and retained.NATIVE_LINKED_OBSERVER is None
                and retained._RELEASE_FLAT_OBSERVER.get() is None,'ordinary compiler observer/profile differs')
        image,receipt=retained.compile_stage(args.output,'worker-profile',args.compiler,source)
        require(receipt['status']=='returned' and receipt['abi_status']==0 and receipt['source_unchanged']
                and receipt['forbidden_compiler_modules_loaded']==[],'native source compilation refused')
        require(all(path.read_bytes()==raw for path,raw in captured.items()),'captured build input changed')
        report.update(status='PASS',image_path=str(image),image=pin(image.read_bytes()),receipt=receipt,
            captured_inputs_unchanged=True)
    except Exception as error:
        report.update(status='FAIL',failure=repr(error),captured_inputs_unchanged=all(path.read_bytes()==raw for path,raw in captured.items()))
        raise
    finally:
        (args.output/'BUILD.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        print(json.dumps({key:report[key] for key in ('status','source','compiler','component_executed')},sort_keys=True),flush=True)

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
