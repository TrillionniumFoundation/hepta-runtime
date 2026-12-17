#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build only the fixed original Rust pure-data test harness with a locked Cargo graph."""
if not __debug__:
    raise SystemExit('run without -O/-OO')
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

EXPECTED={
    'src/main.rs':'ffab7c92cddf3b87f44f4fb58120e449d40383c950938e2fb44ad7b4c4bdf7d1',
    'Cargo.toml':'100428f8acec19b15359866c0657482c223de8ebb51c8a94870a76f5e56e2ae6',
    'Cargo.lock':'96285da1660e2c5db0fea074f562abd1dc62cbb60791e93ea47550010f437ef5'}
PIN=lambda raw:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def require(ok,message):
    if not ok:raise ValueError(message)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--cargo',type=Path,required=True)
    args=parser.parse_args();root=args.output.resolve();root.mkdir(parents=True,exist_ok=False)
    source={name:(args.project/name).read_bytes() for name in (*EXPECTED,'ORIGINAL_SOURCE.json')}
    for name,expected in EXPECTED.items():require(PIN(source[name])['sha256']==expected,'original source differs: '+name)
    proof=json.loads(source['ORIGINAL_SOURCE.json'])
    require(proof['source']==PIN(source['src/main.rs']) and proof['complete_original_segments_unchanged'],'original source proof differs')
    project=root/'project';project.mkdir()
    for name,raw in source.items():
        path=project/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    env=os.environ.copy();env['CARGO_BUILD_JOBS']='2';env['CARGO_TARGET_DIR']=str(root/'target')
    steps=[];failure=None
    for name,command,timeout in (
        ('cargo-version',[str(args.cargo),'+1.95.0','--version'],30),
        ('build',[str(args.cargo),'+1.95.0','build','--offline','--locked','--manifest-path',str(project/'Cargo.toml')],240)):
        started=time.monotonic()
        try:
            result=subprocess.run(command,env=env,capture_output=True,timeout=timeout,check=False)
            stdout,stderr,code=result.stdout,result.stderr,result.returncode
        except Exception as error:
            failure=repr(error);stdout=b'';stderr=failure.encode();code=125
        (root/(name+'.stdout')).write_bytes(stdout);(root/(name+'.stderr')).write_bytes(stderr)
        steps.append(dict(name=name,args=command,exit_code=code,seconds=time.monotonic()-started,stdout=PIN(stdout),stderr=PIN(stderr)))
        if code!=0:break
    unchanged=all((project/name).read_bytes()==raw for name,raw in source.items())
    binary=root/'target/debug/hia-current-worker-profile-original'
    passed=len(steps)==2 and all(step['exit_code']==0 for step in steps) and unchanged and binary.is_file()
    receipt=dict(schema='hepta.runtime.current-worker-profile.original-rust-build.v2',
        status='BUILD_ONLY' if passed else 'FAILED',scope='pure original Worker profile deserialization/validation oracle only',
        source_inputs={name:PIN(raw) for name,raw in source.items()},source_inputs_unchanged=unchanged,
        binary_path=str(binary),binary=PIN(binary.read_bytes()) if passed else None,cargo_lock=PIN(source['Cargo.lock']),
        steps=steps,driver=PIN(Path(__file__).read_bytes()),failure=failure,HIA_native_executed=False,
        original_predicate_executed=False,service_modified=False)
    (root/'BUILD.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True),flush=True)
    require(passed,'original Rust build failed; receipt retained')

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
