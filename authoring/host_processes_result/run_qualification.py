#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute isolated result qualification with an explicitly pinned compiler tuple."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

BASE=Path('/home/qian-qi/HeptaRuntimeTasks/hia-capture-authority-748d-d632')
HEPTA=BASE/'source-D6056'
RUNTIME=BASE/'fresh-service-v4-product-adapter/source'
COLD=BASE/'D6056-native-chain/cold.json'
COLD_SHA='6cf3e48a03ed031835a9b0128c2a2d407607758394985890c80a14794b24d932'
ADAPTER_SHA='9855d8deb83301fd6486addfd21469c30e7af268048ad5610a69c9c6c8910576'
SHA=lambda raw:hashlib.sha256(raw).hexdigest()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--hepta',type=Path,default=HEPTA)
    p.add_argument('--runtime',type=Path,default=RUNTIME)
    p.add_argument('--cold-receipt',type=Path,default=COLD)
    p.add_argument('--cold-sha256',default=COLD_SHA)
    p.add_argument('--compiler-adapter',type=Path)
    p.add_argument('--compiler-adapter-sha256',default=ADAPTER_SHA)
    p.add_argument('--cargo',type=Path,default=Path('/home/qian-qi/.cargo/bin/cargo'))
    a=p.parse_args();source=a.source.resolve(strict=True);out=a.output.absolute()
    hepta=a.hepta.resolve(strict=True);runtime=a.runtime.resolve(strict=True)
    cold=a.cold_receipt.resolve(strict=True)
    adapter=(a.compiler_adapter or runtime/'scripts/public_hia_service_compiler.py').resolve(strict=True)
    # Keep the cargo invocation name: a rustup proxy symlink dispatches by argv0.
    cargo=a.cargo.absolute()
    if not cargo.is_file():raise FileNotFoundError(cargo)
    for digest in (a.cold_sha256,a.compiler_adapter_sha256):
        if len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest):
            raise ValueError('compiler tuple requires exact lowercase SHA-256 identities')
    cold_raw=cold.read_bytes();adapter_raw=adapter.read_bytes()
    if SHA(cold_raw)!=a.cold_sha256:raise ValueError('cold tuple changed')
    if SHA(adapter_raw)!=a.compiler_adapter_sha256:raise ValueError('compiler adapter changed')
    out.mkdir(parents=True,exist_ok=False)
    author=source/'authoring/host_processes_result'
    oracle=author/'oracle'
    original=(source/'src/mcp/runtime/operator.rs').read_bytes()
    tail='fn project(output: std::process::Output) -> Result<String> {\n\tif !output.status.success() {'+original.decode().split('\tif !output.status.success() {',1)[1].split('\n}\n',1)[0]+'\n}\n'
    if (oracle/'original-tail.rs.txt').read_text()!=tail or tail not in (oracle/'main.rs').read_text():
        raise ValueError('oracle original result tail changed')
    snapshot={str(p.relative_to(source)):SHA(p.read_bytes()) for p in source.rglob('*') if p.is_file()}
    env=dict(os.environ,CARGO_TARGET_DIR=str(out/'oracle-target'))
    commands=[
        [str(cargo),'+1.95.0','build','--offline','--locked','--manifest-path',str(oracle/'Cargo.toml')],
        ['/usr/bin/python3',str(author/'author.py'),'--runtime',str(source),'--hepta',str(hepta),'--output',str(out/'authored')],
        ['/usr/bin/python3',str(author/'build.py'),'--runtime',str(runtime),'--hepta',str(hepta),'--cold-receipt',str(cold),
         '--compiler-adapter',str(adapter),'--compiler-adapter-sha256',a.compiler_adapter_sha256,
         '--source',str(out/'authored'),'--output',str(out/'build')],
        ['/usr/bin/python3',str(source/'tests/hia_native/host_processes_result.py'),'--build',str(out/'build/build.json'),
         '--oracle',str(out/'oracle-target/debug/hia-host-processes-result-oracle'),'--output',str(out/'qualification')],
    ]
    records=[]
    for number,command in enumerate(commands):
        result=subprocess.run(command,env=env,capture_output=True,timeout=600)
        (out/f'step{number}.stdout').write_bytes(result.stdout)
        (out/f'step{number}.stderr').write_bytes(result.stderr)
        record=dict(step=number,argv=command,returncode=result.returncode,stdout_sha256=SHA(result.stdout),stderr_sha256=SHA(result.stderr))
        records.append(record)
        (out/'steps.json').write_text(json.dumps(records,indent=2,sort_keys=True)+'\n')
        print(json.dumps(dict(step=number,returncode=result.returncode,stdout=result.stdout[-8000:].decode(errors='replace'),stderr=result.stderr[-6000:].decode(errors='replace')),sort_keys=True),flush=True)
        if result.returncode:sys.exit(result.returncode)
    for name,digest in snapshot.items():
        if SHA((source/name).read_bytes())!=digest:raise ValueError('qualification source changed: '+name)
    if cold.read_bytes()!=cold_raw or adapter.read_bytes()!=adapter_raw:
        raise ValueError('compiler tuple changed during qualification')
    report=dict(schema='hepta.runtime.host-processes-result.run.v1',status='PASS',
        source_files=snapshot,cold_sha256=a.cold_sha256,adapter_sha256=a.compiler_adapter_sha256,steps=records,
        compiler_tuple=dict(hepta=str(hepta),runtime=str(runtime),cold_receipt=str(cold),
            compiler_adapter=str(adapter),cargo=str(cargo),rust_toolchain='1.95.0'),
        report_sha256=SHA((out/'qualification/qualification.json').read_bytes()))
    (out/'run.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status='PASS',report_sha256=report['report_sha256']),sort_keys=True))

if __name__=='__main__':main()
