#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Replay pure fixtures through the source-bound original Rust test binary.

Requires a prior build receipt. No HIA image, Runtime process owner, network
client or installation service is executed. Results are recorded before failure.
"""
if not __debug__:
    raise SystemExit('run without -O/-OO')
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

SOURCE_SHA='ffab7c92cddf3b87f44f4fb58120e449d40383c950938e2fb44ad7b4c4bdf7d1'
LOCK_SHA='96285da1660e2c5db0fea074f562abd1dc62cbb60791e93ea47550010f437ef5'
PIN=lambda raw:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def require(ok,message):
    if not ok:raise ValueError(message)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('project','build_receipt','cases','output'):
        parser.add_argument('--'+name.replace('_','-'),type=Path,required=True)
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=False)
    project=args.project.resolve(strict=True)
    build_raw=args.build_receipt.read_bytes();build=json.loads(build_raw)
    require(build['status']=='BUILD_ONLY' and build['source_inputs_unchanged'],'original build not closed')
    require(build['source_inputs']['src/main.rs']['sha256']==SOURCE_SHA and build['source_inputs']['Cargo.lock']['sha256']==LOCK_SHA,'original Rust source identity differs')
    captured={}
    for name,expected in build['source_inputs'].items():
        raw=(project/name).read_bytes();require(PIN(raw)==expected,'original project input differs: '+name)
        captured[project/name]=raw
    binary=Path(build['binary_path']).resolve(strict=True)
    binary_raw=binary.read_bytes();require(PIN(binary_raw)==build['binary'],'original test binary differs')
    require(binary.name=='hia-current-worker-profile-original','unexpected pure test binary name')
    cases_raw=args.cases.read_bytes();cases=json.loads(cases_raw)
    requests=''.join(json.dumps(dict(label=c['label'],payload=c['payload']),ensure_ascii=False,separators=(',',':'))+'\n' for c in cases).encode()
    (args.output/'requests.jsonl').write_bytes(requests)
    start=time.monotonic()
    result=subprocess.run([str(binary)],input=requests,capture_output=True,timeout=60,check=False)
    elapsed=time.monotonic()-start
    (args.output/'stdout.jsonl').write_bytes(result.stdout);(args.output/'stderr.txt').write_bytes(result.stderr)
    unchanged=all(path.read_bytes()==raw for path,raw in captured.items())
    binary_unchanged=binary.read_bytes()==binary_raw
    rows=[json.loads(line) for line in result.stdout.splitlines()] if result.returncode==0 else []
    labels=[r['label'] for r in rows]
    ordered=labels==[c['label'] for c in cases]
    passed=result.returncode==0 and unchanged and binary_unchanged and ordered
    receipt=dict(schema='hepta.runtime.current-worker-profile.original-rust-replay.v2',
        status='RUST_ONLY_PASS' if passed else 'FAILED',binary_path=str(binary),binary=PIN(binary_raw),
        binary_unchanged=binary_unchanged,requests=PIN(requests),request_count=len(cases),result_count=len(rows),
        stdout=PIN(result.stdout),stderr=PIN(result.stderr),seconds=elapsed,exit_code=result.returncode,
        source_inputs=build['source_inputs'],source_inputs_unchanged=unchanged,ordered_labels_equal=ordered,
        build_receipt=PIN(build_raw),cases=PIN(cases_raw),driver=PIN(Path(__file__).read_bytes()),
        original_profile_predicate_executed=True,original_runtime_loader_executed=False,
        HIA_native_executed=False,pure_data_only=True,service_modified=False)
    (args.output/'REPLAY.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True),flush=True)
    require(passed,'original pure-data replay failed')

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
