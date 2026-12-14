#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Verify the original source blocks without compiling or executing Rust/HIA."""
if not __debug__:raise SystemExit('run without -O/-OO')
import hashlib,json
from pathlib import Path
HERE=Path(__file__).resolve().parent
PIN=lambda raw:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def main():
 proof_raw=(HERE/'oracle-v1/ORIGINAL_SOURCE.json').read_bytes()
 if PIN(proof_raw)!=dict(bytes=4161,sha256='f36ef8d6874401a1ae3e5b24dd7bb893114c0870c3d55362ce965f8a9b48e793'):raise ValueError('original provenance changed')
 proof=json.loads(proof_raw);source=(HERE/'oracle-v1/src/main.rs').read_bytes()
 if PIN(source)!=proof['source'] or not proof['complete_validate_method_unchanged']:raise ValueError('oracle source changed')
 inputs={name:(HERE/'original'/name).read_bytes() for name in proof['inputs']}
 for name,raw in inputs.items():
  if PIN(raw)!=proof['inputs'][name]:raise ValueError('original input changed '+name)
 for segment in proof['segments']:
  begin=segment['offset'];n=segment['bytes'];dest=segment['oracle_offset']
  original=inputs[segment['source']][begin:begin+n]
  if PIN(original)!=dict(bytes=n,sha256=segment['sha256']) or source[dest:dest+n]!=original:raise ValueError('original block differs '+segment['source'])
 print(json.dumps(dict(status='PASS',exact_blocks=len(proof['segments']),original_method_unchanged=True,source=PIN(source),native_executed=False,original_executed=False),sort_keys=True))
if __name__=='__main__':main()

