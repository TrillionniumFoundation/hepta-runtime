#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact-source native build receipt; no private data or scientific execution."""
from pathlib import Path
import hashlib
import json
import os
import platform
import resource
import shutil
import subprocess
import sys
import time

PACKAGE = Path(__file__).resolve().parent
REPO = PACKAGE.parents[1]
OUT = Path(os.environ['RUNNER_TEMP']) / 'allgen-exp-build-evidence'
OUT.mkdir(exist_ok=False)
protocol_raw = (PACKAGE / 'BUILD_PROTOCOL.json').read_bytes()
protocol = json.loads(protocol_raw)
(OUT / 'BUILD_PROTOCOL.json').write_bytes(protocol_raw)
result = dict(schema='hepta.renewal.allgen-exp-native-build.v1', complete=False,
              private_model_calls=0, old_pr220_replayed=False, production_mutations=0,
              run_id=os.environ['GITHUB_RUN_ID'], delivery_commit=os.environ['GITHUB_SHA'],
              platform=platform.platform(), steps=[])
started = time.monotonic()

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def verify():
    for relative, expected in protocol['source_sha256'].items():
        if digest(REPO / relative) != expected:
            raise ValueError('source identity: ' + relative)
    if subprocess.check_output(['git', 'status', '--porcelain'], cwd=REPO):
        raise ValueError('tracked source changed')

code = 1
try:
    verify()
    result['rustc'] = subprocess.check_output(['rustc', '+1.95.0', '--version', '--verbose'], text=True)
    result['cargo'] = subprocess.check_output(['cargo', '+1.95.0', '--version'], text=True)
    if not result['rustc'].startswith('rustc 1.95.0 '):
        raise ValueError('Rust 1.95.0 required')
    (OUT / 'SOURCE.json').write_text(json.dumps(dict(
        source_sha256=protocol['source_sha256'],
        protocol_sha256=hashlib.sha256(protocol_raw).hexdigest(),
        delivery_commit=os.environ['GITHUB_SHA'],
        source_derivation=json.loads((PACKAGE / 'SOURCE_DERIVATION.json').read_bytes()),
        qualified_tanh_source_commit=protocol['qualified_tanh_source_commit'],
        qualified_exp_source_commit=protocol['qualified_exp_source_commit'],
    ), indent=2, sort_keys=True) + '\n')
    for i, command in enumerate(protocol['commands']):
        begin = time.monotonic()
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        with (OUT / ('STEP_' + str(i) + '.log')).open('xb') as log:
            done = subprocess.run(command, cwd=PACKAGE, stdout=log, stderr=subprocess.STDOUT,
                timeout=max(1, 780 - (time.monotonic() - started)), check=False)
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        step = dict(command=command, returncode=done.returncode,
                    wall_seconds=time.monotonic()-begin,
                    cpu_user_seconds=after.ru_utime-before.ru_utime,
                    cpu_system_seconds=after.ru_stime-before.ru_stime)
        result['steps'].append(step)
        print(json.dumps(step, sort_keys=True), flush=True)
        if done.returncode:
            raise ValueError('build/qualification step failed: ' + str(i))
        verify()
    binary = PACKAGE / 'target/release/hepta-renewal-allgen-exp-f64'
    if binary.read_bytes()[:4] != b'\x7fELF':
        raise ValueError('ELF required')
    shutil.copyfile(binary, OUT / binary.name)
    result['elf'] = dict(name=binary.name, bytes=binary.stat().st_size, sha256=digest(binary))
    result['complete'] = True
    code = 0
except BaseException as error:
    result['error'] = type(error).__name__ + ': ' + str(error)
finally:
    result['wall_seconds_excluding_toolchain'] = time.monotonic() - started
    result['setup_cost_recorded_in_job_log'] = True
    (OUT / 'BUILD_RESULT.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps(result, sort_keys=True), flush=True)
raise SystemExit(code)
