#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author HIA observation/cancellation payloads for existing native job owners.

This is a private pure component. Profile admission, registry identity, audit
ordering and the five complete sealed owner images remain gateway obligations.
No Python or Rust handler executes in the emitted component.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    here = Path(__file__).resolve().parent
    inputs = [root / 'src/mcp/runtime/native_jobs.rs',
              root / 'authoring/public_publication_v1/source_support.py',
              root / 'native/process_params.hepta',
              root / 'native/process_params_composition.json',
              here / 'native_job_payload.pseudo', Path(__file__).resolve()]
    captured = {path: path.read_bytes() for path in inputs}
    origin = inputs[0]
    if identity(captured[origin]) != {'bytes': 13232, 'sha256': '7694bc766af2bdc6f6827ea497e566eafa0c397a8638a4588f0fbd72c1794e56'}:
        raise ValueError('whole original native job transport source changed')
    support_path = inputs[1]
    if identity(captured[support_path]) != {'bytes': 10613, 'sha256': '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'}:
        raise ValueError('source authoring support changed')
    spec = importlib.util.spec_from_file_location('native_job_payload_source_support', support_path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta.resolve(strict=True))
    source, composition = captured[inputs[2]], json.loads(captured[inputs[3]])
    if identity(source) != composition['source']:
        raise ValueError('complete original parameter component binding changed')
    roots = {name: composition['aliases'][name] for name in ('load', 'put')}
    constants = {'INVALID': 0xffffffff, 'CAPACITY': 0xfffffffe,
                 **{name: int.from_bytes(value, 'little') for name, value in {
                     'REQUEST': b'HPNJFQ01', 'RESPONSE': b'HPNJFR01',
                     'OBSERVATION': b'HIAJOBQ1', 'CANCEL': b'HIAJCQ02'}.items()}}
    raw, aliases, proof = support.compile_new(api, source, roots, captured[inputs[4]].decode(),
        constants, 'runtime_process_native_job_payload_v1')
    proof.update(schema='hepta.runtime.process-native-job-payload.v1', aliases=aliases,
        input_files={str(p.relative_to(root)): identity(b) for p, b in captured.items()},
        private_operations=['process-read-payload', 'process-status-payload', 'process-cancel-payload'],
        original_binding_limit=65456, original_helper_limit=1048576,
        original_cancel_payload_limit=2162688,
        original_status_immediate_snapshot=True,
        all_binding_strings_utf8_nonempty_nul_free=True,
        complete_sealed_profile_admission_required=True,
        no_effects=True, registry_admission_qualified=False,
        public_route_qualified=False, native_compiled=False, native_executed=False)
    if any(p.read_bytes() != b for p, b in captured.items()):
        raise ValueError('author input changed')
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    (args.output / 'process_native_job_payload.hepta').write_bytes(raw)
    (args.output / 'process_native_job_payload_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({key: proof[key] for key in ('source','functions','blocks','operations','no_effects','public_route_qualified')}, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
