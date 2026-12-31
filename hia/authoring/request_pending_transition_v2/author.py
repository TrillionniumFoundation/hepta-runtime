#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Unqualified full-string pending v2 source author; never selects a runtime profile."""
if not __debug__:
    raise SystemExit('optimized Python disables required source checks')

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
OWNER_COMMIT = '17ad19473e54624f2acde224a7e4fed66b24b0b6'
OWNER_SHA = '1e9b09402344924e77d55d8b989c63315719b32dc076476bb0232724f9481859'
CONSUMER_COMMIT = '8e967256058165e388d79595d3e76fa8c9833fa4'
CONSUMER_SHA = 'b78fb1cb7e3ce10439eea67a00b21a563b6cbdf1cfbcdf9c141e705303141170'
PATH = 'src/mcp/runtime/request_archive_index.rs'

def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def original(root):
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1',
               GIT_NO_REPLACE_OBJECTS='1', GIT_NO_LAZY_FETCH='1')
    raw = subprocess.check_output(['git', '--no-replace-objects', '-C', str(root),
                                   'show', OWNER_COMMIT + ':' + PATH], env=env, timeout=30)
    if hashlib.sha256(raw).hexdigest() != OWNER_SHA:
        raise ValueError('original owner bytes differ')
    current = (root / PATH).read_bytes()
    if hashlib.sha256(current).hexdigest() != CONSUMER_SHA:
        raise ValueError('reviewed 8e consumer bytes differ')
    return raw, current

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    support = load(root / 'hia/authoring/public_publication_v1/source_support.py', 'pending_v2_source_support')
    api = support.tools(args.hepta.resolve(strict=True))
    predecessor = (root / 'hia/native/public_read_transport_result.hepta').read_bytes()
    composition = json.loads((root / 'hia/native/public_read_transport_result_composition.json').read_bytes())
    support.require(support.identity(predecessor) == composition['source'], 'primitive source differs')
    imports = {name: composition['aliases'][name] for name in ('load', 'get', 'put')}
    constants = {'SHORT': 0xfffffffe, 'INVALID': 0xffffffff, 'MAXIMUM': (1 << 64) - 1,
                 'SIGN': 1 << 63, 'TRANSITION_REQUEST': support.WORD('HAPD0002'),
                 'KEY_REQUEST': support.WORD('HAPK0002'), 'COUNT_REQUEST': support.WORD('HAPC0002'),
                 'RESPONSE': support.WORD('HAPDR002')}
    pseudo = (HERE / 'transition.pseudo').read_bytes()
    owner, consumer = original(root)
    assembly, aliases, proof = support.compile_new(api, predecessor, imports, pseudo.decode(), constants,
                                                  'runtime_request_pending_transition_v2_full_strings')
    proof.update(schema='hepta.runtime.request-pending-transition.author.v2', aliases=aliases,
                 original_owner_commit=OWNER_COMMIT, original_owner=support.identity(owner),
                 reviewed_consumer_commit=CONSUMER_COMMIT, reviewed_consumer=support.identity(consumer),
                 author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(pseudo),
                 constants=constants, wire_header_bytes=400, response_bytes=176,
                 string_payload='complete original UTF-8 bytes; canonical offset/length ranges; no new static length cap',
                 native_executed=False, independent_rust_oracle_passed=False,
                 runtime_consumer_integrated=False, public_route_qualified=False,
                 whole_runtime_replaced=False, production_activated=False,
                 old_stack_removal_qualified=False)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'request_pending_transition_v2.hepta').write_bytes(assembly)
    (args.output / 'request_pending_transition_v2_composition.json').write_bytes(support.ENCODE(proof))
    (args.output / 'original-owner.rs.txt').write_bytes(owner)
    print(json.dumps({key: proof[key] for key in ('source', 'functions', 'blocks', 'operations')}, sort_keys=True))

if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
