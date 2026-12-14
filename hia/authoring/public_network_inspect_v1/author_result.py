#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the complete bounded network-result serializer as native HIA.

The input JSON is the compact canonical Value emitted by the existing native
JSON owner. No subprocess, helper, transport or public-route qualification is
granted by this author. The original one-MiB SDK envelope remains the ceiling.
"""

if not __debug__:
    raise SystemExit('optimized Python disables required development checks; run without -O/-OO')
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ERROR = b'network_inspect result exceeds the native SDK byte limit; no fields were truncated; no automatic retry'
ORIGINAL_SHA = 'b859a2b87e978a4c9a533970b38e21b301aeba796ab98ac47e888e25133a5f63'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--empty-envelope', required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    original = (root.parent / 'src/mcp/runtime/inspection_result.rs').read_bytes()
    assert hashlib.sha256(original).hexdigest() == ORIGINAL_SHA
    envelope = args.empty_envelope.encode()
    assert json.loads(envelope) == {'resultType': 'complete', 'content': [{'type': 'text', 'text': ''}], 'isError': False}
    spec = importlib.util.spec_from_file_location('network_source_support', root / 'authoring/public_publication_v1/source_support.py')
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta.resolve(strict=True))
    source = (root / 'native/public_read_transport_result.hepta').read_bytes()
    composition = json.loads((root / 'native/public_read_transport_result_composition.json').read_bytes())
    assert support.identity(source) == composition['source']
    imports = {name: composition['aliases'][name] for name in ('load', 'get', 'put')}
    constants = {'INVALID': 0xffffffff, 'SHORT': 0xfffffffe, 'MAXIMUM_WIRE': 1024 * 1024,
                 'ERROR_SIZE': len(ERROR), 'EMPTY_ENVELOPE': len(envelope),
                 'REQUEST': support.WORD('NINJQ001'), 'MESSAGE': support.WORD('HRCFGM01'),
                 'GROW': support.WORD('HGRWS002')}
    pseudo = (HERE / 'result.pseudo').read_text()
    pseudo += '\n\ndef error(o:mutbuf) -> u64:\n'
    pseudo += ''.join(f'    store(o,{32 + index},{value})\n' for index, value in enumerate(ERROR))
    pseudo += '    return 0\n'
    raw, names, proof = support.compile_new(api, source, imports, pseudo, constants, 'runtime_network_result_v1')
    proof.update(schema='hepta.runtime.network-inspect-result.author.v1', aliases=names,
                 original_path='src/mcp/runtime/inspection_result.rs', original=support.identity(original),
                 author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(pseudo.encode()),
                 constants=constants, empty_native_sdk_envelope=envelope.decode(),
                 input_domain='complete compact canonical JSON Value from the existing native Value owner',
                 native_executed=False, public_route_qualified=False, whole_runtime_replaced=False,
                 production_activated=False, old_stack_removal_qualified=False)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'public_network_result_v1.hepta').write_bytes(raw)
    (args.output / 'public_network_result_v1_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({'source': proof['source'], 'functions': proof['functions'],
                      'blocks': proof['blocks'], 'operations': proof['operations']}, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
