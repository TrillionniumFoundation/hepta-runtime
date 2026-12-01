#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the closed read-only owner emitter; assembly is an independent oracle."""
from pathlib import Path
import argparse
import importlib.util
import json
import sys

sys.dont_write_bytecode = True
ROLES = ['create', 'step', 'state', 'result', 'read_text', 'destroy']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    spec = importlib.util.spec_from_file_location('rea_verify_support', root / 'authoring/public_publication_v1/source_support.py')
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta.resolve(strict=True))
    mechanical = (root / 'scripts/rea_public_verify_engine.S').read_bytes()
    code_raw = (root / 'scripts/rea_public_verify_code.json').read_bytes()
    bound = json.loads(code_raw)
    raw = bytes.fromhex(bound['flat_hex'])
    support.require(bound['source'] == support.identity(mechanical), 'closed mechanical source identity')
    support.require(bound['flat'] == support.identity(raw), 'complete mechanical image identity')
    support.require(bound['reference_executed'] is False and bound['relocations'] == [], 'independent assembler reference must not execute')
    support.require(set(bound['exports']) == {'rea_public_verify_' + role for role in ROLES}, 'closed mechanical entry set')
    entries = [bound['exports']['rea_public_verify_' + role] for role in ROLES]
    support.require(entries == sorted(set(entries)) and entries[0] == 0 and entries[-1] < len(raw), 'closed actual entry offsets')
    header = 8 * (5 + len(entries))
    lines = [
        'def entry(s:readbuf, o:mutbuf, w:mutbuf) -> u32:',
        '    if length(s) != 24:', '        return INVALID',
        '    if load(s, 0) != REQUEST or load(s, 8) != 1 or load(s, 16) != 0:', '        return INVALID',
        '    if length(o) < TOTAL:', '        return CAPACITY',
        '    put(o, 0, RESPONSE)', '    put(o, 8, 1)',
        '    put(o, 16, HEADER)', '    put(o, 24, FLAT)',
    ]
    for index, entry in enumerate(entries):
        lines.append('    put(o, ' + str(32 + 8 * index) + ', ' + str(entry) + ')')
    lines.append('    put(o, ' + str(header - 8) + ', 0)')
    chunks = [raw[offset:offset + 384] for offset in range(0, len(raw), 384)]
    for index in range(len(chunks)):
        lines.append('    emit_' + str(index) + '(o)')
    lines.append('    return TOTAL')
    for index, chunk in enumerate(chunks):
        lines.extend(['', 'def emit_' + str(index) + '(o:mutbuf) -> u64:'])
        for offset in range(0, len(chunk), 8):
            part = chunk[offset:offset + 8]
            position = header + index * 384 + offset
            if len(part) == 8:
                lines.append('    put(o, ' + str(position) + ', ' + str(int.from_bytes(part, 'little')) + ')')
            else:
                for sub, value in enumerate(part):
                    lines.append('    store(o, ' + str(position + sub) + ', ' + str(value) + ')')
        lines.append('    return 0')
    constants = dict(INVALID=0xffffffff, CAPACITY=0xfffffffe, HEADER=header, FLAT=len(raw), TOTAL=header + len(raw),
                     REQUEST=support.WORD('HRRVPQ01'), RESPONSE=support.WORD('HRRVPK01'))
    source = (root / 'native/binary_codec.hepta').read_bytes()
    hia, names, proof = support.compile_new(api, source, {'load': 'f13', 'put': 'f22'}, '\n'.join(lines) + '\n', constants, 'runtime_public_rea_verify_engine_packer')
    proof.update(schema='hepta.runtime.public-rea-verify.owner-emitter.v1', aliases=names,
                 mechanical_source=support.identity(mechanical), code_binding=support.identity(code_raw),
                 flat=support.identity(raw), roles=ROLES, entries=entries, header_bytes=header,
                 request_magic='HRRVPQ01', response_magic='HRRVPK01',
                 assembler_used_in_product_construction=False, reference_executed=False,
                 readonly_unique_json_owner=True, public_route_qualified=False)
    out = args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    (out / 'public_rea_verify_engine_packer.hepta').write_bytes(hia)
    (out / 'public_rea_verify_engine_packer_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({key: proof[key] for key in ('source', 'functions', 'blocks', 'operations')}), flush=True)


if __name__ == '__main__':
    main()
