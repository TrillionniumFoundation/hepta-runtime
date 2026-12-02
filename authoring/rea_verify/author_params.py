#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author VerifyEvidenceParams over the existing canonical typed-map policy."""
from pathlib import Path
import argparse
import importlib.util
import json
import sys

HERE = Path(__file__).resolve().parent


def generated_literals():
    values = {1: b'missing field `path`', 2: b'missing field `path`',
              3: b'invalid type: ', 4: b', expected ', 5: b'a string',
              6: b'a boolean', 7: b'string or map',
              8: b'invalid value: map, expected map with a single key',
              9: b'unit', 10: b'unknown variant `', 11: b'`, expected one of ',
              14: b'unknown field `', 15: b'`, expected `path`',
              16: b'invalid value: ', 17: b'u64', 101: b'missing field `path`'}
    text = '\ndef literal(w:mutbuf,o:mutbuf,code:u64) -> u64:\n'
    for code, raw in values.items():
        text += f'    if code=={code}:\n'
        text += ''.join(f'        emit(w,o,{byte})\n' for byte in raw)
        text += '        return 0\n'
    return text + '    return 0\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    path = root / 'authoring/public_publication_v1/source_support.py'
    spec = importlib.util.spec_from_file_location('rea_verify_params_support', path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    source = (root / 'native/file_info_params.hepta').read_bytes()
    metadata = (root / 'native/file_info_params_composition.json').read_bytes()
    assert support.SHA(source) == '244a0ff281d5c3a35464d8ad2a0b043bb3525958f82629fcc078dc7f580ae883'
    assert support.SHA(metadata) == 'c2b7bf88a0b94427e6d4c78e74485ea36468a861c6eb5a81e9d97cef27d11228'
    constants = dict(INVALID=0xffffffff, CAPACITY=0xfffffffe,
                     MAXIMUM=(1 << 64) - 1, META=65536,
                     REQUEST=support.WORD('HREVPP01'), RESPONSE=support.WORD('HREVPR01'))
    pseudo = (HERE / 'params.pseudo').read_text() + generated_literals()
    raw, aliases, proof = support.compile_delta(
        support.tools(args.hepta), source, json.loads(metadata)['aliases'],
        pseudo, constants, 'runtime_public_rea_verify_params')
    proof.update(schema='hepta.runtime.public-rea-verify-params.author.v1', aliases=aliases,
                 baseline=support.identity(source), baseline_composition=support.identity(metadata),
                 original=support.identity((root / 'src/mcp/rea_evidence.rs').read_bytes()),
                 author=support.identity(Path(__file__).read_bytes()),
                 pseudo=support.identity((HERE / 'params.pseudo').read_bytes()),
                 constants=constants, typed_canonical_map=True,
                 unknown_fields_ignored=True, root_value_reentry=False,
                 config_authority=False, native_executed=False,
                 original_compared=False, public_route_qualified=False)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    (output / 'public_rea_verify_params.hepta').write_bytes(raw)
    (output / 'public_rea_verify_params_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({key: proof[key] for key in ('source', 'functions', 'blocks', 'operations')}))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
