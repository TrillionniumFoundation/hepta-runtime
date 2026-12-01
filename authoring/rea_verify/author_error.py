#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the original public REA file/parse errors with retained errno spelling."""
from pathlib import Path
import argparse
import importlib.util
import json
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TEXT = {
    1: 'REA native inspection requires an absolute local path',
    2: 'REA inspection denied: no controller workspace roots configured',
    3: 'REA inspection denied: configured workspace root must be absolute',
    4: 'REA inspection denied: parent or non-normal path component',
    5: 'REA inspection path contains NUL',
    6: 'REA inspection requires a regular file, not a workspace root',
    7: 'REA configured root contains NUL',
    8: 'REA inspection denied: path is outside controller workspace roots',
    9: 'REA private preview inode must be owned, single-linked and mode 0600',
    10: 'REA inspection denied: admitted artifact changed during read',
    11: 'cannot open configured workspace ',
    12: 'REA inspection denied: unsafe or missing directory component',
    13: 'REA inspection denied: unsafe or missing file component',
    14: 'cannot stat admitted artifact',
    15: 'REA inspection requires a regular file',
    16: 'REA inspection file exceeds 8388608 byte limit',
    19: 'REA evidence must have no duplicate JSON object keys',
}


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
    source = (root / 'native/canonical_path.hepta').read_bytes()
    original = (root / 'src/mcp/rea_files.rs').read_text()
    evidence = (root / 'src/mcp/rea_evidence.rs').read_text()
    for code, text in TEXT.items():
        anchor = ('REA inspection file exceeds {max_bytes} byte limit' if code == 16
                  else text.rstrip() if code == 11 else text)
        support.require(anchor in (evidence if code == 19 else original), 'original public error changed: ' + str(code))
    lines = ['def literal(o:mutbuf, at:u64, code:u64) -> u64:']
    for code, text in TEXT.items():
        raw = text.encode()
        lines.append('    if code == ' + str(code) + ':')
        for offset in range(0, len(raw), 8):
            part = raw[offset:offset + 8]
            if len(part) == 8:
                lines.append('        put(o, at + ' + str(offset) + ', ' + str(int.from_bytes(part, 'little')) + ')')
            else:
                for index, value in enumerate(part):
                    lines.append('        store(o, at + ' + str(offset + index) + ', ' + str(value) + ')')
        lines.append('        return ' + str(len(raw)))
    lines.append('    return 0')
    pseudo = (HERE / 'error.pseudo').read_text() + '\n' + '\n'.join(lines) + '\n'
    constants = dict(INVALID=0xffffffff, CAPACITY=0xfffffffe,
                     REQUEST=support.WORD('HREVEQ01'), RESPONSE=support.WORD('HREVER01'))
    raw, names, proof = support.compile_new(api, source, {'load': 'f18', 'put': 'f20', 'errno_text': 'f23'}, pseudo, constants, 'runtime_public_rea_verify_error')
    proof.update(schema='hepta.runtime.public-rea-verify.error-author.v1', aliases=names,
                 original_files=support.identity(original.encode()), original_evidence=support.identity(evidence.encode()),
                 public_anyhow_to_string=True, configured_root_streamed_separately=True,
                 public_route_qualified=False)
    out = args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    (out / 'public_rea_verify_error.hepta').write_bytes(raw)
    (out / 'public_rea_verify_error_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({key: proof[key] for key in ('source', 'functions', 'blocks', 'operations')}), flush=True)


if __name__ == '__main__':
    main()
