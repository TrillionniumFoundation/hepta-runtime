#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the native MCP text-result serializer with the original page wire cap."""
from __future__ import annotations
import argparse
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PREFIX = b'{"resultType":"complete","content":[{"type":"text","text":"'
SUFFIX = b'"}],"isError":false}'
SEED = b'''hia-asm.v1 hepta.hia.program.v8 page_wire_source_schema
fn f0(v0:readbuf,v1:mutbuf,v2:mutbuf) -> (u32) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:mutbuf,v2:mutbuf)
  v3:u32 = const() {"value":0}
  ret(v3)
end
'''


def derive(runtime, hepta):
    path = runtime / 'authoring/public_publication_v1/source_support.py'
    raw = path.read_bytes()
    spec = importlib.util.spec_from_file_location('process_page_wire_author_support', path)
    support = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), support.__dict__)
    pseudo = (HERE / 'wire.pseudo').read_bytes()
    text = pseudo.decode() + '\ndef prefix(o:mutbuf) -> u64:\n'
    text += ''.join('    store(o,' + str(i) + ',' + str(c) + ')\n' for i, c in enumerate(PREFIX))
    text += '    return 0\n\ndef suffix(o:mutbuf,at:u64) -> u64:\n'
    text += ''.join('    store(o,at+' + str(i) + ',' + str(c) + ')\n' for i, c in enumerate(SUFFIX))
    text += '    return 0\n'
    source, aliases, proof = support.compile_new(support.tools(hepta), SEED, {}, text,
        {'PREFIX_SIZE': len(PREFIX), 'SUFFIX_SIZE': len(SUFFIX),
         'TOO_LARGE': 0xfffffffd, 'SMALL': 0xfffffffe}, 'runtime_process_list_page_wire_v1')
    proof.update(schema='hepta.runtime.process-list-page-wire.v1', aliases=aliases,
        source_inputs={
            'authoring/public_process_list_page_v1/wire.pseudo': support.identity(pseudo),
            'authoring/public_process_list_page_v1/author_wire.py': support.identity(Path(__file__).read_bytes()),
            'authoring/public_publication_v1/source_support.py': support.identity(raw)},
        wire_limit=65536, source_semantics='UTF-8 text from the existing typed JSON renderer',
        original_expression='serde_json::to_vec(CallToolResult::success(vec![ContentBlock::text(text)]))',
        original_error_order='page wire budget before output capacity; all refusals preserve output',
        runtime_original='2a105572947b31bf86f1d6d6adeaf6fcbadd4b25',
        native_executed=False, public_route_qualified=False, whole_runtime_replaced=False)
    return {'process_list_page_wire_v1.hepta': source,
            'process_list_page_wire_v1_composition.json': support.ENCODE(proof)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    generated = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in generated.items():
        (args.output / name).write_bytes(raw)
    import hashlib
    print(json.dumps({name: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
                      for name, raw in generated.items()}, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
