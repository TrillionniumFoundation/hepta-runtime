#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the complete typed process_list_page cursor decoder as HIA Core."""
from __future__ import annotations
import argparse
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
SEED = b'''hia-asm.v1 hepta.hia.program.v8 cursor_source_schema
fn f0(v0:readbuf,v1:mutbuf,v2:mutbuf) -> (u32) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:mutbuf,v2:mutbuf)
  v3:u32 = const() {"value":0}
  ret(v3)
end
'''


def derive(runtime: Path, hepta: Path):
    support_path = runtime / 'authoring/public_publication_v1/source_support.py'
    raw = support_path.read_bytes()
    spec = importlib.util.spec_from_file_location('process_page_cursor_author_support', support_path)
    support = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(support_path), 'exec', dont_inherit=True), support.__dict__)
    pseudo = (HERE / 'cursor.pseudo').read_bytes()
    constants = {'INVALID': 0xffffffff, 'SMALL': 0xfffffffe,
                 'REQUEST': support.WORD('PJPCQ001'), 'RESPONSE': support.WORD('PJPCR001'),
                 'PENDING': support.WORD('pending:'), 'CAPTURE': support.WORD('capture-')}
    source, aliases, proof = support.compile_new(support.tools(hepta), SEED, {},
        pseudo.decode(), constants, 'runtime_process_list_page_cursor_v1')
    proof.update(schema='hepta.runtime.process-list-page-cursor.v1', aliases=aliases,
        source_inputs={
            'authoring/public_process_list_page_v1/cursor.pseudo': support.identity(pseudo),
            'authoring/public_process_list_page_v1/author.py': support.identity(Path(__file__).read_bytes()),
            'authoring/public_publication_v1/source_support.py': support.identity(raw)},
        semantics='typed limit and complete strict/captured/pending cursor admission',
        predecessor_runtime_commit='2a105572947b31bf86f1d6d6adeaf6fcbadd4b25',
        original_functions=['jobs_inventory_cache::checked_cursor',
                            'jobs_inventory_cache::valid_token', 'config::valid_name'],
        error_messages={'1': 'invalid durable job inventory page',
                        '2': 'invalid inventory cursor', '3': 'invalid inventory step'},
        request_bytes=48, response_bytes=80,
        source_offsets_borrow_original_cursor=True,
        original_error_precedence_retained=True,
        native_executed=False, public_route_qualified=False,
        whole_runtime_replaced=False, production_activated=False)
    return {'process_list_page_cursor_v1.hepta': source,
            'process_list_page_cursor_v1_composition.json': support.ENCODE(proof)}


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
