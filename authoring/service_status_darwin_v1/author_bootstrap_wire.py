#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Keep the complete service wire and add an explicit platform bootstrap.

The Linux command remains byte-identical. Darwin only changes the unsupported
GNU append flag to the shell's append descriptor; full-block reads, exact byte
counts, private installation and original stdin ownership are retained.
"""
from pathlib import Path
import argparse
import ast
import importlib.util
import json
import sys

HERE = Path(__file__).resolve().parent


def literals(runtime):
    source = runtime / 'authoring/public_read/bootstrap.pseudo'
    node = ast.parse(source.read_text()).body[0]
    assert isinstance(node, ast.FunctionDef) and node.name == 'literal'
    values = {}
    for branch in node.body:
        if not isinstance(branch, ast.If):
            continue
        raw = b''
        for statement in branch.body:
            if isinstance(statement, ast.Expr):
                call = statement.value
                assert call.func.id in ('emit', 'emit_word')
                raw += call.args[2].value.to_bytes(8 if call.func.id == 'emit_word' else 1, 'little')
        values[branch.test.comparators[0].value] = raw
    assert sorted(values) == [1, 2, 3, 4, 5, 6]
    before = b' of="$d/h" oflag=append conv=notrunc status=none'
    after = b' conv=notrunc status=none >>"$d/h"'
    assert values[4].count(before) == 1
    values[7] = values[4].replace(before, after, 1)
    assert values[7].replace(after, before, 1) == values[4]
    lines = ['def bootstrap_literal(o:mutbuf,w:mutbuf,code:u64) -> u64:']
    for code, raw in values.items():
        lines.append(f'    if code=={code}:')
        end = len(raw) // 8 * 8
        for at in range(0, end, 8):
            lines.append(f'        bootstrap_emit_word(o,w,{int.from_bytes(raw[at:at+8], "little")})')
        for byte in raw[end:]:
            lines.append(f'        bootstrap_emit(o,w,{byte})')
        lines.append('        return 0')
    lines.append('    return 0')
    return '\n'.join(lines) + '\n', values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    spec = importlib.util.spec_from_file_location('darwin_wire_source_support',
        root / 'authoring/public_publication_v1/source_support.py')
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    previous = HERE / 'retained/public_service_wire.hepta'
    previous_proof = HERE / 'retained/public_service_wire_composition.json'
    source = previous.read_bytes()
    composition = json.loads(previous_proof.read_bytes())
    assert support.identity(source) == composition['source']
    generated, values = literals(root)
    pseudo = (HERE / 'bootstrap_wire.pseudo').read_text() + '\n' + generated
    imports = {'wire_entry': 'f0', **{name: composition['aliases'][name] for name in ('load', 'get', 'put')}}
    constants = {'BOOT_REQUEST': support.WORD('HSSBQ001'), 'BOOT_RESPONSE': support.WORD('HSSBR001')}
    raw, names, proof = support.compile_new(support.tools(args.hepta), source,
        imports, pseudo, constants, 'runtime_service_platform_wire')
    proof.update(schema='hepta.runtime.service-platform-wire.author.v1', aliases=names,
        constants=constants, baseline=support.identity(source),
        author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo.encode()),
        literal_source=support.identity((root / 'authoring/public_read/bootstrap.pseudo').read_bytes()),
        linux_literals={str(k): support.identity(v) for k, v in values.items() if k <= 6},
        linux_bootstrap_text_unchanged=True, complete_original_wire_imported=True,
        darwin_remainder_before=values[4].decode(), darwin_remainder_after=values[7].decode(),
        original_fullblock_counts_and_stdin_ownership=True,
        input_kind_field=16, helper_kinds={'1': 'Linux x86-64', '2': 'Darwin arm64'},
        shared_bootstrap_slot_79_unchanged=True, service_wire_slot=123,
        public_route_qualified=False, native_executed=False, whole_runtime_replaced=False)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'public_service_wire.hepta').write_bytes(raw)
    (args.output / 'public_service_wire_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({key: proof[key] for key in ('source', 'functions', 'blocks', 'operations')}, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
