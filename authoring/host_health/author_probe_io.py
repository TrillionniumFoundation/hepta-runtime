#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive the health probe policy while retaining nine exact SSH functions."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import sys
HERE = Path(__file__).resolve().parent
SHA = lambda b: hashlib.sha256(b).hexdigest()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['runtime', 'hepta', 'output']:
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    runtime = a.runtime.resolve(strict=True)
    spec = importlib.util.spec_from_file_location('health_probe_support', runtime / 'authoring/public_publication_v1/source_support.py')
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(a.hepta)
    Builder, compact, total_functions, assemble, render = api
    source = runtime / 'native/ssh_capture_io.hepta'
    original = source.read_bytes()
    assert SHA(original) == 'd703b52577d4e6bc16a4c5a4ae68d72576fbb4b185a0775af6dcaa240e79299d'
    before = assemble(original).as_dict()
    old = {f['name']: f for f in before['functions']}
    names = json.loads((runtime / 'native/ssh_capture_io_composition.json').read_bytes())['names']
    constants = dict(COMMAND=3544408005372302152, REQUEST=3544422307714061128,
        WORK=3544424506737316680, INVALID=0xffffffff, SHORT=0xfffffffe,
        ERRBASE=(1 << 64) - 4095)
    pseudo = (HERE / 'probe_io.pseudo').read_text()
    nodes = support.parsed_nodes(pseudo, constants)
    signatures = {name: support.signature(old[index]) for name, index in names.items()}
    total = total_functions(nodes)
    replacements = {}
    for node in nodes:
        b = Builder(node, names, signatures, total)
        b.statements(node.body)
        replacements[names[node.name]] = dict(name=names[node.name],
            params=[b.param(v) for v in b.params], returns=[b.returns],
            effects=['read', 'write', 'trap'], entry='b0', blocks=b.blocks)
    assert set(replacements) == {'f0', 'f1', 'f7'}
    document = compact(dict(schema='hepta.hia.program.v8', module='runtime_host_health_probe_io',
        functions=[replacements.get(f['name'], f) for f in before['functions']]))
    document['functions'] = [f if f['name'] in replacements else old[f['name']] for f in document['functions']]
    retained = {f['name']: dict(ast_sha256=SHA(support.CANON(f))) for f in document['functions'] if f['name'] not in replacements}
    for f in document['functions']:
        if f['name'] in retained:
            assert f == old[f['name']]
    restored = dict(document, module=before['module'], functions=[old[f['name']] for f in document['functions']])
    assert restored == before
    raw, stats = support.checked_program(api, document)
    out = a.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    proof = dict(schema='hepta.runtime.host-health-probe-io.author.v1',
        source=support.identity(raw), **stats, names=names, constants=constants,
        original_source=support.identity(original), replaced_functions=sorted(replacements),
        original_replaced_functions={n: old[n] for n in sorted(replacements)},
        unchanged_functions_inverse_ast_exact=retained, whole_source_inverse_ast_exact=True,
        author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(pseudo.encode()),
        original_health=support.identity((runtime / 'src/mcp/runtime/health.rs').read_bytes()),
        capture_limit=257, stdin='null', stderr='null', timeout_starts_after_actual_spawn=True,
        deadline_and_capture_owned_by_hia=True, native_executed=False,
        actual_probe_qualified=False, public_route_qualified=False)
    (out / 'host_health_probe_io.hepta').write_bytes(raw)
    (out / 'host_health_probe_io_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps(dict(source=proof['source'], **stats, retained_functions=len(retained))))

if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
