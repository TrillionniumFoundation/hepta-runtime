#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author and compile private network text and fixed-command HIA components."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')

import argparse
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'compiler', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    root = args.runtime.resolve(strict=True)
    hepta = args.hepta.resolve(strict=True)
    compiler = args.compiler.resolve(strict=True)
    sys.path.insert(0, str(HERE))
    from reference import load_reference, identity
    original = root.parent / 'src/mcp/runtime/inspect.rs'
    reference = load_reference(original)
    assert identity(compiler.read_bytes()) == {'bytes': 646696, 'sha256': '6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3'}
    spec = importlib.util.spec_from_file_location('network_source_support', root / 'authoring/public_publication_v1/source_support.py')
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(hepta)
    source = (root / 'native/public_read_transport_result.hepta').read_bytes()
    composition = json.loads((root / 'native/public_read_transport_result_composition.json').read_bytes())
    assert support.identity(source) == composition['source']
    imports = {name: composition['aliases'][name] for name in ('load', 'put')}
    captured = {path: path.read_bytes() for path in (Path(__file__), HERE / 'reference.py', HERE / 'text.pseudo', HERE / 'catalog.pseudo', original, compiler)}
    args.output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(hepta))
    from tools.qualify_hia_selfhost import compile_stage
    members = {}
    for name in ('text', 'catalog'):
        pseudo = (HERE / (name + '.pseudo')).read_text()
        if name == 'catalog':
            pseudo += '\n\ndef catalog_size(platform:u64,selector:u64) -> u64:\n'
            for platform, records in reference['catalog'].items():
                for index, record in enumerate(records):
                    size = 9 + len(record['key'].encode()) + sum(9 + len(arg.encode()) for arg in record['argv'])
                    pseudo += f'    if platform=={platform} and selector=={index}:\n        return {size}\n'
            pseudo += '    return 0\n\ndef catalog_count(platform:u64,selector:u64) -> u64:\n'
            for platform, records in reference['catalog'].items():
                for index, record in enumerate(records):
                    pseudo += f'    if platform=={platform} and selector=={index}:\n        return {len(record["argv"])}\n'
            pseudo += '    return 0\n\ndef emit_catalog(o:mutbuf,platform:u64,selector:u64) -> u64:\n'
            for platform, records in reference['catalog'].items():
                for index, record in enumerate(records):
                    pseudo += f'    if platform=={platform} and selector=={index}:\n'
                    at = 64
                    for arg in [record['key'], *record['argv']]:
                        data = arg.encode()
                        pseudo += f'        put(o,{at},{len(data)})\n'
                        at += 8
                        for value in data + b'\0':
                            pseudo += f'        store(o,{at},{value})\n'
                            at += 1
                    pseudo += f'        return {at}\n'
            pseudo += '    return 0\n'
        constants = {'INVALID': 0xffffffff, 'SHORT': 0xfffffffe, 'MAXIMUM': 0xffff0000,
                     'REQUEST': support.WORD('NINTQ001' if name == 'text' else 'NINCPQ01'),
                     'RESULT': support.WORD('NINTR001' if name == 'text' else 'NINCPR01'),
                     'GROW': support.WORD('HGRWS002')}
        raw, aliases, proof = support.compile_new(api, source, imports, pseudo, constants, 'runtime_network_collector_' + name + '_v1')
        proof.update(schema='hepta.runtime.network-collector.' + name + '.author.v1', aliases=aliases,
                     author=identity(Path(__file__).read_bytes()), reference_module=identity((HERE / 'reference.py').read_bytes()),
                     pseudo=identity(pseudo.encode()), original=reference['original'], network_code=reference['network_code'],
                     constants=constants, native_executed=False, public_route_registered=False,
                     remote_collection_qualified=False, compiler_development_only=True,
                     whole_runtime_replaced=False, production_activated=False, old_stack_removal_qualified=False)
        if name == 'text':
            proof.update(input_domain='complete strict UTF-8 text, prior OS decoding outside this component',
                         operations=['Python strip bytes', 'Python strip then canonical JSON string', 'canonical JSON string without strip'],
                         python_json_loads_fallback_implemented=False, workspace_untouched=True)
        else:
            proof.update(catalog=reference['catalog'], command_timeout_seconds=10,
                         body_records='original output field name followed by fixed argv',
                         actual_platform_detection_implemented=False, command_execution_implemented=False)
        hia = args.output / ('network_' + name + '_v1.hepta')
        hia.write_bytes(raw)
        (args.output / ('network_' + name + '_v1_composition.json')).write_bytes(support.ENCODE(proof))
        image, receipt = compile_stage(args.output, name, compiler, raw)
        assert receipt['status'] == 'returned' and receipt['abi_status'] == 0 and receipt['source_unchanged']
        assert receipt['forbidden_compiler_modules_loaded'] == []
        members[name] = {'source': str(hia.resolve()), 'source_identity': identity(raw),
                         'image': str(image.resolve()), 'image_identity': identity(image.read_bytes()), 'receipt': receipt}
        print(json.dumps({'compiled': name, **members[name]['source_identity'], 'image': members[name]['image_identity']}, sort_keys=True), flush=True)
    for path, raw in captured.items():
        assert path.read_bytes() == raw
    report = {'schema': 'hepta.runtime.network-collector.development-build.v1', 'status': 'BUILD_ONLY',
              'members': members, 'compiler': str(compiler), 'compiler_identity': identity(compiler.read_bytes()),
              'original': reference['original'], 'network_code': reference['network_code'], 'catalog': reference['catalog'],
              'inputs': {str(path): identity(raw) for path, raw in captured.items()},
              'compiler_development_only': True, 'public_route_registered': False,
              'native_remote_collection_qualified': False, 'whole_runtime_replaced': False,
              'production_activated': False, 'old_stack_removal_qualified': False}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
