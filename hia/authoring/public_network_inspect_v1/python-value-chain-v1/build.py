#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile retained Python Value semantics and a strict UTF-8 HIA wire owner."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'compiler', 'text_owner', 'value_owner', 'value_composition', 'output'):
        parser.add_argument('--' + name.replace('_', '-'), type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    for name in ('runtime', 'hepta', 'compiler', 'text_owner', 'value_owner', 'value_composition'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    here = Path(__file__).resolve().parent
    inputs = {}

    def read(path):
        raw = path.read_bytes()
        assert path not in inputs or raw == inputs[path]
        inputs[path] = raw
        return raw

    author = read(Path(__file__).resolve())
    pseudo = read(here / 'wire.pseudo')
    support_path = args.runtime / 'authoring/public_publication_v1/source_support.py'
    assert identity(read(support_path)) == {'bytes': 10613, 'sha256': '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'}
    text = read(args.text_owner)
    assert identity(text) == {'bytes': 27438, 'sha256': '57cf0b3545ad7cd48ad0620a05da0b71d7a8528f6fe01e33269b275047b2a86e'}
    text_comp_raw = read(args.text_owner.with_name('network_text_v1_composition.json'))
    assert identity(text_comp_raw) == {'bytes': 2308, 'sha256': '870f623547aaf56bf48fa344522bb4c555105a86658fe6ebe48086dbfdeff612'}
    text_comp = json.loads(text_comp_raw)
    value = read(args.value_owner)
    assert identity(value) == {'bytes': 340459, 'sha256': '23b1f1117f15e303526402c75fa0fa43f354ac98823d1b88fe282c152be1bbc2'}
    value_comp_raw = read(args.value_composition)
    assert identity(value_comp_raw) == {'bytes': 14163, 'sha256': '92acc7e6a799fe04461a2a820c81d4e35a2f8bed4c472d1fecb74d022d3f73e6'}
    assert json.loads(value_comp_raw)['source'] == identity(value)
    assert identity(read(args.compiler)) == {'bytes': 646696, 'sha256': '6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3'}
    spec = importlib.util.spec_from_file_location('network_python_value_source_support', support_path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta)
    imports = {name: text_comp['aliases'][name] for name in ('load', 'put', 'utf8_width')}
    assert imports == {'load': 'f7', 'put': 'f8', 'utf8_width': 'f2'}
    constants = {'INVALID': 0xffffffff, 'SHORT': 0xfffffffe, 'MAXIMUM': 0xffff0000,
                 'REQUEST': support.WORD('NINPVQ01'), 'VALUE_REQUEST': support.WORD('HPYJSQ01'),
                 'GROW': support.WORD('HGRWS002')}
    wire, aliases, proof = support.compile_new(api, text, imports, pseudo.decode(), constants, 'runtime_network_python_value_wire_v1')
    proof.update(schema='hepta.runtime.network-python-value-wire.author.v1', aliases=aliases,
                 author=identity(author), pseudo=identity(pseudo), constants=constants,
                 imported_composition=identity(text_comp_raw), producer_support=identity(inputs[support_path]),
                 output='HPYJSQ01 operation 3: complete UTF-32LE primary, no auxiliary, explicit parse/dump budgets',
                 selected_value_integer_digit_limit=4300, workspace_untouched=True,
                 actual_os_decoding_qualified=False, original_resource_exception_policy_qualified=False,
                 native_executed=False, compiler_development_only=True, public_route_registered=False,
                 production_activated=False, whole_runtime_replaced=False, old_stack_removal_qualified=False,
                 complete_transitive_dependency_seal=False)
    args.output.mkdir(parents=True, exist_ok=False)
    source = args.output / 'network_python_value_wire_v1.hepta'
    source.write_bytes(wire)
    (args.output / 'network_python_value_wire_v1_composition.json').write_bytes(support.ENCODE(proof))
    sys.path.insert(0, str(args.hepta))
    from tools.qualify_hia_selfhost import compile_stage
    members = {}
    for name, raw, path in [('wire', wire, source), ('value', value, args.value_owner)]:
        image, receipt = compile_stage(args.output, name, args.compiler, raw)
        assert receipt['status'] == 'returned' and receipt['abi_status'] == 0 and receipt['source_unchanged']
        assert receipt['forbidden_compiler_modules_loaded'] == []
        members[name] = {'source': str(path.resolve()), 'source_identity': identity(raw),
                         'image': str(image.resolve()), 'image_identity': identity(image.read_bytes()), 'receipt': receipt}
    for path, raw in inputs.items():
        assert path.read_bytes() == raw
    report = {'schema': 'hepta.runtime.network-python-value.development-build.v1', 'status': 'BUILD_ONLY',
              'members': members, 'inputs': {str(path): identity(raw) for path, raw in inputs.items()},
              'retained_value_source_modified': False, 'historical_value_qualification_transferred': False,
              'compiler': str(args.compiler), 'compiler_identity': identity(inputs[args.compiler]),
              'complete_transitive_dependency_seal': False, 'compiler_development_only': True,
              'public_route_registered': False, 'native_remote_collection_qualified': False,
              'production_activated': False, 'whole_runtime_replaced': False, 'old_stack_removal_qualified': False}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({name: {key: member[key] for key in ('source_identity', 'image_identity')} for name, member in members.items()}, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
