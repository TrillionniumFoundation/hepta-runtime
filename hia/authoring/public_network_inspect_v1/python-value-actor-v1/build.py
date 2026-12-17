#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build a private HIA continuation owner for the network Value data chain."""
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
    for name in ('runtime', 'hepta', 'compiler', 'classifier_owner', 'output'):
        parser.add_argument('--' + name.replace('_', '-'), type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    for name in ('runtime', 'hepta', 'compiler', 'classifier_owner'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    here = Path(__file__).resolve().parent
    inputs = {}

    def read(path):
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        assert path not in inputs or inputs[path] == raw
        inputs[path] = raw
        return raw

    author = read(Path(__file__))
    pseudo = read(here / 'actor.pseudo')
    support_path = args.runtime / 'authoring/public_publication_v1/source_support.py'
    assert identity(read(support_path)) == {'bytes': 10613, 'sha256': '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'}
    classifier = read(args.classifier_owner)
    assert identity(classifier) == {'bytes': 75812, 'sha256': 'b6af3381a8fab306c150f4207fa4efbc59bb58000032389a2d1e640eae573bcc'}
    composition_raw = read(args.classifier_owner.with_name('network_python_json_classifier_v1_composition.json'))
    assert identity(composition_raw) == {'bytes': 3445, 'sha256': 'ef90e54749ea6ae359ba90b4f9b9914983482f65bdf4ffd713157eec64f3db21'}
    composition = json.loads(composition_raw)
    assert identity(read(args.compiler)) == {'bytes': 646696, 'sha256': '6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3'}
    spec = importlib.util.spec_from_file_location('network_python_value_actor_support', support_path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta)
    imports = {name: composition['aliases'][name] for name in ('load', 'get', 'put', 'utf8_width')}
    assert imports == {'load': 'f16', 'get': 'f12', 'put': 'f17', 'utf8_width': 'f14'}
    constants = {'INVALID': 0xffffffff, 'SHORT': 0xfffffffe, 'WORKSPACE_SHORT': 0xfffffffd,
                 'MAXIMUM': 0xffff0000, 'NEXT': 0xffffffc0, 'GROW_CODE': 0xffffffd0,
                 **{name: support.WORD(value) for name, value in {
                     'REQUEST': 'NINVAQ01', 'RESPONSE': 'NINVAR01', 'WORK': 'NINVAW01',
                     'CLASSIFIER_REQUEST': 'NINPYQ01', 'CLASSIFIER_RESULT': 'NINPYR01',
                     'TEXT_REQUEST': 'NINTQ001', 'TEXT_RESULT': 'NINTR001',
                     'WIRE_REQUEST': 'NINPVQ01', 'VALUE_REQUEST': 'HPYJSQ01',
                     'VALUE_RESULT': 'HPYJSR01', 'GROW': 'HGRWS002'}.items()}}
    source, aliases, proof = support.compile_new(api, classifier, imports, pseudo.decode(), constants,
                                                'runtime_network_python_value_actor_v1')
    proof.update(schema='hepta.runtime.network-python-value-actor.author.v1', aliases=aliases,
                 author=identity(author), pseudo=identity(pseudo), constants=constants,
                 imported_composition=identity(composition_raw), producer_support=identity(inputs[support_path]),
                 child_roles={'1': 'fixed native Python JSON classifier', '2': 'fixed native text quote op3',
                              '3': 'fixed native strict UTF8 to UTF32 Value request', '4': 'fixed native Value op3'},
                 integer_digit_limit=4300, no_os_commands_or_ssh=True, pure_data_children_only=True,
                 active_sequence_exhaustion_closes_as_unclassified=True, terminal_reason_offset=32,
                 final_available_sequence_can_complete_value=True,
                 native_executed=False, compiler_development_only=True, public_route_registered=False,
                 original_resource_exception_policy_qualified=False, native_remote_collection_qualified=False,
                 production_activated=False, whole_runtime_replaced=False, old_stack_removal_qualified=False,
                 complete_transitive_dependency_seal=False)
    args.output.mkdir(parents=True, exist_ok=False)
    source_path = args.output / 'network_python_value_actor_v1.hepta'
    source_path.write_bytes(source)
    (args.output / 'network_python_value_actor_v1_composition.json').write_bytes(support.ENCODE(proof))
    sys.path.insert(0, str(args.hepta))
    from tools.qualify_hia_selfhost import compile_stage
    image, receipt = compile_stage(args.output, 'actor', args.compiler, source)
    assert receipt['status'] == 'returned' and receipt['abi_status'] == 0 and receipt['source_unchanged']
    assert receipt['forbidden_compiler_modules_loaded'] == []
    for path, raw in inputs.items():
        assert path.read_bytes() == raw
    report = {'schema': 'hepta.runtime.network-python-value-actor.development-build.v1', 'status': 'BUILD_ONLY',
              'source': str(source_path.resolve()), 'source_identity': identity(source),
              'image': str(image.resolve()), 'image_identity': identity(image.read_bytes()), 'receipt': receipt,
              'inputs': {str(path): identity(raw) for path, raw in inputs.items()},
              'compiler': str(args.compiler), 'compiler_identity': identity(inputs[args.compiler]),
              'complete_transitive_dependency_seal': False, 'compiler_development_only': True,
              'public_route_registered': False, 'native_remote_collection_qualified': False,
              'no_os_commands_or_ssh': True, 'production_activated': False,
              'whole_runtime_replaced': False, 'old_stack_removal_qualified': False}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('source_identity', 'image_identity')}, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
