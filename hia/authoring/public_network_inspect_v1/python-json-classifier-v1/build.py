#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author a private Python JSON acceptance classifier with explicit parse policy."""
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
    for name in ('runtime', 'hepta', 'compiler', 'text_owner', 'output'):
        parser.add_argument('--' + name.replace('_', '-'), type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    here = Path(__file__).resolve().parent
    root = args.runtime.resolve(strict=True)
    hepta = args.hepta.resolve(strict=True)
    compiler = args.compiler.resolve(strict=True)
    text_owner = args.text_owner.resolve(strict=True)
    raw = text_owner.read_bytes()
    assert identity(raw) == {'bytes': 27438, 'sha256': '57cf0b3545ad7cd48ad0620a05da0b71d7a8528f6fe01e33269b275047b2a86e'}
    composition_path = text_owner.with_name('network_text_v1_composition.json')
    composition_raw = composition_path.read_bytes()
    assert identity(composition_raw) == {'bytes': 2308, 'sha256': '870f623547aaf56bf48fa344522bb4c555105a86658fe6ebe48086dbfdeff612'}
    composition = json.loads(composition_raw)
    assert composition['source'] == identity(raw)
    support_path = root / 'authoring/public_publication_v1/source_support.py'
    support_raw = support_path.read_bytes()
    assert identity(support_raw) == {'bytes': 10613, 'sha256': '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'}
    spec = importlib.util.spec_from_file_location('json_classifier_source_support', support_path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(hepta)
    imports = {name: composition['aliases'][name] for name in ('load', 'put', 'utf8_width', 'python_space')}
    assert imports == {'load': 'f7', 'put': 'f8', 'utf8_width': 'f2', 'python_space': 'f3'}
    pseudo = (here / 'classifier.pseudo').read_text()
    inputs = {Path(__file__).resolve(): Path(__file__).read_bytes(), here / 'classifier.pseudo': pseudo.encode(),
              text_owner: raw, composition_path: composition_raw, support_path: support_raw,
              compiler: compiler.read_bytes()}
    constants = {'INVALID': 0xffffffff, 'SHORT': 0xfffffffe, 'MAXIMUM': 0xffff0000,
                 'REQUEST': support.WORD('NINPYQ01'), 'RESULT': support.WORD('NINPYR01'),
                 'GROW': support.WORD('HGRWS002'), 'INFINITY': support.WORD('Infinity')}
    authored, aliases, proof = support.compile_new(api, raw, imports, pseudo, constants, 'runtime_network_python_json_classifier_v1')
    proof.update(schema='hepta.runtime.network-python-json-classifier.author.v1', aliases=aliases,
                 author=identity(Path(__file__).read_bytes()), pseudo=identity(pseudo.encode()), constants=constants,
                 imported_composition=identity(composition_raw), producer_support=identity(support_raw),
                 complete_transitive_dependency_seal=False,
                 input_domain='complete strict UTF-8 command text with explicit integer conversion policy and bounded native working stack',
                 policy_fields=['maximum integer digit conversion, zero means unlimited', 'maximum native open JSON containers; exhaustion is unclassified, never Python fallback'],
                 semantic_scope='bounded Python JSON grammar and integer-digit acceptance; accepted integer -0 normalization; explicit depth-capacity refusal',
                 result_status={'0': 'accepted bounded grammar', '1': 'syntax or integer-digit fallback', '2': 'unclassified at native depth capacity'},
                 original_resource_exception_policy_implemented=False,
                 nonfinite_flag_scope='observed token only; duplicate keys may erase nonfinite values',
                 python_value_construction_implemented=False, actual_remote_decoder_profile_qualified=False,
                 native_executed=False, public_route_registered=False, compiler_development_only=True,
                 whole_runtime_replaced=False, production_activated=False, old_stack_removal_qualified=False)
    args.output.mkdir(parents=True, exist_ok=False)
    source = args.output / 'network_python_json_classifier_v1.hepta'
    source.write_bytes(authored)
    (args.output / 'network_python_json_classifier_v1_composition.json').write_bytes(support.ENCODE(proof))
    assert identity(compiler.read_bytes()) == {'bytes': 646696, 'sha256': '6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3'}
    sys.path.insert(0, str(hepta))
    from tools.qualify_hia_selfhost import compile_stage
    image, receipt = compile_stage(args.output, 'classifier', compiler, authored)
    assert receipt['status'] == 'returned' and receipt['abi_status'] == 0 and receipt['source_unchanged']
    assert receipt['forbidden_compiler_modules_loaded'] == []
    for path, observed in inputs.items():
        assert path.read_bytes() == observed
    report = {'schema': 'hepta.runtime.network-python-json-classifier.development-build.v1', 'status': 'BUILD_ONLY',
              'source': str(source.resolve()), 'source_identity': identity(authored),
              'image': str(image.resolve()), 'image_identity': identity(image.read_bytes()), 'receipt': receipt,
              'compiler': str(compiler), 'compiler_identity': identity(compiler.read_bytes()),
              'inputs': {str(path): identity(observed) for path, observed in inputs.items()},
              'complete_transitive_dependency_seal': False,
              'compiler_development_only': True, 'public_route_registered': False,
              'native_remote_collection_qualified': False, 'whole_runtime_replaced': False,
              'production_activated': False, 'old_stack_removal_qualified': False}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'source': report['source_identity'], 'image': report['image_identity']}, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
