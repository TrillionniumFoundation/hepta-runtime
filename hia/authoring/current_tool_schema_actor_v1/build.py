#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build a private HIA continuation for the fixed current Runtime schema kernels."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

CATALOG = 'ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29'
CHILD_BUILD = {'bytes': 18414, 'sha256': 'de1b598e972eac3d34efe3cd484e7e12043a0337d355eaa7642c05bbfe1dba38'}
CHILDREN = {
    "input_io": {
        "selector": 1,
        "source_identity": {
            "bytes": 259342,
            "sha256": "ecd6de70148de7b1e9baee2443441c041ef610d78c2a5ea64ed49b655de3dc0d"
        },
        "image_identity": {
            "bytes": 359855,
            "sha256": "a85ee72b514ab61fcad34327025629b3db4f8f546ff37ef0fb0fa010a38d3c6e"
        }
    },
    "input_control": {
        "selector": 2,
        "source_identity": {
            "bytes": 319354,
            "sha256": "84d2601b0f143e98e6745fc1f6aa46fadcca854e92422771771bb7cc83714eb3"
        },
        "image_identity": {
            "bytes": 445878,
            "sha256": "e244b8a62e92ecb6e6fb26cdb97e3cb9009d4c89a37a6415e6a3b83ef9af34f1"
        }
    },
    "response": {
        "selector": 3,
        "source_identity": {
            "bytes": 317741,
            "sha256": "5de174a559553b26435e4c71a714350db9ffc0b745b844b96871f8739a4e30d0"
        },
        "image_identity": {
            "bytes": 443158,
            "sha256": "ac8215e1332a3dec6c04363a3c7df3f252961b6c91139479648b1308265acdf6"
        }
    },
    "emit": {
        "selector": 4,
        "source_identity": {
            "bytes": 297783,
            "sha256": "05549dda77489f93350b2534e3636dbe94b2070232938442d45fa724e06e4d70"
        },
        "image_identity": {
            "bytes": 406594,
            "sha256": "713291bf4d616bdf29cc88eadfdc587aee05d15f7e97a3ba2a13e7ef280648dd"
        }
    },
    "verify_base": {
        "selector": 5,
        "source_identity": {
            "bytes": 323088,
            "sha256": "5ec959f26960e0c9adc15b16f8623171730d89687c5d8f3726fc8fa16153767c"
        },
        "image_identity": {
            "bytes": 438300,
            "sha256": "b4326eb7d4c5bfeeb8928e6703d9dce31d7d086a8245c1889a7b5fa8770b4549"
        }
    },
    "verify_typed": {
        "selector": 6,
        "source_identity": {
            "bytes": 150104,
            "sha256": "600bdc933e566875d7bf300513a79169380f453b80802f8a84e1e2e1fd23ef5b"
        },
        "image_identity": {
            "bytes": 205530,
            "sha256": "f76e558a3600efd21bbfa71dadbc7edee05e504da9a17511f86d3022cc700a2f"
        }
    },
    "verify_legacy": {
        "selector": 7,
        "source_identity": {
            "bytes": 340045,
            "sha256": "d68712c44242d3f11c21af53a5da4360993324d2b377264acf8d7aca77b42e76"
        },
        "image_identity": {
            "bytes": 469018,
            "sha256": "0c4640be148d5dbf345f38338b259e5d11b788dc604fa94d16976afaba1a1113"
        }
    }
}

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'compiler', 'helper_owner', 'children_build', 'output'):
        parser.add_argument('--' + name.replace('_', '-'), type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    for name in ('runtime', 'hepta', 'compiler', 'helper_owner', 'children_build'):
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
    helper = read(args.helper_owner)
    assert identity(helper) == {'bytes': 75812, 'sha256': 'b6af3381a8fab306c150f4207fa4efbc59bb58000032389a2d1e640eae573bcc'}
    helper_composition = read(args.helper_owner.with_name('network_python_json_classifier_v1_composition.json'))
    assert identity(helper_composition) == {'bytes': 3445, 'sha256': 'ef90e54749ea6ae359ba90b4f9b9914983482f65bdf4ffd713157eec64f3db21'}
    assert identity(read(args.compiler)) == {'bytes': 646696, 'sha256': '6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3'}
    child_build_raw = read(args.children_build)
    assert identity(child_build_raw) == CHILD_BUILD
    child_build = json.loads(child_build_raw)
    assert child_build['status'] == 'BUILD_ONLY' and set(child_build['members']) == set(CHILDREN)
    bindings = {}
    for name, expected in CHILDREN.items():
        member = child_build['members'][name]
        assert member['source_identity'] == expected['source_identity']
        assert member['image_identity'] == expected['image_identity']
        assert identity(read(Path(member['source']))) == expected['source_identity']
        assert identity(read(Path(member['image']))) == expected['image_identity']
        receipt = member['receipt']
        assert receipt['status'] == 'returned' and receipt['abi_status'] == 0 and receipt['source_unchanged']
        assert receipt['forbidden_compiler_modules_loaded'] == []
        bindings[name] = dict(expected, source=member['source'], image=member['image'])
    spec = importlib.util.spec_from_file_location('current_schema_actor_support', support_path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta)
    composition = json.loads(helper_composition)
    imports = {name: composition['aliases'][name] for name in ('load', 'get', 'put')}
    assert imports == {'load': 'f16', 'get': 'f12', 'put': 'f17'}
    constants = {'INVALID': 0xffffffff, 'SHORT': 0xfffffffe, 'WORKSPACE_SHORT': 0xfffffffd,
                 'MAXIMUM': 0xfffeffff,
                 **{name: support.WORD(text) for name, text in
                    {'REQUEST': 'HCSAQ001', 'RESPONSE': 'HCSAR001', 'WORK': 'HCSAW001'}.items()}}
    for index in range(8):
        constants['CATALOG' + str(index)] = int.from_bytes(CATALOG.encode()[index*8:index*8+8], 'little')
    for name, member in bindings.items():
        selector = member['selector']
        for label, field in [('SOURCE', 'source_identity'), ('IMAGE', 'image_identity')]:
            raw = bytes.fromhex(member[field]['sha256'])
            for index in range(4):
                constants['CHILD' + str(selector) + '_' + label + str(index)] = int.from_bytes(raw[index*8:index*8+8], 'little')
    source, aliases, proof = support.compile_new(api, helper, imports, pseudo.decode(), constants,
                                                'runtime_current_schema_actor_v1')
    proof.update(schema='hepta.runtime.current-tool-schema-actor.author.v1', aliases=aliases,
                 author=identity(author), pseudo=identity(pseudo), constants=constants,
                 imported_composition=identity(helper_composition), producer_support=identity(inputs[support_path]),
                 children_build=CHILD_BUILD, child_bindings=bindings, catalog_sha256=CATALOG,
                 verify_composition='all three fixed kernels receive the same original JSON; all codes must be zero',
                 same_json_bytes_retained_in_actor_workspace=True, child_capacity_selection_in_hia=True,
                 child_output_maximum=1048576, child_workspace_maximum=16777216,
                 sequence_space_reserved_before_start_mutation=True,
                 native_executed=False, compiler_development_only=True, pure_data_children_only=True,
                 public_route_registered=False, installed_qualified=False, production_activated=False,
                 whole_runtime_replaced=False, old_stack_removal_qualified=False,
                 complete_transitive_dependency_seal=False, child_reply_authentication_implemented=False)
    args.output.mkdir(parents=True, exist_ok=False)
    source_path = args.output / 'runtime_current_schema_actor_v1.hepta'
    source_path.write_bytes(source)
    (args.output / 'runtime_current_schema_actor_v1_composition.json').write_bytes(support.ENCODE(proof))
    sys.path.insert(0, str(args.hepta))
    from tools.qualify_hia_selfhost import compile_stage
    image, receipt = compile_stage(args.output, 'actor', args.compiler, source)
    assert receipt['status'] == 'returned' and receipt['abi_status'] == 0 and receipt['source_unchanged']
    assert receipt['forbidden_compiler_modules_loaded'] == []
    for path, raw in inputs.items():
        assert path.read_bytes() == raw
    report = {'schema': 'hepta.runtime.current-tool-schema-actor.development-build.v1', 'status': 'BUILD_ONLY',
              'source': str(source_path.resolve()), 'source_identity': identity(source),
              'image': str(image.resolve()), 'image_identity': identity(image.read_bytes()), 'receipt': receipt,
              'inputs': {str(path): identity(raw) for path, raw in inputs.items()},
              'compiler': str(args.compiler), 'compiler_identity': identity(inputs[args.compiler]),
              'children_build': CHILD_BUILD, 'child_bindings': bindings, 'catalog_sha256': CATALOG,
              'complete_transitive_dependency_seal': False, 'compiler_development_only': True,
              'application_executed': False, 'public_route_registered': False, 'installed_qualified': False,
              'pure_data_children_only': True, 'production_activated': False,
              'whole_runtime_replaced': False, 'old_stack_removal_qualified': False}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('source_identity', 'image_identity')}, sort_keys=True), flush=True)

if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
