#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author bounded process-wait successors over the complete observation sources.

Development authoring only: source reproduction and inverse proofs do not grant
native execution, route qualification, production activation, or legacy removal.
The public gateway remains the owned 142/143 pair. Its original read/status
admission, continuations, cancellation and delivery state remain in that pair.
"""
import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import stat
import sys
import types

HERE = Path(__file__).resolve().parent
PREFIX = 'authoring/public_process_v1/'
SUPPORT = 'authoring/public_publication_v1/source_support.py'
SUPPORT_PIN = (10613, '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8')
RETAINED_PIN = (2703, 'fb87d419b58ded558f514f56e1bc780b7386236fd193d07bebe02031aef11436')
CONSTANTS = 'authoring/public_service_status_v1/retained_frontend/constants.json'
CONSTANTS_PIN = (850, '3a4c9fc4a074e444fbccf833e917d2f140ebe3e2d4e2a8df6f700cb6a916195c')
SOURCE_PINS = {
    'preflight': (118176, '9c16c9efce09d7cfeccfd538f099da2f4eb067e422f4a5140b942ea5eb3d9af4'),
    'binding': (94849, '210cce5d05f43b9b5b29264ab808b46ef16f902f21e4668e54c0cfcd9ec2c485'),
    'body': (62822, '533168728c480b8ca577933a44c013e3f4620755174046f0ae227f444df7d0ab'),
    'execution': (73009, '521ff3988407a24facd8481de3ca8c5266b8ae139f829b8541e7035aaf2ddc7f'),
    'finish': (88061, 'fb6771f29d932335244f26a17c96651b1b80cef9bf76d98fa7092b9c1a07f0a3'),
    'completion': (133513, '1a99f414092fff90a938a4f8b8a436ae7be5367ddd1bb0c96603b011392f57a8'),
    'gateway': (141615, 'd00f0c2e1a0f94ae32ac562f94f90729caa33dbaaa28ce30b0c75e35fe145c3f'),
    'frontend': (436653, 'b0f095075cd1aa7e3d3863581024278e67f44d41d2f7b968eec1b0aff565649f'),
}
COMPOSITION_PINS = {
    'gateway': (13867, 'd50b91a7f908a44a073366524746785dd1811673e0d4d73184396ea0b769b003'),
    'frontend': (26377, '63ea80dabdb484cb6fdd440d0bd022b6d9f66e5017a595dd5694464525738da5'),
}
SELECTED = {
    'preflight': ('entry',), 'binding': ('typed_params', 'native_payload'),
    'body': ('entry',), 'execution': ('entry', 'plan', 'params', 'prepare'),
    'finish': ('entry',), 'completion': ('entry', 'event'),
    'gateway': ('prepare',),
    'frontend': ('tool_kind', 'prepare', 'binary_request_magic', 'after_tool'),
}
MAGICS = {
    'preflight': {'REQUEST': 'PJOGQ001', 'STATE': 'PJOGS001'},
    'binding': {'PARAMS': 'PJPRR001', 'OBSERVATION_PARAMS': 'PJOPR001', 'NATIVE': 'HIAJOBQ1'},
    'body': {'REQUEST': 'PJOWQ001', 'STATE': 'PJOWBS01'},
    'execution': {'REQUEST': 'PJOOQ001', 'STATE': 'PJOXOS01', 'PREFLIGHT': 'PJOGR001',
                  'BINDING': 'PJBOR001', 'PARAMS': 'PJOPR001', 'PAYLOAD': 'HIAJOBQ1',
                  'NATIVE_PROFILE': 'PJBNP001', 'NATIVE_REQUEST': 'PJONOQ01',
                  'STATUS_REQUEST': 'PJSTQ001'},
    'finish': {'REQUEST': 'PJOFSQ01', 'STATE': 'PJOFSS01'},
    'completion': {'REQUEST': 'PJOCP001'},
    'gateway': {'READ_REQUEST': 'PJRWGQ01', 'STATUS_REQUEST': 'PJSWGQ01',
                'WAIT_REQUEST': 'PJWWGQ01', 'BODY_REQUEST': 'PJOWQ001'},
}


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def check(raw, expected, reason):
    require(pin(raw) == dict(zip(('bytes', 'sha256'), expected)), reason)


def capture(path):
    path = Path(path).absolute()
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and path.resolve(strict=True) == path,
            'ordinary canonical source required: ' + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    keys = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    require(all(getattr(before, key) == getattr(after, key) for key in keys),
            'source changed during capture: ' + str(path))
    return raw


def selected(text, names):
    lines = text.splitlines(keepends=True)
    functions = {node.name: node for node in ast.parse(text).body if isinstance(node, ast.FunctionDef)}
    return '\n'.join(''.join(lines[functions[name].lineno - 1:functions[name].end_lineno])
                     for name in names) + '\n'


def derive(runtime, hepta):
    runtime, hepta = Path(runtime).resolve(strict=True), Path(hepta).resolve(strict=True)
    inputs = {}

    def read(path):
        path = Path(path).absolute()
        raw = capture(path)
        if path in inputs:
            require(inputs[path] == raw, 'source changed between captures')
        inputs[path] = raw
        return raw

    support_raw = read(runtime / SUPPORT)
    check(support_raw, SUPPORT_PIN, 'complete source support differs')
    retained_raw = read(HERE / 'retained/INPUTS.json')
    check(retained_raw, RETAINED_PIN, 'retained historical manifest differs')
    retained = json.loads(retained_raw)
    author = read(Path(__file__))
    support = types.ModuleType('process_wait_component_source_support')
    support.__file__ = str(runtime / SUPPORT)
    exec(compile(support_raw, support.__file__, 'exec', dont_inherit=True), support.__dict__)
    for name, module in tuple(sys.modules.items()):
        if name == 'hepta' or name.startswith('hepta.') or name == 'tools' or name.startswith('tools.'):
            location = getattr(module, '__file__', None)
            require(not location or Path(location).resolve().is_relative_to(hepta),
                    'another compiler source package is already loaded')
    api = support.tools(hepta)
    results = {}
    for component, expected in SOURCE_PINS.items():
        if component == 'frontend':
            baseline = 'native/public_process_observation_host_frontend.hepta'
            composition_path = runtime / 'native/public_process_observation_host_frontend_composition.json'
            pseudo_path = runtime / 'native/public_process_observation_host_frontend.pseudo'
        else:
            baseline = PREFIX + 'staged/public_process_observation_' + component + '_v1.hepta'
            composition_path = (runtime / (baseline[:-6] + '_composition.json')
                                if component == 'gateway' else HERE / ('retained/' + component + '_composition.json'))
            pseudo_path = (HERE / ('retained/' + component + '.pseudo')
                           if component in ('preflight', 'binding') else runtime / (PREFIX + 'observation_' + component + '.pseudo'))
        original = read(runtime / baseline)
        check(original, expected, 'complete predecessor HIA differs: ' + component)
        composition_raw = read(composition_path)
        if component in COMPOSITION_PINS:
            check(composition_raw, COMPOSITION_PINS[component], 'predecessor composition differs: ' + component)
        else:
            source_pin = retained['files'][composition_path.name]
            require(pin(composition_raw) == {key: source_pin[key] for key in ('bytes', 'sha256')},
                    'retained composition differs: ' + component)
        composition = json.loads(composition_raw)
        require(composition['source'] == pin(original), 'source composition identity differs')
        original_pseudo = read(pseudo_path)
        if component == 'binding':
            # The predecessor composition hashes its source plus generated
            # diagnostic literals. The retained file is the exact historical
            # policy file; selected functions are reproduced below against
            # the complete pinned HIA, including its unchanged literals.
            source_pin = retained['files']['binding.pseudo']
            require(pin(original_pseudo) == {key: source_pin[key] for key in ('bytes', 'sha256')},
                    'complete historical binding policy differs')
        else:
            require(composition['pseudo'] == pin(original_pseudo), 'complete predecessor pseudo differs: ' + component)
        constants = dict(INVALID=0xffffffff, SHORT=0xfffffffe, MAXIMUM=(1 << 64) - 1,
                         MAX_OUTPUT=0xffff0000)
        constants.update({key: int.from_bytes(value.encode(), 'little')
                          for key, value in MAGICS.get(component, {}).items()})
        if component == 'frontend':
            constants_raw = read(runtime / CONSTANTS)
            check(constants_raw, CONSTANTS_PIN, 'complete frontend constants differ')
            constants.update(json.loads(constants_raw))
        if component == 'completion':
            for kind in ('read', 'status', 'wait'):
                constants[kind.upper() + '_ACTION_BYTES'] = len(b'{"action":"process_' + kind.encode() + b'","at_unix_ms":')
            constants['EVENT_SUFFIX_BYTES'] = len(b',"host":"' + b'","outcome":{"ok":true,"phase":"observation"},"subject":"' + b'"}\n')
        before = api[3](original).as_dict()
        prior_selected = selected(original_pseudo.decode(), SELECTED[component])
        reproduced, _, _ = support.compile_delta(api, original, composition['aliases'], prior_selected,
                                                 constants, before['module'])
        require(reproduced == original, 'complete predecessor reproduction differs: ' + component)
        pseudo = read(HERE / (component + '.pseudo'))
        name = 'public_process_wait_' + component + '_v1'
        raw, aliases, proof = support.compile_delta(api, original, composition['aliases'], pseudo.decode(),
                                                    constants, 'runtime_' + name)
        after = api[3](raw).as_dict()
        anchors = []
        if component == 'gateway':
            entry = next(f for f in after['functions'] if f['name'] == aliases['entry'])
            block = next(b for b in entry['blocks'] if b['id'] == 'b7')
            op = next(op for op in block['ops'] if op.get('out') == [{'name': 'v57', 'type': 'bool'}])
            previous = {'op': 'compare.ne', 'args': ['v55', 'v56'], 'attrs': {},
                        'out': [{'name': 'v57', 'type': 'bool'}]}
            require(op == previous, 'gateway request admission anchor differs')
            op.clear()
            op.update(op='call', args=['v55'], attrs={'function': aliases['not_status_or_wait']},
                      out=[{'name': 'v57', 'type': 'bool'}])
            anchors.append(dict(function=entry['name'], block='b7', output='v57',
                                previous=previous, current=copy.deepcopy(op)))
            raw, stats = support.checked_program(api, after)
            proof.update(stats)
            proof['source'] = pin(raw)
            proof['retained_exact_functions'].pop(aliases['entry'])
        old = {function['name']: function for function in before['functions']}
        changed = set(proof['generated_functions']) | {anchor['function'] for anchor in anchors}
        require(all(f == old[f['name']] for f in after['functions']
                    if f['name'] in old and f['name'] not in changed), 'unselected function differs')
        # Inverse the exact admitted source edits. Reproduction above verifies
        # the physical selected predecessor bodies; no reader claim is reset.
        restored = copy.deepcopy(after)
        restored['module'] = before['module']
        for anchor in anchors:
            function = next(f for f in restored['functions'] if f['name'] == anchor['function'])
            block = next(b for b in function['blocks'] if b['id'] == anchor['block'])
            op = next(op for op in block['ops'] if op.get('out') == anchor['current']['out'])
            require(op == anchor['current'], 'gateway admission inverse differs')
            op.clear()
            op.update(copy.deepcopy(anchor['previous']))
        generated = set(proof['generated_functions'])
        restored['functions'] = [copy.deepcopy(old[f['name']]) if f['name'] in generated else f
                                 for f in restored['functions'] if f['name'] in old]
        require(api[4](restored).encode() == original, 'complete predecessor HIA inverse differs')
        proof.update(schema='hepta.runtime.public-process-wait-component-source.v1',
                     component=component, baseline=baseline, baseline_identity=pin(original), aliases=aliases,
                     baseline_composition=pin(composition_raw), original_pseudo=pin(original_pseudo),
                     author=pin(author), pseudo=pin(pseudo), changed_source_anchors=anchors,
                     whole_original_source_reproduced=True, whole_original_source_inverse_exact=True,
                     admitted_operations=[1, 2, 4], wait_operation=4,
                     required_global_wiring={'gateway': 142, 'body': 143, 'frontend_selector': 45},
                     native_executed=False, source_registered=False, public_route_qualified=False,
                     production_activated=False, whole_runtime_replaced=False, old_stack_removed=False)
        results[name + '.hepta'] = raw
        results[name + '_composition.json'] = support.ENCODE(proof)
    loaded = {}
    for name, module in sorted(sys.modules.items()):
        if name == 'hepta' or name.startswith('hepta.') or name == 'tools' or name.startswith('tools.'):
            filename = getattr(module, '__file__', None)
            if filename:
                path = Path(filename).resolve(strict=True)
                require(path.is_relative_to(hepta), 'loaded author compiler escaped source root')
                loaded[path] = capture(path)
    for path, raw in inputs.items():
        require(capture(path) == raw, 'source changed at terminal readback: ' + str(path))
    for path, raw in loaded.items():
        require(capture(path) == raw, 'author compiler changed at terminal readback')
    for name in tuple(results):
        if name.endswith('_composition.json'):
            proof = json.loads(results[name])
            proof['source_inputs'] = {str(path.relative_to(runtime)): pin(raw) for path, raw in inputs.items()}
            proof['loaded_compiler_sources'] = {str(path.relative_to(hepta)): pin(raw) for path, raw in loaded.items()}
            results[name] = support.ENCODE(proof)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + field, required=True, type=Path)
    args = parser.parse_args()
    results = derive(args.runtime, args.hepta)
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in results.items():
        (args.output / name).write_bytes(raw)
    print(json.dumps({name: pin(raw) for name, raw in results.items()}, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
