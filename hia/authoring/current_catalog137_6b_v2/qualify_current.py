#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute current137 policy against complete actual current Rust observations.

The HIA policy, JSON owner and SDK owner are independently compiled by the
selected current public compiler. Original schema/matrix/403 control bodies and
full mutable-buffer readers are retained through explicit inverse transforms.
This is a new finite qualification; the historical CI recipe is not relabelled.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import sys
import time
import traceback
import types

SELF = 'authoring/current_catalog137_6b_v2/qualify_current.py'
TARGET = 'ffce39e100f3d6d1faae7868f36de835e13ecd9e'
TREE = '83afe9c8e142b3e931080639ec8490ac9a89eab9'
CLASSIFICATION_TARGET = '17b655c42f2b6c06eed118d12d8e0dd7896eeea6'
CURRENT_INPUTS = {'src/mcp/hia_contract.rs': {'bytes': 22178, 'sha256': 'aac863bb21da4010c532c7838ee3d1817309dcc103fc665f7bff49fb7421dc96'}, 'src/mcp/hia_tool_catalog.json': {'bytes': 451039, 'sha256': '6b6800f9033d8f1e54438b241be86f747f9cb2597258a14fbc478f0eec5b5e18'}, 'src/mcp/server.rs': {'bytes': 192431, 'sha256': '7165f644f031227cc10880d45140191d6c60f1c19b98415dc8eca742504b73a2'}}
OLD_TARGET = 'd3d75c30719db966b004756f610007a7c723729e'
OLD_TREE = '612e145513961556ac8844b5cc978f9b5175e4d4'
OLD = 'tests/hia_native/catalog_policy_ci/source/'
MEMBER = 'scripts/public_current_member_compiler.py'
NAMES = 'authoring/current_catalog137_v1/CURRENT_NAMES.json'
BINDING = 'native/runtime_mcp_sources.json'
SOURCES = (
    ('catalog-policy', 'native/public_current_catalog_policy137_v1.hepta', 'standard'),
    ('serde-json', OLD + 'native/serde_json.hepta', 'serde-json.v1'),
    ('sdk-catalog-wide', OLD + 'native/sdk_catalog.hepta', 'serde-json.v1'),
)
PHASES = ('reference-readback', 'native-build', 'native-matrix', 'native-controls', 'complete-readback')
TIMEOUTS = {'reference-readback': 180, 'native-build': 300, 'native-matrix': 180,
            'native-controls': 180, 'complete-readback': 180}
FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')


def require(value, reason):
    if not value:
        raise ValueError(reason)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def unique(rows):
    result = {}
    for name, value in rows:
        require(name not in result, 'duplicate JSON member')
        result[name] = value
    return result


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))


def physical(path):
    path = Path(path)
    before = path.lstat()
    stamp = lambda info: tuple(getattr(info, field) for field in FIELDS)
    require(path.is_absolute() and path.resolve(strict=True) == path
            and stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            'canonical single regular input required: ' + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stamp(os.fstat(fd)) == stamp(before), 'input changed before complete read')
        chunks, remaining = [], before.st_size + 1
        while remaining:
            part = os.read(fd, min(remaining, 1 << 20))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        raw = b''.join(chunks)
        require(len(raw) == before.st_size and stamp(os.fstat(fd)) == stamp(before)
                and stamp(path.lstat()) == stamp(before), 'input changed during complete read')
        return raw, stamp(before)
    finally:
        os.close(fd)


class Capture:
    def __init__(self):
        self.files = {}

    def take(self, path, expected=None):
        path = Path(path).absolute()
        value = physical(path)
        if expected is not None:
            require(pin(value[0]) == expected, 'complete captured input differs: ' + str(path))
        prior = self.files.setdefault(path, value)
        require(value == prior, 'captured raw or physical input changed: ' + str(path))
        return prior[0]

    def recheck(self):
        for path, value in self.files.items():
            require(physical(path) == value, 'captured input changed at final readback: ' + str(path))

    def inventory(self):
        return {str(path): {**pin(value[0]), 'physical_identity': value[1]}
                for path, value in sorted(self.files.items())}


def git(root, *args):
    return subprocess.check_output(['/usr/bin/git', '--no-replace-objects', '-C', str(root), *args],
        env=dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_OPTIONAL_LOCKS='0', GIT_TERMINAL_PROMPT='0'), timeout=30)


def source_identity(root, commit, tree):
    require(root.resolve(strict=True) == root
            and git(root, 'rev-parse', 'HEAD').decode().strip() == commit
            and git(root, 'rev-parse', 'HEAD^{tree}').decode().strip() == tree
            and not git(root, 'status', '--porcelain=v1', '--untracked-files=all'),
            'exact clean source tuple required')
    return {'commit': commit, 'tree': tree}


def git_raw(capture, root, commit, name):
    raw = capture.take(root / name)
    row = git(root, 'ls-tree', '-z', commit, '--', ':(literal)' + name)
    require(row.count(b'\0') == 1, 'one complete Git source required')
    metadata, actual = row[:-1].split(b'\t', 1)
    mode, kind, oid = metadata.split()
    require(actual.decode() == name and kind == b'blob' and mode in (b'100644', b'100755')
            and hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == oid.decode()
            and stat.S_IMODE((root / name).stat().st_mode) == (0o755 if mode == b'100755' else 0o644),
            'actual source bytes or mode differ from Git: ' + name)
    return raw


def source_module(name, path, raw):
    require(name not in sys.modules, 'captured source module name already exists')
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    except BaseException:
        if sys.modules.get(name) is module:
            del sys.modules[name]
        raise
    return module


def captured_import(module, expected_path):
    def spec(name, path):
        require(Path(path) == expected_path, 'unexpected captured reader import path')
        def execute(destination):
            destination.__dict__.update(module.__dict__)
        return types.SimpleNamespace(loader=types.SimpleNamespace(exec_module=execute))
    return types.SimpleNamespace(util=types.SimpleNamespace(spec_from_file_location=spec,
        module_from_spec=lambda selected: types.ModuleType('_captured_catalog137_reader')))


def captured_entry(path, raw):
    return ('import sys;__file__=' + repr(str(path)) + ';sys.argv[0]=__file__;'
            '__hia_current137_executed_source_sha256__=' + repr(pin(raw)['sha256'])
            + ';exec(compile(' + repr(raw) + ',__file__,"exec",dont_inherit=True),globals())')


def admitted_entry(args):
    author = Path(__file__).resolve().parents[2]
    source_identity(author, args.author_commit, args.author_tree)
    capture = Capture()
    raw = git_raw(capture, author, args.author_commit, SELF)
    require(globals().get('__hia_current137_executed_source_sha256__') == pin(raw)['sha256'],
            'qualification entry must execute the captured Git-selected source')
    command = captured_entry(author / SELF, raw)
    capture.recheck()
    return command, pin(raw)


def close_modules(modules):
    errors = []
    for module in reversed(modules):
        try:
            module.close()
        except BaseException as error:
            errors.append(error)
    if errors:
        raise BaseExceptionGroup('current catalog modules did not all close', errors)


def transform(raw, edits):
    text = raw.decode()
    for before, after in edits:
        require(before != after and text.count(before) == 1, 'exact unique original source context required')
        text = text.replace(before, after, 1)
    current = text.encode()
    for before, after in reversed(edits):
        require(text.count(after) == 1, 'exact unique inverse source context required')
        text = text.replace(after, before, 1)
    require(text.encode() == raw, 'complete original source inverse differs')
    return current, {'original': pin(raw), 'current': pin(current), 'edits': edits,
                     'whole_original_source_inverse_exact': True}


def derive(raw):
    changes = {
        'reference/verify.py': [
            ('TARGET = "' + OLD_TARGET + '"', 'TARGET = "' + TARGET + '"'),
            ('TREE = "' + OLD_TREE + '"', 'TREE = "' + TREE + '"'),
            ('len(raw) == 136 and len({item["name"] for item in raw}) == 136',
             'len(raw) == 137 and len({item["name"] for item in raw}) == 137'),
            ('"target_commit": TARGET, "target_tree": TREE, "raw_tools": 136',
             '"target_commit": TARGET, "target_tree": TREE, "raw_tools": 137'),
            ('hepta.runtime.current-catalog-reference-readback.v1',
             'hepta.runtime.current137-catalog-reference-readback.v1'),
        ],
        'qualify_catalog_policy.py': [
            ('TARGET = "' + OLD_TARGET + '"', 'TARGET = "' + TARGET + '"'),
            ('args.evidence / "recipe-source/verify.py"', 'args.source / "reference/verify.py"'),
            ('# All 119 ordinary and 17 frozen complete original schema values.',
             '# All 119 ordinary and 18 frozen complete current schema values.'),
            ('"ordinary_schema_cases": 119, "frozen_schema_cases": 17',
             '"ordinary_schema_cases": 119, "frozen_schema_cases": 18'),
            ('hepta.runtime.catalog-policy-development.v2', 'hepta.runtime.current137-catalog-policy-development.v1'),
        ],
        'read_catalog.py': [
            ('TARGET = "' + OLD_TARGET + '"', 'TARGET = "' + TARGET + '"'),
            ('result["schema"] == "hepta.runtime.catalog-policy-development.v2"',
             'result["schema"] == "hepta.runtime.current137-catalog-policy-development.v1"'),
            ('== (216,119,17,18,90,498)', '== (216,119,18,18,90,501)'),
            ('len(result["rows"]) == 352', 'len(result["rows"]) == 353'),
            ('result["rows"][:136]', 'result["rows"][:137]'),
            ('result["rows"][136:]', 'result["rows"][137:]'),
            ('(ordinary_count, frozen_count) == (119,17)', '(ordinary_count, frozen_count) == (119,18)'),
            ('"ordinary_schemas":119, "frozen_schemas":17', '"ordinary_schemas":119, "frozen_schemas":18'),
            ('"distinct_abi_inputs":18, "actual_native_calls":498', '"distinct_abi_inputs":18, "actual_native_calls":501'),
            ('"schema": "hepta.runtime.catalog-policy-readonly.v2"',
             '"schema": "hepta.runtime.current137-catalog-policy-readonly.v1"'),
        ],
    }
    result, relation = {}, {}
    for name, edits in changes.items():
        result[name], relation[name] = transform(raw[name], edits)
    result['qualify_controls.py'] = raw['qualify_controls.py']
    relation['qualify_controls.py'] = {'original': pin(raw['qualify_controls.py']),
        'current': pin(raw['qualify_controls.py']), 'edits': [], 'whole_original_source_inverse_exact': True}
    return result, relation


def current_classification_inputs(author, captured, names_raw):
    """Reprove the unchanged 137-name program from this exact current input set.

    The historical classification owner and generated HIA bytes keep their old
    identity. Only these three complete Rust/catalog inputs have an explicit
    successor; every other author's input retains its original exact pin.
    """
    require(set(CURRENT_INPUTS) == {'src/mcp/server.rs', 'src/mcp/hia_contract.rs',
                                  'src/mcp/hia_tool_catalog.json'},
            'closed current classification successor required')
    require(set(captured) == set(author.PINS), 'complete original classification input domain required')
    for name, original in author.PINS.items():
        expected = CURRENT_INPUTS.get(name, {'bytes': original[0], 'sha256': original[1]})
        require(pin(captured[name]) == expected, 'exact current classification input differs: ' + name)
    names = author.names_from(captured)
    require(names['target_commit'] == CLASSIFICATION_TARGET
            and author.encode(names) == names_raw,
            'current metadata changed the historical HIA classification domain')
    return {'schema': 'hepta.runtime.current137-classification-successor.6b-v2',
            'classification_origin': CLASSIFICATION_TARGET,
            'actual_metadata_target': {'commit': TARGET, 'tree': TREE},
            'inputs': {name: pin(raw) for name, raw in sorted(captured.items())},
            'classification_bytes': pin(names_raw),
            'unchanged_bound_HIA_program': True,
            'tool_declaration_schemas_reused': False}


def declaration_asset(observations, names):
    require(set(observations) == {'disabled', *(str(i) for i in range(8))}, 'complete nine observed profiles required')
    require(set(names) == {'schema', 'target_commit', 'tool_names', 'runtime_tool_names',
                           'weight_tool_names', 'hia_tool_names'}
            and names['target_commit'] == CLASSIFICATION_TARGET, 'exact retained name-only source contract required')
    fields = ('raw_tool_wires', 'runtime_tool_names', 'weight_tool_names', 'hia_tool_names')
    baseline = {key: observations['disabled'][key] for key in fields}
    for observation in observations.values():
        require(observation['target_commit'] == TARGET
                and all(observation[key] == baseline[key] for key in fields),
                'complete current declarations differ between actual profiles')
    tools = [parse(raw) for raw in baseline['raw_tool_wires']]
    require([tool['name'] for tool in tools] == names['tool_names']
            and len(tools) == len(set(names['tool_names'])) == 137,
            'actual current metadata differs from the compiled classification domain')
    for key in fields[1:]:
        require(baseline[key] == names[key], 'actual metadata classification differs')
    return {'schema': 'hepta.runtime.current137-declarations.v1', 'target_commit': TARGET, **baseline}


def phase(events, name, function):
    require(name in TIMEOUTS, 'unknown original phase budget')
    events.write(json.dumps({'event': 'start', 'phase': name, 'timeout_seconds': TIMEOUTS[name]}) + '\n')
    events.flush()
    started = time.monotonic()
    result = function()
    elapsed = time.monotonic() - started
    require(elapsed < TIMEOUTS[name], 'original complete phase deadline exceeded')
    events.write(json.dumps({'event': 'complete', 'phase': name, 'seconds': elapsed}) + '\n')
    events.flush()
    return result


def worker(args):
    output, runtime = args.output.absolute(), args.runtime.absolute()
    capture = Capture()
    author = Path(__file__).resolve().parents[2]
    author_identity = source_identity(author, args.author_commit, args.author_tree)
    own_raw = git_raw(capture, author, args.author_commit, SELF)
    require(globals().get('__hia_current137_executed_source_sha256__') == pin(own_raw)['sha256'],
            'qualification worker did not execute its captured selected source')
    source_identity(runtime, args.runtime_commit, args.runtime_tree)
    binding_raw = git_raw(capture, runtime, args.runtime_commit, BINDING)
    binding = parse(binding_raw)
    needed = [MEMBER, NAMES, 'authoring/current_catalog137_v1/author_policy.py',
              OLD + 'source-profile.json', *(OLD + name for name in (
                  'reference/verify.py', 'qualify_catalog_policy.py', 'read_catalog.py', 'qualify_controls.py')),
              *(relative for name, relative, profile in SOURCES)]
    sources = {name: git_raw(capture, runtime, args.runtime_commit, name) for name in needed}
    require(all(binding['sources'].get(name) == pin(raw) for name, raw in sources.items()),
            'complete native author/reader/compiler source is absent from Runtime binding')
    author_module = source_module('_current137_classifications', runtime / needed[2], sources[needed[2]])
    originals = {name: git_raw(capture, runtime.parent, args.runtime_commit, name)
                 for name in author_module.PINS}
    classification_successor = current_classification_inputs(author_module, originals, sources[NAMES])
    raw = {name: sources[OLD + name] for name in (
        'reference/verify.py', 'qualify_catalog_policy.py', 'read_catalog.py', 'qualify_controls.py')}
    derived, inverse = derive(raw)
    area = output / 'derived-source'
    area.mkdir()
    for name, body in derived.items():
        path = area / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    (area / 'SOURCE_INVERSE.json').write_bytes(encode(inverse))
    reference = source_module('_current137_actual_reference', area / 'reference/verify.py', derived['reference/verify.py'])
    class ReferenceReader(reference.Reader):
        def data(self, name, expected=None):
            path = Path(name)
            require(not path.is_absolute() and '..' not in path.parts and path.parts, 'owned reference path required')
            body = capture.take(self.root / path, expected)
            self.files[name] = pin(body)
            return body
    reference.Reader = ReferenceReader
    # Matrix's retained import executes this exact captured reference, never a
    # pathname that can select a different reader after admission.
    matrix = source_module('qualify_catalog_policy', area / 'qualify_catalog_policy.py', derived['qualify_catalog_policy.py'])
    matrix.importlib = captured_import(reference, area / 'reference/verify.py')
    reader = source_module('read_catalog', runtime / (OLD + 'read_catalog.py'), derived['read_catalog.py'])
    class NativeReader(reader.Reader):
        def raw(self, relative, expected=None):
            path = Path(relative)
            require(not path.is_absolute() and '..' not in path.parts and path.parts, 'owned native evidence path required')
            body = capture.take(self.root / path, expected)
            self.files[relative] = pin(body)
            return body
    reader.Reader = NativeReader
    reader.reference_module = lambda source: reference
    controls = source_module('_current137_controls', area / 'qualify_controls.py', derived['qualify_controls.py'])
    require(len(controls.cases()) == 403, 'complete unchanged original ABI controls required')
    result = {'schema': 'hepta.runtime.current137-native-policy-qualification.6b-v2', 'status': 'RUNNING',
        'runtime_source': {'commit': args.runtime_commit, 'tree': args.runtime_tree},
        'metadata_reference_target': {'commit': TARGET, 'tree': TREE},
        'qualification_author': {**author_identity, 'source': pin(own_raw)},
        'source_binding': pin(binding_raw), 'source_inverse': inverse,
        'classification_successor': classification_successor,
        'original_phase_budgets': TIMEOUTS, 'historical_CI_recipe_transferred': False,
        'historical_136_build_reader_executed': False, 'old_evidence_mutation_gate_executed': False,
        'tool_bodies_qualified': False, 'public_transport_executed': False,
        'production_activated': False, 'whole_runtime_replaced': False, 'old_stack_removal_qualified': False}
    events = os.fdopen(args.events_fd, 'w', buffering=1)
    try:
        result['reference_readback'] = phase(events, 'reference-readback', lambda: reference.verify(args.reference))
        observations = {profile: parse(capture.take(args.reference / f'processes/profile-{profile}.stdout'))
                        for profile in ('disabled', *(str(i) for i in range(8)))}
        asset = declaration_asset(observations, parse(sources[NAMES]))
        raw_input = ('[' + ','.join(asset['raw_tool_wires']) + ']').encode()
        (area / 'declarations.json').write_bytes(encode(asset))
        (area / 'catalog-input.json').write_bytes(raw_input)
        compiler = source_module('public_current_member_compiler', runtime / MEMBER, sources[MEMBER])
        sys.path.insert(0, str(runtime / 'scripts'))
        owner = None
        products = None
        def build():
            nonlocal owner, products
            owner = compiler.CurrentPublicCompiler(runtime, args.hepta, args.cold, output / 'compiler',
                expected_runtime_commit=args.runtime_commit, expected_runtime_tree=args.runtime_tree,
                expected_hepta_commit=args.hepta_commit, expected_hepta_tree=args.hepta_tree,
                compiler_profile=args.compiler_profile, g3_baseline=args.g3_baseline,
                g3_generations=args.g3_generations)
            require(owner._v2 is True, 'actual current multi-owner compiler required')
            rows = owner.compile_members([(name, runtime / relative, profile) for name, relative, profile in SOURCES])
            products = {name: row[0] for (name, relative, profile), row in zip(SOURCES, rows, strict=True)}
            admitted = owner.admit_members(tuple(products.values()))
            for (name, relative, profile), metadata in zip(SOURCES, admitted, strict=True):
                require(metadata['source_sha256'] == pin(sources[relative])['sha256']
                        and metadata['buffer_profile'] == profile, 'actual compiled source/capacity differs')
            return {'compiler_dependency': owner.identity, 'compiler_custody': owner.bootstrap(),
                    'members': {name: owner.manifests[str(path)] for name, path in products.items()},
                    'actual_native_compilations': 3}
        result['build'] = phase(events, 'native-build', build)
        def source_check(selected):
            require(Path(selected) == area, 'only the captured current declaration source is admitted')
            r = NativeReader(area)
            observed = parse(r.raw('declarations.json'))
            require(observed == asset and r.raw('catalog-input.json') == raw_input,
                    'current declaration input changed')
            for name, body in derived.items():
                r.raw(name, pin(body))
            return r, observed, [parse(value) for value in observed['raw_tool_wires']], raw_input
        def build_check(selected, source):
            require(Path(selected) == output / 'compiler' and Path(source) == area, 'actual current producer required')
            admitted = owner.admit_members(tuple(products.values()))
            files, modules = {}, {}
            for (name, relative, profile), metadata in zip(SOURCES, admitted, strict=True):
                path = products[name]
                for filename in (path.name, 'CURRENT_PUBLIC_MEMBER.json', metadata['source'], metadata['image']):
                    actual = path.parent / filename
                    files[str(actual)] = pin(capture.take(actual))
                require(metadata['source_sha256'] == pin(sources[relative])['sha256']
                        and metadata['buffer_profile'] == profile, 'complete current producer changed')
                modules[name] = {'manifest': str(path), 'manifest_sha256': pin(capture.take(path))['sha256'],
                    'source_sha256': metadata['source_sha256'], 'image_sha256': metadata['image_sha256'],
                    'complete_current_member': owner.manifests[str(path)]}
            return types.SimpleNamespace(files=files), modules
        reader.source_check, reader.build_check = source_check, build_check
        def execute_matrix():
            modules = owner.open_modules(tuple(products.values()))
            selected = dict(zip(products, modules, strict=True))
            def load(path, selected_runtime):
                require(selected_runtime == runtime, 'current loader Runtime differs')
                roles = {output / 'compiler/modules' / name / 'manifest.json': name for name in products}
                require(path in roles, 'unknown logical matrix owner role')
                return selected[roles[path]]
            matrix.load_module = load
            try:
                value = matrix.run(types.SimpleNamespace(source=area, build=output / 'compiler',
                    runtime=runtime, evidence=args.reference, output=output / 'native'))
                require((value['actual_handler_cases'], value['ordinary_schema_cases'], value['frozen_schema_cases'],
                         value['unique_catalog_abi_shapes'], value['catalog_native_calls'], value['native_calls'])
                        == (216, 119, 18, 18, 90, 501), 'complete current137 native matrix counts differ')
                return {key: value[key] for key in ('status', 'actual_handler_cases', 'ordinary_schema_cases',
                    'frozen_schema_cases', 'unique_catalog_abi_shapes', 'catalog_native_calls', 'native_calls')}
            finally:
                close_modules(modules)
                owner._recheck()
        result['matrix'] = phase(events, 'native-matrix', execute_matrix)
        def execute_controls():
            module = owner.open_module(products['catalog-policy'])
            def load(path, selected_runtime):
                require(path == output / 'compiler/modules/catalog-policy/manifest.json'
                        and selected_runtime == runtime, 'actual control owner role differs')
                return module
            matrix.load_module = load
            try:
                value = controls.run(area, output / 'compiler', runtime, output / 'controls')
                require(value['cases'] == value['actual_native_calls'] == 403, 'complete original controls differ')
                return {key: value[key] for key in ('status', 'cases', 'actual_native_calls')}
            finally:
                module.close()
                owner._recheck()
        result['controls'] = phase(events, 'native-controls', execute_controls)
        def complete_readback():
            native = reader.verify(area, output / 'compiler', output / 'native', args.reference)
            # Avoid an ordinary pathname import of the unchanged control corpus.
            old_importlib = reader.importlib
            reader.importlib = captured_import(controls, area / 'qualify_controls.py')
            try:
                control_readback = reader.controls_check(area, output / 'controls')
            finally:
                reader.importlib = old_importlib
            owner._recheck()
            require(source_identity(author, args.author_commit, args.author_tree) == author_identity,
                    'qualification author changed')
            source_identity(runtime, args.runtime_commit, args.runtime_tree)
            capture.recheck()
            (output / 'COMPLETE_INPUTS.json').write_bytes(encode(capture.inventory()))
            (output / 'NATIVE_READBACK.json').write_bytes(encode(native))
            (output / 'CONTROL_READBACK.json').write_bytes(encode(control_readback))
            return {'native_readback': pin((output / 'NATIVE_READBACK.json').read_bytes()),
                    'control_readback': pin((output / 'CONTROL_READBACK.json').read_bytes()),
                    'complete_inputs': pin((output / 'COMPLETE_INPUTS.json').read_bytes()),
                    'complete_files_read': len(capture.files), 'physical_inputs_unchanged': True}
        result['complete_readback'] = phase(events, 'complete-readback', complete_readback)
        result.update(status='CURRENT137_NATIVE_POLICY_AND_COMPLETE_REFERENCE_PASS',
                      actual_handler_comparisons=216, matrix_native_calls=501,
                      control_native_calls=403, actual_HIA_target_calls=904)
    except BaseException:
        result['status'] = 'FAIL'
        result['error'] = traceback.format_exc()
        raise
    finally:
        (output / 'QUALIFICATION.json').write_bytes(encode(result))
        events.close()


def supervise(args):
    entry, entry_pin = admitted_entry(args)
    output = args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists(),
            'fresh independent native qualification output required')
    output.mkdir(mode=0o700)
    read_fd, write_fd = os.pipe()
    command = [sys.executable, '-I', '-B', '-c', entry, *sys.argv[1:],
               '--worker', '--events-fd', str(write_fd)]
    rows, active, ordinal, buffer = [], None, 0, b''
    process = None
    state = {'schema': 'hepta.runtime.current137-original-phase-processes.6b-v2', 'status': 'RUNNING',
             'command': command, 'captured_entry': entry_pin, 'phases': rows,
             'timeouts': TIMEOUTS, 'automatic_retry': False}
    started = time.monotonic()
    overall_started = started
    try:
        with (output / 'worker.stdout').open('xb') as stdout, (output / 'worker.stderr').open('xb') as stderr:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                pass_fds=(write_fd,), start_new_session=True, env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1', LC_ALL='C'))
            os.close(write_fd)
            write_fd = None
            state['pid'] = process.pid
            os.set_blocking(read_fd, False)
            with selectors.DefaultSelector() as selector:
                selector.register(read_fd, selectors.EVENT_READ)
                eof = False
                while not eof:
                    now = time.monotonic()
                    deadline = active['started'] + TIMEOUTS[active['phase']] if active else started + 180
                    require(now < deadline, 'original complete phase deadline exceeded: ' + str(active))
                    for key, mask in selector.select(min(0.2, deadline - now)):
                        part = os.read(read_fd, 65536)
                        if not part:
                            eof = True
                            break
                        buffer += part
                        require(len(buffer) <= 65536, 'oversized qualification phase event')
                        while b'\n' in buffer:
                            line, buffer = buffer.split(b'\n', 1)
                            event = parse(line)
                            if event.get('event') == 'start':
                                require(active is None and ordinal < len(PHASES)
                                        and event == {'event': 'start', 'phase': PHASES[ordinal],
                                                      'timeout_seconds': TIMEOUTS[PHASES[ordinal]]},
                                        'original phase order or budget differs')
                                active = {'phase': event['phase'], 'started': time.monotonic()}
                            else:
                                require(active is not None and event.get('event') == 'complete'
                                        and event.get('phase') == active['phase']
                                        and type(event.get('seconds')) in (int, float)
                                        and 0 <= event['seconds'] < TIMEOUTS[active['phase']],
                                        'incomplete or late original phase')
                                rows.append(event)
                                active = None
                                ordinal += 1
                                started = time.monotonic()
                                (output / 'PROCESS.json').write_bytes(encode(state))
                require(not buffer and active is None and ordinal == len(PHASES), 'complete native phase inventory required')
                require(process.wait(timeout=3) == 0, 'actual qualification child failed')
            qualification = parse((output / 'QUALIFICATION.json').read_bytes())
            require(qualification['status'] == 'CURRENT137_NATIVE_POLICY_AND_COMPLETE_REFERENCE_PASS'
                    and qualification['actual_HIA_target_calls'] == 904, 'complete native qualification required')
            state['status'] = 'PASS'
            state['qualification'] = pin((output / 'QUALIFICATION.json').read_bytes())
    except BaseException:
        state['status'] = 'FAIL'
        state['error'] = traceback.format_exc()
        raise
    finally:
        if write_fd is not None:
            os.close(write_fd)
        os.close(read_fd)
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        state['exit_code'] = None if process is None else process.returncode
        state['elapsed_seconds'] = time.monotonic() - overall_started
        for stream in ('stdout', 'stderr'):
            path = output / ('worker.' + stream)
            if path.exists():
                state[stream] = pin(path.read_bytes())
        (output / 'PROCESS.json').write_bytes(encode(state))
    print(json.dumps({'status': state['status'], 'phases': rows, 'actual_HIA_target_calls': 904}), flush=True)


def main():
    sys.dont_write_bytecode = True
    os.umask(0o022)
    require(sys.flags.optimize == 0, 'original native assertion bodies must remain enabled')
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'cold', 'g3-baseline', 'g3-generations', 'reference', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('runtime-commit', 'runtime-tree', 'hepta-commit', 'hepta-tree', 'author-commit', 'author-tree', 'compiler-profile'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--worker', action='store_true')
    parser.add_argument('--events-fd', type=int)
    args = parser.parse_args()
    worker(args) if args.worker else supervise(args)


if __name__ == '__main__':
    main()
