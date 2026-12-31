#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Prepare a separate current-source service profile from one clean Hepta F.

This source preparation preserves the frozen service profile. The current
startup and inherited-lock authors retain every original function and source
inverse check; only their explicit input bindings and profile names change.
Their new outputs must be reproduced before the current manifest is published.
No native compilation, installation or behavior acceptance is asserted here.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import pprint
import stat
import subprocess
import sys
import tempfile
import types

CONTRACT = 'docs/HIA_MCP_CURRENT_AUTHOR_SOURCES_V1.json'
PREFIX = 'authoring/public_hia_service_current_1419'
MANIFEST = 'native/public_hia_service_current_1419_sources.json'
SEALED = 'tools/generate_hia_mcp_service_sealed_config.py'
OLD_STATE = 'authoring/public_hia_worker_v1/author_inherited_state.py'
STATE = 'authoring/public_hia_worker_current_1419/author_inherited_state.py'
STATE_NAME = 'mcp_service_inherited_controller_state_current_1419_v1'
FROZEN_AUTHORS = {
    SEALED: {'bytes': 11088,
             'sha256': 'da4d0967097d26bb17e1933d683e20abba7db5a6d12652ce083ba2a14f8385ef'},
    OLD_STATE: {'bytes': 8886,
                'sha256': '481d051307286d0f9cc243286cd695d101a3d9e2d984e238fa429193b0117b43'},
}


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON member: ' + key)
        result[key] = value
    return result


def read(path):
    path = Path(path)
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1, 'ordinary unaliased source required: ' + str(path))
    stamp = lambda st: (st.st_dev, st.st_ino, st.st_mode, st.st_nlink,
                        st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stamp(os.fstat(fd)) == stamp(before), 'source changed before open')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(before.st_size + 1)
        require(len(raw) == before.st_size and stamp(os.fstat(fd)) == stamp(before)
                == stamp(path.lstat()), 'source changed during read')
        return raw
    finally:
        os.close(fd)


def write(path, raw, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(mode)


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n').encode()


def git(root, *args):
    return subprocess.check_output(
        ['git', '--no-replace-objects', '-C', str(root), *args], timeout=30,
        env={**os.environ, 'GIT_NO_LAZY_FETCH': '1', 'GIT_OPTIONAL_LOCKS': '0',
             'GIT_TERMINAL_PROMPT': '0'})


def identity(root, expected_commit, expected_tree):
    result = {'commit': git(root, 'rev-parse', 'HEAD').decode().strip(),
              'tree': git(root, 'rev-parse', 'HEAD^{tree}').decode().strip()}
    require(result == {'commit': expected_commit, 'tree': expected_tree}
            and not git(root, 'status', '--porcelain=v1', '--untracked-files=all'),
            'current Hepta source identity or clean checkout differs')
    return result


def assignments(raw):
    result = {}
    for node in ast.parse(raw.decode('utf-8')).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name):
            key = node.targets[0].id
            require(key not in result, 'duplicate top-level assignment: ' + key)
            result[key] = node
    return result


def adapt_constants(raw, replacements):
    """Replace only named literal declarations; recover the entire old bytes."""
    require(raw.isascii(), 'frozen author offsets require the reviewed ASCII source')
    nodes, lines = assignments(raw), raw.decode('utf-8').splitlines(keepends=True)
    spans, offset = [], 0
    starts = []
    for line in lines:
        starts.append(offset)
        offset += len(line)
    for key, value in replacements.items():
        require(key in nodes, 'required author declaration is absent: ' + key)
        node = nodes[key]
        old_value = ast.literal_eval(node.value)
        start = starts[node.lineno - 1] + node.col_offset
        end = starts[node.end_lineno - 1] + node.end_col_offset
        replacement = key + ' = ' + pprint.pformat(value, width=100, sort_dicts=True)
        spans.append((start, end, raw.decode('utf-8')[start:end], replacement, key, old_value))
    text = raw.decode('utf-8')
    for start, end, old, new, _, _ in sorted(spans, reverse=True):
        require(text[start:end] == old, 'original declaration extent differs')
        text = text[:start] + new + text[end:]
    altered_nodes = assignments(text.encode())
    recovered = text
    recovered_lines = recovered.splitlines(keepends=True)
    recovered_starts, offset = [], 0
    for line in recovered_lines:
        recovered_starts.append(offset)
        offset += len(line)
    inverse = []
    for _, _, old, new, key, _ in spans:
        node = altered_nodes[key]
        start = recovered_starts[node.lineno - 1] + node.col_offset
        end = recovered_starts[node.end_lineno - 1] + node.end_col_offset
        require(recovered[start:end] == new, 'current declaration extent differs')
        inverse.append((start, end, old))
    for start, end, old in sorted(inverse, reverse=True):
        recovered = recovered[:start] + old + recovered[end:]
    require(recovered.encode() == raw, 'complete original author cannot be recovered')
    compile(text, '<current-service-author>', 'exec', dont_inherit=True)
    return text.encode(), {'original': pin(raw), 'current': pin(text.encode()),
                          'changed_declarations': sorted(replacements),
                          'whole_original_author_inverse_exact': True}


def load(name, path, raw):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__package__ = name.rpartition('.')[0]
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


def derive_child(config_path):
    config = json.loads(read(config_path), object_pairs_hook=unique)
    stage, output = Path(config['stage']), Path(config['child_output'])
    upstream = stage / PREFIX
    builder_path = Path(config['builder'])
    builder_raw = read(builder_path)
    require(pin(builder_raw) == config['builder_pin'], 'captured builder differs')
    builder = load('_hia_current_source_builder', builder_path, builder_raw)
    captured = {}
    for name, expected in config['sources'].items():
        raw = read(upstream / name)
        require(pin(raw) == {key: expected[key] for key in ('bytes', 'sha256')},
                'captured current author input differs: ' + name)
        captured[name] = raw
    builder.CapturedAuthors(upstream, captured, config['absent_inputs']).install()
    sys.dont_write_bytecode = True
    from tools import generate_hia_mcp_service_sealed_config as sealed
    generated = {PREFIX + '/' + name: raw for name, raw in sealed.outputs(upstream).items()}
    state_raw = read(stage / STATE)
    require(pin(state_raw) == config['state_author'], 'current state author differs')
    state = load('_hia_current_inherited_state', stage / STATE, state_raw)
    generated.update({'native/' + name: raw for name, raw in state.outputs(upstream).items()})
    expected = {
        PREFIX + '/docs/HIA_MCP_SEALED_CONFIG_BOOTSTRAP_V1.json',
        PREFIX + '/examples/hia_bootstrap/mcp_service_sealed_config_bootstrap_v1.hepta',
        *('native/' + STATE_NAME + suffix for suffix in ('.hepta', '.pseudo', '.composition.json')),
    }
    require(set(generated) == expected, 'complete derived adapter output domain differs')
    for name, raw in generated.items():
        write(output / name, raw)
    write(output / 'RESULT.json', json_bytes({
        'schema': 'hepta.runtime.current-service-adapter-replay.v1',
        'outputs': {name: pin(raw) for name, raw in generated.items()},
        'source_reproduced': True, 'native_execution_qualified': False,
    }))


def prepare(runtime, hepta, output, commit, tree):
    runtime, hepta, output = Path(runtime), Path(hepta), Path(output)
    require(runtime.is_absolute() and runtime.resolve(strict=True) == runtime
            and hepta.is_absolute() and hepta.resolve(strict=True) == hepta
            and output.is_absolute() and not output.exists()
            and output.parent.resolve(strict=True) == output.parent,
            'source roots and new output must be canonical absolute paths')
    require(not output.is_relative_to(runtime) and not output.is_relative_to(hepta),
            'current source preparation output must be outside both source trees')
    source_identity = identity(hepta, commit, tree)
    contract_raw = read(hepta / CONTRACT)
    contract = json.loads(contract_raw, object_pairs_hook=unique)
    require(contract.get('schema') == 'hepta.hia.mcp-current-author-sources.v1'
            and type(contract.get('files')) is dict
            and contract.get('source_file_count') == len(contract['files']),
            'current Hepta author contract differs')
    captured = {}
    for name in (*contract['files'], CONTRACT):
        relative = Path(name)
        require(not relative.is_absolute() and '..' not in relative.parts,
                'invalid current source member')
        raw = read(hepta / relative)
        mode = stat.S_IMODE((hepta / relative).stat().st_mode)
        require(mode in (0o644, 0o755), 'unsupported current source mode')
        if name != CONTRACT:
            require({**pin(raw), 'mode': mode} == contract['files'][name],
                    'current source differs from its author contract: ' + name)
        blob = git(hepta, 'rev-parse', 'HEAD:' + name).decode().strip()
        require(hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == blob,
                'current author input differs from Git: ' + name)
        captured[name] = (raw, mode)
    output.mkdir(mode=0o700)
    for name, (raw, mode) in captured.items():
        write(output / PREFIX / name, raw, mode)
    adaptations = {}
    for name, physical, target in (
            (SEALED, runtime / 'authoring/public_hia_service_upstream' / SEALED, output / PREFIX / SEALED),
            (OLD_STATE, runtime / OLD_STATE, output / STATE)):
        raw = read(physical)
        require(pin(raw) == FROZEN_AUTHORS[name], 'frozen original adapter source differs')
        old_pins = ast.literal_eval(assignments(raw)['PINS'].value)
        require(set(old_pins) <= set(captured), 'current contract omits an original adapter input')
        current_pins = {path: (len(captured[path][0]), hashlib.sha256(captured[path][0]).hexdigest())
                        for path in old_pins}
        replacements = {'PINS': current_pins}
        if name == SEALED:
            replacements.update(PROFILE='hepta.hia.mcp.sealed-config-bootstrap.current-source.v1',
                                BASE_SOURCE=commit)
        else:
            replacements.update(PROFILE='hepta.hia.mcp.inherited-controller-ofd-state.current-source.v1',
                                NAME=STATE_NAME)
        current, proof = adapt_constants(raw, replacements)
        proof['original_input_pins'] = old_pins
        proof['current_input_pins'] = current_pins
        adaptations[name] = proof
        write(target, current)
    source_rows = {name: {**pin(raw), 'mode': mode} for name, (raw, mode) in captured.items()}
    source_rows[SEALED] = {**pin(read(output / PREFIX / SEALED)), 'mode': 0o644}
    builder = runtime / 'scripts/public_hia_service_external_1419.py'
    builder_raw = read(builder)
    with tempfile.TemporaryDirectory(prefix='hia-current-adapters-') as temporary:
        temporary = Path(temporary)
        config = {'stage': str(output), 'child_output': str(temporary / 'outputs'),
                  'builder': str(builder), 'builder_pin': pin(builder_raw),
                  'sources': source_rows, 'absent_inputs': contract['absent_inputs'],
                  'state_author': pin(read(output / STATE))}
        config_path = temporary / 'inputs.json'
        write(config_path, json_bytes(config))
        result = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                                 '--derive-child', str(config_path)],
                                capture_output=True, timeout=120, check=False)
        write(output / 'authoring/current_service_1419_v1/ADAPTERS.stdout', result.stdout)
        write(output / 'authoring/current_service_1419_v1/ADAPTERS.stderr', result.stderr)
        require(result.returncode == 0 and not result.stderr,
                'complete current adapter source replay failed; retained ADAPTERS.stderr')
        receipt = json.loads(read(temporary / 'outputs/RESULT.json'), object_pairs_hook=unique)
        for name, expected in receipt['outputs'].items():
            raw = read(temporary / 'outputs' / name)
            require(pin(raw) == expected, 'derived current output changed')
            write(output / name, raw)
    runtime_files = {}
    for name in ('authoring/jobs_audit_intent/author_current_inner.py',
                 'scripts/hia_native_audit_intent.py', 'native/jobs_audit_inode_append_intent.hepta'):
        raw = read(runtime / name)
        write(output / name, raw)
        runtime_files[name] = {**pin(raw), 'mode': 0o644}
    for name in (STATE, *('native/' + STATE_NAME + suffix
                         for suffix in ('.hepta', '.pseudo', '.composition.json'))):
        runtime_files[name] = {**pin(read(output / name)), 'mode': 0o644}
    for name in contract['external_runtime_adapters']:
        source_rows[name] = {**pin(read(output / PREFIX / name)), 'mode': 0o644}
    manifest = {
        'schema': 'hepta.runtime.public-hia-service-external-sources.v2',
        'profile': 'current-core-twelve-tool-v1',
        'repository': 'TrillionniumFoundation/Hepta',
        'reviewed_source': commit, 'reviewed_source_tree': tree,
        'retained_prefix': PREFIX, 'files': source_rows, 'source_file_count': len(source_rows),
        'runtime_files': runtime_files, 'runtime_adapters': contract['external_runtime_adapters'],
        'absent_inputs': contract['absent_inputs'], 'pending_upstream_correction': {},
        'current_author_contract': {'path': CONTRACT, **pin(contract_raw)},
        'current_source_status': 'CURRENT_SOURCE_DOMAIN_AND_ADAPTERS_REPRODUCED',
        'author_closure': contract['author_closure'],
    }
    require(read(builder) == builder_raw, 'source admission builder changed during preparation')
    admitted_builder = load('_hia_current_source_admission', builder, builder_raw)
    admitted_builder.current_author_contract(manifest, admitted_builder.admit(output, manifest))
    require(identity(hepta, commit, tree) == source_identity, 'source identity changed')
    for name, (raw, _) in captured.items():
        require(read(hepta / name) == raw, 'current source changed during preparation: ' + name)
    write(output / MANIFEST, json_bytes(manifest))
    write(output / 'authoring/current_service_1419_v1/CURRENT_ADAPTER_SOURCE_RELATION.json', json_bytes({
        'schema': 'hepta.runtime.current-service-source-preparation.v1',
        'hepta_source': source_identity, 'source_contract': pin(contract_raw),
        'source_manifest': pin(read(output / MANIFEST)), 'adaptations': adaptations,
        'actual_adapter_replay': receipt, 'original_profile_unchanged': True,
        'native_execution_qualified': False, 'production_activated': False,
    }))
    return manifest


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--derive-child':
        derive_child(Path(sys.argv[2]))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', required=True, type=Path)
    parser.add_argument('--hepta', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--expected-commit', required=True)
    parser.add_argument('--expected-tree', required=True)
    args = parser.parse_args()
    manifest = prepare(args.runtime, args.hepta, args.output, args.expected_commit, args.expected_tree)
    print(json.dumps({'source_file_count': manifest['source_file_count'],
                      'source_commit': manifest['reviewed_source'],
                      'source_manifest': MANIFEST, 'native_execution_qualified': False}))


if __name__ == '__main__':
    main()
