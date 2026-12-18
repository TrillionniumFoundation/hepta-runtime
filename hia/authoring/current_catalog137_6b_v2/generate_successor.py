#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Create an independent current-catalog qualification; retain every v1 body."""
from pathlib import Path
import ast
import argparse
import hashlib
import json

HERE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--runtime', type=Path, required=True)
ROOT = parser.parse_args().runtime.resolve(strict=True)
OLD = ROOT / 'hia/authoring/current_catalog137_v1'
TARGET = 'ffce39e100f3d6d1faae7868f36de835e13ecd9e'
TREE = '83afe9c8e142b3e931080639ec8490ac9a89eab9'
PREVIOUS = '17b655c42f2b6c06eed118d12d8e0dd7896eeea6'
PREVIOUS_TREE = '21745b67a0a957c31bf5f3677355968c9cfb659b'


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + '\n').encode()


relations = {}


def transform(name, edits):
    raw = (OLD / name).read_bytes()
    text = raw.decode()
    for before, after in edits:
        assert before != after and text.count(before) == 1, (name, before[:100], text.count(before))
        text = text.replace(before, after, 1)
    current = text.encode()
    for before, after in reversed(edits):
        assert text.count(after) == 1, (name, after[:100])
        text = text.replace(after, before, 1)
    assert text.encode() == raw
    ast.parse(current) if name.endswith('.py') else None
    path = HERE / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(current)
    relations[name] = {'original': pin(raw), 'current': pin(current), 'edits': edits,
                       'whole_original_source_inverse_exact': True}
    return current


pins = json.loads((HERE / 'CURRENT_INPUTS.json').read_bytes())
current_inputs = {name: {field: value[field] for field in ('bytes', 'sha256')}
                  for name, value in pins.items()}
helper = '''def current_classification_inputs(author, captured, names_raw):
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


'''
qualify = transform('qualify_current.py', [
    ("SELF = 'authoring/current_catalog137_v1/qualify_current.py'",
     "SELF = 'authoring/current_catalog137_6b_v2/qualify_current.py'"),
    ("TARGET = '" + PREVIOUS + "'", "TARGET = '" + TARGET + "'"),
    ("TREE = '" + PREVIOUS_TREE + "'", "TREE = '" + TREE + "'\nCLASSIFICATION_TARGET = '" + PREVIOUS + "'\nCURRENT_INPUTS = " + repr(current_inputs)),
    ('def declaration_asset(observations, names):\n', helper + 'def declaration_asset(observations, names):\n'),
    ("and names['target_commit'] == TARGET, 'current name-only source contract required')",
     "and names['target_commit'] == CLASSIFICATION_TARGET, 'exact retained name-only source contract required')"),
    ("    originals = {name: capture.take(runtime.parent / name, {'bytes': size, 'sha256': sha})\n"
     "                 for name, (size, sha) in author_module.PINS.items()}\n"
     "    require(author_module.encode(author_module.names_from(originals)) == sources[NAMES],\n"
     "            'current bound classification source no longer matches actual Rust source')\n",
     "    originals = {name: git_raw(capture, runtime.parent, args.runtime_commit, name)\n"
     "                 for name in author_module.PINS}\n"
     "    classification_successor = current_classification_inputs(author_module, originals, sources[NAMES])\n"),
    ("'schema': 'hepta.runtime.current137-native-policy-qualification.v1'",
     "'schema': 'hepta.runtime.current137-native-policy-qualification.6b-v2'"),
    ("        'source_binding': pin(binding_raw), 'source_inverse': inverse,\n",
     "        'source_binding': pin(binding_raw), 'source_inverse': inverse,\n"
     "        'classification_successor': classification_successor,\n"),
    ("'schema': 'hepta.runtime.current137-original-phase-processes.v1'",
     "'schema': 'hepta.runtime.current137-original-phase-processes.6b-v2'"),
])

capture = transform('reference/capture_current137.py', [
    ('TARGET = "' + PREVIOUS + '"', 'TARGET = "' + TARGET + '"'),
    ('TREE = "' + PREVIOUS_TREE + '"', 'TREE = "' + TREE + '"'),
    ('choices=("operator-current137-v1",)', 'choices=("operator-current137-6b-v2",)'),
    ('a.execution_profile == "operator-current137-v1"', 'a.execution_profile == "operator-current137-6b-v2"'),
    ('"schema": "hepta.runtime.current137-catalog-reference.v2"',
     '"schema": "hepta.runtime.current137-catalog-reference.6b-v3"'),
])
observer = transform('reference/observer.rs', [('"target_commit": "' + PREVIOUS + '"', '"target_commit": "' + TARGET + '"')])
main = transform('reference/main.rs', [])
(HERE / 'reference/source_manifest.json').write_bytes(encoded({
    'capture_current137.py': pin(capture), 'observer.rs': pin(observer), 'main.rs': pin(main)}))
controls = transform('native_source_controls.py', [])
(HERE / 'SOURCE_INVERSE.json').write_bytes(encoded({
    'schema': 'hepta.runtime.current137-complete-qualification-source-successor.6b-v2',
    'previous_author': '96b4218ba12e4903d0d3772cffaeaaf6519e1150', 'actual_current_target': {'commit': TARGET, 'tree': TREE},
    'original_paths': 'hia/authoring/current_catalog137_v1', 'files': relations,
    'native_calls': 0, 'source_only': True,
}))
print(json.dumps({'files': len(relations), 'new_qualifier': pin(qualify),
                  'all_whole_source_inverses_exact': True, 'native_calls': 0}, sort_keys=True))
