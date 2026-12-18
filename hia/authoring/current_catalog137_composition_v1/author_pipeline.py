#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author an explicit 137-declaration / 12-HIA-tool catalog continuation.

The current Rust metadata reader supplies unmodified Tool declarations. HIA
continues to own policy, JSON conversion, SDK serialization and publication.
The old 136/11 owner and all of its qualification remain separate artifacts.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import types

SELF = 'authoring/current_catalog137_composition_v1/author_pipeline.py'
REFERENCE_AUTHOR = ('f115c2cdb1f63413e43faf7aeba948bd878434b3',
                    'c0fb91115bbab9d025217d0f7acc26e0f35cf1b3')
REFERENCE_SOURCE = 'authoring/current_catalog137_6b_v2/qualify_current.py'
REFERENCE_SOURCE_PIN = {'bytes': 34249, 'sha256': '47789a0b5a3945d00315fdb1969aa3d7d383224357e5ee44f5a4d271b2b583e7'}
TARGET = ('ffce39e100f3d6d1faae7868f36de835e13ecd9e',
          '83afe9c8e142b3e931080639ec8490ac9a89eab9')
HEPTA = ('03b2e88c5c4b512d72331cc9870909ef59ea5556',
         'fba47fd1fb257411a68c8f3f0ae3f29716151ae4')
OLD = 'tests/hia_native/catalog_policy_ci/source/'
OLD_PSEUDO = 'authoring/full_catalog/pipeline.pseudo'
OLD_OWNER = 'native/full_catalog_pipeline.hepta'
OLD_COMPOSITION = 'native/full_catalog_pipeline_composition.json'
RETAINED = 'native/runtime_mcp_catalog_ninth.hepta'
RETAINED_COMPOSITION = 'native/runtime_mcp_catalog_ninth_composition.json'
SUPPORT = 'authoring/public_publication_v1/source_support.py'
NAMES = 'authoring/current_catalog137_v1/CURRENT_NAMES.json'
BINDING = 'native/runtime_mcp_sources.json'
NEW_OWNER = 'public_current_catalog137_pipeline_v1.hepta'
NEW_COMPOSITION = 'public_current_catalog137_pipeline_v1.json'
PSEUDO_EDITS = (
    ('if profile == 11:', 'if profile == 12:'),
    ('elif profile == 136:', 'elif profile == 137:'),
    ('or count > 136:', 'or count > 137:'),
)
PINS = {
    OLD_PSEUDO: (4011, '8bfdac284fefe53f2876acd05fb2b33b17ca657a5da9bcde88589124ac41e78a'),
    OLD_OWNER: (33741, '3ba4480571e75d122ce951cacc3de759694efe57531baff1d182cd748b606af7'),
    OLD_COMPOSITION: (7015, '3ea48d135513f32c1a460bf74febfbc4d1b9474ce11b6394718a945a58a45a7a'),
    RETAINED: (286226, 'c555bec54b9f7affd6ea85b8db005e334fecc4388897433b7b03ed557aa585c8'),
    RETAINED_COMPOSITION: (25992, 'c7e93d85686e88a2dd989895bc5f0e8899a1123c1ff66f73380f3d3304044d68'),
    SUPPORT: (10613, '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'),
    'authoring/full_catalog/author_pipeline.py': (4453, '1977ce860cf169b27a5225aae4e9d71c47bd625443adddfb6b60ed5507fa401d'),
}
MEMBERS = (
    ('policy', 'native/public_current_catalog_policy137_v1.hepta', 'standard'),
    ('value', OLD + 'native/serde_json.hepta', 'serde-json.v1'),
    ('sdk', OLD + 'native/sdk_catalog.hepta', 'serde-json.v1'),
)


def require(value, reason):
    if not value:
        raise ValueError(reason)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + '\n').encode()


def unique(rows):
    value = {}
    for name, member in rows:
        require(name not in value, 'duplicate JSON member')
        value[name] = member
    return value


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda name: (_ for _ in ()).throw(ValueError(name)))


def derive_pseudo(raw):
    require(pin(raw) == dict(zip(('bytes', 'sha256'), PINS[OLD_PSEUDO], strict=True)),
            'complete original catalog continuation differs')
    text = raw.decode()
    for before, after in PSEUDO_EDITS:
        require(text.count(before) == 1 and after not in text,
                'current catalog protocol edit is not unique')
        text = text.replace(before, after, 1)
    inverse = text
    for before, after in reversed(PSEUDO_EDITS):
        require(inverse.count(after) == 1, 'catalog continuation inverse is ambiguous')
        inverse = inverse.replace(after, before, 1)
    require(inverse.encode() == raw, 'whole original catalog continuation inverse differs')
    ast.parse(text)
    return text.encode(), {'original': pin(raw), 'current': pin(text.encode()),
        'edits': [{'before': before, 'after': after} for before, after in PSEUDO_EDITS],
        'whole_original_source_inverse_exact': True,
        'original_capacity_stage_child_header_and_publication_guards_unchanged': True,
        'retained_non_catalog_fallback_unchanged': True,
        'retained_136_11_catalog_profile_replaced': False,
        'new_catalog_profiles': {'runtime_presence_configuration': 12, 'complete_policy_flags': 137}}


def declarations_from_observations(witness, observations, names):
    """Keep the actual Rust JSON strings, order and complete schema bytes."""
    value = witness.declaration_asset(observations, names)
    require(value['target_commit'] == TARGET[0]
            and len(value['raw_tool_wires']) == 137,
            'all current Rust Tool observations are required')
    wires = value['raw_tool_wires']
    require(all(type(raw) is str for raw in wires), 'actual complete Tool JSON strings required')
    tools = [parse(raw) for raw in wires]
    require(all(type(tool) is dict and type(tool.get('name')) is str for tool in tools),
            'complete Tool object required')
    require(len({tool['name'] for tool in tools}) == 137
            and [tool['name'] for tool in tools] == names['tool_names']
            and len(value['hia_tool_names']) == 12
            and 'hia_slot_status' in value['hia_tool_names'],
            'current 137/12 declaration domain differs')
    raw = ('[' + ','.join(wires) + ']').encode()
    require(parse(raw) == tools and len(raw) + 64 <= 2 << 20,
            'current declarations exceed the unchanged complete input capacity')
    return raw, value


def generated(api, support, sources, declaration):
    composition = parse(sources[OLD_COMPOSITION])
    retained = parse(sources[RETAINED_COMPOSITION])
    require(composition['schema'] == 'hepta.runtime.full-catalog-pipeline-source.v1'
            and composition['source'] == pin(sources[OLD_OWNER])
            and composition['original_declaration_count'] == 136
            and composition['retained_catalog'] == pin(sources[RETAINED])
            and composition['retained_composition'] == pin(sources[RETAINED_COMPOSITION])
            and retained['source_sha256'] == pin(sources[RETAINED])['sha256']
            and retained['source_bytes'] == len(sources[RETAINED]),
            'complete retained HIA source and composition required')
    constants = dict(composition['constants'])
    require(type(constants.get('DECLARATION_BYTES')) is int
            and constants['DECLARATION_BYTES'] == composition['declaration']['bytes'],
            'original declaration extent differs')
    pseudo, relation = derive_pseudo(sources[OLD_PSEUDO])
    roots = {name: retained['aliases'][name] for name in ('load', 'get', 'put', 'grow', 'finish')}
    # Reproduce the full previous HIA document first with this same actual API.
    old, _, old_proof = support.compile_new(api, sources[RETAINED], roots,
        sources[OLD_PSEUDO].decode(), constants, 'runtime_full_catalog_pipeline')
    require(old == sources[OLD_OWNER]
            and (old_proof['functions'], old_proof['blocks'], old_proof['operations']) == (7, 128, 508),
            'complete previous HIA author reproduction differs')
    constants['DECLARATION_BYTES'] = len(declaration)
    current, aliases, proof = support.compile_new(api, sources[RETAINED], roots,
        pseudo.decode(), constants, 'runtime_current137_catalog_pipeline')
    require((proof['functions'], proof['blocks'], proof['operations']) == (7, 128, 508)
            and proof['imports_inverse_ast_exact'] == old_proof['imports_inverse_ast_exact'],
            'current owner changed original helper functions or module extent')
    unchanged = dict(constants)
    unchanged['DECLARATION_BYTES'] = composition['constants']['DECLARATION_BYTES']
    require(unchanged == composition['constants'], 'original resource or framing constants changed')
    proof.update(schema='hepta.runtime.current137-catalog-pipeline-source.v1',
        aliases=aliases, constants=constants, declaration=pin(declaration),
        declaration_count=137, hia_tool_count=12,
        retained_catalog=pin(sources[RETAINED]), retained_composition=pin(sources[RETAINED_COMPOSITION]),
        old_pipeline=pin(old), pseudo=pin(pseudo), pseudo_inverse=relation,
        previous_hia_reproduced_byte_exact=True,
        old_136_profile_qualified=False, new_profile_137_native_qualified=False,
        expected_wire_used_as_implementation=False,
        runtime_executed=False, public_dispatch_qualified=False,
        whole_runtime_replaced=False, old_stack_removal_qualified=False)
    return current, pseudo, proof


def git_tree_capture(witness, capture, root, commit):
    """Record complete selected bytes and actual mode, including non-0644 origins."""
    rows = witness.git(root, 'ls-tree', '-rz', '--full-tree', commit).split(b'\0')
    result = {}
    for row in filter(None, rows):
        metadata, path = row.split(b'\t', 1)
        mode, kind, oid = metadata.split()
        name = path.decode()
        require(kind == b'blob' and mode in (b'100644', b'100755'),
                'regular complete source tree required')
        raw = capture.take(root / name)
        actual = (root / name).stat().st_mode
        require(hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == oid.decode()
                and bool(actual & 0o111) == (mode == b'100755'),
                'actual selected source bytes or executable mode differs')
        result[name] = {**pin(raw), 'git_blob': oid.decode(), 'actual_mode': stat.S_IMODE(actual)}
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'reference-author', 'reference', 'hepta', 'output'):
        p.add_argument('--' + name, required=True, type=Path)
    args = p.parse_args()
    runtime = args.runtime.resolve(strict=True)
    author = args.reference_author.resolve(strict=True)
    hepta = args.hepta.resolve(strict=True)
    output = args.output.absolute()
    require(not output.exists(), 'fresh author output required')
    witness_raw = (author / REFERENCE_SOURCE).read_bytes()
    require(pin(witness_raw) == REFERENCE_SOURCE_PIN, 'whole current metadata witness source differs')
    witness = types.ModuleType('_current137_composition_witness')
    witness.__file__ = str(author / REFERENCE_SOURCE)
    exec(compile(witness_raw, witness.__file__, 'exec', dont_inherit=True), witness.__dict__)
    capture = witness.Capture()
    witness.source_identity(author, *REFERENCE_AUTHOR)
    witness.source_identity(runtime, *TARGET)
    witness.source_identity(hepta, *HEPTA)
    witness.git_raw(capture, author, REFERENCE_AUTHOR[0], REFERENCE_SOURCE)
    own = capture.take(Path(__file__).absolute())
    require(globals().get('__hia_catalog137_composition_executed_raw__') == own,
            'source author must execute its captured complete selected bytes')
    binding = parse(witness.git_raw(capture, runtime, TARGET[0], BINDING))
    selected = {*PINS, NAMES, 'authoring/current_catalog137_v1/author_policy.py',
        'asm/full_catalog_capability.S', *(path for _, path, _ in MEMBERS),
        *(OLD + path for path in ('reference/verify.py', 'qualify_catalog_policy.py',
                                  'read_catalog.py', 'qualify_controls.py'))}
    sources = {name: witness.git_raw(capture, runtime, TARGET[0], name) for name in sorted(selected)}
    for name, raw in sources.items():
        require(binding['sources'].get(name) == pin(raw), 'complete author input is outside current Runtime binding')
    for name, (size, digest) in PINS.items():
        require(pin(sources[name]) == {'bytes': size, 'sha256': digest}, 'retained author input differs: ' + name)
    classifications = witness.source_module('_current137_composition_classifications',
        runtime / 'authoring/current_catalog137_v1/author_policy.py',
        sources['authoring/current_catalog137_v1/author_policy.py'])
    current_inputs = {name: witness.git_raw(capture, runtime.parent, TARGET[0], name)
                      for name in classifications.PINS}
    classification = witness.current_classification_inputs(classifications, current_inputs, sources[NAMES])
    derived, reference_inverse = witness.derive({name: sources[OLD + name] for name in
        ('reference/verify.py', 'qualify_catalog_policy.py', 'read_catalog.py', 'qualify_controls.py')})
    reader = witness.source_module('_current137_composition_reference',
        runtime / (OLD + 'reference/verify.py'), derived['reference/verify.py'])
    class ReferenceReader(reader.Reader):
        def data(self, name, expected=None):
            path = Path(name)
            require(not path.is_absolute() and '..' not in path.parts and path.parts,
                    'relative owned reference input required')
            raw = capture.take(self.root / path, expected)
            self.files[name] = pin(raw)
            return raw
    reader.Reader = ReferenceReader
    reference_result = reader.verify(args.reference.resolve(strict=True))
    observations = {profile: parse(capture.take(args.reference / f'processes/profile-{profile}.stdout'))
                    for profile in ('disabled', *(str(i) for i in range(8)))}
    declaration, asset = declarations_from_observations(witness, observations, parse(sources[NAMES]))
    hepta_files = git_tree_capture(witness, capture, hepta, HEPTA[0])
    support = witness.source_module('_current137_composition_support', runtime / SUPPORT, sources[SUPPORT])
    api = support.tools(hepta)
    raw, pseudo, proof = generated(api, support, sources, declaration)
    proof.update(runtime_source={'commit': TARGET[0], 'tree': TARGET[1]},
        metadata_target={'commit': TARGET[0], 'tree': TARGET[1]},
        hepta_source={'commit': HEPTA[0], 'tree': HEPTA[1]},
        author_source=pin(own), runtime_binding=pin(capture.take(runtime / BINDING)),
        captured_runtime_sources={name: pin(value) for name, value in sources.items()},
        complete_hepta_files=len(hepta_files), complete_hepta_source_inventory=pin(encode(hepta_files)),
        actual_metadata_reference_readback=reference_result,
        current_classification_successor=classification,
        reference_reader_inverse=reference_inverse['reference/verify.py'],
        raw_declaration_asset=pin(encode(asset)),
        policy_members={name: {'source': pin(sources[path]), 'path': path, 'profile': profile}
                        for name, path, profile in MEMBERS})
    publication = {NEW_OWNER: raw, NEW_COMPOSITION: encode(proof),
        'pipeline137.pseudo': pseudo, 'catalog-input.json': declaration,
        'declarations.json': encode(asset), 'HEPTA_SOURCE_INPUTS.json': encode(hepta_files)}
    output.mkdir(parents=True)
    for name, body in publication.items():
        target = output / name
        target.write_bytes(body)
        require(capture.take(target) == body, 'published source readback differs')
    # Publication is inside the capture lifetime, including the original
    # metadata, all Hepta sources and the complete generated HIA documents.
    witness.source_identity(author, *REFERENCE_AUTHOR)
    witness.source_identity(runtime, *TARGET)
    witness.source_identity(hepta, *HEPTA)
    capture.recheck()
    report = {'schema': 'hepta.runtime.current137-catalog-composition-author.v1',
        'status': 'SOURCE_AUTHOR_PASS', 'declarations': 137, 'hia_tools': 12,
        'functions': proof['functions'], 'blocks': proof['blocks'], 'operations': proof['operations'],
        'outputs': {name: pin(body) for name, body in publication.items()},
        'reference_original_cases': 216, 'new_native_calls': 0,
        'old_pipeline_reproduced_byte_exact': True, 'physical_inputs_unchanged': True,
        'public_dispatch_qualified': False, 'whole_runtime_replaced': False,
        'old_stack_removal_qualified': False}
    (output / 'AUTHOR_REPORT.json').write_bytes(encode(report))
    print(json.dumps(report, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
