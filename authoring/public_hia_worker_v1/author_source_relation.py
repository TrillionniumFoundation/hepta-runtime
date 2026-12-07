#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Seal explicitly selected complete public source tuples and their inverse.

Run only on a fresh private source overlay.  Each addition is supplied by an
already reviewed path/pin manifest; directory scanning never grants admission.
The original current-catalog binding must still be present before publication.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import types

MAP = '.github/scripts/hia_runtime_public_source_relation.json'
HELPER = 'scripts/hia_native_public_source.py'
BUILDER = 'scripts/public_nine_build.py'
BINDING = 'native/runtime_mcp_sources.json'
REPLACEMENTS = ('scripts/hia_native_runtime_mcp_build.py', 'src/mcp/hia_tool_catalog.json',
                'scripts/hia_native_build.py')
CATALOG_PRIOR = 'authoring/public_hia_worker_v1/public_base/src/mcp/hia_tool_catalog.json'
CURRENT_SERVICE_COMPILER = ('native/public_hia_service_compiler.json',
                            'scripts/public_hia_service_compiler.py')
PRIOR_ROOT = 'authoring/public_hia_worker_v1/public_base/'
PRIOR = {'bytes': 327818, 'sha256': '15e70039a539089dcce04b6b4ffe84a2ba9d53d450c435b1ba88ed5cc88f4ebc'}


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def pin(raw, mode):
    return {**identity(raw), 'git_blob': hashlib.sha1(
        b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest(), 'mode': mode}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--builder-composition', type=Path, required=True)
    parser.add_argument('--replacement-composition', type=Path, action='append', required=True)
    parser.add_argument('--additions', type=Path, action='append', required=True)
    a = parser.parse_args()
    root = a.source.resolve(strict=True)
    if identity((root / BINDING).read_bytes()) != PRIOR or (root / MAP).exists():
        raise ValueError('source relation author requires an unsealed original private overlay')
    changes = json.loads(a.builder_composition.read_bytes())
    if (changes['schema'] != 'hepta.runtime.public-hia-service.default-builder-author.v1'
            or changes['whole_original_builder_inverse_exact'] is not True
            or changes['prior_sources'] != 1554
            or identity((root / BUILDER).read_bytes()) != changes['current_builder']):
        raise ValueError('complete reviewed default builder relation differs')
    additions = {}
    for manifest_path in a.additions:
        manifest = json.loads(manifest_path.read_bytes())
        rows = manifest.get('files', manifest.get('paths', manifest))
        for name, expected in rows.items():
            relative = Path(name)
            if relative.is_absolute() or '..' in relative.parts or str(relative) != name:
                raise ValueError('reviewed added source path escaped')
            if name in (MAP, HELPER, BUILDER, BINDING, *REPLACEMENTS):
                raise ValueError('recursive or replacement source cannot be an addition')
            path = root / name
            if path.is_symlink() or not path.is_file():
                raise ValueError('added source is not a physical regular file: ' + name)
            raw = path.read_bytes()
            mode = stat.S_IMODE(path.stat().st_mode)
            expected_mode = expected['mode']
            if isinstance(expected_mode, str):
                expected_mode = int(expected_mode, 8) & 0o7777
            actual = pin(raw, mode)
            if identity(raw) != {k: expected[k] for k in ('bytes', 'sha256')} or mode != expected_mode:
                raise ValueError('complete reviewed added source bytes/mode changed: ' + name)
            if 'git_blob' in expected and actual['git_blob'] != expected['git_blob']:
                raise ValueError('complete added Git object differs: ' + name)
            if name in additions and additions[name] != actual:
                raise ValueError('reviewed added source tuple collision: ' + name)
            additions[name] = actual
    replacements = {}
    original = json.loads((root / BINDING).read_bytes())
    for replacement_path in a.replacement_composition:
        entry = json.loads(replacement_path.read_bytes())
        entry = entry.get('replacement', entry)
        name = entry['path']
        if (entry['schema'] != 'hepta.runtime.public-hia-service.entrypoint-author.v1'
                or entry['whole_original_entrypoint_inverse_exact'] is not True
                or name not in REPLACEMENTS or name in replacements
                or original['sources'].get(name) != entry['prior']
                or identity((root / name).read_bytes()) != entry['current']):
            raise ValueError('complete reviewed entrypoint source relation differs')
        fixture = CATALOG_PRIOR if name == 'src/mcp/hia_tool_catalog.json' else PRIOR_ROOT + name
        if fixture not in additions or identity((root / fixture).read_bytes()) != entry['prior']:
            raise ValueError('complete retained entrypoint fixture is missing')
        replacements[name] = {key: entry[key] for key in ('prior', 'current', 'changes')}
        replacements[name]['fixture'] = fixture
    if set(replacements) != set(REPLACEMENTS):
        raise ValueError('complete explicit entrypoint replacement domain differs')
    if 'scripts/public_hia_service_external.py' not in additions:
        raise ValueError('complete source builder for every embedded HIA service role is missing')
    if any(name not in additions for name in CURRENT_SERVICE_COMPILER):
        raise ValueError('complete explicit current service compiler source tuple is missing')
    upstream = sorted(name for name in additions if name.startswith('authoring/public_hia_service_upstream/'))
    if not upstream:
        raise ValueError('complete source-only upstream HIA service closure is missing')
    profile = {
        'schema': 'hepta.runtime.public-hia-service-source-relation.v1',
        'prior_binding': PRIOR, 'prior_builder': changes['prior_builder'],
        'prior_source_count': 1554, 'current_builder': changes['current_builder'],
        'builder_changes': changes['builder_changes'], 'additions': dict(sorted(additions.items())),
        'replacement_files': dict(sorted(replacements.items())),
        'native_implementation_additions': sorted(name for name in additions
            if name.startswith('native/') and Path(name).suffix not in {'.json', '.md', '.txt', '.pseudo'}),
        'upstream_service_source_members': upstream,
        'current_service_compiler_source_members': list(CURRENT_SERVICE_COMPILER),
        'current_service_compiler_reference': 'native/public_hia_service_compiler.json',
        'historical_admission_only': True, 'current_product_qualified': False,
        'historical_pass_relabelled': False, 'whole_runtime_replaced': False,
        'old_stack_removal_qualified': False, 'production_activated': False,
    }
    profile_raw = encoded(profile)
    helper = root / HELPER
    helper_before = helper.read_bytes()
    text = helper_before.decode()
    pattern = r'^MAP_PIN = \{[^\n]*\}$'
    if len(re.findall(pattern, text, re.M)) != 1:
        raise ValueError('complete source-helper profile-pin anchor differs')
    text = re.sub(pattern, 'MAP_PIN = ' + repr(identity(profile_raw)), text, flags=re.M)
    destination = root / MAP
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(profile_raw)
    destination.chmod(0o644)
    helper.unlink()
    helper.write_text(text)
    helper.chmod(0o644)
    module = types.ModuleType('fixed_public_source_relation_author')
    module.__file__ = str(helper)
    exec(compile(helper.read_bytes(), str(helper), 'exec', dont_inherit=True), module.__dict__)
    new_binding = module.bind_sources(root)
    (root / BINDING).unlink()
    (root / BINDING).write_bytes(new_binding)
    (root / BINDING).chmod(0o644)
    result = module.verify_current(root)
    print(json.dumps({'source_relation': identity(profile_raw),
        'source_helper': identity(helper.read_bytes()), 'source_binding': identity(new_binding),
        'added_sources': len(additions), 'new_native_implementation_sources': len(profile['native_implementation_additions']),
        'verified': result}, sort_keys=True))


if __name__ == '__main__':
    main()
