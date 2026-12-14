#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute full historical source readers and refuse altered successor tuples.

All negative controls mutate a new private physical copy, never the supplied
source.  No historical reader, source pin, assertion, or deadline is replaced.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import types


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def module_at(path, name):
    value = types.ModuleType(name)
    value.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), value.__dict__)
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'prepare', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    a = parser.parse_args()
    source = a.source.resolve(strict=True)
    a.output.mkdir(parents=True, exist_ok=False)
    temporary = a.output / 'temporary'
    temporary.mkdir()
    tempfile.tempdir = str(temporary)
    os.environ['TMPDIR'] = str(temporary)
    helper_name = 'scripts/hia_native_public_source.py'
    original = module_at(source / helper_name, 'public_source_original_controls')
    original_report = original.verify_current(source)
    binding = json.loads((source / original.BINDING).read_bytes())
    paths = set(binding['sources']) | {original.BINDING, original.INODE_PROFILE}
    paths.update(path.relative_to(source).as_posix() for path in (source / 'native').rglob('*')
                 if path.is_file() or path.is_symlink())
    fixture = a.output / 'private-source'
    fixture.mkdir()
    before = {}
    for name in sorted(paths):
        raw, mode = original.checked(source, name)
        before[name] = original.pin(raw, mode)
        path = fixture / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(mode)
    relation = module_at(fixture / helper_name, 'public_source_negative_controls')
    prepare = module_at(a.prepare.resolve(strict=True), 'original_native_prepare_reader')
    rows = []
    receipt = relation.verify_current(fixture)
    assert receipt == original_report
    rows.append({'case': 'complete-current-binding-replay', 'passed': True,
                 'source_count': len(binding['sources'])})
    mapping = relation.relation(fixture)
    additions = mapping['native_implementation_additions']
    def reader(view):
        assert all(not (view / name).exists() for name in additions)
        assert identity((view / relation.BINDING).read_bytes()) == relation.PRIOR_BINDING_PIN
        for name, replacement in mapping['replacement_files'].items():
            assert identity((view / name).read_bytes()) == replacement['prior']
        return prepare.historical_native_graph(view)
    restored, excluded, historical = relation.historical_projection(fixture, reader)
    assert historical['complete_prior_bound_sources'] == 1539
    assert historical['historical_input_native_sources'] == 296
    assert historical['historical_input_non_hia_implementation_sources'] == 0
    assert set(additions) <= set(excluded)
    assert all((fixture / name).read_bytes() for name in additions)
    assert identity(restored[relation.BINDING]) == {
        'bytes': 324359, 'sha256': 'a890e50040e5101278cae6323cff43bb76f8a1d297459c5d3affb0efaa54745b'}
    assert identity(restored[relation.BUILDER]) == {
        'bytes': 44204, 'sha256': '6ab24bf48a1e92ea94bd4373b08292b9f3a70333b4e55d4551f112fec42efe79'}
    for name, replacement in mapping['replacement_files'].items():
        assert identity(restored[name]) == replacement['prior']
        assert identity((fixture / name).read_bytes()) == replacement['current']
    rows.append({'case': 'complete-physical-1554-to-1539-native-reader', 'passed': True,
                 'report': historical})
    def public_reader(view):
        code = ('import sys,json; from pathlib import Path; root=Path(sys.argv[1]); '
                'sys.path.insert(0,str(root/"scripts")); import public_nine_build as p; '
                'r=p.source_check(root); '
                'print(json.dumps({"sources":len(r["files"]),"manifest":r["manifest_sha256"],'
                '"catalog":r["current_hia_catalog"]},sort_keys=True))')
        with (a.output / 'original-public-reader.stdout').open('xb') as out, \
                (a.output / 'original-public-reader.stderr').open('xb') as err:
            result = subprocess.run([sys.executable, '-I', '-B', '-c', code, str(view)],
                                    stdout=out, stderr=err, timeout=180)
        if result.returncode:
            raise ValueError('unchanged complete old public source checker failed')
        checked = json.loads((a.output / 'original-public-reader.stdout').read_bytes())
        assert checked['sources'] == 1554 and checked['manifest'] == relation.PRIOR_BINDING_PIN['sha256']
        return checked
    checked = relation.verify_prior(fixture, public_reader)
    rows.append({'case': 'unchanged-old-public-checker-and-nested-readers', 'passed': True,
                 'original_result': checked})
    def refused(label, name, mutate, expected, native=False):
        path = fixture / name
        had = path.exists()
        raw = path.read_bytes() if had else None
        mode = stat.S_IMODE(path.stat().st_mode) if had else None
        try:
            mutate(path)
            try:
                if native:
                    relation.historical_projection(fixture, reader)
                else:
                    relation.verify_current(fixture)
            except (ValueError, FileNotFoundError) as error:
                text = str(error)
                if expected not in text:
                    raise AssertionError((label, expected, text)) from error
                rows.append({'case': label, 'passed': True, 'refusal': text})
            else:
                raise AssertionError('altered source unexpectedly admitted: ' + label)
        finally:
            if path.exists() or path.is_symlink():
                path.unlink()
            if had:
                path.write_bytes(raw)
                path.chmod(mode)
    def changed(path):
        raw = path.read_bytes()
        path.unlink()
        path.write_bytes(raw + b'\n')
        path.chmod(0o644)
    for name in ('native/public_hia_worker_gateway_v1.hepta', 'native/public_service_gateway.hepta',
                 'native/mcp_service_inherited_controller_state_v1.hepta',
                 'native/host_processes_linux.hepta',
                 'native/host_processes_linux_composition.json',
                 'native/host_processes_linux_clock_composition.json'):
        refused('changed-complete-' + Path(name).stem, name, changed, 'complete public source identity differs')
    refused('missing-hia-member', additions[0], lambda p: p.unlink(), 'No such file')
    refused('changed-new-native-mode', additions[0], lambda p: p.chmod(0o600),
            'complete public source identity differs')
    def link(path):
        path.unlink()
        path.symlink_to('public_hia_worker_gateway_v1.hepta')
    refused('symlink-new-native', additions[0], link, 'is a symlink')
    refused('changed-retained-builder', relation.PRIOR_ROOT + relation.BUILDER,
            changed, 'complete public source identity differs')
    refused('changed-default-builder', relation.BUILDER, changed, 'complete public source identity differs')
    for name, replacement in mapping['replacement_files'].items():
        refused('changed-retained-entrypoint', replacement['fixture'], changed,
                'complete public source identity differs')
        refused('changed-current-entrypoint', name, changed, 'complete public source identity differs')
        refused('changed-current-entrypoint-mode', name, lambda p: p.chmod(0o600),
                'public source mode differs')
        refused('missing-retained-entrypoint', replacement['fixture'], lambda p: p.unlink(),
                'No such file')
    refused('changed-binding', relation.BINDING, changed, 'complete current public source binding replay differs')
    refused('changed-profile', relation.MAP, changed, 'complete public source identity differs')
    refused('changed-source-helper', helper_name, changed, 'complete current public source binding replay differs')
    compiler = 'scripts/public_hia_service_compiler.py'
    compiler_profile = 'native/public_hia_service_compiler.json'
    assert set(mapping['current_service_compiler_source_members']) == {compiler, compiler_profile}
    assert mapping['current_service_compiler_reference'] == compiler_profile
    refused('changed-current-service-compiler-adapter', compiler, changed,
            'complete public source identity differs')
    refused('changed-current-service-compiler-reference', compiler_profile, changed,
            'complete public source identity differs')
    refused('changed-current-service-compiler-mode', compiler, lambda p: p.chmod(0o600),
            'complete public source identity differs')
    refused('missing-current-service-compiler-reference', compiler_profile,
            lambda p: p.unlink(), 'No such file')
    old_native = next(name for name in json.loads((fixture / (relation.PRIOR_ROOT + relation.BINDING)).read_bytes())['sources']
                      if name.startswith('native/') and name.endswith('.hepta'))
    refused('changed-original-native', old_native, changed, 'complete public source identity differs')
    for suffix in ('.hepta', '.c', '.S', '.py'):
        refused('unknown-native-implementation-' + suffix, 'native/unreviewed-public-input' + suffix,
                lambda p: p.write_bytes(b'unreviewed\n'), 'unknown or mixed members', native=True)
    relation.verify_current(fixture)
    for name, expected in before.items():
        original.checked(source, name, expected)
        relation.checked(fixture, name, expected)
    report = {'schema': 'hepta.runtime.public-hia-service-source-controls.v1',
              'passed': all(row['passed'] for row in rows), 'cases': rows,
              'source_before_after_equal': True, 'original_reader_source': identity(a.prepare.read_bytes()),
              'source_relation': receipt, 'whole_cold_qualified': False,
              'historical_pass_relabelled': False, 'current_product_qualified': False}
    (a.output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'passed': report['passed'], 'cases': len(rows),
                     'complete_prior_sources': 1554, 'historical_sources': 1539,
                     'historical_native_members': 296}, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
