#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete physical source fixture and explicit refusal controls."""
import argparse, copy, json, os, shutil, time, types
from pathlib import Path

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    root = a.source.resolve(strict=True)
    output = a.output.absolute()
    assert not output.exists() and (not output.is_relative_to(root))
    output.mkdir(mode=448)
    started = time.monotonic()
    path = root / 'authoring/public_dispatch_compact_v1/source_domain.py'
    m = types.ModuleType('compact_controls')
    m.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), m.__dict__)
    author = m.author_at(root)
    api = author.api_at(root)
    binding_raw = api.read(root, author.BINDING)
    binding = api.decode(binding_raw)
    assert len(binding['sources']) == author.CURRENT_COUNT
    fixture = output / 'fixture'
    fixture.mkdir(mode=448)
    extras = {author.BINDING, author.PREPARE, author.README, author.MIGRATION, 'native/migration_target.json'}
    for name in sorted(set(binding['sources']) | extras):
        raw, identity = api.physical(root / name)
        if name in binding['sources']:
            assert api.pin(raw) == binding['sources'][name]
        api.put(fixture, name, raw, identity['st_mode'] & 511)
    cases = []

    def refuse(label, run, contains=None):
        try:
            run()
        except (ValueError, OSError, AssertionError) as exc:
            if contains:
                assert contains in str(exc), (label, str(exc))
            cases.append(dict(case=label, refused=True, reason=str(exc)[:500]))
        else:
            raise AssertionError('source control accepted: ' + label)

    def admission(label, selected=None, **kwargs):
        return m.create_domain(fixture, output / label, binding_raw if selected is None else selected, fixture_only=True, **kwargs)

    def binding_control(label, mutate):
        changed = copy.deepcopy(binding)
        mutate(changed)
        raw = api.encode(changed)
        (fixture / author.BINDING).write_bytes(raw)
        try:
            refuse(label, lambda: admission(label, raw))
        finally:
            (fixture / author.BINDING).write_bytes(binding_raw)
    binding_control('extra-source', lambda d: d['sources'].update({'unexpected.py': api.pin(b'')}))
    binding_control('missing-source', lambda d: d['sources'].pop(author.HERE + 'selector.pseudo'))
    binding_control('renamed-source', lambda d: d['sources'].update({'renamed.pseudo': d['sources'].pop(author.HERE + 'selector.pseudo')}))
    selected = fixture / (author.HERE + 'selector.pseudo')
    raw = selected.read_bytes()
    selected.write_bytes(raw + b'\n')
    try:
        refuse('changed-current-source', lambda: admission('changed'), 'not physically bound')
    finally:
        selected.write_bytes(raw)
    old = fixture / 'authoring/ssh_master_async/current_compiler_provider.py'
    previous = old.read_bytes()
    forged = previous + b'\n# forged retained source\n'
    old.write_bytes(forged)
    try:
        binding_control('forged-retained-member-and-hash', lambda d: d['sources'].update({old.relative_to(fixture).as_posix(): api.pin(forged)}))
    finally:
        old.write_bytes(previous)
    selected.unlink()
    selected.symlink_to(root / (author.HERE + 'selector.pseudo'))
    try:
        refuse('symlink-source', lambda: admission('symlink'), 'canonical owned single-link')
    finally:
        selected.unlink()
        selected.write_bytes(raw)
    alias = output / 'hardlink.pseudo'
    os.link(selected, alias)
    try:
        refuse('hardlink-source', lambda: admission('hardlink'), 'canonical owned single-link')
    finally:
        alias.unlink()
    refuse('implicit-fixture-forbidden', lambda: m.create_domain(fixture, output / 'implicit', binding_raw), 'must be explicitly distinct')
    refuse('mixed-git-and-fixture-forbidden', lambda: admission('mixed', expected_runtime=dict(commit=author.PRIOR_COMMIT, tree=author.PRIOR_TREE)), 'must be explicitly distinct')
    old_api = api.module(fixture, author.BASE_API)
    refuse('old-2698-reader-still-rejects-current', lambda: old_api.SourceDomain(fixture, output / 'old-reader', binding_raw, fixture_only=True), 'complete current postfork source domain differs')

    def budget():
        raise ValueError('original aggregate budget callback invoked')
    refuse('budget-callback-retained', lambda: admission('budget', check_budget=budget), 'original aggregate budget callback invoked')
    domain = admission('complete-physical-predecessor')
    report = domain.report()
    assert report['status'] == 'SOURCE_FIXTURE_PASS' and report['current_git_members_verified'] is False
    assert [row['source_count'] for row in report['inverse_chain']] == [2698, 2684, 2623, 2623, 2617, 2609, 2594]
    assert report['retained_source_fixture']['status'] == 'SOURCE_FIXTURE_PASS' and all((report[key] is False for key in author.FALSE_FLAGS))
    assert report['original_cold_wall_seconds'] == 180 and report['original_aggregate_seconds'] == 300
    (output / 'COMPLETE_SOURCE_FIXTURE.json').write_bytes(api.encode(report))
    cases.append(dict(case='complete-three-physical-domains-and-all-original-inverses', passed=True, current_source_count=author.CURRENT_COUNT, inverse_counts=[row['source_count'] for row in report['inverse_chain']]))
    replacement = output / 'same-bytes-new-inode.pseudo'
    replacement.write_bytes(raw)
    replacement.replace(selected)
    refuse('same-bytes-new-current-inode', domain.recheck, 'current physical source changed')
    prior = domain.predecessor.wait_root / 'authoring/public_process_wait_v1/params.pseudo'
    prior.write_bytes(prior.read_bytes() + b'\n')
    refuse('terminal-retained-view-tamper', domain.predecessor.recheck, 'physical predecessor source changed')
    shutil.rmtree(domain.area)
    shutil.rmtree(fixture)
    result = dict(schema='hepta.runtime.compact-dispatch-source-controls.v1', status='PASS', cases=cases, case_count=len(cases), elapsed_seconds=time.monotonic() - started, fixtures_removed_after_complete_report_capture=True, actual_git_admission_executed=False, **dict.fromkeys(author.FALSE_FLAGS, False))
    (output / 'REPORT.json').write_bytes(api.encode(result))
    print(json.dumps({key: result[key] for key in ('status', 'case_count', 'actual_git_admission_executed')}, sort_keys=True))
if __name__ == '__main__':
    os.umask(18)
    main()
