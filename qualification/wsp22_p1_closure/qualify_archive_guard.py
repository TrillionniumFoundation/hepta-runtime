# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Test only the changed archive-input guard; reuse unchanged helper evidence."""
import hashlib
import importlib.util
import inspect
import json
import os
from pathlib import Path
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
OLD_OWNER_SHA = 'd39361593a5aa0300e948104a6ad7f205466e1f4a1744b4ba9e2807f665ff892'
OLD_CHECKS_SHA = '80b81b70c76f3a654295a7c4924c6b67f8e54f655df6bf3a082e79c987520bd6'


def require(ok, label):
    if not ok:
        raise RuntimeError(label)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def refused(function):
    try:
        function()
    except (RuntimeError, ValueError):
        return
    raise RuntimeError('negative guard input accepted')


def main():
    require(not sys.flags.optimize, 'optimized qualification refused')
    started = time.monotonic()
    require(hashlib.sha256((ROOT / 'target23_owner.py').read_bytes()).hexdigest() == OLD_OWNER_SHA,
            'original full-tree prototype identity')
    old_checks = (ROOT / 'owner_guard_checks.json').read_bytes()
    require(hashlib.sha256(old_checks).hexdigest() == OLD_CHECKS_SHA
            and json.loads(old_checks)['passed'] is True, 'original 16 guard checks preserved')
    old = load('prior_owner', ROOT / 'target23_owner.py')
    owner = load('archive_owner', ROOT / 'archive_target23_owner.py')
    C = load('common', ROOT / 'original_controls/ci_control_common.py')
    boundary = load('boundary', ROOT / 'original_controls/source_byte_boundary.py')
    retained = {}
    for name in ('parse_inventory', 'kernel_text', 'cgroup_snapshot'):
        source = inspect.getsource(getattr(owner, name))
        require(source == inspect.getsource(getattr(old, name)), 'unchanged helper byte identity')
        retained[name] = hashlib.sha256(source.encode()).hexdigest()
    cases = []

    def case(name, function):
        function()
        cases.append({'case': name, 'passed': True})

    with tempfile.TemporaryDirectory(prefix='wsp22-p1-archive-guard-', dir='/dev/shm') as temp:
        parent = Path(temp)
        source = parent / 'source'
        source.mkdir()
        (source / 'src').mkdir()
        raw = b'original admitted source\n'
        path = source / 'src/file.rs'
        path.write_bytes(raw)
        original = {'src/file.rs': {'mode': '100644'}}
        expected = {'src/file.rs': {'path': 'src/file.rs', **C.pin(raw)}}
        previous = owner.SOURCE
        owner.SOURCE = source
        try:
            guard = lambda: owner.source_guard(C, boundary, expected, original)
            case('ordinary_full_fixture_membership_accepts',
                 lambda: require(guard() == {'files': 1, 'bytes': len(raw),
                                             'full_tree_claimed': False, 'is_git_checkout': False},
                                 'explicit partial scope'))
            (source / '.git').mkdir()
            case('Git_checkout_identity_claim_refused', lambda: refused(guard))
            (source / '.git').rmdir()
            path.write_bytes(raw + b'altered')
            case('modified_source_byte_refused', lambda: refused(guard))
            path.write_bytes(raw)
            path.rename(source / 'saved.rs')
            case('omitted_required_source_refused', lambda: refused(guard))
            (source / 'saved.rs').rename(path)
            (source / 'extra.rs').write_bytes(b'unapproved')
            case('additional_source_member_refused', lambda: refused(guard))
            (source / 'extra.rs').unlink()
            external_link = parent / 'same-inode'
            os.link(path, external_link)
            case('shared_hardlink_source_refused', lambda: refused(guard))
            external_link.unlink()
            path.chmod(0o700)
            case('changed_executable_mode_refused', lambda: refused(guard))
            path.chmod(0o600)
            (source / 'target').symlink_to(parent, target_is_directory=True)
            case('Cargo_target_symlink_refused', lambda: refused(guard))
            (source / 'target').unlink()
            held = parent / 'held-src'
            (source / 'src').rename(held)
            (source / 'src').symlink_to(held, target_is_directory=True)
            case('intermediate_source_symlink_refused', lambda: refused(guard))
        finally:
            owner.SOURCE = previous
    result = {
        'schema': 'wsp22-p1-archive-guard-checks.v1', 'passed': True, 'cases': cases,
        'scope': 'Changed subset source guard on actual temporary files. No Rust compile, libtest, real resource allocation or model evaluation.',
        'unchanged_helpers_not_reexecuted': retained,
        'prior_guard_checks_sha256': OLD_CHECKS_SHA,
        'source_sha256': {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                          for name in ('archive_target23_owner.py', 'qualify_archive_guard.py')},
        'wall_seconds': time.monotonic() - started,
        'target23_pass_claimed': False, 'full_CI_pass_claimed': False,
    }
    target = ROOT / 'archive_owner_guard_checks.json'
    with target.open('x') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(json.dumps({'passed': True, 'cases': len(cases), 'output': str(target),
                      'wall_seconds': result['wall_seconds']}))


if __name__ == '__main__':
    main()
