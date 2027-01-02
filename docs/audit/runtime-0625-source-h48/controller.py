#!/usr/bin/env python3
"""One reviewed new-host reconstruction and the unchanged 565/45 source gates.

This is a carrier controller, not Runtime production source. HIA parsing,
assembly, verification and projection in the original source tests remain.
No native qualification or prior UNKNOWN request is dispatched here.
"""
from __future__ import annotations

import argparse
import ast
import difflib
import hashlib
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import sysconfig
import time
import traceback
import zipfile

BASE = '837d0b1b78c1230b6953dcc6a35a738799961df7'
SEED = '0210d0ffc174b9ac095d0b30fc78a9a78ac5d8c1'
PARENT = '56bb94b318e343605c54b333685af245fb81ef29'
PARENT_TREE = '75bc594695c0483c9e0d46ca8f4cddb2a26b5ca7'
HEAD = '0625f5ce50d15d9442e49bd4a8ef78227c1c9793'
TREE = 'aca92add3f56338b8a534320d739b32fe50e0720'
CORE = '1419c7764ec2dbcb469ed55aa0055104289b3b2a'
CORE_TREE = '85021805cc3e41da710240f8bab73e0318441852'
OWNER_SHA = '415fc329ce3feae64dc6d3dc10aa1863a992d7b6ac1e83bc0df6a4fbaf72ceea'
ARCHIVE_PIN = {'bytes': 7440171, 'sha256': 'fb4e7a519ff8dea41e52f37b53da7035c8829c567f7054dbd26d8d919d3212f9'}
OLD_ROOT = '/home/agent/hia-runtime-g3-local-recovery-h47-v1'
BRANCH = 'integration/hia-runtime-0625-source-5ff1fe7-h48'
PREFIX = 'docs/audit/runtime-0625-source-h48'
CARRIER_PATHS = {'.github/workflows/runtime-0625-source-only.yml',
                 '.github/workflows/cloud-compute.yml', PREFIX + '/controller.py',
                 PREFIX + '/INPUTS.zip'}
DERIVED = {'hia/authoring/current_registry_source_v2/SOURCE_RELATION.json',
           'hia/.github/scripts/hia_runtime_public_source_relation.json',
           'hia/scripts/hia_native_public_source.py', 'hia/native/runtime_mcp_sources.json',
           'hia/native/README.md', 'hia/.github/scripts/hia_native_prepare.py'}
CAPSULE = 'config/hia-product-ancestry.json'
OWNED_OUTPUTS = {'hia/authoring/current_service_helper_g3/SOURCE_CONTROLS.json',
                 'hia/authoring/current_service_helper_g3/source-controls.stderr'}
VERSIONS = {'attrs': '26.2.0', 'jsonschema': '4.26.0',
            'jsonschema-specifications': '2025.9.1', 'packaging': '26.4',
            'PyYAML': '6.0.5', 'referencing': '0.37.0', 'rpds-py': '2026.12.2',
            'setuptools': '78.1.1', 'wheel': '0.46.3', 'z3-solver': '4.15.4.0'}
FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
          'st_size', 'st_mtime_ns', 'st_ctime_ns')
PACKS = {
    'original-required-history.pack': (1498561, '3bb123bef09ee309da47fbd1e6f38fb2129940de5466da636023f7da2152ffaa'),
    '0210-base-dependent.pack': (1137560, 'df7b1bb96fef71e008a192a4bac00d32f5c20824db7f1b4d57cec104b409bfcc'),
    '0625-relative-to-0210.pack': (1383070, '1f471bfb0a5f48b99657983e145ac521529198ffa4fa9b04463144f12e762bfb'),
}
AUTHOR_SEQUENCE = [('registry-write', 180), ('registry-check', 180),
                   ('ancestry-write', 20), ('ancestry-check', 20),
                   ('postcommit-ancestry-check', 20), ('postcommit-registry-check', 180)]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def nine(value):
    return [getattr(value, name) for name in FIELDS]


def capture(path):
    path = Path(path)
    before = path.lstat()
    require(path.is_absolute() and path.resolve(strict=True) == path
            and stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and before.st_uid == os.geteuid(), 'canonical regular owned file required: ' + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        require(nine(os.fstat(fd)) == nine(before), 'file changed before read')
        blocks = []
        while True:
            block = os.read(fd, 1 << 20)
            if not block:
                break
            blocks.append(block)
        raw = b''.join(blocks)
        require(len(raw) == before.st_size and nine(os.fstat(fd)) == nine(before)
                and nine(path.lstat()) == nine(before), 'file changed during complete read')
    finally:
        os.close(fd)
    return raw, {**pin(raw), 'mode': stat.S_IMODE(before.st_mode), 'native9': nine(before)}


def wire(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def save(path, value):
    path.write_bytes(wire(value))


def git_environment_guard():
    fixed = {'GIT_OPTIONAL_LOCKS': '0', 'GIT_NO_LAZY_FETCH': '1',
             'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_TERMINAL_PROMPT': '0'}
    # A supplied trust-store path does not relocate objects/index/worktree.
    allowed_transport = {'GIT_SSL_CAINFO'}
    present = {key: value for key, value in os.environ.items() if key.startswith('GIT_')}
    require(not (set(present) - set(fixed) - allowed_transport),
            'inherited Git override refused: ' + repr(sorted(set(present) - set(fixed) - allowed_transport)))
    require(all(present[key] == fixed[key] for key in present if key in fixed),
            'fixed read-only Git environment differs')
    if 'GIT_SSL_CAINFO' in present:
        require(present['GIT_SSL_CAINFO'] and Path(present['GIT_SSL_CAINFO']).is_file(),
                'supplied TLS trust-store file missing')
    return {'fixed': {key: present[key] for key in fixed if key in present},
            'trust_store': present.get('GIT_SSL_CAINFO'),
            'object_index_worktree_config_overrides_present': False}


def env_for(root):
    git_environment_guard()
    return dict(os.environ, GITHUB_WORKSPACE=str(root), PYTHONDONTWRITEBYTECODE='1',
                GIT_OPTIONAL_LOCKS='0', GIT_NO_LAZY_FETCH='1',
                GIT_NO_REPLACE_OBJECTS='1', GIT_TERMINAL_PROMPT='0')


def git(root, *arguments, request=None, seconds=30):
    result = subprocess.run(['/usr/bin/git', '--no-replace-objects', '-C', str(root), *arguments],
                            input=request, env=env_for(root), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=seconds)
    require(result.returncode == 0,
            'Git ' + arguments[0] + ' failed: ' + result.stderr.decode(errors='replace'))
    return result.stdout


def commit(root, oid):
    raw = git(root, 'cat-file', 'commit', oid)
    require(hashlib.sha1(b'commit ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == oid,
            'raw commit OID differs')
    header = raw.split(b'\n\n', 1)[0].splitlines()
    trees = [row[5:].decode() for row in header if row.startswith(b'tree ')]
    parents = [row[7:].decode() for row in header if row.startswith(b'parent ')]
    require(len(trees) == 1, 'one actual commit tree required')
    return raw, trees[0], parents


def leaves(root, revision):
    result = {}
    for row in git(root, 'ls-tree', '-rz', revision).split(b'\0'):
        if not row:
            continue
        meta, name = row.split(b'\t', 1)
        mode, kind, oid = meta.decode().split()
        name = name.decode('utf-8')
        require(kind == 'blob' and mode in ('100644', '100755')
                and name not in result and not name.startswith('/') and '..' not in Path(name).parts,
                'unique regular Git leaf required')
        result[name] = {'mode': int(mode[-3:], 8), 'git_blob': oid}
    return result


def snapshot(root, revision='HEAD', clean=True):
    expected = leaves(root, revision)
    result = {}
    for name, row in expected.items():
        raw, physical = capture(root / name)
        actual = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
        require(physical['mode'] == row['mode'] and actual == row['git_blob'],
                'complete source differs: ' + name)
        result[name] = {**physical, 'git_blob': actual}
    require(expected == leaves(root, revision), 'source inventory changed')
    require(not list(root.rglob('__pycache__')), 'source bytecode cache refused')
    if clean:
        require(not git(root, 'status', '--porcelain=v1', '--untracked-files=all')
                and not git(root, 'ls-files', '--others', '--ignored', '--exclude-standard'),
                'source/index must be completely clean')
    return result


def ordinary(root):
    git_environment_guard()
    require(not git(root, 'for-each-ref', '--format=%(refname)', 'refs/replace'),
            'actual Git replacement refs refused')
    require(not (root / '.git/info/grafts').exists()
            and not (root / '.git/objects/info/http-alternates').exists(),
            'Git grafts or alternate object source refused')
    require(git(root, 'rev-parse', '--absolute-git-dir').decode().strip() == str(root / '.git')
            and git(root, 'rev-parse', '--show-toplevel').decode().strip() == str(root)
            and git(root, 'rev-parse', '--is-bare-repository').decode().strip() == 'false',
            'ordinary exact local Git/index/worktree required')
    require(not (root / '.git/objects/info/alternates').exists(), 'Git alternates refused')
    result = subprocess.run(['/usr/bin/git', '-C', str(root), 'config', '--includes', '--null',
                             '--get-regexp', r'^(remote\..*\.(promisor|partialclonefilter)|extensions\.partialclone)$'],
                            env=env_for(root), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    require(result.returncode == 1 and not result.stdout and not result.stderr,
            'promisor/partial clone configuration refused')
    shallow = root / '.git/shallow'
    return {'ordinary_configuration': True,
            'shallow': capture(shallow)[1] if shallow.exists() else None,
            'complete_history_claimed': False, 'configuration': capture(root / '.git/config')[1],
            'replace_refs': []}


def current_cpus():
    allowed = sorted(os.sched_getaffinity(0))
    require(len(allowed) >= 4, 'four actual allowed CPUs required')
    chosen = allowed[:4]
    os.sched_setaffinity(0, set(chosen))
    require(sorted(os.sched_getaffinity(0)) == chosen, 'four-CPU binding failed')
    return chosen


def carrier_guard(carrier):
    require(os.environ.get('GITHUB_REPOSITORY') == 'TrillionniumFoundation/hepta-runtime'
            and os.environ.get('GITHUB_REF') == 'refs/heads/' + BRANCH
            and os.environ.get('GITHUB_EVENT_NAME') == 'push'
            and os.environ.get('GITHUB_RUN_ATTEMPT') == '1', 'exact first hosted source route required')
    event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes())
    require(event.get('created') is True and event.get('deleted') is False
            and event.get('forced') is False, 'one initial nonforced branch push required')
    head = git(carrier, 'rev-parse', 'HEAD').decode().strip()
    require(head == os.environ['GITHUB_SHA'], 'carrier/event head mismatch')
    raw, tree, parents = commit(carrier, head)
    require(parents == [BASE], 'carrier must have sole exact837d parent')
    changed = set(git(carrier, 'diff', '--name-only', '-z', BASE, head).decode().rstrip('\0').split('\0'))
    require(changed == CARRIER_PATHS, 'carrier changed another path')
    original = git(carrier, 'show', BASE + ':.github/workflows/cloud-compute.yml')
    addition = ('  push:\n    branches-ignore:\n      - ' + BRANCH + '\n').encode()
    require(original.count(b'  push:\n') == 1, 'one original cloud push required')
    require(capture(carrier / '.github/workflows/cloud-compute.yml')[0]
            == original.replace(b'  push:\n', addition), 'cloud jobs or other filters changed')
    require(capture(Path(__file__).resolve())[0] == git(carrier, 'show', head + ':' + PREFIX + '/controller.py'),
            'executed carrier controller differs')
    return {'head': head, 'tree': tree, 'parents': parents, 'commit': pin(raw),
            'changed_paths': sorted(changed), 'run_id': os.environ['GITHUB_RUN_ID'], 'run_attempt': 1}


def unpack(archive, destination):
    require(pin(capture(archive)[0]) == ARCHIVE_PIN, 'complete source archive differs')
    destination.mkdir(mode=0o700)
    with zipfile.ZipFile(archive) as source:
        require(source.testzip() is None and len(source.infolist()) == 117, 'source archive CRC/count differs')
        names = set()
        for row in source.infolist():
            name = row.filename
            require(name not in names and not row.is_dir() and not name.startswith('/')
                    and '..' not in Path(name).parts and ((row.external_attr >> 16) & 0o170000) != 0o120000,
                    'unique regular relative archive member required')
            names.add(name)
            target = destination / name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with target.open('xb') as stream:
                stream.write(source.read(row))
            target.chmod(0o600)
    rows = json.loads(capture(destination / 'MANIFEST.json')[0])['files']
    require(type(rows) is list and len(rows) == 116, 'complete116 manifest row list required')
    manifest = {}
    for row in rows:
        require(type(row) is dict and set(row) == {'path', 'bytes', 'mode', 'sha256', 'origin'}
                and type(row['path']) is str and row['path'] and row['path'] not in manifest
                and not row['path'].startswith('/') and '..' not in Path(row['path']).parts
                and type(row['bytes']) is int and row['bytes'] >= 0
                and type(row['mode']) is int and row['mode'] in (0o600, 0o644, 0o755)
                and type(row['origin']) is str and row['origin']
                and type(row['sha256']) is str and re.fullmatch(r'[0-9a-f]{64}', row['sha256']),
                'unique complete canonical manifest row required')
        manifest[row['path']] = {key: row[key] for key in ('bytes', 'mode', 'sha256', 'origin')}
    require(set(manifest) == names - {'MANIFEST.json'}, 'exact archive file manifest required')
    for name, wanted in manifest.items():
        require(pin(capture(destination / name)[0]) == {'bytes': wanted['bytes'], 'sha256': wanted['sha256']},
                'source archive member differs: ' + name)
    return manifest


def command_logged(q, label, argv, cwd, seconds, request=None):
    output = q / 'evidence' / (label + '.stdout')
    error = q / 'evidence' / (label + '.stderr')
    start = time.monotonic()
    row = {'argv': argv, 'returncode': None, 'preparation_command_limit_seconds': seconds,
           'stdin_pin': pin(request) if request is not None else None}
    save(q / 'evidence' / (label + '.json'), row)
    try:
        with output.open('xb') as out, error.open('xb') as err:
            result = subprocess.run(argv, cwd=cwd, env=env_for(q / 'repo'), input=request,
                                    stdout=out, stderr=err, timeout=seconds)
        row['returncode'] = result.returncode
    except BaseException as failure:
        row['error'] = repr(failure)
        raise
    finally:
        row.update(seconds=time.monotonic() - start,
                   stdout=pin(capture(output)[0]) if output.exists() else None,
                   stderr=pin(capture(error)[0]) if error.exists() else None)
        save(q / 'evidence' / (label + '.json'), row)
    require(result.returncode == 0, 'source preparation command failed: ' + label)
    return row


def source_objects(q, carrier, payload):
    runtime = q / 'repo'
    runtime.mkdir(mode=0o700)
    git(runtime, 'init', '-q')
    # Normal transport copies objects; no shared alternates or local hardlinks.
    command_logged(q, 'runtime-seed-fetch', ['/usr/bin/git', '-C', str(runtime),
                   '-c', 'protocol.file.allow=always', 'fetch', '--no-tags', '--depth=1',
                   str(carrier), BASE], q, 600)
    git(runtime, 'remote', 'add', 'origin', 'https://github.com/TrillionniumFoundation/hepta-runtime.git')
    git(runtime, 'config', 'core.autocrlf', 'false')
    for name, wanted in PACKS.items():
        raw = capture(payload / 'objects' / name)[0]
        require(pin(raw) == {'bytes': wanted[0], 'sha256': wanted[1]}, 'ordinary pack differs')
        command_logged(q, name, ['/usr/bin/git', '-C', str(runtime), 'index-pack', '--stdin'], q, 120, raw)
    required = capture(payload / 'objects/ORIGINAL_REQUIRED_OBJECTS.txt')[0]
    require(pin(required) == {'bytes': 88344, 'sha256': '379aa377d3fa9efdea6d074a1dbf52612755c13599d71c2edfd15a1b09a2fb14'},
            'required historical object inventory differs')
    rows = [line.split() for line in required.decode().splitlines() if line]
    require(len(rows) == 1762 and all(len(row) == 3 for row in rows), 'required object shape/count differs')
    response = git(runtime, 'cat-file', '--batch-check', request=('\n'.join(row[0] for row in rows) + '\n').encode())
    require(response.decode().splitlines() == [' '.join(row) for row in rows], 'required historical object absent/different')
    require(commit(runtime, HEAD)[1:] == (TREE, [PARENT])
            and commit(runtime, PARENT)[1:] == (PARENT_TREE, [SEED])
            and commit(runtime, SEED)[1:] == ('0d81c31ad2c563255c8e742bb496bbde9664cf1e',
                                            ['7a989dfc78bccf6eb079e72ab30223380d03efb1']),
            'actual reconstructed source lineage differs')
    git(runtime, 'checkout', '--detach', SEED)
    runtime_config = ordinary(runtime)
    core = q / 'core1419'
    core.mkdir(mode=0o700)
    git(core, 'init', '-q')
    git(core, 'remote', 'add', 'origin', 'https://github.com/TrillionniumFoundation/Hepta.git')
    git(core, 'config', 'core.autocrlf', 'false')
    command_logged(q, 'core1419-fetch', ['/usr/bin/git', '-C', str(core), 'fetch', '--no-tags',
                   '--depth=1', 'origin', CORE], q, 600)
    git(core, 'checkout', '--detach', CORE)
    require(commit(core, CORE)[1] == CORE_TREE, 'Core tree differs')
    core_config = ordinary(core)
    frame = snapshot(core)
    require(len(frame) == 7224, 'complete Core1419 source domain differs')
    require(pin(capture(core / 'tools/hia_selfhost_process_owner.py')[0])
            == {'bytes': 21476, 'sha256': OWNER_SHA}, 'original owner bytes differ')
    save(q / 'evidence/CORE_BEFORE.json', frame)
    return runtime_config, core_config, frame


def tool_frame():
    """Fresh full-byte identities; system-owned interpreter files are recorded as such."""
    versions = {name: importlib.metadata.version(name) for name in VERSIONS}
    require(versions == VERSIONS, 'fixed source dependency versions differ')
    locations = {Path(sys.executable).resolve(), Path('/usr/bin/git').resolve(),
                 Path(sys.prefix) / 'pyvenv.cfg'}
    library = Path(sysconfig.get_path('stdlib')).resolve()
    for path in library.rglob('*'):
        if path.is_file() and 'site-packages' not in path.relative_to(library).parts:
            locations.add(path.resolve(strict=True))
    installed = {}
    for distribution in importlib.metadata.distributions():
        name = distribution.metadata['Name']
        require(type(name) is str and name and name not in installed, 'unique installed distribution required')
        installed[name] = distribution.version
        require(distribution.files is not None, 'complete package file inventory required')
        for item in distribution.files:
            path = Path(distribution.locate_file(item))
            require(path.is_file(), 'installed package file missing: ' + str(path))
            locations.add(path.resolve(strict=True))
    result = {}
    for path in sorted(locations):
        before = path.stat()
        require(stat.S_ISREG(before.st_mode), 'regular interpreter/package file required')
        raw = path.read_bytes()
        require(nine(path.stat()) == nine(before) and len(raw) == before.st_size,
                'tool file changed during complete read')
        result[str(path)] = {**pin(raw), 'native9': nine(before)}
    executable = Path(sys.executable)
    return {'python': sys.version, 'executable': str(executable.resolve()),
            'invocation': {'path': str(executable), 'native9': nine(executable.lstat()),
                           'symlink_target': os.readlink(executable) if executable.is_symlink() else None},
            'versions': versions, 'all_installed_versions': installed, 'files': result}


def load_owner(q):
    path = q / 'core1419/tools/hia_selfhost_process_owner.py'
    raw = capture(path)[0]
    require(pin(raw) == {'bytes': 21476, 'sha256': OWNER_SHA}, 'original process owner changed')
    spec = importlib.util.spec_from_file_location('_hosted_original_process_owner', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def author(q, owner, report, group, label, budget):
    root = q / 'repo'
    if 'registry' in label:
        relative = 'hia/authoring/current_registry_source_v2/integrate_source.py'
        arguments = ['--source', str(root / 'hia'), '--write' if label == 'registry-write' else '--check']
    else:
        relative = 'scripts/generate_hia_product_ancestry.py'
        arguments = ['--runtime-source', str(root), '--write' if label == 'ancestry-write' else '--check']
    source = capture(root / relative)
    directory = q / 'evidence' / group
    directory.mkdir(mode=0o700, exist_ok=True)
    argv = [sys.executable, '-I', '-B', str(root / relative), *arguments]
    started = time.monotonic()
    result = owner.run_owned(argv, cwd=root, env=env_for(root),
                             stdout_path=directory / (label + '.stdout'),
                             stderr_path=directory / (label + '.stderr'),
                             receipt_path=directory / (label + '.owner.json'),
                             qualification_seconds=budget, cleanup_seconds=3)
    raw = capture(directory / (label + '.owner.json'))[0]
    receipt = json.loads(raw)
    row = {'group': group, 'label': label, 'argv': argv,
           'qualification_seconds': budget, 'cleanup_seconds': 3,
           'elapsed_seconds': time.monotonic() - started,
           'source': pin(source[0]), 'owner': result,
           'receipt_path': 'evidence/' + group + '/' + label + '.owner.json', 'receipt': pin(raw)}
    report['authors'].append(row)
    save(q / 'evidence/PREPARATION.json', report)
    require(result['receipt_sha256'] == pin(raw)['sha256']
            and all(result.get(name) == value for name, value in receipt.items()), 'original owner result/receipt differ')
    require(result['status'] == 'OWNED_PROCESS_COMPLETED' and result['returncode'] == 0
            and result['supervisor_returncode'] == 0 and not result['timed_out']
            and result['implementation_sha256'] == OWNER_SHA
            and result['qualification_seconds'] == budget and result['cleanup_seconds'] == 3
            and result['cleanup']['complete'] and result['cleanup']['observed_echild']
            and not result['cleanup']['remaining_direct_children'] and not result['cleanup']['errors'],
            'original author did not complete and reap: ' + group + '/' + label)
    require(capture(root / relative) == source, 'original author source changed')
    value = json.loads(capture(directory / (label + '.stdout'))[0])
    if 'registry' in label:
        require(value['status'] == 'SOURCE_SUCCESSOR_REPLAY_PASS'
                and value['current_source_count'] == (3854 if group == 'baseline-authors' else 3860),
                'original complete source-registration count differs')
    print(json.dumps({'event': 'AUTHOR_PASS', 'group': group, 'label': label,
                      'seconds': row['elapsed_seconds']}), flush=True)


def reconstruct(q, payload, report):
    root = q / 'repo'
    original = payload / 'original-controls-h47-v2'
    manifest = json.loads(capture(original / 'inputs/FORMAL-MANIFEST.json')[0])
    formal = {row['path']: row for row in manifest['files']}
    require(len(formal) == 14 and sum(row['before'] is None for row in formal.values()) == 6,
            'exact fourteen source changes required')
    previous = json.loads(capture(payload / 'recovered-baseline-original-authors-v1/PREPARATION.json')[0])
    preimages = previous['baseline_preimages']
    require(len(preimages) == 8 and set(preimages) == {name for name, row in formal.items() if row['before'] is not None},
            'complete baseline preimage domain differs')
    owner = load_owner(q)
    for group, start, end, tree, edits in [
        ('baseline-authors', SEED, PARENT, PARENT_TREE, preimages),
        ('candidate-authors', PARENT, HEAD, TREE, {name: row['after'] for name, row in formal.items()}),
    ]:
        require(git(root, 'rev-parse', 'HEAD').decode().strip() == start, 'wrong reconstruction source HEAD')
        before = snapshot(root)
        save(q / 'evidence' / (group + '-BEFORE.json'), before)
        configuration = ordinary(root)
        allowed = set(edits) | DERIVED | {CAPSULE}
        expected = leaves(root, end)
        for name, wanted in edits.items():
            raw = git(root, 'show', end + ':' + name)
            require(pin(raw) == {'bytes': wanted['bytes'], 'sha256': wanted['sha256']},
                    'complete reconstruction source bytes differ: ' + name)
            require(expected[name]['mode'] == wanted['mode'] and expected[name]['git_blob'] == wanted['git_blob'],
                    'reconstruction source Git binding differs')
            target = root / name
            if group == 'candidate-authors':
                prior = formal[name]['before']
                if prior is None:
                    require(name not in before and not target.exists(), 'new source already exists')
                else:
                    require(pin(capture(target)[0]) == {'bytes': prior['bytes'], 'sha256': prior['sha256']},
                            'complete actual baseline preimage differs')
            target.parent.mkdir(parents=True, exist_ok=True)
            if not target.exists():
                with target.open('xb') as stream:
                    stream.write(raw)
            else:
                capture(target)
                target.write_bytes(raw)
            target.chmod(wanted['mode'])
        for label, budget in AUTHOR_SEQUENCE[:4]:
            author(q, owner, report, group, label, budget)
        require(json.loads(capture(root / CAPSULE)[0])['anchor_commit'] == start,
                'original ancestry author anchor differs')
        changed = set(filter(None, git(root, 'diff', '--name-only', '-z').decode().split('\0')))
        untracked = set(filter(None, git(root, 'ls-files', '--others', '--exclude-standard', '-z').decode().split('\0')))
        require(changed | untracked <= allowed and not git(root, 'diff', '--cached', '--name-only'),
                'source author changed another source or index')
        require(not git(root, 'ls-files', '--others', '--ignored', '--exclude-standard'), 'ignored reconstruction files refused')
        authored = snapshot(root, end, clean=False)
        require(all(authored[name] == row for name, row in before.items() if name not in allowed),
                'unrelated complete bytes/native9 changed during source authors')
        require(ordinary(root) == configuration, 'Git boundary/configuration changed during source authors')
        git(root, 'diff', '--check')
        git(root, 'add', '--', *sorted(changed | untracked))
        require(git(root, 'write-tree').decode().strip() == tree, 'original author did not reproduce the exact whole tree')
        # Select the already present real commit only after its complete tree is reproduced.
        git(root, 'checkout', '--detach', end)
        require(commit(root, end)[1:] == (tree, [start]), 'actual selected ordinary commit differs')
        committed = snapshot(root)
        index = capture(root / '.git/index')[1]
        for label, budget in AUTHOR_SEQUENCE[4:]:
            author(q, owner, report, group, label, budget)
        require(snapshot(root) == committed and capture(root / '.git/index')[1] == index,
                'postcommit source/index changed')
        require(ordinary(root) == configuration, 'Git boundary/configuration changed after source authors')
        save(q / 'evidence' / (group + '-AFTER.json'), committed)
        report.setdefault('reconstruction', []).append({'group': group, 'start': start,
               'source_commit': end, 'tree': tree, 'parents': [start],
               'existing_commit_selected': True, 'new_commit_created': False,
               'complete_files': len(committed), 'changed_paths': sorted(changed | untracked)})
        save(q / 'evidence/PREPARATION.json', report)
    result = snapshot(root)
    archived = json.loads(capture(payload / 'physical-v3-ordinary-successor-v1/AFTER.json')[0])
    def content(row):
        return {name: row[name] for name in ('bytes', 'sha256', 'mode', 'git_blob')}
    require(set(result) == set(archived) and all(content(result[name]) == content(archived[name]) for name in result),
            'complete target frame does not match archived bytes/modes/Git blobs')
    require(len(result) == 12538 and sum(name.startswith('hia/') for name in result) == 5068
            and sum(row['bytes'] for row in result.values()) == 497483415, 'full actual target domain differs')
    return result


HOSTED_SCOPE = '''"""Actual new-host preparation; old boot and owner records remain provenance."""
import json
import os
import sys
from pathlib import Path
from source_driver_common import capture, git, pin, require, OWNER_SHA

Q = Path(__TASK_ROOT__)
REPORT_PIN = __REPORT_PIN__

def local_preparation_terminal():
    raw = capture(Q / 'evidence/PREPARATION.json')[0]
    require(pin(raw) == REPORT_PIN, 'actual hosted preparation receipt changed')
    report = json.loads(raw)
    require(report['status'] == 'PASS' and report['source_commit'] == '__HEAD__'
            and report['tree'] == '__TREE__' and report['parent'] == '__PARENT__'
            and report['source_gate_qualification'] is False
            and report['native_qualification'] is False
            and report['old_unknown_jobs_replayed'] is False,
            'exact new-host source preparation required')
    require(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == report['boot_id'],
            'actual hosted boot changed')
    require(sys.version_info[:3] == (3, 14, 10)
            and sys.version_info.releaselevel == 'final' and sys.dont_write_bytecode
            and sys.flags.isolated and not sys.flags.optimize,
            'original isolated Python3.14.10 final required')
    require(sorted(os.sched_getaffinity(0)) == report['cpus'] and len(report['cpus']) == 4,
            'actual four CPU affinity differs')
    require(git(Q / 'repo', 'rev-parse', 'HEAD').decode().strip() == report['source_commit']
            and git(Q / 'repo', 'rev-parse', 'HEAD^{tree}').decode().strip() == report['tree'],
            'actual Runtime source tuple differs')
    require(git(Q / 'core1419', 'rev-parse', 'HEAD').decode().strip() == '__CORE__'
            and git(Q / 'core1419', 'rev-parse', 'HEAD^{tree}').decode().strip() == '__CORE_TREE__',
            'actual Core1419 tuple differs')
    require(pin(capture(Q / 'core1419/tools/hia_selfhost_process_owner.py')[0])
            == {'bytes': 21476, 'sha256': OWNER_SHA}, 'original process owner changed')
    for name, expected in report['historical_members'].items():
        require(capture(Q / name)[1] == expected, 'historical source evidence changed: ' + name)
    for name, expected in report['frozen_inputs'].items():
        require(capture(Q / name)[1] == expected, 'new preparation input changed: ' + name)
    sequence = [('registry-write', 180), ('registry-check', 180),
                ('ancestry-write', 20), ('ancestry-check', 20),
                ('postcommit-ancestry-check', 20), ('postcommit-registry-check', 180)]
    require([(row['group'], row['label'], row['qualification_seconds']) for row in report['authors']]
            == [(group, label, seconds) for group in ('baseline-authors', 'candidate-authors')
                for label, seconds in sequence], 'complete fresh original author sequence required')
    checked = []
    for row in report['authors']:
        raw = capture(Q / row['receipt_path'])[0]
        receipt = json.loads(raw)
        owner = row['owner']
        require(pin(raw) == row['receipt'] and pin(raw)['sha256'] == owner['receipt_sha256']
                and all(owner.get(key) == value for key, value in receipt.items()),
                'actual fresh owner receipt differs')
        require(owner['implementation_sha256'] == OWNER_SHA
                and owner['status'] == 'OWNED_PROCESS_COMPLETED'
                and owner['returncode'] == 0 and owner['supervisor_returncode'] == 0
                and owner['qualification_seconds'] == row['qualification_seconds']
                and owner['cleanup_seconds'] == row['cleanup_seconds'] == 3
                and not owner['timed_out'] and owner['cleanup']['complete']
                and owner['cleanup']['observed_echild']
                and not owner['cleanup']['remaining_direct_children']
                and not owner['cleanup']['errors'], 'original fresh author not complete and reaped')
        pids = {owner[key] for key in ('parent_pid', 'supervisor_pid', 'qualification_pid')}
        pids.update(item['pid'] for item in owner['direct_and_adopted_children'])
        require(all(type(pid) is int and pid > 0 and not Path('/proc', str(pid)).exists() for pid in pids),
                'fresh preparation process still present; no old-host PID inference permitted')
        checked.append({'group': row['group'], 'label': row['label'],
                        'receipt': row['receipt'], 'observed_echild': True, 'recorded_pids_absent': sorted(pids)})
    return {'schema': 'runtime.hosted-source-preparation-terminal.v1',
            'status': 'COMPLETE_ACTUAL_NEW_HOST_OWNER_RECEIPTS_VERIFIED',
            'boot_id': report['boot_id'], 'owners': checked,
            'old_boot_or_physical_identity_transferred': False,
            'old_unknown_jobs_replayed': False, 'historical_qualification_transferred': False,
            'source565_or_native_qualification_awarded': False}
'''


def replace_exact(text, before, after, count):
    require(text.count(before) == count, 'exact adapter replacement count differs')
    changes = []
    at = 0
    while count:
        position = text.index(before, at)
        changes.append({'offset': position, 'before': before, 'after': after})
        text = text[:position] + after + text[position + len(before):]
        at = position + len(after)
        count -= 1
    return text, changes


def inverse(text, changes):
    for row in reversed(changes):
        start = row['offset']
        require(text[start:start + len(row['after'])] == row['after'], 'adapter inverse interval differs')
        text = text[:start] + row['before'] + text[start + len(row['after']):]
    return text


def adapt(q, payload, cpus, preparation_pin):
    source = payload / 'original-controls-h47-v2'
    destination = q / 'original-controls-h47-v2'
    require(not destination.exists(), 'fresh adapter output required')
    shutil.copytree(source, destination, copy_function=shutil.copy2)
    fixture = destination / 'inputs/historical-fixture'
    fixture.chmod(0o700)
    for name in ('MANIFEST.json', 'summary.json'):
        (fixture / name).chmod(0o600)
    require(stat.S_IMODE(fixture.stat().st_mode) == 0o700
            and all(stat.S_IMODE((fixture / name).stat().st_mode) == 0o600
                    for name in ('MANIFEST.json', 'summary.json')), 'private original fixture modes required')
    body = HOSTED_SCOPE.replace('__TASK_ROOT__', repr(str(q))).replace('__REPORT_PIN__', repr(preparation_pin))
    for token, value in [('__HEAD__', HEAD), ('__TREE__', TREE), ('__PARENT__', PARENT),
                         ('__CORE__', CORE), ('__CORE_TREE__', CORE_TREE)]:
        body = body.replace(token, value)
    require('__TASK_ROOT__' not in body and '__REPORT_PIN__' not in body, 'hosted scope placeholder remains')
    ast.parse(body)
    (destination / 'hosted_scope.py').write_text(body)
    (destination / 'hosted_scope.py').chmod(0o600)
    counts = {
        'source_driver_common.py': (1, 1, 0), 'gate_scope.py': (1, 0, 1),
        'original_source35.py': (3, 1, 0), 'original_source441.py': (6, 1, 1),
        'product_source19.py': (0, 0, 0), 'original_scalar70.py': (3, 1, 0),
        'driver565.py': (1, 1, 1), 'physical45.py': (0, 0, 0),
        'launch565_and45.py': (2, 0, 0),
    }
    transformed, proof = {}, {}
    for name, (roots, affinities, imports) in counts.items():
        before = capture(source / name)[0]
        text = before.decode()
        changes = []
        for old, new, number in [
            (OLD_ROOT, str(q), roots),
            ('{2,3,6,7}', '{' + ','.join(map(str, cpus)) + '}', affinities),
            ('from local_scope import local_preparation_terminal',
             'from hosted_scope import local_preparation_terminal', imports),
        ]:
            text, edits = replace_exact(text, old, new, number)
            changes.extend(edits)
        transformed[name] = text
        proof[name] = {'before': pin(before), 'edits': changes}
    original_metadata = json.loads(capture(source / 'PREPARATION.json')[0])
    original_scope = ast.parse(capture(source / 'gate_scope.py')[0])
    input_nodes = [node for node in original_scope.body if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == 'INPUT_PINS' for target in node.targets)]
    require(len(input_nodes) == 1, 'one original INPUT_PINS table required')
    inputs = ast.literal_eval(input_nodes[0].value)
    require(len(inputs) == 78 and all(pin(capture(destination / name)[0]) == wanted for name, wanted in inputs.items()),
            'all complete original78 source inputs required')
    for name, text in transformed.items():
        if name not in ('driver565.py', 'launch565_and45.py'):
            (destination / name).write_text(text)
    metadata = {
        'schema': 'runtime.0625.hosted-original-driver-adaptation.v1', 'status': 'PREPARED',
        'expected_total': 565, 'separate_physical_tests': 45, 'source_tests_executed': 0,
        'head': HEAD, 'tree': TREE, 'parent': PARENT, 'new_host_affinity': cpus,
        'original_78_input_pins_preserved': True, 'original_all_budgets_preserved': True,
        'old_remote_jobs_replayed': False, 'old_remote_status_transferred': False,
        'private_fixture_mode': {'directory': '0700', 'files': '0600'},
        'fresh_preparation': preparation_pin,
        'historical_adapter_metadata': pin(capture(source / 'PREPARATION.json')[0]),
        'files': {name: pin(capture(destination / name)[0]) for name in original_metadata['files']},
    }
    require(len(metadata['files']) == 86, 'original complete metadata file set differs')
    metadata['files']['hosted_scope.py'] = pin(capture(destination / 'hosted_scope.py')[0])
    new_metadata = wire(metadata)
    (destination / 'PREPARATION.json').write_bytes(new_metadata)
    old_pin = repr(pin(capture(source / 'PREPARATION.json')[0]))
    text, changes = replace_exact(transformed['driver565.py'], old_pin, repr(pin(new_metadata)), 1)
    transformed['driver565.py'] = text
    proof['driver565.py']['edits'].extend(changes)
    (destination / 'driver565.py').write_text(text)
    for name in ('driver565.py', 'physical45.py'):
        text, changes = replace_exact(transformed['launch565_and45.py'],
                                       repr(pin(capture(source / name)[0])),
                                       repr(pin(capture(destination / name)[0])), 1)
        transformed['launch565_and45.py'] = text
        proof['launch565_and45.py']['edits'].extend(changes)
    (destination / 'launch565_and45.py').write_text(transformed['launch565_and45.py'])
    patch = []
    for name, text in transformed.items():
        before = capture(source / name)[0]
        after = capture(destination / name)[0]
        require(after.decode() == text and inverse(text, proof[name]['edits']).encode() == before,
                'complete adapter inverse differs: ' + name)
        ast.parse(after)
        proof[name].update(after=pin(after), complete_inverse_equal=True)
        patch.extend(difflib.unified_diff(before.decode().splitlines(keepends=True),
                                         after.decode().splitlines(keepends=True),
                                         fromfile='before/' + name, tofile='after/' + name))
    save(q / 'evidence/ADAPTER_PROOF.json', {'files': proof, 'original78': inputs,
         'new_host_guard': pin(capture(destination / 'hosted_scope.py')[0]),
         'original_metadata': pin(capture(source / 'PREPARATION.json')[0]),
         'new_metadata': pin(new_metadata), 'source565_executed': False, 'physical45_executed': False})
    (q / 'evidence/adapter.patch').write_text(''.join(patch))
    return {name: capture(path)[1] for path in sorted(destination.rglob('*')) if path.is_file()
            for name in [path.relative_to(q).as_posix()]}

def require_python():
    require(sys.version_info[:3] == (3, 14, 10)
            and sys.version_info.releaselevel == 'final' and sys.dont_write_bytecode
            and sys.flags.isolated and not sys.flags.optimize,
            'original isolated Python3.14.10 final required')


def resources(root):
    memory = Path('/proc/meminfo').read_text()
    pressure = Path('/proc/pressure/io')
    return {'allowed_cpus': sorted(os.sched_getaffinity(0)),
            'meminfo': memory, 'io_pressure': pressure.read_text() if pressure.exists() else None,
            'disk_path': str(root),
            'disk_usage': dict(zip(('total', 'used', 'free'), shutil.disk_usage(root))),
            'clock_time_ns': time.time_ns(), 'process_time_seconds': time.process_time()}


def copy_historical_members(q, payload, manifest):
    """Keep the old preparation bytes, including old boot/PIDs, unmodified as data."""
    members = {}
    for name in sorted(manifest):
        if name.startswith(('objects/', 'original-owner/', 'original-controls-h47-v2/')):
            continue
        source = payload / name
        raw, _ = capture(source)
        target = q / name
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with target.open('xb') as stream:
            stream.write(raw)
        target.chmod(0o600)
        require(capture(target)[0] == raw, 'historical byte copy differs: ' + name)
        members[name] = capture(target)[1]
    require('physical-v3-ordinary-successor-v1/AFTER.json' in members
            and sum(name.endswith('.owner.json') for name in members) == 12,
            'complete historical preparation input/owner provenance required')
    return members


def prepare(q, carrier):
    require_python()
    git_environment_guard()
    require('HIA_LEGACY_COLLECTOR_UNDER_TEST' not in os.environ,
            'inherited external collector override refused')
    require(q.is_absolute() and q.resolve(strict=True) == q
            and q.stat().st_uid == os.geteuid() and stat.S_IMODE(q.stat().st_mode) == 0o700,
            'fresh canonical owned preparation root with mode0700 required')
    require(set(path.name for path in q.iterdir()) <= {'tools', 'launch', 'evidence'},
            'new preparation root contains prior inputs or output')
    evidence = q / 'evidence'
    evidence.mkdir(mode=0o700, exist_ok=True)
    require(not any(evidence.iterdir()), 'fresh empty preparation evidence directory required')
    with (evidence / 'PREPARE_STARTED.json').open('xb') as stream:
        stream.write(wire({'pid': os.getpid(), 'started_ns': time.time_ns()}))
    report = {'schema': 'runtime.0625.hosted-source-preparation.v1', 'status': 'INCOMPLETE',
              'source_commit': HEAD, 'tree': TREE, 'parent': PARENT,
              'source_gate_qualification': False, 'native_qualification': False,
              'old_unknown_jobs_replayed': False, 'historical_qualification_transferred': False,
              'old_lost_local_sessions': [19481, 16720], 'old_lost_local_sessions_status': 'UNKNOWN',
              'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
              'authors': [], 'resources_before': resources(q)}
    save(evidence / 'PREPARATION.json', report)
    try:
        report['cpus'] = current_cpus()
        report['git_environment'] = git_environment_guard()
        report['carrier'] = carrier_guard(carrier)
        report['tools_before'] = tool_frame()
        save(evidence / 'TOOLS_BEFORE.json', report.pop('tools_before'))
        archive = carrier / PREFIX / 'INPUTS.zip'
        payload = q / 'payload'
        manifest = unpack(archive, payload)
        report['archive'] = ARCHIVE_PIN
        report['historical_members'] = copy_historical_members(q, payload, manifest)
        # Preserve normal Git 0644/0755 source modes. The task root stays0700;
        # original owner request files enforce their own0600 creation modes.
        os.umask(0o022)
        runtime_config, core_config, core_before = source_objects(q, carrier, payload)
        report['ordinary_git'] = {'runtime': runtime_config, 'core': core_config}
        final_source = reconstruct(q, payload, report)
        save(evidence / 'RUNTIME_BEFORE.json', final_source)
        require(snapshot(q / 'core1419') == core_before, 'complete Core changed during preparation')
        tools_after = tool_frame()
        require(tools_after == json.loads(capture(evidence / 'TOOLS_BEFORE.json')[0]),
                'complete interpreter/package bytes or identity changed during preparation')
        save(evidence / 'TOOLS_AFTER_PREPARATION.json', tools_after)
        report['source_inventory'] = {'files': len(final_source),
                  'hia_files': sum(name.startswith('hia/') for name in final_source),
                  'bytes': sum(row['bytes'] for row in final_source.values())}
        report['frozen_inputs'] = {name: capture(q / name)[1] for name in (
            'repo/.git/index', 'core1419/.git/index', 'repo/.git/config', 'core1419/.git/config',
            'evidence/CORE_BEFORE.json',
            'evidence/RUNTIME_BEFORE.json', 'evidence/TOOLS_BEFORE.json',
            'evidence/TOOLS_AFTER_PREPARATION.json')}
        require(len(report['authors']) == 12, 'all twelve fresh original author owners required')
        report.update(status='PASS', resources_after=resources(q),
                      complete_source_reconstructed=True, source_tests_executed=0,
                      hia_frontend_in_original_gates='parsing, assembly, verification and projection retained',
                      hia_frontend_call_count=None, hia_frontend_calls_instrumented=False,
                      native_target_compilation_dispatched=False,
                      current_physical_identity_inherited=False)
        save(evidence / 'PREPARATION.json', report)
        preparation_pin = pin(capture(evidence / 'PREPARATION.json')[0])
        drivers = adapt(q, payload, report['cpus'], preparation_pin)
        frame = {'schema': 'runtime.0625.hosted-execution-inputs.v1', 'status': 'PREPARED',
                 'preparation': preparation_pin, 'drivers': drivers,
                 'payload': {name: capture(payload / name)[1] for name in sorted(manifest)},
                 'payload_manifest': capture(payload / 'MANIFEST.json')[1],
                 'controller': {'path': str(Path(__file__).resolve()),
                                'identity': capture(Path(__file__).resolve())[1]},
                 'source_gate_qualification': False, 'native_qualification': False}
        save(evidence / 'EXECUTION_INPUTS.json', frame)
        save(evidence / 'PREPARE_TERMINAL.json', {'status': 'PASS', 'preparation': preparation_pin,
             'execution_inputs': pin(capture(evidence / 'EXECUTION_INPUTS.json')[0]),
             'source_tests_executed': 0, 'native_target_compilation_dispatched': False})
        print(json.dumps({'status': 'SOURCE_RECONSTRUCTION_PASS', 'source_commit': HEAD,
                          'preparation': preparation_pin, 'authors': 12}), flush=True)
    except BaseException as error:
        # The completed owner entries already on disk remain part of the failure.
        report.update(status='FAIL', error=repr(error))
        save(evidence / 'PREPARATION.json', report)
        save(evidence / 'PREPARE_TERMINAL.json', {'status': 'FAIL', 'error': repr(error),
             'source_tests_executed': 0, 'native_target_compilation_dispatched': False})
        raise


def verify_execution_inputs(q):
    frame = json.loads(capture(q / 'evidence/EXECUTION_INPUTS.json')[0])
    terminal = json.loads(capture(q / 'evidence/PREPARE_TERMINAL.json')[0])
    require(terminal['status'] == 'PASS'
            and terminal['execution_inputs'] == pin(capture(q / 'evidence/EXECUTION_INPUTS.json')[0])
            and frame['preparation'] == pin(capture(q / 'evidence/PREPARATION.json')[0]),
            'new preparation or exact execution frame changed')
    require(frame['status'] == 'PREPARED' and not frame['source_gate_qualification']
            and not frame['native_qualification'], 'preparation scope differs')
    for name, expected in frame['drivers'].items():
        require(capture(q / name)[1] == expected, 'complete adapted driver changed: ' + name)
    for name, expected in frame['payload'].items():
        require(capture(q / 'payload' / name)[1] == expected, 'complete original input changed: ' + name)
    require(capture(q / 'payload/MANIFEST.json')[1] == frame['payload_manifest'], 'original manifest changed')
    require(capture(Path(frame['controller']['path']))[1] == frame['controller']['identity'], 'carrier controller changed')
    return frame


def run(q):
    require_python()
    git_environment_guard()
    require('HIA_LEGACY_COLLECTOR_UNDER_TEST' not in os.environ,
            'inherited external collector override refused')
    frame = verify_execution_inputs(q)
    preparation = json.loads(capture(q / 'evidence/PREPARATION.json')[0])
    os.sched_setaffinity(0, set(preparation['cpus']))
    require(sorted(os.sched_getaffinity(0)) == preparation['cpus'], 'actual four CPU binding failed')
    sys.path.insert(0, str(q / 'original-controls-h47-v2'))
    from hosted_scope import local_preparation_terminal
    fresh_terminal = local_preparation_terminal()
    save(q / 'evidence/FRESH_PREPARATION_CLEARANCE.json', fresh_terminal)
    require(snapshot(q / 'repo') == json.loads(capture(q / 'evidence/RUNTIME_BEFORE.json')[0])
            and snapshot(q / 'core1419') == json.loads(capture(q / 'evidence/CORE_BEFORE.json')[0]),
            'whole Runtime/Core input changed before original gates')
    require(tool_frame() == json.loads(capture(q / 'evidence/TOOLS_BEFORE.json')[0]),
            'complete interpreter/package input changed before original gates')
    started = {'pid': os.getpid(), 'started_ns': time.time_ns(), 'resources': resources(q),
               'preparation': frame['preparation'], 'single_invocation': True}
    with (q / 'evidence/RUN_STARTED.json').open('xb') as stream:
        stream.write(wire(started))
    argv = [sys.executable, '-I', '-B', str(q / 'original-controls-h47-v2/launch565_and45.py')]
    report = {'schema': 'runtime.0625.original565-plus45-hosted-run.v1', 'status': 'INCOMPLETE',
              'source_commit': HEAD, 'tree': TREE, 'argv': argv, 'returncode': None,
              'original_inner_and_outer_budgets_unchanged': True,
              'native_qualification': False, 'original900_qualified': False,
              'old_unknown_jobs_replayed': False}
    save(q / 'evidence/RUN_TERMINAL.json', report)
    start = time.monotonic()
    try:
        # The original launch contains the original four outer limits and the
        # separate420-second wrapper. No larger run_owned limit replaces them.
        child = subprocess.run(argv, cwd=q / 'repo', env=env_for(q / 'repo'), stdin=subprocess.DEVNULL)
        report.update(returncode=child.returncode, elapsed_seconds=time.monotonic() - start)
        require(child.returncode == 0, 'original launch exited with ' + str(child.returncode))
        source = json.loads(capture(q / 'complete-source565-h47-v2/RESULT.json')[0])
        physical = json.loads(capture(q / 'physical45-h47-v2/RESULT.json')[0])
        require(child.returncode == 0 and source['status'] == physical['status'] == 'PASS'
                and sum(row['tests'] for row in source['stages']) == 565
                and physical['tests_passed'] == 45 and physical['standalone_actual_race_passed'],
                'original565 or separate45 did not complete')
        require(source['runtime_commit'] == physical['runtime_commit'] == HEAD
                and source['runtime_tree'] == physical['runtime_tree'] == TREE,
                'actual gate tuple differs')
        report.update(status='PASS', original_source_tests=565, separate_physical_tests=45,
                      standalone_actual_race_passed=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), elapsed_seconds=time.monotonic() - start)
        raise
    finally:
        report['resources_after'] = resources(q)
        save(q / 'evidence/RUN_TERMINAL.json', report)
        print(json.dumps({'status': report['status'], 'source_commit': HEAD,
                          'receipt': pin(capture(q / 'evidence/RUN_TERMINAL.json')[0])}), flush=True)



SOURCE_GROUPS = (
    ('source35', 'original_source35.py', 35, 180, 'source-qualification-h47-v2/PREPARATION.json'),
    ('product19', 'product_source19.py', 19, 120, 'source-qualification-h47-v2/product-byte-witness19-v1/RESULT.json'),
    ('original441', 'original_source441.py', 441, 2700, 'source-qualification-h47-v2/original-full-source-gates-v1/RESULT.json'),
    ('scalar70', 'original_scalar70.py', 70, 300, 'source-qualification-h47-v2/original-scalar70-v1/RESULT.json'),
)
SOURCE441_META = (
    ('original-frozen21', 21, 60), ('original-evidence17', 17, 60),
    ('original-source8', 8, 60), ('fine-groups9', 9, 60),
    ('absolute-index10', 10, 60), ('ordered-context18', 18, 60),
    ('runtime-source18', 18, 60), ('boundary-domain2', 2, 60),
    ('complete-source-inverse13', 13, 180), ('original-fresh-profile27', 27, 180),
    ('original-helper179', 179, 180), ('original-authority8', 8, 180),
    ('original-read-policy8', 8, 180), ('original-adapters9', 9, 180),
    ('original-session14', 14, 180), ('original-retained18', 18, 180),
    ('original-fork8', 8, 180), ('original-registry18-retained16', 34, 180),
    ('exact-current-domain20', 20, 180), ('terminal-original-registry-check', None, 180),
)
PHYSICAL_GROUPS = (
    ('differential30', 'differential', 30),
    ('original-receipt-subset4', 'original-receipts', 4),
    ('initial-issuance2', 'initial-issuance', 2),
    ('concurrent-thread-fork9', 'concurrent-issuance', 9),
    ('capacity-race', None, None),
)


def json_object(raw):
    def unique(rows):
        result = {}
        for key, value in rows:
            require(key not in result, 'duplicate JSON field')
            result[key] = value
        return result
    def invalid(_value):
        raise RuntimeError('nonfinite JSON number refused')
    value = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)
    require(type(value) is dict, 'complete JSON object required')
    return value


def original_specs(path, context):
    """Read only the literal original specs expression; never execute a driver."""
    tree = ast.parse(capture(path)[0])
    nodes = [node.value for node in ast.walk(tree) if isinstance(node, ast.Assign)
             and any(isinstance(target, ast.Name) and target.id == 'specs' for target in node.targets)]
    require(len(nodes) == 1, 'one complete original specs table required')
    def literal(node):
        if isinstance(node, ast.Constant) and type(node.value) in (str, int, type(None)):
            return node.value
        if isinstance(node, (ast.List, ast.Tuple)):
            items = [literal(item) for item in node.elts]
            return items if isinstance(node, ast.List) else tuple(items)
        if isinstance(node, ast.Name) and node.id in context:
            return context[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            left, right = literal(node.left), literal(node.right)
            require(isinstance(left, Path) and type(right) is str, 'literal path operands required')
            return left / right
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'str'
                and len(node.args) == 1 and not node.keywords):
            value = literal(node.args[0])
            require(isinstance(value, Path), 'only original path formatting allowed')
            return str(value)
        raise RuntimeError('nonliteral original specs expression refused')
    return literal(nodes[0])


def gate_report(q, relative):
    raw, identity = capture(q / relative)
    value = json_object(raw)
    require(value.get('status') == 'PASS' and value.get('runtime_commit') == HEAD
            and value.get('runtime_tree') == TREE, 'complete successful exact-tuple gate report required: ' + relative)
    if relative == 'source-qualification-h47-v2/original-full-source-gates-v1/RESULT.json':
        require('qualification_transferred' not in value, 'frozen original441 report schema differs')
    else:
        require(value.get('qualification_transferred') is False, 'historical qualification transfer refused')
    return value, identity


def unittest_log(raw, counts, *, terminal_ok=False):
    text = raw.decode('utf-8')
    require([int(value) for value in re.findall(r'(?m)^Ran (\d+) tests? in ', text)] == counts,
            'complete original unittest counts differ')
    require(('\nOK\n' in text if not terminal_ok else text.rstrip().endswith('OK'))
            and 'skipped=' not in text, 'original unittest completion or zero-skip condition differs')


def gate_owner(q, row, relative, argv, seconds, counts=None, terminal_ok=False):
    """Bind the returned owner, complete private typed request and every log.

    The ambient request environment is read only on this host, never returned.
    No owner or test is invoked by this independent audit.
    """
    require(type(row) is dict and row.get('argv') == argv, 'complete original argv differs')
    result = row['owner']
    raw, identity = capture(q / relative)
    value = json_object(raw)
    require(type(result) is dict and result.get('receipt_sha256') == pin(raw)['sha256']
            and all(result.get(key) == item for key, item in value.items()),
            'full returned owner and authoritative receipt differ')
    require(result.get('supervisor_returncode') == 0 and value['returncode'] == 0
            and value['status'] == 'OWNED_PROCESS_COMPLETED' and value['timed_out'] is False
            and value['implementation_sha256'] == OWNER_SHA
            and value['qualification_seconds'] == seconds and value['cleanup_seconds'] == 3,
            'original successful owner/budget required')
    cleanup = value['cleanup']
    require(cleanup['complete'] is True and cleanup['observed_echild'] is True
            and not cleanup['remaining_direct_children'] and not cleanup['errors'],
            'complete original ECHILD cleanup required')
    request_path = q / (relative + '.request.json')
    request_raw, request_identity = capture(request_path)
    require(request_identity['mode'] == 0o600 and len(request_raw) <= 262144
            and pin(request_raw)['sha256'] == value['request_sha256'], 'private typed request binding differs')
    request = json_object(request_raw)
    prefix = relative.removesuffix('.owner.json')
    stdout_name, stderr_name = prefix + '.stdout', prefix + '.stderr'
    require(request['command'] == argv and request['cwd'] == str(q / 'repo')
            and request['stdout_path'] == str(q / stdout_name)
            and request['stderr_path'] == str(q / stderr_name)
            and request['receipt_path'] == str(q / relative)
            and request['qualification_seconds'] == seconds and request['cleanup_seconds'] == 3
            and request['implementation_sha256'] == OWNER_SHA
            and request['parent_pid'] == value['parent_pid'],
            'original owner command/output/budget binding differs')
    require(type(request['started_ns']) is int and type(request['deadline_ns']) is int
            and request['deadline_ns'] - request['started_ns'] == int(seconds * 1000000000),
            'original qualification clock budget differs')
    logs = {}
    stderr = None
    for name in (stdout_name, stderr_name, relative + '.stdout.log', relative + '.stderr.log'):
        body, file_identity = capture(q / name)
        logs[name] = file_identity
        if name == stderr_name:
            stderr = body
    if counts is not None:
        unittest_log(stderr, counts, terminal_ok=terminal_ok)
    return {'owner': identity, 'private_request_pin_only': pin(request_raw),
            'argv': argv, 'qualification_seconds': seconds, 'cleanup_seconds': 3, 'logs': logs,
            'ambient_environment_exported': False}


def audit_source565(q):
    base = 'source-qualification-h47-v2/'
    original = q / 'payload/original-controls-h47-v2'
    root, core = q / 'repo', q / 'core1419'
    python = json_object(capture(q / 'evidence/TOOLS_BEFORE.json')[0])['invocation']['path']
    require(type(python) is str and Path(python).is_absolute(), 'actual prepared interpreter path required')
    source, source_identity = gate_report(q, 'complete-source565-h47-v2/RESULT.json')
    require(source.get('total_expected') == 565 and source.get('original441_includes_current_domain20') is True
            and source.get('native_calls') == 0 and type(source['native_calls']) is int
            and source.get('whole_source_bytes_modes_equal') is True
            and source.get('physical_changes_only_original_owned_output_paths') is True,
            'original565 complete custody/scope flags differ')
    expected = [(name, driver, count, budget, q / path) for name, driver, count, budget, path in SOURCE_GROUPS]
    require(original_specs(original / 'driver565.py', {'B': q}) == expected, 'original four outer source limits changed')
    rows = source['stages']
    require(type(rows) is list and [row['name'] for row in rows] == [item[0] for item in SOURCE_GROUPS],
            'all four ordered original source groups required')
    groups = {}
    for row, (label, driver, count, budget, path) in zip(rows, SOURCE_GROUPS, strict=True):
        require(row['argv'] == [python, '-I', '-B', str(q / 'original-controls-h47-v2' / driver)]
                and type(row['expected_tests']) is int and row['expected_tests'] == count
                and type(row['tests']) is int and row['tests'] == count
                and row['outer_source_driver_seconds'] == budget and row['returncode'] == 0
                and row['receipt_path'] == str(q / path) and row['actual_status'] == 'PASS',
                'original outer source command/count/budget/report path differs: ' + label)
        value, report_identity = gate_report(q, path)
        require(row['receipt'] == {key: report_identity[key] for key in ('bytes', 'sha256')},
                'complete child report pin differs: ' + label)
        logs = {}
        for channel in ('stdout', 'stderr'):
            relative = 'complete-source565-h47-v2/' + label + '.' + channel
            body, identity = capture(q / relative)
            require(row[channel] == pin(body), 'outer source log pin differs: ' + relative)
            logs[relative] = identity
        require(type(value['native_calls']) is int and value['native_calls'] == 0,
                'original child native-call claim differs')
        groups[label] = {'value': value, 'receipt': report_identity, 'outer_logs': logs}
    audited = []
    first = groups['source35']['value']
    first_specs = [('issued-source-witness29', 'hia/authoring/current_source_digest_v1/source_controls.py', 29),
                   ('complete-source-witness-inverse6', 'hia/authoring/current_source_digest_v1/source_inverse_controls.py', 6)]
    require([(row['name'], row['tests']) for row in first['stages']] == [(a, c) for a, _, c in first_specs]
            and first['all_current_source_fullbytes_native9_unchanged'] is True
            and first['original_frozen_source_unchanged'] is True
            and first['current_full_source_count'] == 12538 and first['current_hia_source_count'] == 5068,
            'complete ordered original35 source scope differs')
    for row, (name, path, count) in zip(first['stages'], first_specs, strict=True):
        audited.append(gate_owner(q, row, base + 'logs/' + name + '.owner.json',
                                 [python, '-I', '-B', str(root / path)], 60, [count]))
    product = groups['product19']['value']
    require(product['tests'] == 19 and product['qualification_seconds'] == 30 and product['cleanup_seconds'] == 3
            and product['original_17_assertions_preserved'] is True
            and product['all12538_source_fullbytes_native9_unchanged'] is True and product['current_index_unchanged'] is True,
            'complete product19 source/owner scope differs')
    audited.append(gate_owner(q, product, base + 'product-byte-witness19-v1/product19.owner.json',
                   [python, '-I', '-B', str(root / 'hia/authoring/current_product_byte_witnesses_v1/source_controls.py'),
                    '--hepta-source', str(core)], 30, [19]))
    complete = groups['original441']['value']
    specs = original_specs(original / 'original_source441.py',
                           {'R': root, 'C': core,
                            'fixture': q / 'original-controls-h47-v2/inputs/historical-fixture/MANIFEST.json'})
    require(tuple((name, count, budget) for name, _, count, budget in specs) == SOURCE441_META
            and sum(count or 0 for _, _, count, _ in specs) == 441,
            'complete original441 specs changed')
    require(type(complete['stages']) is list and len(complete['stages']) == 20
            and [(row['name'], row['tests'], row['qualification_seconds']) for row in complete['stages']] == list(SOURCE441_META)
            and complete['source_bytes_inventory_modes_equal'] is True
            and complete['physical_changes_only_original_owned_output_paths'] is True
            and set(complete['physical_changes']) <= OWNED_OUTPUTS and complete['source_file_count'] == 5068,
            'all twenty original441 stages and complete source boundary required')
    for row, (name, arguments, count, budget) in zip(complete['stages'], specs, strict=True):
        argv = [python, '-I', '-B', str(root / arguments[0]), *arguments[1:]]
        require(row['source_sha256'] == pin(capture(root / arguments[0])[0])['sha256'],
                'full current test source pin differs: ' + name)
        counts = None if count is None or name == 'original-helper179' else (
            [16, 18] if name == 'original-registry18-retained16' else [count])
        audited.append(gate_owner(q, row, base + 'original-full-source-gates-v1/' + name + '.owner.json',
                                  argv, budget, counts))
    helper_root = base + 'original-full-source-gates-v1/actual-original179/'
    helper_raw, helper_identity = capture(q / (helper_root + 'SOURCE_CONTROLS.json'))
    helper = json_object(helper_raw)
    require(helper['status'] == 'PASS' and helper['tests_run'] == 179
            and type(helper['modules']) is dict and len(helper['modules']) == 12
            and all(type(count) is int and count >= 0 for count in helper['modules'].values())
            and sum(helper['modules'].values()) == 179
            and helper['all_source_inputs_terminal_reread'] is True and helper['whole_original_inverse_exact'] is True
            and all(type(helper[key]) is int and helper[key] == 0
                    for key in ('failures', 'errors', 'skips', 'expected_failures', 'unexpected_successes')),
            'complete original179 module report differs')
    outputs = complete['original_owner_outputs']
    require(type(outputs) is list and [row['path'] for row in outputs] == [
            'hia/authoring/current_service_helper_g3/SOURCE_CONTROLS.json',
            'hia/authoring/current_service_helper_g3/source-controls.stderr'],
            'two original helper output records required in original order')
    for row in outputs:
        saved = helper_root + Path(row['path']).name
        require(row['saved'] == str(q / saved) and row['actual_result'] == pin(capture(q / saved)[0])
                and row['restored_existing_source'] == pin(capture(root / row['path'])[0]),
                'complete helper output/restoration binding differs')
    scalar = groups['scalar70']['value']
    require(scalar['tests'] == 70 and scalar['all12538_source_fullbytes_native9_unchanged'] is True
            and scalar['original_indices_unchanged'] is True
            and scalar['original441'] == {key: groups['original441']['receipt'][key] for key in ('bytes', 'sha256')}
            and scalar['source'] == pin(capture(root / 'tests/test_hia_scalar_call_mcp_integration.py')[0]),
            'complete scalar70 scope/source/prior binding differs')
    audited.append(gate_owner(q, scalar, base + 'original-scalar70-v1/scalar70.owner.json',
                   [python, '-I', '-B', str(root / 'tests/test_hia_scalar_call_mcp_integration.py'), '-v'], 180, [70]))
    require(len(audited) == 24, 'all24 original source owners required')
    return {'status': 'PASS', 'total': 565, 'ordered_groups': [row[0] for row in SOURCE_GROUPS],
            'group_counts': [row[2] for row in SOURCE_GROUPS], 'outer_seconds': [row[3] for row in SOURCE_GROUPS],
            'receipt': source_identity, 'groups': {name: {k: v for k, v in group.items() if k != 'value'}
                                                  for name, group in groups.items()},
            'owners': audited, 'helper179': helper_identity, 'hia_frontend_call_count': None,
            'original179_module_counts': helper['modules'], 'native_qualification': False}


def audit_physical45(q):
    root = q / 'repo'
    original = q / 'payload/original-controls-h47-v2'
    python = json_object(capture(q / 'evidence/TOOLS_BEFORE.json')[0])['invocation']['path']
    report, identity = gate_report(q, 'physical45-h47-v2/RESULT.json')
    require(report['tests_expected'] == report['tests_passed'] == 45
            and report['standalone_actual_race_passed'] is True
            and type(report['new_native_compilation_calls']) is int and report['new_native_compilation_calls'] == 0
            and report['full_g3_qualified'] is False and report['original900_qualified'] is False
            and report['complete_source_fullbytes_native9_unchanged'] is True
            and report['current_index_unchanged'] is True
            and report['original565_receipt'] == pin(capture(q / 'complete-source565-h47-v2/RESULT.json')[0]),
            'complete physical45 scope/custody/prior binding differs')
    require(original_specs(original / 'physical45.py', {}) == list(PHYSICAL_GROUPS),
            'original four physical suites plus standalone race changed')
    launch = ast.parse(capture(original / 'launch565_and45.py')[0])
    timeouts = [keyword.value for node in ast.walk(launch) if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                and node.func.value.id == 'subprocess' and node.func.attr == 'run'
                for keyword in node.keywords if keyword.arg == 'timeout']
    require(len(timeouts) == 1 and ast.literal_eval(timeouts[0]) == 420,
            'original physical source outer420 budget changed')
    rows = report['stages']
    require(type(rows) is list and [(row['name'], row['tests']) for row in rows]
            == [(name, count) for name, _, count in PHYSICAL_GROUPS], 'all four physical groups and race required in order')
    audited = []
    for row, (name, suite, count) in zip(rows, PHYSICAL_GROUPS, strict=True):
        require(row['qualification_seconds'] == 60 and row['cleanup_seconds'] == 3,
                'original physical60/+3 changed')
        if suite is None:
            argv = [python, '-I', '-B', str(root / 'hia/authoring/current_physical_byte_witnesses_v1/reproduce_capacity_race.py'),
                    '--candidate', str(root / 'hia/scripts/public_hia_service_g3.py'),
                    '--report', str(q / 'physical45-h47-v2/ACTUAL_CAPACITY_RESULT.json')]
        else:
            argv = [python, '-I', '-B', str(root / 'hia/authoring/current_physical_byte_witnesses_v1/source_controls.py'),
                    '--suite', suite]
        audited.append(gate_owner(q, row, 'physical45-h47-v2/logs/' + name + '.owner.json',
                                  argv, 60, None if count is None else [count], terminal_ok=True))
    race_raw, race_identity = capture(q / 'physical45-h47-v2/ACTUAL_CAPACITY_RESULT.json')
    race = json_object(race_raw)
    require(race == rows[-1]['capacity_result'] and race['capacity_bound_preserved'] is True
            and type(race['held_bytes']) is int and race['held_bytes'] == 4096
            and type(race['issued_records']) is int and race['issued_records'] == 1
            and type(race['constructor_count']) is int and race['constructor_count'] == 2
            and race['threads_alive'] == [False, False] and race['errors'] == [],
            'complete actual bounded race report differs')
    return {'status': 'PASS', 'total': 45, 'ordered_groups': [row[0] for row in PHYSICAL_GROUPS],
            'group_counts': [row[2] for row in PHYSICAL_GROUPS], 'outer_seconds': 420,
            'owner_seconds': 60, 'cleanup_seconds': 3, 'receipt': identity,
            'owners': audited, 'standalone_race': race_identity, 'native_qualification': False}


def owner_expectations(q):
    expected = {}
    for group in ('baseline-authors', 'candidate-authors'):
        for label, seconds in AUTHOR_SEQUENCE:
            expected['evidence/' + group + '/' + label + '.owner.json'] = seconds
    base = 'source-qualification-h47-v2/'
    for label in ('issued-source-witness29', 'complete-source-witness-inverse6'):
        expected[base + 'logs/' + label + '.owner.json'] = 60
    expected[base + 'product-byte-witness19-v1/product19.owner.json'] = 30
    for name, _count, seconds in SOURCE441_META:
        expected[base + 'original-full-source-gates-v1/' + name + '.owner.json'] = seconds
    expected[base + 'original-scalar70-v1/scalar70.owner.json'] = 180
    for label in ('differential30', 'original-receipt-subset4', 'initial-issuance2',
                  'concurrent-thread-fork9', 'capacity-race'):
        expected['physical45-h47-v2/logs/' + label + '.owner.json'] = 60
    require(len(expected) == 41, 'complete41 original owner inventory required')
    return expected


def owner_result_bindings(q):
    result, errors = {}, []
    allowed = set(owner_expectations(q))
    def add(name, owner):
        require(type(name) is str and name in allowed and name not in result and type(owner) is dict,
                'unique original owner result path required')
        result[name] = owner
    preparation = q / 'evidence/PREPARATION.json'
    if preparation.exists() or preparation.is_symlink():
        try:
            value = json_object(capture(preparation)[0])
            for row in value.get('authors', []):
                add(row['receipt_path'], row['owner'])
        except BaseException as error:
            errors.append({'path': 'evidence/PREPARATION.json', 'error': repr(error)})
    base = 'source-qualification-h47-v2/'
    for report_name, prefix, rows in [
        (base + 'PREPARATION.json', base + 'logs/', True),
        (base + 'original-full-source-gates-v1/RESULT.json', base + 'original-full-source-gates-v1/', True),
        ('physical45-h47-v2/RESULT.json', 'physical45-h47-v2/logs/', True),
        (base + 'product-byte-witness19-v1/RESULT.json', base + 'product-byte-witness19-v1/product19.owner.json', False),
        (base + 'original-scalar70-v1/RESULT.json', base + 'original-scalar70-v1/scalar70.owner.json', False),
    ]:
        path = q / report_name
        if not path.exists() and not path.is_symlink():
            continue
        try:
            value = json_object(capture(path)[0])
            if rows:
                for row in value.get('stages', []):
                    if 'owner' in row:
                        add(prefix + row['name'] + '.owner.json', row['owner'])
            elif 'owner' in value:
                add(prefix, value['owner'])
        except BaseException as error:
            errors.append({'path': report_name, 'error': repr(error)})
    return result, errors


def owner_clearance(q):
    rows, missing, errors, pids = [], [], [], set()
    bindings, binding_errors = owner_result_bindings(q)
    errors.extend(binding_errors)
    for name, seconds in owner_expectations(q).items():
        path = q / name
        if not path.exists() and not path.is_symlink():
            missing.append(name)
            continue
        try:
            raw, identity = capture(path)
            value = json_object(raw)
            require(value['implementation_sha256'] == OWNER_SHA
                    and value['qualification_seconds'] == seconds and value['cleanup_seconds'] == 3,
                    'original owner implementation or budget changed')
            cleanup = value['cleanup']
            require(cleanup['complete'] and cleanup['observed_echild']
                    and not cleanup['remaining_direct_children'] and not cleanup['errors'],
                    'original owner did not finish cleanup')
            request = path.with_name(path.name + '.request.json')
            require(pin(capture(request)[0])['sha256'] == value['request_sha256'],
                    'original private owner request changed')
            bound = name in bindings
            if bound:
                binding = bindings[name]
                require(binding['receipt_sha256'] == pin(raw)['sha256']
                        and all(binding.get(key) == item for key, item in value.items()),
                        'actual returned owner result differs from full receipt')
            observed = {value[key] for key in ('parent_pid', 'supervisor_pid', 'qualification_pid')
                        if value.get(key) is not None}
            observed.update(item['pid'] for item in value['direct_and_adopted_children'])
            require(all(type(pid) is int and pid > 0 for pid in observed), 'actual owner PID shape differs')
            pids.update(observed)
            alive = sorted(pid for pid in observed if Path('/proc', str(pid)).exists())
            require(not alive, 'recorded current-host PID still exists: ' + repr(alive))
            rows.append({'path': name, 'identity': identity, 'returncode': value['returncode'],
                         'status': value['status'], 'timed_out': value['timed_out'],
                         'qualification_seconds': seconds, 'cleanup_seconds': 3,
                         'result_bound': bound, 'observed_echild': True,
                         'recorded_pids_absent': sorted(observed)})
        except BaseException as error:
            errors.append({'path': name, 'error': repr(error)})
    matches, unreadable = [], []
    for entry in Path('/proc').iterdir():
        if not entry.name.isdecimal() or int(entry.name) == os.getpid():
            continue
        try:
            if entry.stat().st_uid != os.geteuid():
                continue
            args = (entry / 'cmdline').read_bytes().split(b'\0')
            cwd = os.readlink(entry / 'cwd')
            root = str(q)
            if cwd == root or cwd.startswith(root + '/') or any(
                    arg == os.fsencode(root) or arg.startswith(os.fsencode(root + '/')) for arg in args):
                # Record no arbitrary process argv: it may contain credentials.
                matches.append({'pid': int(entry.name), 'cwd': cwd,
                                'argv_sha256': pin(b'\0'.join(args))['sha256']})
        except (FileNotFoundError, ProcessLookupError):
            pass
        except OSError as error:
            unreadable.append({'pid': int(entry.name), 'error': repr(error)})
    return {'status': 'PASS' if not errors and not matches else 'FAIL',
            'owners': rows, 'not_invoked_or_missing': missing, 'errors': errors,
            'recorded_pids': sorted(pids), 'matching_current_task_processes': matches,
            'unreadable_same_uid_processes': unreadable,
            'global_proc_visibility_claimed': False, 'old_host_pids_or_systemd_units_checked': False,
            'negative_fixture_owner_outcomes_reclassified': False}


def evidence_files(q, output=None):
    """Keep readable original evidence when another entry is invalid.

    Private requests stay on host. Temporary fixture directories are scanned
    for residual links without packaging their trees or following any links.
    """
    recursive = ('evidence', 'payload', 'original-controls-h47-v2',
                 'physical-v3-ordinary-successor-v1', 'recovered-baseline-original-authors-v1',
                 'ordinary-core1419-objects-v1')
    direct = ('launch', 'complete-source565-h47-v2', 'source-qualification-h47-v2',
              'source-qualification-h47-v2/logs', 'source-qualification-h47-v2/source-evidence',
              'source-qualification-h47-v2/product-byte-witness19-v1',
              'source-qualification-h47-v2/original-full-source-gates-v1',
              'source-qualification-h47-v2/original-full-source-gates-v1/actual-original179',
              'source-qualification-h47-v2/original-scalar70-v1',
              'source-qualification-h47-v2/original-scalar70-v1/logs',
              'source-qualification-h47-v2/original-scalar70-v1/source-evidence',
              'physical45-h47-v2', 'physical45-h47-v2/logs')
    paths, omitted, errors = set(), set(), []
    def error(path, reason):
        errors.append({'path': str(path.relative_to(q)), 'error': str(reason)})
    def directory(path):
        try:
            value = path.lstat()
            require(path.resolve(strict=True) == path and stat.S_ISDIR(value.st_mode)
                    and value.st_uid == os.geteuid(), 'canonical owned evidence directory required')
            return True
        except BaseException as failure:
            error(path, repr(failure))
            return False
    def walk(root, include_files):
        if not directory(root):
            return
        def walk_error(failure):
            error(Path(failure.filename) if failure.filename else root, repr(failure))
        for current, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
            current = Path(current)
            dirs[:] = [name for name in dirs if directory(current / name)]
            for leaf in files:
                path = current / leaf
                try:
                    value = path.lstat()
                    require(stat.S_ISREG(value.st_mode) and not stat.S_ISLNK(value.st_mode),
                            'residual link/nonregular evidence entry refused')
                    if include_files:
                        paths.add(path)
                except BaseException as failure:
                    error(path, repr(failure))
    for name in recursive:
        root = q / name
        if root.exists() or root.is_symlink():
            walk(root, True)
    all_direct = set(direct)
    for name in direct:
        root = q / name
        if not root.exists() and not root.is_symlink():
            continue
        if not directory(root):
            continue
        try:
            entries = list(root.iterdir())
        except BaseException as failure:
            error(root, repr(failure))
            continue
        for path in entries:
            relative = path.relative_to(q).as_posix()
            try:
                value = path.lstat()
                if stat.S_ISDIR(value.st_mode):
                    if relative not in all_direct:
                        omitted.add(relative)
                        walk(path, False)
                else:
                    paths.add(path)
            except BaseException as failure:
                error(path, repr(failure))
    for name in ('prepare_recovered_baseline.py', 'prepare_physical_v3_successor.py'):
        path = q / name
        if path.exists() or path.is_symlink():
            paths.add(path)
    result, private = {}, {}
    for path in sorted(paths):
        name = path.relative_to(q).as_posix()
        try:
            raw, identity = capture(path)
            if path.name.endswith('.request.json'):
                private[name] = identity
            else:
                if output is not None:
                    output.writestr(name, raw)
                result[name] = identity
        except BaseException as failure:
            error(path, repr(failure))
    return result, private, sorted(omitted), errors


def audit_fresh_authors(q, value):
    expected = [(group, label, seconds) for group in ('baseline-authors', 'candidate-authors')
                for label, seconds in AUTHOR_SEQUENCE]
    require([(row['group'], row['label'], row['qualification_seconds']) for row in value['authors']] == expected,
            'complete twelve fresh author sequence required')
    audited = []
    python = json_object(capture(q / 'evidence/TOOLS_BEFORE.json')[0])['invocation']['path']
    for row in value['authors']:
        group, label = row['group'], row['label']
        name = 'evidence/' + group + '/' + label + '.owner.json'
        require(row['receipt_path'] == name and row['receipt'] == pin(capture(q / name)[0])
                and row['cleanup_seconds'] == 3, 'fresh author complete receipt binding differs')
        if 'registry' in label:
            relative = 'hia/authoring/current_registry_source_v2/integrate_source.py'
            args = ['--source', str(q / 'repo/hia'), '--write' if label == 'registry-write' else '--check']
        else:
            relative = 'scripts/generate_hia_product_ancestry.py'
            args = ['--runtime-source', str(q / 'repo'), '--write' if label == 'ancestry-write' else '--check']
        target = PARENT if group == 'baseline-authors' else HEAD
        require(row['source'] == pin(git(q / 'repo', 'show', target + ':' + relative)),
                'actual original author source pin differs')
        audited.append(gate_owner(q, row, name, [python, '-I', '-B', str(q / 'repo' / relative), *args],
                                  row['qualification_seconds']))
    return audited


def save_collection_output(path, value):
    raw = wire(value)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        require(stream.write(raw) == len(raw), 'complete new collector output write required')


def collect(q):
    """Independent always-step observation, not a qualification retry."""
    q.mkdir(mode=0o700, exist_ok=True)
    require(q.resolve(strict=True) == q and q.stat().st_uid == os.geteuid()
            and stat.S_IMODE(q.stat().st_mode) == 0o700, 'canonical private collection root required')
    evidence = q / 'evidence'
    report = {'schema': 'runtime.0625.hosted-source-collection.v2', 'status': 'INCOMPLETE',
              'source_commit': HEAD, 'tree': TREE, 'errors': [],
              'source565_qualified': False, 'separate45_qualified': False,
              'native_qualification': False, 'original900_qualified': False,
              'old_unknown_jobs_replayed': False, 'old_lost_local_sessions_status': 'UNKNOWN'}
    def check(label, operation):
        try:
            result = operation()
            report[label] = result
            return result
        except BaseException as error:
            report['errors'].append({'check': label, 'error': repr(error)})
            return None
    def evidence_directory():
        evidence.mkdir(mode=0o700, exist_ok=True)
        require(evidence.resolve(strict=True) == evidence and evidence.is_dir()
                and evidence.stat().st_uid == os.geteuid(), 'canonical owned evidence directory required')
        return True
    check('evidence_directory', evidence_directory)
    prepared = check('preparation_terminal', lambda: json_object(capture(evidence / 'PREPARE_TERMINAL.json')[0]))
    if prepared and prepared.get('status') == 'PASS':
        check('execution_inputs_unchanged', lambda: bool(verify_execution_inputs(q)))
        check('ordinary_git', lambda: {'runtime': ordinary(q / 'repo'), 'core': ordinary(q / 'core1419')})
        def source_check():
            before = json_object(capture(evidence / 'RUNTIME_BEFORE.json')[0])
            after = snapshot(q / 'repo')
            save_collection_output(evidence / 'RUNTIME_AFTER.json', after)
            content = lambda row: {key: value for key, value in row.items() if key != 'native9'}
            require(set(before) == set(after) and all(content(row) == content(after[name]) for name, row in before.items()),
                    'complete source bytes/modes/inventory changed')
            changed = [name for name, row in before.items() if row['native9'] != after[name]['native9']]
            require(set(changed) <= OWNED_OUTPUTS, 'source physical identity changed outside original two owned outputs')
            return {'full_files': len(after), 'fullbytes_modes_equal': True, 'physical_changes': changed,
                    'only_original_two_owned_output_exception': True}
        check('runtime_source', source_check)
        def core_check():
            after = snapshot(q / 'core1419')
            save_collection_output(evidence / 'CORE_AFTER.json', after)
            require(after == json_object(capture(evidence / 'CORE_BEFORE.json')[0]), 'whole Core bytes/native9 changed')
            return {'full_files': len(after), 'fullbytes_native9_equal': True}
        check('core_source', core_check)
        def tools_check():
            after = tool_frame()
            save_collection_output(evidence / 'TOOLS_AFTER.json', after)
            require(after == json_object(capture(evidence / 'TOOLS_BEFORE.json')[0]), 'whole tool bytes/native9 changed')
            return {'full_files': len(after['files']), 'fullbytes_native9_equal': True}
        check('tools', tools_check)
        def preparation_inputs():
            value = json_object(capture(evidence / 'PREPARATION.json')[0])
            require(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == value['boot_id'], 'actual host rebooted')
            for group in ('historical_members', 'frozen_inputs'):
                for name, expected in value[group].items():
                    require(capture(q / name)[1] == expected, 'preparation custody changed: ' + name)
            return {'same_boot': True, 'historical_and_new_frames': True, 'indices_unchanged': True,
                    'fresh_author_owners': audit_fresh_authors(q, value)}
        check('preparation_inputs', preparation_inputs)
    else:
        report['errors'].append({'check': 'preparation_terminal', 'error': 'actual complete new-host preparation absent/failed'})
    clearance = check('clearance', lambda: owner_clearance(q))
    if clearance and clearance['status'] != 'PASS':
        report['errors'].append({'check': 'clearance', 'error': 'current owner/task cleanup incomplete'})
    for label, name in [('actual_run', 'evidence/RUN_TERMINAL.json'),
                        ('actual565', 'complete-source565-h47-v2/RESULT.json'),
                        ('actual45', 'physical45-h47-v2/RESULT.json')]:
        def read_report(name=name):
            raw = capture(q / name)[0]
            return {'receipt': pin(raw), 'value': json_object(raw)}
        check(label, read_report)
    check('independent565', lambda: audit_source565(q))
    check('independent45', lambda: audit_physical45(q))
    def qualified_scopes():
        actual_run = report['actual_run']['value']
        require(actual_run['status'] == 'PASS' and actual_run['source_commit'] == HEAD
                and actual_run['tree'] == TREE and actual_run['returncode'] == 0,
                'actual complete original launch result required')
        by_name = {row['path']: row for row in clearance['owners']}
        def complete(names):
            require(all(name in by_name and by_name[name]['result_bound']
                        and by_name[name]['status'] == 'OWNED_PROCESS_COMPLETED'
                        and by_name[name]['returncode'] == 0 and not by_name[name]['timed_out'] for name in names),
                    'complete actual original owner result/receipt required')
        expected = owner_expectations(q)
        names = [name for name in expected if not name.startswith('physical45-')]
        require(len(names) == 36, 'all36 original preparation/source owners required')
        complete(names)
        require(report['independent565']['status'] == 'PASS', 'independent complete565 audit missing')
        report['source565_qualified'] = True
        require(len(expected) == 41, 'all41 actual top-level owners required')
        complete(expected)
        require(report['independent45']['status'] == 'PASS', 'independent complete45 audit missing')
        report['separate45_qualified'] = True
        return True
    if not report['errors'] and prepared and prepared.get('status') == 'PASS' and clearance:
        check('qualified_scope_validation', qualified_scopes)
    artifact = q / 'artifact'
    artifact.mkdir(mode=0o700)
    archive = artifact / 'Runtime_0625_Hosted_Original565_And45_Evidence.zip'
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as output:
        files, private, omitted, failures = evidence_files(q, output)
        report['evidence_capture_errors'] = failures
        report['errors'].extend({'check': 'evidence_capture', **failure} for failure in failures)
        if report['errors']:
            report['source565_qualified'] = report['separate45_qualified'] = False
        report['status'] = 'PASS' if not report['errors'] and report['separate45_qualified'] else 'FAIL'
        report['existing_authoritative_evidence_preserved_despite_errors'] = bool(report['errors'])
        save_collection_output(artifact / 'COLLECTION.json', report)
        raw, identity = capture(artifact / 'COLLECTION.json')
        output.writestr('COLLECTION.json', raw)
        files['COLLECTION.json'] = identity
        manifest = {'schema': 'runtime.0625.hosted-complete-evidence-manifest.v2',
                    'files': files, 'generated_archive_members': {'COLLECTION.json': 'artifact/COLLECTION.json'},
                    'private_request_files_excluded': private,
                    'private_requests_retained_unchanged_on_runner': True,
                    'temporary_test_directories_retained_on_runner_not_packaged': omitted,
                    'capture_errors': failures, 'collection_status': report['status'],
                    'source565_qualified': report['source565_qualified'],
                    'separate45_qualified': report['separate45_qualified'],
                    'native_qualification': False, 'original900_qualified': False}
        output.writestr('MANIFEST.json', wire(manifest))
    with zipfile.ZipFile(archive) as output:
        require(output.testzip() is None and set(output.namelist()) == set(files) | {'MANIFEST.json'},
                'complete evidence archive member/CRC mismatch')
        for name, expected in files.items():
            require(pin(output.read(name)) == {key: expected[key] for key in ('bytes', 'sha256')},
                    'complete archived evidence differs: ' + name)
    archive_pin = pin(capture(archive)[0])
    save_collection_output(artifact / 'ARCHIVE.json', {'archive': archive_pin,
         'manifest': pin(wire(manifest)), 'complete_members': len(files) + 1,
         'excluded_private_request_count': len(private), 'collection_status': report['status'],
         'capture_error_count': len(failures),
         'source565_qualified': report['source565_qualified'], 'separate45_qualified': report['separate45_qualified'],
         'native_qualification': False, 'original900_qualified': False})
    print(json.dumps({'archive': str(archive), 'pin': archive_pin,
                      'source565_qualified': report['source565_qualified'],
                      'separate45_qualified': report['separate45_qualified'],
                      'collection_status': report['status']}), flush=True)
    require(report['status'] == 'PASS', 'independent collection or cleanup failed; existing readable evidence retained')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('prepare', 'run', 'collect'))
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--carrier', type=Path)
    args = parser.parse_args()
    require(args.root.is_absolute(), 'absolute task root required')
    os.umask(0o077)
    if args.mode == 'prepare':
        require(args.carrier is not None and args.carrier.is_absolute(), 'absolute carrier required')
        prepare(args.root, args.carrier)
    elif args.mode == 'run':
        run(args.root)
    else:
        collect(args.root)


if __name__ == '__main__':
    try:
        main()
    except BaseException:
        traceback.print_exc()
        raise
