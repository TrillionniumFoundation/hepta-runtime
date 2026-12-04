"""Native component qualification for an explicit bounded workload environment.

Four original pinned seed ELFs bootstrap the original selfhost compiler and
perform ELF packing. Native self-compilation must reproduce the complete
retained B1/B2/B3 image before that compiler builds either launcher. The old
launcher must reproduce the entire previously observed original image.
The new image then runs the eleven original controls and declared opt-in
controls through the unchanged entry and terminal roles, with full strace.
This does not qualify a complete cold release, Worker installation or MCP.
"""
from __future__ import annotations

import argparse
import base64
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import platform
import re
import stat
import struct
import subprocess
import sys
import time
import traceback
import types

ORIGINAL_HEAD = 'c3796719e1a57028d33ae3de28a67a39c14466d1'
ORIGINAL_TREE = 'b12552eafd58fa5fe742761ad9228889cde56f2c'
CURRENT_HEAD = '1c53794955bea6f5bfcd63a37977da8b12264255'
CURRENT_TREE = '3baf322004500729556a181b432fb4c07c83a947'
PROFILE = 'explicit-request-v1'
ORIGINAL_OBSERVER_SHA256 = 'a25f41caa23390dc4557539e41216bf1dbaf4215645c3eb3a0a50532aead214f'
OWNER_SHA256 = '36946082b3345f45ee2b28f1f810a22936d182a586cd0404154dfb01b3bd53a2'
ROOT_NAMES = ('hia-seed-assembly', 'hia-seed-projector', 'hia-seed-backend', 'hia-seed-filter-pack')
SOURCE_PATHS = (
    'tools/hia_native_seed_test_support.py',
    'tools/generate_hia_job_launch.py',
    'examples/hia_bootstrap/seed_word_backend.hepta',
    'examples/hia_bootstrap/seed_div_word_backend.hepta',
    'examples/hia_bootstrap/seed_backend_filter_packer.hepta',
    'examples/hia_bootstrap/selfhost.hepta',
    'examples/hia_bootstrap/job_launch.hepta',
    'examples/hia_bootstrap/job_launch_json.hepta',
    'examples/hia_bootstrap/job_launch_packer.hepta',
    'examples/hia_bootstrap/sha256_stream.hepta',
) + tuple('native/bootstrap/linux-x86_64/bin/' + name for name in ROOT_NAMES)
CURRENT_ADDITIONS = (
    'examples/hia_bootstrap/job_submit.hepta',
    'examples/hia_bootstrap/job_submit_launch.hepta',
    'tests/test_hia_job_explicit_environment.py',
)
REQUEST_OWNER_FIELDS = ('INVOCATION_ID', 'HEPTA_RUNTIME_JOB_ID',
                        'HEPTA_RUNTIME_WORKER_ENTRY_FD', 'HEPTA_RUNTIME_ENGINE_SCRATCH')


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode() + b'\n'


def pin(raw):
    return {'bytes': len(raw), 'sha256': sha256(raw).hexdigest(),
            'git_blob': sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def stamp(st):
    return [st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns]


def read(path):
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and not path.is_symlink(), str(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        assert stamp(os.fstat(fd)) == stamp(before)
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
        raw = b''.join(chunks)
        assert stamp(os.fstat(fd)) == stamp(before)
    finally:
        os.close(fd)
    assert stamp(path.lstat()) == stamp(before) and len(raw) == before.st_size
    return raw, {**pin(raw), 'physical': stamp(before)}


def create(path, raw, mode=0o400):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        data = memoryview(raw)
        while data:
            count = os.write(fd, data)
            assert count > 0
            data = data[count:]
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    assert read(path)[0] == raw


def captured(path, expected, name):
    raw, identity = read(path)
    assert identity['sha256'] == expected, str(path)
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module, identity


def remaining(deadline, maximum):
    value = (deadline - time.monotonic_ns()) / 1e9
    assert value > 0, 'original absolute deadline exhausted'
    return min(maximum, value)


def git(root, args, deadline):
    result = subprocess.run(['/usr/bin/git', '--no-replace-objects', '-C', str(root), *args],
        capture_output=True, timeout=remaining(deadline, 10),
        env={'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C',
             'GIT_OPTIONAL_LOCKS': '0', 'GIT_CONFIG_NOSYSTEM': '1'})
    assert result.returncode == 0 and not result.stderr, (args, result.stderr)
    return result.stdout


def admit(root, head, tree, paths, deadline):
    assert root.is_absolute() and root.is_dir() and not root.is_symlink()
    assert git(root, ['rev-parse', 'HEAD'], deadline).strip().decode() == head
    assert git(root, ['rev-parse', 'HEAD^{tree}'], deadline).strip().decode() == tree
    rows, contents, directories = {}, {}, {}
    for relative in paths:
        path = root / relative
        parent = path.parent
        while True:
            st = parent.lstat()
            assert stat.S_ISDIR(st.st_mode) and not parent.is_symlink(), str(parent)
            directories[str(parent)] = stamp(st)
            if parent == root:
                break
            parent = parent.parent
        entry = git(root, ['ls-tree', '-z', 'HEAD', '--', relative], deadline)
        assert entry.endswith(b'\0') and entry.count(b'\0') == 1
        header, name = entry[:-1].split(b'\t', 1)
        mode, kind, blob = header.decode().split()
        assert name.decode() == relative and kind == 'blob' and mode in ('100644', '100755')
        raw, identity = read(path)
        assert identity['git_blob'] == blob and stat.S_IMODE(path.stat().st_mode) == int(mode, 8) & 0o7777
        rows[relative] = identity
        contents[relative] = raw
    for directory, identity in directories.items():
        assert stamp(Path(directory).lstat()) == identity
    return contents, {'head': head, 'tree': tree, 'selected_files': rows,
                      'selected_parent_directories': directories,
                      'whole_product_source_admission_claimed': False}


def explicit_cases(original):
    # The original eleven case definitions are read and executed unchanged.
    cases = [dict(case, family='retained', profile_present=False) for case in original.environments()]
    assert len(cases) == 11
    base = {'PATH': '', 'LANG': 'C.UTF-8'}

    def inherited(count):
        return {**base, **{'K%03d' % i: 'value-%d' % i for i in range(count - 2)}}

    def add(name, request, *, count=66, succeeds=True, profile=PROFILE,
            inherited_extra=None, omit_env=False, duplicate_request=False):
        env = inherited(count)
        if inherited_extra:
            env.update(inherited_extra)
        cases.append({'name': name, 'family': 'explicit', 'inherited': env,
                      'request': request, 'expected_started': succeeds,
                      'expected_entry_launch': len(env) <= 128, 'profile_present': True,
                      'profile': profile, 'omit_env': omit_env,
                      'duplicate_request': duplicate_request})

    add('explicit-inherited-66', {'PUBLIC_VALUE': 'declared'})
    add('explicit-inherited-128', {}, count=128)
    add('explicit-entry-129-still-refused', {}, count=129, succeeds=False)
    add('explicit-request-62', {'Q%03d' % i: 'value-%d' % i for i in range(62)})
    add('explicit-request-63-refused', {'Q%03d' % i: 'value-%d' % i for i in range(63)}, succeeds=False)
    add('explicit-real-invocation-bound', {'PUBLIC_VALUE': 'declared'}, count=65,
        inherited_extra={'INVOCATION_ID': '0123456789abcdef0123456789abcdef'})
    add('explicit-invalid-invocation-length', {}, count=65,
        inherited_extra={'INVOCATION_ID': 'wrong'}, succeeds=False)
    add('explicit-invalid-invocation-hex', {}, count=65,
        inherited_extra={'INVOCATION_ID': 'g' * 32}, succeeds=False)
    for field in REQUEST_OWNER_FIELDS:
        add('explicit-reserved-' + field.lower(), {field: 'forged'}, succeeds=False)
    for label, value in [('null', None), ('boolean', True), ('unknown', 'inherit-v1')]:
        add('explicit-profile-' + label, {}, profile=value, succeeds=False)
    add('explicit-env-required', {}, omit_env=True, succeeds=False)
    add('explicit-env-object-required', [], succeeds=False)
    add('explicit-duplicate-request-key', {'PUBLIC_VALUE': 'first'}, duplicate_request=True, succeeds=False)
    add('explicit-unicode-values', {'PUBLIC_VALUE': '汉字, empty=, é'}, count=66)
    assert len(cases) == 30 and len({case['name'] for case in cases}) == 30
    return cases


def compile_launchers(original_root, current_root, original_sources, current_sources, original,
                      output, deadline):
    helper_path = original_root / 'tools/hia_native_seed_test_support.py'
    helper_raw = original_sources['tools/hia_native_seed_test_support.py']
    assert current_sources['tools/hia_native_seed_test_support.py'] == helper_raw
    helper = types.ModuleType('captured_original_native_seed_support')
    helper.__file__ = str(helper_path)
    exec(compile(helper_raw, str(helper_path), 'exec'), helper.__dict__)
    assert set(helper.PINS) == set(ROOT_NAMES)
    calls = []

    class CapturedSeeds(helper.NativeSeeds):
        def invoke(self, tool, raw, *args):
            area = output / ('compile-call-%03d' % len(calls))
            area.mkdir(mode=0o700)
            tool_raw, before = read(Path(tool))
            command = [str(tool), *args]
            environment = {'PATH': '', 'LANG': 'C', 'LC_ALL': 'C', 'TZ': 'UTC'}
            create(area / 'stdin.bin', raw)
            timeout = remaining(deadline, 30)
            create(area / 'INTENT.json', wire({'command': command, 'environment': environment,
                    'executable': before, 'stdin': pin(raw), 'timeout_seconds': timeout,
                    'original_absolute_deadline_ns': deadline}))
            began = time.monotonic_ns()
            result = subprocess.run(command, input=raw, capture_output=True, timeout=timeout,
                                    env=environment)
            create(area / 'stdout.bin', result.stdout)
            create(area / 'stderr.bin', result.stderr)
            assert read(Path(tool)) == (tool_raw, before)
            row = {'command': command, 'executable': before, 'input': pin(raw),
                   'returncode': result.returncode, 'stdout': pin(result.stdout),
                   'stderr': pin(result.stderr), 'elapsed_ns': time.monotonic_ns() - began,
                   'absolute_deadline_ns': deadline}
            calls.append(row)
            create(area / 'RESULT.json', wire(row))
            assert result.returncode == 0 and result.stdout and not result.stderr, row
            return result.stdout

        def backend(self, profile):
            if profile != 'div-word' or profile in self.profiles:
                return super().backend(profile)
            # Same original div-word construction used by HistorySeeds. Its
            # ABI is exposed as an ELF filter here, not a Python machine emitter.
            self.backend('word')
            raw = original_sources['examples/hia_bootstrap/seed_div_word_backend.hepta']
            flat = self.compile(raw, 'v1')
            packed = self.invoke(self.profiles['seed-packer'],
                                 b'HIAFLT01' + struct.pack('<Q', len(flat)) + flat)
            target = self.output / 'seed-div-word'
            create(target, packed, 0o500)
            self.profiles[profile] = target
            return target

    seeds = CapturedSeeds(original_root, original_root / 'native/bootstrap/linux-x86_64/bin', output / 'seeds')
    flat_cache, compiled = {}, {}
    compiler_path = None
    compiler_fixed_point = None

    def compile_source(label, raw):
        digest = sha256(raw).hexdigest()
        if digest not in flat_cache:
            assert compiler_path is not None
            flat_cache[digest] = seeds.invoke(compiler_path, raw)
        flat = flat_cache[digest]
        assert 0 < len(flat) <= 1 << 20
        create(output / (label + '.flat'), flat)
        compiled[label] = {'source': pin(raw), 'image': pin(flat)}
        return flat

    try:
        boot = 'examples/hia_bootstrap/'
        selfhost = original_sources[boot + 'selfhost.hepta']
        assert current_sources[boot + 'selfhost.hepta'] == selfhost
        # The published members use the selfhost emitter, not the independent
        # seed backend's different machine encoding. All bootstrap compilation
        # and filter packing remain native; no hosted emitter supplies bytes.
        seeds.backend('word')
        predecessor = seeds.compile(selfhost, 'v1')
        create(output / 'selfhost-B0.flat', predecessor)
        compiled['selfhost-B0'] = {'source': pin(selfhost), 'image': pin(predecessor)}
        generations = []
        expected = (641344, 'acb6478d1a466d17210611c5fcbbd5aeec3109b0813e917f0bb5c8419f3c33a9')
        for label in ('B1', 'B2', 'B3'):
            packed = seeds.invoke(seeds.profiles['seed-packer'],
                                  b'HIAFLT01' + struct.pack('<Q', len(predecessor)) + predecessor)
            compiler_path = output / ('selfhost-for-' + label)
            create(compiler_path, packed, 0o500)
            successor = seeds.invoke(compiler_path, selfhost)
            assert (len(successor), sha256(successor).hexdigest()) == expected, label
            if generations:
                assert successor == predecessor
            create(output / ('selfhost-' + label + '.flat'), successor)
            row = {'generation': label, 'source': pin(selfhost),
                   'predecessor': pin(predecessor), 'executed_filter': pin(packed),
                   'image': pin(successor)}
            generations.append(row)
            compiled['selfhost-' + label] = {'source': pin(selfhost), 'image': pin(successor)}
            predecessor = successor
        packed = seeds.invoke(seeds.profiles['seed-packer'],
                              b'HIAFLT01' + struct.pack('<Q', len(predecessor)) + predecessor)
        compiler_path = output / 'selfhost-B3-compiler'
        create(compiler_path, packed, 0o500)
        compiler_fixed_point = {'generations': generations, 'actual_compiler': pin(predecessor),
            'actual_compiler_filter': pin(packed), 'retained_complete_image_matches': True,
            'complete_cold_qualification_claimed': False}
        for name in ('job_launch_json', 'sha256_stream', 'job_launch_packer'):
            path = boot + name + '.hepta'
            assert original_sources[path] == current_sources[path], path
        parser = compile_source('job_launch_json', original_sources[boot + 'job_launch_json.hepta'])
        digest = compile_source('sha256_stream', original_sources[boot + 'sha256_stream.hepta'])
        packer = compile_source('job_launch_packer', original_sources[boot + 'job_launch_packer.hepta'])
        packed = seeds.invoke(seeds.profiles['seed-packer'],
                              b'HIAFLT01' + struct.pack('<Q', len(packer)) + packer)
        packer_path = output / 'native-launch-packer'
        create(packer_path, packed, 0o500)
        launchers = {}
        for name, sources in [('original', original_sources), ('explicit', current_sources)]:
            primary = compile_source(name + '-job_launch', sources[boot + 'job_launch.hepta'])
            parts = [primary, parser, digest]
            packet = struct.pack('<8s3Q', b'HIAJLNK1', *map(len, parts)) + b''.join(parts)
            create(output / (name + '.pack-input'), packet)
            elf = seeds.invoke(packer_path, packet)
            assert 176 < len(elf) <= 1 << 20 and elf.startswith(b'\x7fELF\x02\x01\x01')
            assert struct.unpack_from('<Q', elf, 96)[0] == len(elf)
            assert struct.unpack_from('<Q', elf, 104)[0] == len(elf)
            assert elf.endswith(b''.join(parts))
            create(output / (name + '-hia-job-launch'), elf, 0o500)
            launchers[name] = elf
        expected_size, expected_hash = original.PINS['hia-job-launch']
        assert (len(launchers['original']), sha256(launchers['original']).hexdigest()) == (expected_size, expected_hash)
        assert launchers['original'] == read(original.ARTIFACT / 'roles/hia-job-launch')[0]
        assert launchers['explicit'] != launchers['original']
        return launchers, {'compiled': compiled, 'calls': calls,
                           'compiler_fixed_point': compiler_fixed_point,
                           'original_complete_elf_reproduced': True,
                           'all_machine_emission_and_packing_native': True,
                           'python_machine_emitter_used': False}
    finally:
        seeds.save()
        create(output / 'CONSTRUCTION.json', wire({'compiled': compiled, 'calls': calls,
                'compiler_fixed_point': compiler_fixed_point,
                'scope': 'native component construction only; no complete cold or release admission'}))


def run_case(original, images, binary, launcher, output, index, case, deadline):
    area = output / ('case-%02d-%s' % (index, case['name']))
    area.mkdir(mode=0o700)
    state = area / 'state'; state.mkdir(mode=0o700)
    jobs = state / 'jobs'; jobs.mkdir(mode=0o700)
    job = jobs / 'job'; job.mkdir(mode=0o700)
    publisher_roles = {'encoder': 'hia-worker-prepare', 'writer': 'hia-job-receipt',
                       'supervisor': 'hia-job-supervisor'}
    pins = {role: original.PINS[name][1] for role, name in publisher_roles.items()}
    fingerprint = sha256(wire({'case': case, 'path': str(job), 'launcher': pin(launcher)})).hexdigest()
    executable = '/usr/bin/true' if case['family'] == 'retained' else '/usr/bin/env'
    req = {'job_id': 'job', 'job_dir': str(job), 'unit': 'finite-explicit-environment',
           'request_fingerprint': fingerprint, 'request_digest': fingerprint, 'launch_nonce': 'a' * 32,
           'hia_terminal_publisher': dict(pins), 'executable': executable,
           'args': [] if case['family'] == 'retained' else ['-0'],
           'cwd': str(area), 'default_cwd': str(area), 'allowed_cwd_prefixes': [str(area)],
           'env': case['request'], 'timeout_seconds': 3, 'nice': 0,
           'stdin_path': str(job / 'stdin.bin'), **{'hia_' + key: True for key in original.FLAGS}}
    if case['profile_present']:
        req['hia_environment_profile'] = case['profile']
    if case.get('omit_env'):
        del req['env']
    request_raw = wire(req)
    if case.get('duplicate_request'):
        old = b'"env":{"PUBLIC_VALUE":"first"}'
        new = b'"env":{"PUBLIC_VALUE":"first","PUBLIC_VALUE":"second"}'
        assert request_raw.count(old) == 1
        request_raw = request_raw.replace(old, new)
    info = job.stat()
    binding = {'device': info.st_dev, 'inode': info.st_ino, 'job_id': 'job',
               'launch_nonce': req['launch_nonce'], 'request_fingerprint': fingerprint,
               'hia_terminal_publisher': dict(pins), **{'hia_' + key: True for key in original.FLAGS}}
    for role, name in publisher_roles.items():
        create(job / ('hia-terminal-' + role), images[name][0], 0o600)
    create(job / 'request.json', request_raw, 0o600)
    create(job / 'stdin.bin', b'', 0o600)
    encoded = base64.b64encode(launcher).decode('ascii')
    chunks = [encoded[i:i + 65536] for i in range(0, len(encoded), 65536)]
    trace = area / 'entry.trace'
    command = ['/usr/bin/strace', '--kill-on-exit', '-f', '-qq', '-ttt', '-s', '160', '-yy',
               '-o', str(trace), '--', str(binary), '--launch-base64', sha256(launcher).hexdigest(),
               str(job), json.dumps(binding, sort_keys=True, separators=(',', ':')), *chunks]
    create(area / 'INTENT.json', wire({'case': case, 'command': command, 'binding': binding,
            'request_raw': pin(request_raw), 'environment': case['inherited'],
            'original_absolute_deadline_ns': deadline}))
    began = time.monotonic_ns()
    process = subprocess.Popen(command, cwd=area, env=case['inherited'], stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stdout, stderr = process.communicate(timeout=remaining(deadline, 20))
    create(area / 'stdout.bin', stdout); create(area / 'stderr.bin', stderr)
    raw, trace_pin = read(trace)
    entry_launch = bool(re.search(rb'execveat\([^\n]+\["hia-job-launch"[^\n]+\) = 0', raw))
    native_supervisor = bool(re.search(rb'execveat\([^\n]+\["hia-job-supervisor"[^\n]+\) = 0', raw))
    started = json.loads(read(job / 'started.json')[0]) if (job / 'started.json').is_file() else None
    child_started = (job / 'child.json').is_file()
    terminal = json.loads(read(job / 'exit.json')[0]) if (job / 'exit.json').is_file() else None
    witness = json.loads(read(job / 'exit.witness.json')[0]) if (job / 'exit.witness.json').is_file() else None
    row = {'name': case['name'], 'family': case['family'], 'returncode': process.returncode,
           'elapsed_ns': time.monotonic_ns() - began, 'entry_launch': entry_launch,
           'native_supervisor': native_supervisor, 'started': started, 'child_started': child_started,
           'terminal': terminal, 'witness': witness, 'trace': trace_pin,
           'expected_started': case['expected_started'], 'expected_entry_launch': case['expected_entry_launch']}
    try:
        assert entry_launch == case['expected_entry_launch'], row
        assert bool(started) == child_started == case['expected_started'], row
        if case['expected_started']:
            assert process.returncode == 0 and native_supervisor and terminal and witness, row
            assert witness['exit_sha256'] == sha256(read(job / 'exit.json')[0]).hexdigest()
            assert witness['job_id'] == terminal['job_id'] == req['job_id']
            assert witness['launch_nonce'] == terminal['launch_nonce'] == req['launch_nonce']
            assert witness['terminal_publication_protocol'] == terminal['terminal_publication_protocol'] == 1
            assert terminal['exit_code'] == 0 and terminal['timed_out'] is False and terminal['cancelled'] is False
            assert terminal['output_complete'] is True and terminal['output_durable'] is True
            for stream in ('stdout', 'stderr'):
                stream_raw, _ = read(job / (stream + '.log'))
                assert terminal['log_bytes'][stream] == {'seen': len(stream_raw), 'stored': len(stream_raw)}
                assert terminal['log_eof'][stream] is True and terminal['log_synced'][stream] is True
                assert terminal['log_errors'][stream] is None and terminal['log_truncated'][stream] is False
            assert read(job / 'stderr.log')[0] == b''
            if case['family'] == 'explicit':
                output_raw = read(job / 'stdout.log')[0]
                assert output_raw.endswith(b'\0')
                entries = output_raw[:-1].split(b'\0')
                pairs = [value.decode('utf-8').split('=', 1) for value in entries]
                assert len(pairs) == len({key for key, value in pairs})
                observed = dict(pairs)
                assert observed['HEPTA_RUNTIME_JOB_ID'] == 'job'
                descriptor = observed['HEPTA_RUNTIME_WORKER_ENTRY_FD']
                assert descriptor.isascii() and descriptor.isdigit() and int(descriptor) > 2
                assert {key: value for key, value in observed.items()
                        if key not in ('HEPTA_RUNTIME_JOB_ID', 'HEPTA_RUNTIME_WORKER_ENTRY_FD')} == case['request']
                assert len(observed) == len(case['request']) + 2 <= 64
                assert started['invocation_id'] == case['inherited'].get('INVOCATION_ID', '') or (
                    started['invocation_id'] is None and not case['inherited'].get('INVOCATION_ID'))
                row['actual_workload_environment'] = observed
                row['actual_owner_invocation'] = started['invocation_id']
            else:
                assert read(job / 'stdout.log')[0] == b''
        else:
            assert process.returncode == 65 and not native_supervisor and terminal is None and witness is None, row
        row['passed'] = True
    finally:
        row['inventory'] = {str(p.relative_to(area)): read(p)[1]
                            for p in sorted(area.rglob('*')) if p.is_file()}
        create(area / 'RESULT.json', wire(row))
    return row


def child(args):
    assert sys.platform == 'linux' and platform.machine() == 'x86_64'
    output = args.output
    request = json.loads(read(output / 'OWNER.json.request.json')[0])
    deadline = request['deadline_ns']
    original, observer_pin = captured(args.prepared / 'runtime-entry-environment-controls-v1/observe_original_environment.py',
                                     ORIGINAL_OBSERVER_SHA256, 'original_environment_control_definitions')
    images, original_inputs = original.source_inputs()
    report = {'schema': 'hepta.hia.explicit-entry-environment-native-component.v1',
              'original_hepta': ORIGINAL_HEAD, 'current_hepta': CURRENT_HEAD,
              'original_observer': observer_pin, 'original_inputs': original_inputs,
              'passed': False, 'cases': [], 'error': None,
              'new_business_mcp_requests': 0, 'original_failed_job_replayed': False,
              'original_64_workload_and_128_entry_caps_changed': False,
              'complete_cold_qualified': False, 'installed_worker_qualified': False,
              'common_campaign_qualified': False, 'original_deadline_ns': deadline}
    try:
        own_raw, own_pin = read(Path(__file__).resolve())
        original_sources, original_pin = admit(args.original_source, ORIGINAL_HEAD, ORIGINAL_TREE, SOURCE_PATHS, deadline)
        current_sources, current_pin = admit(args.current_source, CURRENT_HEAD, CURRENT_TREE,
                                            SOURCE_PATHS + CURRENT_ADDITIONS, deadline)
        workload_raw, workload_pin = read(Path('/usr/bin/env'))
        assert workload_raw.startswith(b'\x7fELF\x02\x01\x01')
        report['initial_sources'] = {'observer': own_pin, 'original': original_pin,
                                     'current': current_pin, 'environment_workload': workload_pin}
        construction = output / 'construction'; construction.mkdir(mode=0o700)
        launchers, construction_report = compile_launchers(args.original_source, args.current_source,
            original_sources, current_sources, original, construction, deadline)
        report['construction'] = construction_report
        report['launchers'] = {name: pin(raw) for name, raw in launchers.items()}
        binary = output / 'hia-job-entry'; create(binary, images['hia-job-entry'][0], 0o500)
        cases = explicit_cases(original)
        create(output / 'CASE-INVENTORY.json', wire(cases))
        for index, case in enumerate(cases):
            assert time.monotonic_ns() < deadline
            report['cases'].append(run_case(original, images, binary, launchers['explicit'], output, index, case, deadline))
        _, original_after = admit(args.original_source, ORIGINAL_HEAD, ORIGINAL_TREE, SOURCE_PATHS, deadline)
        _, current_after = admit(args.current_source, CURRENT_HEAD, CURRENT_TREE,
                                 SOURCE_PATHS + CURRENT_ADDITIONS, deadline)
        assert original_after == original_pin and current_after == current_pin
        assert read(Path(__file__).resolve()) == (own_raw, own_pin)
        assert read(Path('/usr/bin/env')) == (workload_raw, workload_pin)
        assert original.source_inputs()[1] == original_inputs
        assert read(binary)[0] == images['hia-job-entry'][0]
        for name, raw in launchers.items():
            assert read(construction / (name + '-hia-job-launch'))[0] == raw
        report['terminal_sources'] = {'original': original_after, 'current': current_after,
                                      'observer': own_pin, 'environment_workload': workload_pin}
        report['passed'] = True
    except BaseException as exc:
        report['error'] = {'type': type(exc).__name__, 'message': str(exc), 'traceback': traceback.format_exc()}
    create(output / 'RESULT.json', wire(report))
    print(json.dumps({'passed': report['passed'], 'cases': len(report['cases']),
                      'common_campaign_qualified': False, 'error_type': None if report['error'] is None else report['error']['type']}))
    return 0 if report['passed'] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--child', action='store_true')
    for name in ('original-source', 'current-source', 'prepared', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    for name in ('original_source', 'current_source', 'prepared', 'output'):
        setattr(args, name, getattr(args, name).resolve())
    if args.child:
        return child(args)
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    owner_source = args.prepared / 'runtime-gha-entry-firststart-v1/original/hia_selfhost_process_owner.py'
    owner, owner_pin = captured(owner_source, OWNER_SHA256, 'explicit_environment_process_owner')
    raw, observer_pin = read(Path(__file__).resolve())
    create(args.output / 'OBSERVATION-INTENT.json', wire({'observer': observer_pin, 'owner': owner_pin,
            'original_head': ORIGINAL_HEAD, 'current_head': CURRENT_HEAD,
            'scope': 'finite native component only; no old request replay or complete product qualification',
            'qualification_seconds': 120, 'cleanup_seconds': 3, 'per_native_compiler_seconds': 30,
            'per_entry_case_seconds': 20, 'original_caps_changed': False}))
    command = [sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--child',
               '--original-source', str(args.original_source), '--current-source', str(args.current_source),
               '--prepared', str(args.prepared), '--output', str(args.output)]
    result = owner.run_owned(command, cwd=args.output,
        env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1'},
        stdout_path=args.output / 'qualification.stdout', stderr_path=args.output / 'qualification.stderr',
        receipt_path=args.output / 'OWNER.json', qualification_seconds=120, cleanup_seconds=3)
    create(args.output / 'OWNER-READBACK.json', wire(result))
    assert read(Path(__file__).resolve()) == (raw, observer_pin)
    assert read(owner_source)[1] == owner_pin
    print(json.dumps({'owner_status': result['status'], 'returncode': result['returncode'],
                     'cleanup': result['cleanup'], 'common_campaign_qualified': False}))
    return 0 if result['status'] == 'OWNED_PROCESS_COMPLETED' and result['returncode'] == 0 else 1


if __name__ == '__main__':
    raise SystemExit(main())
