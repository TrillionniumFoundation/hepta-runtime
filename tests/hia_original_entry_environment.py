"""Finite diagnostic of original, unmodified c379 native launch environment limits.

No MCP, SSH, systemd unit, compilation, or changed product image is used here.
The observer owns fresh ordinary job directories and uses the original entry,
launcher and three terminal images read from the completed GHA diagnostic.
Synthetic inherited/request environments are explicit inputs, never a fix.
"""
from __future__ import annotations

import argparse
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import time
import traceback
import types

HERE = Path(__file__).resolve().parent
ARTIFACT = HERE.parent / 'runtime-gha-entry-firststart-readback-v1/members/hia-original-entry-diagnostic'
OWNER_SOURCE = HERE.parent / 'runtime-gha-entry-firststart-v1/original/hia_selfhost_process_owner.py'
OWNER_HASH = '36946082b3345f45ee2b28f1f810a22936d182a586cd0404154dfb01b3bd53a2'
PINS = {
    'hia-job-entry': (166035, 'a8acb7e0c4c86ba85c19b73e85ad80711a59f011d6da705d19af26492f74c3a7'),
    'hia-job-launch': (600557, 'b17454f57893e5dcfada68309251dc95c9c69b1e3d58195231a0652d1aafd86b'),
    'hia-worker-prepare': (321288, '9f225ac172ca158621efc5bd26ef4e9358bc2920a53925f52cdc447c68404e3d'),
    'hia-job-receipt': (187327, '8e1a74c42f54ebe24dbddc4476e33eb4a11b7e178899142ff1c86754ea4c24d2'),
    'hia-job-supervisor': (443564, '2a5a14a31ada0092ea57030c7605b11541d43ac9facbf88fcb295edc44ae1126'),
}
FLAGS = ('terminal_supervisor', 'owner_publication', 'workdir_authority',
         'loop_authority', 'group_authority', 'child_publication',
         'original_child_wait', 'native_output_capture', 'workload_spawn',
         'supervisor_identity', 'owner_lock_admission', 'owner_record_encoding',
         'owner_file_lock', 'owner_marker_observation', 'owner_custody', 'native_job_owner')


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode() + b'\n'


def create(path, raw, mode=0o400):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            assert count > 0
            view = view[count:]
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)


def stamp(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def read(path):
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and not path.is_symlink(), str(path)
    with path.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        assert stamp(opened) == stamp(before)
        raw = stream.read()
        assert stamp(os.fstat(stream.fileno())) == stamp(before)
    assert stamp(path.lstat()) == stamp(before)
    assert len(raw) == before.st_size
    return raw, {'bytes': len(raw), 'sha256': sha256(raw).hexdigest(), 'physical': stamp(before)}


def source_inputs():
    values = {}
    for name, (size, digest) in PINS.items():
        path = ARTIFACT / 'roles' / name
        raw, pin = read(path)
        assert (len(raw), sha256(raw).hexdigest()) == (size, digest), name
        values[name] = (raw, pin)
    source, sp = read(Path(__file__).resolve())
    owner, op = read(OWNER_SOURCE)
    assert sha256(owner).hexdigest() == OWNER_HASH
    true, tp = read(Path('/usr/bin/true'))
    assert true.startswith(b'\x7fELF\x02\x01\x01')
    return values, {'observer': sp, 'owner': op, 'workload': tp,
                    'roles': {name: pin for name, (_, pin) in values.items()}}


def environments():
    base = {'PATH': '', 'LANG': 'C.UTF-8'}

    def inherited(count):
        assert count >= 2
        return {**base, **{'K%03d' % i: 'value-%d' % i for i in range(count - 2)}}

    cases = []
    for count in (62, 63, 64, 66, 128, 129):
        cases.append({'name': 'inherited-%d' % count, 'inherited': inherited(count),
                      'request': {}, 'expected_started': count == 62,
                      'expected_entry_launch': count <= 128})
    for count in (60, 61):
        cases.append({'name': 'request-%d' % count, 'inherited': base,
                      'request': {'Q%03d' % i: 'request-%d' % i for i in range(count)},
                      'expected_started': count == 60, 'expected_entry_launch': True})
    cases.append({'name': 'override-does-not-add-key', 'inherited': inherited(62),
                  'request': {'K000': 'explicit replacement'}, 'expected_started': True,
                  'expected_entry_launch': True})
    cases.append({'name': 'engine-scratch-existing-exclusion',
                  'inherited': {**inherited(62), 'HEPTA_RUNTIME_ENGINE_SCRATCH': 'ignored'},
                  'request': {}, 'expected_started': True, 'expected_entry_launch': True})
    cases.append({'name': 'invalid-invocation-remains-refused',
                  'inherited': {**base, 'INVOCATION_ID': 'wrong'}, 'request': {},
                  'expected_started': False, 'expected_entry_launch': True})
    return cases


def child(output):
    assert sys.platform == 'linux' and platform.machine() == 'x86_64'
    images, initial = source_inputs()
    owner_request = json.loads((output / 'OWNER.json.request.json').read_bytes())
    deadline = owner_request['deadline_ns']
    report = {'schema': 'hepta.hia.original-entry-environment-diagnostic.v1',
              'runtime': '0a7727ea05da105dc13269b87c437d8f38c682f3',
              'hepta': 'c3796719e1a57028d33ae3de28a67a39c14466d1',
              'original_failed_job_replayed': False, 'new_business_mcp_requests': 0,
              'synthetic_environment_controls_only': True,
              'native_launcher_original_bytes': True, 'product_qualification_passed': False,
              'original_64_environment_cap_changed': False, 'initial': initial,
              'cases': [], 'error': None, 'passed': False}
    try:
        launch = images['hia-job-launch'][0]
        encoded = base64.b64encode(launch).decode('ascii')
        chunks = [encoded[i:i + 65536] for i in range(0, len(encoded), 65536)]
        binary = output / 'hia-job-entry'
        create(binary, images['hia-job-entry'][0], 0o500)
        roles = {'encoder': 'hia-worker-prepare', 'writer': 'hia-job-receipt',
                 'supervisor': 'hia-job-supervisor'}
        pins = {role: PINS[name][1] for role, name in roles.items()}
        for index, case in enumerate(environments()):
            assert time.monotonic_ns() < deadline
            area = output / ('case-%02d-%s' % (index, case['name']))
            area.mkdir(mode=0o700)
            state = area / 'state'; state.mkdir(mode=0o700)
            jobs = state / 'jobs'; jobs.mkdir(mode=0o700)
            job = jobs / 'job'; job.mkdir(mode=0o700)
            digest = sha256(wire({'case': case, 'path': str(job)})).hexdigest()
            req = {'job_id': 'job', 'job_dir': str(job), 'unit': 'finite-entry-environment',
                   'request_fingerprint': digest, 'request_digest': digest, 'launch_nonce': 'a' * 32,
                   'hia_terminal_publisher': dict(pins), 'executable': '/usr/bin/true', 'args': [],
                   'cwd': str(area), 'default_cwd': str(area), 'allowed_cwd_prefixes': [str(area)],
                   'env': case['request'], 'timeout_seconds': 3, 'nice': 0,
                   'stdin_path': str(job / 'stdin.bin'), **{'hia_' + key: True for key in FLAGS}}
            info = job.stat()
            binding = {'device': info.st_dev, 'inode': info.st_ino, 'job_id': 'job',
                       'launch_nonce': req['launch_nonce'], 'request_fingerprint': digest,
                       'hia_terminal_publisher': dict(pins), **{'hia_' + key: True for key in FLAGS}}
            for role, name in roles.items():
                create(job / ('hia-terminal-' + role), images[name][0], 0o600)
            create(job / 'request.json', wire(req), 0o600)
            create(job / 'stdin.bin', b'', 0o600)
            trace = area / 'entry.trace'
            command = ['/usr/bin/strace', '--kill-on-exit', '-f', '-qq', '-ttt', '-s', '160', '-yy',
                       '-o', str(trace), '--', str(binary), '--launch-base64', PINS['hia-job-launch'][1],
                       str(job), json.dumps(binding, sort_keys=True, separators=(',', ':')), *chunks]
            intent = {'name': case['name'], 'command': command, 'environment': case['inherited'],
                      'request': req, 'binding': binding,
                      'expected_started': case['expected_started'],
                      'expected_entry_launch': case['expected_entry_launch']}
            create(area / 'INTENT.json', wire(intent))
            began = time.monotonic_ns()
            remaining = (deadline - began) / 1e9
            assert remaining > 0
            process = subprocess.Popen(command, cwd=area, env=case['inherited'], stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            # The original 120+3 outer owner is the authority for descendants.
            # This per-call bound is at most the original diagnostic 20 seconds.
            stdout, stderr = process.communicate(timeout=min(20, remaining))
            create(area / 'stdout.bin', stdout)
            create(area / 'stderr.bin', stderr)
            raw, trace_pin = read(trace)
            started = (job / 'started.json').is_file()
            child_started = (job / 'child.json').is_file()
            terminal = json.loads((job / 'exit.json').read_bytes()) if (job / 'exit.json').is_file() else None
            witness = json.loads((job / 'exit.witness.json').read_bytes()) if (job / 'exit.witness.json').is_file() else None
            entry_launch = bool(re.search(rb'execveat\([^\n]+\["hia-job-launch"[^\n]+\) = 0', raw))
            native_supervisor = bool(re.search(rb'execveat\([^\n]+\["hia-job-supervisor"[^\n]+\) = 0', raw))
            inventory = {str(p.relative_to(area)): read(p)[1] for p in sorted(area.rglob('*')) if p.is_file()}
            row = {'name': case['name'], 'inherited_count': len(case['inherited']),
                   'request_count': len(case['request']), 'returncode': process.returncode,
                   'elapsed_ns': time.monotonic_ns() - began, 'started_json': started,
                   'child_started': child_started, 'entry_launch_exec_succeeded': entry_launch,
                   'native_supervisor_exec_succeeded': native_supervisor, 'terminal': terminal,
                   'witness': witness, 'trace': trace_pin, 'inventory': inventory,
                   'expected_started': case['expected_started'],
                   'expected_entry_launch': case['expected_entry_launch']}
            report['cases'].append(row)
            create(area / 'RESULT.json', wire(row))
            assert entry_launch == case['expected_entry_launch'], row
            assert started == child_started == case['expected_started'], row
            if case['expected_started']:
                assert process.returncode == 0 and terminal is not None and witness is not None, row
                assert witness['exit_sha256'] == sha256((job / 'exit.json').read_bytes()).hexdigest()
                assert terminal.get('exit_code') == 0 and terminal.get('timed_out') is False, row
                assert terminal.get('output_complete') is True and terminal.get('output_durable') is True, row
            else:
                assert process.returncode == 65 and not native_supervisor and terminal is None and witness is None, row
        _, terminal_inputs = source_inputs()
        assert terminal_inputs == initial
        assert read(binary)[0] == images['hia-job-entry'][0]
        report['terminal_inputs'] = terminal_inputs
        report['passed'] = True
    except BaseException as exc:
        report['error'] = {'type': type(exc).__name__, 'message': str(exc), 'traceback': traceback.format_exc()}
    create(output / 'RESULT.json', wire(report))
    print(json.dumps({'passed': report['passed'], 'cases': len(report['cases']),
                      'product_qualification_passed': False, 'error_type': None if report['error'] is None else report['error']['type']}))
    return 0 if report['passed'] else 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--child', action='store_true')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if args.child:
        return child(output)
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    _, initial = source_inputs()
    raw = OWNER_SOURCE.read_bytes()
    assert sha256(raw).hexdigest() == OWNER_HASH
    owner = types.ModuleType('original_environment_process_owner')
    owner.__file__ = str(OWNER_SOURCE)
    exec(compile(raw, str(OWNER_SOURCE), 'exec'), owner.__dict__)
    create(output / 'OBSERVATION-INTENT.json', wire({'initial': initial,
            'cases': environments(), 'qualification_seconds': 120, 'cleanup_seconds': 3,
            'per_case_seconds': 20, 'original_64_cap_changed': False,
            'product_qualification_passed': False}))
    result = owner.run_owned([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--child', '--output', str(output)],
        cwd=output, env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1'},
        stdout_path=output / 'qualification.stdout', stderr_path=output / 'qualification.stderr',
        receipt_path=output / 'OWNER.json', qualification_seconds=120, cleanup_seconds=3)
    create(output / 'OWNER-READBACK.json', wire(result))
    print(json.dumps({'owner_status': result['status'], 'returncode': result['returncode'],
                      'cleanup': result['cleanup'], 'product_qualification_passed': False}))
    return 0 if result['status'] == 'OWNED_PROCESS_COMPLETED' and result['returncode'] == 0 else 1


if __name__ == '__main__':
    raise SystemExit(main())
