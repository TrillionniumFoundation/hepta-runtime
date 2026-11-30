#!/usr/bin/env python3
"""Four source-bound public arithmetic controls; no original model data."""
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
OUTPUT = Path(os.environ['RUNNER_TEMP']) / 'renewal-numpy-exp-compat'
OUTPUT.mkdir(mode=0o700, exist_ok=True)


def save(name, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    with (OUTPUT / name).open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())


def source():
    raw = (HERE / 'PROTOCOL.json').read_bytes()
    protocol = json.loads(raw)
    if protocol['status'] != 'FROZEN_FOR_FOUR_PUBLIC_CONTROLS':
        raise ValueError('public controls are not frozen')
    for name, digest in protocol['source_sha256'].items():
        if hashlib.sha256((REPO / name).read_bytes()).hexdigest() != digest:
            raise ValueError('frozen source mismatch: ' + name)
    old = (HERE / 'reference/CONSTANTS.generation.txt').read_text()
    current = (HERE / 'src/constants.rs').read_text()
    words = lambda text: [int(w.replace('_', ''), 16) for w in re.findall(r'0x[0-9a-fA-F_]+', text)]
    if words(old) != words(current):
        raise ValueError('constant words changed after exact reference generation')
    return protocol, hashlib.sha256(raw).hexdigest()


def bind():
    protocol, digest = source()
    record = dict(source_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD']).decode().strip(),
        protocol_sha256=digest, source_sha256=protocol['source_sha256'],
        rustc=subprocess.check_output(['rustc', '--version']).decode().strip(),
        cargo=subprocess.check_output(['cargo', '--version']).decode().strip(),
        controls_executed=False, constant_words_equal_to_reference_source=True)
    save('SOURCE.json', record)
    print('EXP235_SOURCE ' + json.dumps(record, sort_keys=True))


def limits():
    resource.setrlimit(resource.RLIMIT_CPU, (10, 11))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024,) * 2)


def control(binary, name):
    before = resource.getrusage(resource.RUSAGE_CHILDREN); started = time.monotonic()
    child = None; reaped = False; errors = []; timeout = False
    stdout = (OUTPUT / (name + '.stdout')).open('xb')
    stderr = (OUTPUT / (name + '.stderr')).open('xb')
    try:
        child = subprocess.Popen([str(binary), '--exact', 'lib_tests::' + name,
            '--nocapture', '--test-threads=1'], stdout=stdout, stderr=stderr,
            start_new_session=True, preexec_fn=limits)
        child.wait(timeout=30); reaped = True
    except BaseException as exc:
        timeout = isinstance(exc, subprocess.TimeoutExpired)
        errors.append(type(exc).__name__ + ': ' + str(exc))
        if child is not None and not reaped:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except BaseException as cleanup:
                errors.append('kill: ' + repr(cleanup))
            try:
                child.wait(timeout=5); reaped = True
            except BaseException as cleanup:
                errors.append('reap: ' + repr(cleanup))
    finally:
        for stream in (stdout, stderr):
            try:
                stream.flush(); os.fsync(stream.fileno()); stream.close()
            except BaseException as exc:
                errors.append('log ACK: ' + repr(exc))
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    waited = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
    raw = (OUTPUT / (name + '.stdout')).read_bytes() if reaped else None
    err = (OUTPUT / (name + '.stderr')).read_bytes() if reaped else None
    text = raw.decode(errors='replace') if raw is not None else ''
    passed = (reaped and not timeout and not errors and child.returncode == 0
        and '1 passed; 0 failed' in text and '3 filtered out' in text)
    record = dict(name=name, passed=passed, reaped=reaped, timed_out=timeout, errors=errors,
        exit_code=child.returncode if child is not None else None,
        waited_child_cpu_seconds_prefix=waited,
        complete_child_cpu_seconds=waited if reaped else None,
        wall_seconds=time.monotonic() - started,
        stdout_sha256=hashlib.sha256(raw).hexdigest() if raw is not None else None,
        stderr_sha256=hashlib.sha256(err).hexdigest() if err is not None else None,
        partial_numeric_work_unknown=not passed)
    save(name + '.json', record)
    print(text)
    if err:
        print(err.decode(errors='replace'), file=sys.stderr)
    print('EXP235_CONTROL ' + json.dumps(record, sort_keys=True))
    return record


def run():
    protocol, digest = source()
    identity = json.loads((OUTPUT / 'SOURCE.json').read_bytes())
    if identity['protocol_sha256'] != digest:
        raise ValueError('protocol changed after source binding')
    items = [json.loads(line) for line in (OUTPUT / 'BUILD.jsonl').read_text().splitlines()]
    binaries = [Path(item['executable']) for item in items
        if item.get('reason') == 'compiler-artifact' and item.get('executable')
        and item.get('profile', {}).get('test')
        and item.get('target', {}).get('name') == 'hepta_renewal_numpy_exp_compat']
    if len(binaries) != 1:
        raise ValueError('one source-bound native test binary required')
    binary = binaries[0]; binary_sha = hashlib.sha256(binary.read_bytes()).hexdigest()
    controls = []
    for name in protocol['controls']:
        item = control(binary, name); controls.append(item)
        if not item['reaped'] or item['errors']:
            break
    passed = len(controls) == 4 and all(item['passed'] for item in controls)
    record = dict(source_commit=identity['source_commit'], protocol_sha256=digest,
        binary_sha256=binary_sha, controls=controls, all_pass=passed,
        complete_child_cpu_seconds=sum(item['complete_child_cpu_seconds'] for item in controls)
            if all(item['reaped'] for item in controls) else None,
        observed_control_wall_seconds=sum(item['wall_seconds'] for item in controls),
        public_oracle_words=protocol['reference_words'],
        hardware_exp_or_NumPy_calls=0, original_input_reads=0,
        model_calls=0, hidden_calls=0, head_calls=0, graph_or_dp_calls=0,
        old_controls_reexecuted=False, installed_numpy_dispatch_proved=False,
        source_or_owner_authority=False, production_changes=False,
        timeout_cleanup_qualified=False,
        scope='Four public controls only; build/lint/driver/reference generation separate. No original scientific owner qualification.')
    save('RESULT.json', record)
    print('EXP235_RESULT ' + json.dumps(record, sort_keys=True))
    if not passed:
        raise SystemExit(1)


if sys.argv[1:] == ['bind']:
    bind()
elif sys.argv[1:] == ['run']:
    run()
else:
    raise SystemExit('usage: run_controls.py bind|run')
