# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Unique bounded owner dispatch after confirmed external source custody."""
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time
from owner_preflight import ROOT, check_sources, pin, read
sys.path.insert(0, str(ROOT.parent / 'terminal_closed_native_v1'))
from common import put, sync_dir, disk_preflight


def main():
    resource.setrlimit(resource.RLIMIT_CPU, (5, 100))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 ** 3,) * 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    check_sources()
    protocol = read(ROOT / 'OWNER_PROTOCOL.json')
    state = ROOT / 'state_owner'
    intent_raw = (state / 'INTENT.json').read_bytes()
    intent, ack = json.loads(intent_raw), read(state / 'DURABILITY.json')
    archive = ROOT / 'WSP_20261225_trajectory_owner_source.private.zip'
    if (ack.get('archive') != pin(archive.read_bytes()) or ack.get('intent') != pin(intent_raw) or
            not str(ack.get('library_file_id', '')).startswith('libfile_') or
            intent['source_freeze'] != pin((ROOT / 'OWNER_SOURCE_FREEZE.json').read_bytes()) or
            intent['protocol'] != pin((ROOT / 'OWNER_PROTOCOL.json').read_bytes())):
        raise ValueError('complete exact source and original intent must be externally retained')
    output = Path(protocol['output_root'])
    if output != output.resolve(strict=False):
        raise ValueError('canonical isolated output path required')
    disk_preflight(output.parent, 256 * 1024 * 1024)
    if not output.exists():
        output.mkdir(mode=0o700)
        sync_dir(output.parent)
    if output.stat().st_mode & 0o077 or (output / 'owner').exists():
        raise ValueError('occupied or non-private stage output is not restartable')
    args = [sys.executable, '-B', str(ROOT / 'owner_stage.py'), '--parent-pid', str(os.getpid())]
    put(state / 'DISPATCH.json', {'intent': pin(intent_raw), 'source_archive': ack['archive'],
        'command': args, 'attempts': [0, 1], 'automatic_retry': False})
    cpu, wall = time.process_time(), time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    result = {'schema': 'hepta-trajectory-owner-dispatch-result-v1', 'completed': False,
        'automatic_retry': False, 'absent_result_does_not_prove_zero_native_calls': True}
    child = None
    try:
        with (output / 'owner.stdout.log').open('xb') as out, (output / 'owner.stderr.log').open('xb') as err:
            try:
                child = subprocess.Popen(args, cwd=ROOT, stdout=out, stderr=err, start_new_session=True)
                put(state / 'PROCESS_STARTED.json', {'pid': child.pid})
                try:
                    result['returncode'] = child.wait(timeout=protocol['stages']['owner']['outer_wall_seconds'])
                except subprocess.TimeoutExpired:
                    result['outer_timeout'] = True
                    os.killpg(child.pid, signal.SIGKILL)
                    result['returncode'] = child.wait(timeout=5)
            finally:
                if child is not None and child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=5)
                out.flush(); os.fsync(out.fileno())
                err.flush(); os.fsync(err.fileno())
    except BaseException as error:
        result['failure_type'] = type(error).__name__
    finally:
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(launcher_CPU_seconds=time.process_time() - cpu,
            waited_stage_and_descendants_CPU_seconds=after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
            wall_seconds=time.monotonic() - wall)
        try:
            report = read(output / 'owner/RESULT.json')
            summary = read(output / 'owner/SUMMARY.json')
            result['completed'] = result.get('returncode') == 0 and report == summary and report.get('completed') is True
            result['stage_result'] = pin((output / 'owner/RESULT.json').read_bytes())
            result['native_calls_confirmed'] = report.get('native_calls_confirmed')
            result['active_bounds'] = report.get('active_bounds')
        except BaseException as error:
            result['collection_failure_type'] = type(error).__name__
            result['native_calls_range'] = intent['native_calls_range']
        put(state / 'EXECUTION.json', result)
    print(json.dumps(result, sort_keys=True))
    return 0 if result['completed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
