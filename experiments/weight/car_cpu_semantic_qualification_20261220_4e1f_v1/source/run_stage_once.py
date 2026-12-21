"""One outer stage invocation with full launch-to-exit CPU/wall accounting."""
import sys
sys.dont_write_bytecode = True
import argparse
import json
import os
import resource
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from backend_support import (ContractFailure, cpu_total, freeze_environment,
    put_json, read_json_pin, stable_pin, validate_release, verify_sources, parent_death_guard, python_runtime_flags)


def main():
    actual_python_flags = python_runtime_flags()
    parser = argparse.ArgumentParser()
    parser.add_argument('--protocol', required=True)
    parser.add_argument('--protocol-sha256', required=True)
    args = parser.parse_args()
    pin = stable_pin(args.protocol, 1048576)
    if pin['sha256'] != args.protocol_sha256:
        raise ContractFailure('OUTER_PROTOCOL_IDENTITY')
    protocol = read_json_pin(pin)
    validate_release(protocol, pin)
    verify_sources(protocol)
    stage = Path(protocol['stage_root'])
    kind = protocol['kind']
    if kind == 'INSTALL_ONLY_NO_SCIENTIFIC_QUALIFICATION':
        root = Path(protocol['target_root'])
        python = protocol['python_executable_pin']['path']
        entry = stage / 'source/install_once.py'
        label = 'install_owner'
    elif kind == 'DETERMINISTIC_BACKEND_SEMANTIC_QUALIFICATION_ONLY':
        root = Path(protocol['environment_root'])
        python = root / 'venv/bin/python'
        entry = stage / 'source/qualify_backend.py'
        label = 'qualification_owner'
    else:
        raise ContractFailure('OUTER_STAGE_KIND')
    out = stage / label
    out.mkdir(exist_ok=False)
    command = [str(python), '-I', '-B', str(entry), '--protocol', str(Path(args.protocol)), '--protocol-sha256', pin['sha256']]
    put_json(out / 'LAUNCH_INTENT.json', {'event_key': protocol['event_key'], 'protocol': pin, 'command': command})
    begin, start_cpu = time.monotonic(), cpu_total()
    result = {'schema': 'hepta.car.stage.outer_receipt.v1', 'event_key': protocol['event_key'],
              'command': command, 'exit_code': None, 'timed_out': False, 'scientific_claim': kind, 'python_runtime_flags': actual_python_flags}
    try:
        with (out / 'stdout.log').open('xb') as stdout, (out / 'stderr.log').open('xb') as stderr:
            child = subprocess.run(command, env=freeze_environment(root), cwd=stage,
                stdout=stdout, stderr=stderr, timeout=protocol['limits']['outer_wall_seconds'],
                preexec_fn=parent_death_guard, check=False)
        result['exit_code'] = child.returncode
    except subprocess.TimeoutExpired:
        result.update(timed_out=True, error='OUTER_WALL_TIMEOUT_NO_REPLAY')
    except BaseException as exc:
        result.update(error_type=type(exc).__name__, error=str(exc)[:2000])
    result.update(wall_seconds=time.monotonic() - begin,
                  combined_parent_and_descendant_cpu_seconds=cpu_total() - start_cpu,
                  cost_note='Nested worker counters overlap with this total and must not be added.',
                  stdout_pin=stable_pin(out / 'stdout.log'), stderr_pin=stable_pin(out / 'stderr.log'))
    put_json(out / 'RECEIPT.json', result)
    print(json.dumps(result))
    return 0 if result['exit_code'] == 0 and not result['timed_out'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
