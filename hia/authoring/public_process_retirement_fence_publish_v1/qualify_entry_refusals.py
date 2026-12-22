#!/usr/bin/env python3
"""Preserve optimized-Python entry refusals before any output or OS effect."""
if not __debug__:
    raise SystemExit('refusal qualification must run without optimization')
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
PIN = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
ENTRIES = {'author_publish.py': 'optimized Python disables author checks; run without -O/-OO',
           'build_publish.py': 'optimized Python disables build checks; run without -O/-OO',
           'qualify_publish_basic.py': 'optimized Python disables qualification checks',
           'qualify_publish_kernel.py': 'optimized Python disables qualification checks',
           'qualify_publish_race.py': 'optimized Python disables qualification checks',
           'prepare_kernel_capsule.py': 'optimized Python disables capsule checks'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    inputs = {Path(__file__).resolve(): Path(__file__).read_bytes()}
    rows = []
    for entry, message in ENTRIES.items():
        path = ROOT / entry
        inputs[path] = path.read_bytes()
        for mode in ('-O', '-OO', 'env1', 'env2'):
            output = args.output / (entry + '-' + mode.lstrip('-'))
            command = [sys.executable, '-B']
            env = os.environ.copy()
            env.pop('PYTHONOPTIMIZE', None)
            if mode.startswith('-'):
                command.extend(('-I', mode))
            else:
                env['PYTHONOPTIMIZE'] = mode[-1]
            command.extend((str(path), '--output', str(output)))
            child = subprocess.run(command, env=env, capture_output=True, timeout=20)
            if child.returncode != 1 or child.stdout or child.stderr != (message + '\n').encode() or output.exists():
                raise AssertionError(('entry refusal differs', entry, mode, child.returncode, child.stderr))
            rows.append({'entry': entry, 'mode': mode, 'command': command, 'exit_code': 1,
                         'stdout': PIN(child.stdout), 'stderr': PIN(child.stderr), 'refused_before_output': True})
    for path, raw in inputs.items():
        if path.read_bytes() != raw:
            raise AssertionError('terminal refusal input changed')
    report = {'schema': 'hepta.runtime.retirement-fence-publish.optimization-refusals.v1', 'status': 'PASS',
              'cases': len(rows), 'observations': rows, 'terminal_inputs_rechecked': True,
              'inputs': {str(p): PIN(b) for p, b in inputs.items()},
              'public_route_registered': False, 'production_qualified': False}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': 'PASS', 'entry_refusals': len(rows)}), flush=True)


if __name__ == '__main__':
    main()
