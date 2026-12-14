#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe optimized-mode refusal before development authoring or native loading."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks; run without -O/-OO')

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

MESSAGE = b'optimized Python disables required development checks; run without -O/-OO\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        raise SystemExit('run this verifier with -I -B')
    here = Path(__file__).resolve().parent
    names = ('application_probe.py', 'author_result.py', 'build_development.py',
             'build_oracle.py', 'qualify_result.py', 'verify_entry_guards.py')
    before = {name: (here / name).read_bytes() for name in names}
    args.output.mkdir(parents=True, exist_ok=False)
    rows = []
    for name in names:
        for mode in ('-O', '-OO', 'PYTHONOPTIMIZE=1', 'PYTHONOPTIMIZE=2'):
            environment = dict(os.environ)
            environment.pop('PYTHONOPTIMIZE', None)
            flags = ['-B']
            if mode.startswith('-'):
                flags += ['-I', mode]
            else:
                environment['PYTHONOPTIMIZE'] = mode.split('=', 1)[1]
            attempted = args.output / ('forbidden-' + str(len(rows)))
            command = [sys.executable, *flags, str(here / name), '--output', str(attempted)]
            completed = subprocess.run(command, env=environment, capture_output=True, timeout=10)
            observed = {'entry': name, 'mode': mode, 'command': command,
                        'returncode': completed.returncode, 'stdout': completed.stdout.decode(),
                        'stderr': completed.stderr.decode(), 'requested_output_created': attempted.exists()}
            rows.append(observed)
            if completed.returncode != 1 or completed.stdout or completed.stderr != MESSAGE or attempted.exists():
                (args.output / 'FAILURE.json').write_text(json.dumps(rows, sort_keys=True, indent=2) + '\n')
                raise RuntimeError('optimized entry did not refuse before work: ' + name + ' ' + mode)
    if any((here / name).read_bytes() != raw for name, raw in before.items()):
        raise RuntimeError('an entry source changed during refusal checks')
    report = {'schema': 'hepta.runtime.network-result.optimized-entry-refusal.v1', 'status': 'PASS',
              'cases': len(rows), 'all_optimized_entries_refused': True,
              'no_requested_output_created': True, 'terminal_sources_rechecked': True,
              'sources': {name: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
                          for name, raw in before.items()}, 'observations': rows,
              'native_execution_qualified': False, 'public_route_qualified': False,
              'compiler_development_only': True, 'old_stack_removal_qualified': False}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': 'PASS', 'optimized_refusals': len(rows)}, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
