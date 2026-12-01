#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run original signed record bytes through the actual file/UniqueJson owner."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import tempfile
import time

from rea_verify_core import Core


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--core-sha256', required=True)
    parser.add_argument('--cases', type=Path, required=True)
    parser.add_argument('--cases-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    raw = args.cases.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == args.cases_sha256
    cases = [json.loads(line) for line in raw.splitlines()]
    args.output.mkdir(parents=True, exist_ok=False)
    before = {'fds': sorted(os.listdir('/proc/self/fd')), 'tasks': sorted(os.listdir('/proc/self/task'))}
    core = Core(args.core, args.core_sha256)
    started = time.monotonic()
    mismatches = []
    private_failures = []
    successes = 0
    try:
        with tempfile.TemporaryDirectory(prefix='rea-original-corpus-') as temporary, (args.output / 'actual.jsonl').open('x') as output:
            root = Path(temporary)
            path = root / 'evidence.json'
            for index, case in enumerate(cases):
                source = case['record_json'].encode()
                path.write_bytes(source)
                try:
                    status, text, detail = core.run(path, [root])
                    row = {'ordinal': case['ordinal'], 'label': case['label'], 'status': status,
                           'source_sha256': hashlib.sha256(source).hexdigest(), 'text_hex': text.hex(), **detail}
                    original = bytes.fromhex(case['original_line_hex'])
                    reference = case['reference']
                    if 'ok' in reference:
                        assert original.startswith(b'{"ok":') and original.endswith(b'}')
                        expected_status, expected_text = 1, original[6:-1]
                    else:
                        expected_status, expected_text = 2, reference['error'].encode()
                    if status != expected_status or text != expected_text:
                        mismatches.append({**row, 'old_value_status': expected_status,
                                           'old_value_text_hex': expected_text.hex()})
                    successes += status == 1
                except BaseException as exc:
                    row = {'ordinal': case['ordinal'], 'label': case['label'], 'private_failure': repr(exc)}
                    private_failures.append(row)
                output.write(json.dumps(row, sort_keys=True) + '\n')
                output.flush()
                if index % 100 == 0:
                    print(json.dumps({'completed': index + 1, 'cases': len(cases), 'mismatches': len(mismatches),
                                      'private_failures': len(private_failures)}), flush=True)
    finally:
        core.close()
    after = {'fds': sorted(os.listdir('/proc/self/fd')), 'tasks': sorted(os.listdir('/proc/self/task'))}
    result = dict(status='OBSERVED' if not private_failures and before == after else 'FAIL',
                  actual_calls=len(cases), successes=successes, business_errors=len(cases) - successes - len(private_failures),
                  private_failures=private_failures, original_value_differences=mismatches,
                  before=before, after=after, seconds=time.monotonic() - started,
                  core_sha256=args.core_sha256, cases_sha256=args.cases_sha256,
                  actual_file_unique_json_verify_executed=True,
                  old_value_oracle_is_not_public_unique_json_oracle=True,
                  fresh_public_rust_differential_pass=False, public_gateway_qualified=False)
    (args.output / 'result.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps({key: result[key] for key in ('status', 'actual_calls', 'successes', 'business_errors', 'seconds')}
                     | {'original_value_differences': len(mismatches), 'private_failures': len(private_failures)}), flush=True)
    assert not private_failures and before == after, result


if __name__ == '__main__':
    main()
