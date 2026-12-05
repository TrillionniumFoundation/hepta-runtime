#!/usr/bin/env python3
"""Replay all 15 original Linux service controls with exact current-source admission.

Only the normal-build source identity and the explicitly admitted dual helper
bundle differ from the pinned original observer. Every original case, expected
result and time limit is reconstructed unchanged and verified by a full inverse.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import runpy
import sys
import traceback

ORIGINAL = {'bytes': 27019, 'sha256': '607ab140bb761f546489115d626fdd61e51e5ed40939d4a94875afce262edc80'}
PIN = lambda p: {'bytes': p.stat().st_size, 'sha256': hashlib.sha256(p.read_bytes()).hexdigest()}
WRITE = lambda p, value: p.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')
CHANGES = [["for name in ('runtime', 'build', 'oracle', 'output'):", "for name in ('runtime', 'build', 'oracle', 'output', 'invocation'):"], ["    assert initial_source == {'head': '0d476425ac7ff264b8522477d96149442db59008',\n        'tree': '9da38ba8c8473dec770dee295207cafc99a06536', 'tracked_status': ''}\n", "    invocation = json.loads((args.invocation / 'RESULT.json').read_bytes())\n    assert invocation['status'] == 'FRESH_NORMAL_DARWIN_CANDIDATE_BUILD_PASS'\n    assert invocation['source_identity'] == initial_source\n    whole_source_inputs = invocation['source_inputs']\n    assert all({**PIN(runtime / name), 'mode': (runtime / name).stat().st_mode & 0o777} == expected\n               for name, expected in whole_source_inputs.items())\n"], ['(158, 164, 332, 158, 64)', '(158, 164, 335, 158, 64)'], ['    assert raw_bundle[16:64] == bytes(48) and raw_bundle[64:] == helper.read_bytes()\n', "    darwin = manifest_path.parent / 'public-service-darwin-admitted/service-status-darwin'\n    darwin_pin = {'bytes': 69912, 'sha256': '496797265d89741c20845c94058a27724bc313b24b677fa8dd503b3e3a2ddbbb'}\n    assert PIN(darwin) == darwin_pin\n    assert int.from_bytes(raw_bundle[16:24], 'little') == darwin_pin['bytes']\n    assert raw_bundle[24:64] == bytes(40)\n    assert raw_bundle[64:64 + HELPER['bytes']] == helper.read_bytes()\n    assert raw_bundle[64 + HELPER['bytes']:] == darwin.read_bytes()\n    assert built['admitted_darwin_hia_objects'] == 3 and built['fresh_darwin_compiles_in_this_build'] == 0\n"], ["        args.build / 'BUILD.json', oracle_manifest_path, oracle_binary, Path(__file__))}", "        args.build / 'BUILD.json', oracle_manifest_path, oracle_binary, Path(__file__),\n        darwin, args.invocation / 'RESULT.json')}"], ["              'source_identity': initial_source, 'source_inputs': source_pins,\n", "              'source_identity': initial_source, 'source_inputs': source_pins,\n              'whole_source_inputs': whole_source_inputs,\n              'unpublished_source_candidate': invocation['unpublished_source_candidate'],\n"], ['            assert source_identity(runtime) == initial_source\n', "            assert source_identity(runtime) == initial_source\n            assert all({**PIN(runtime / name), 'mode': (runtime / name).stat().st_mode & 0o777} == expected\n                       for name, expected in whole_source_inputs.items())\n"]]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'build', 'oracle', 'invocation', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    root = args.runtime.resolve(strict=True)
    source = root / 'tests/hia_native/public_service_success_qualification.py'
    assert PIN(source) == ORIGINAL
    out = args.output.absolute()
    out.mkdir(mode=0o700)
    original = source.read_text()
    current = original
    for before, after in CHANGES:
        assert current.count(before) == 1, before
        current = current.replace(before, after, 1)
    inverse = current
    for before, after in reversed(CHANGES):
        assert inverse.count(after) == 1, after
        inverse = inverse.replace(after, before, 1)
    assert inverse == original
    derived = out / 'original_linux_controls.py'
    derived.write_text(current)
    compile(current, str(derived), 'exec')
    own_source = Path(__file__).resolve(strict=True)
    inputs = {str(path): PIN(path) for path in (own_source, source, derived)}
    relation = {'schema': 'hepta.runtime.service-darwin.original-linux15-observer-relation.v1',
        'original': ORIGINAL, 'derived': PIN(derived), 'changes': CHANGES,
        'whole_original_inverse_exact': True, 'all_original_15_cases_unchanged': True,
        'original_expected_results_and_limits_unchanged': True,
        'only_current_source_and_both_bundle_images_admission': True,
        'historical_linux_pass_transferred': False}
    WRITE(out / 'DERIVATION.json', relation)
    report = {'schema': 'hepta.runtime.service-darwin.original-linux15-replay.v1', 'status': 'RUNNING',
        'source_inputs': inputs, 'relation': PIN(out / 'DERIVATION.json'),
        'cases_output': str(out / 'cases'), 'whole_service_status_qualified': False,
        'whole_runtime_replaced': False, 'darwin_full_selfhost_qualified': False}
    WRITE(out / 'RESULT.json', report)
    saved_argv = sys.argv
    try:
        sys.argv = [str(derived), '--runtime', str(root), '--build', str(args.build.resolve(strict=True)),
            '--oracle', str(args.oracle.resolve(strict=True)), '--invocation', str(args.invocation.resolve(strict=True)),
            '--output', str(out / 'cases')]
        report['command'] = list(sys.argv)
        try:
            runpy.run_path(str(derived), run_name='__main__')
            code = 0
        except SystemExit as exit_value:
            code = exit_value.code
        report['returncode'] = code
        assert code == 0, 'original Linux controls failed'
        result = out / 'cases/RESULT.json'
        actual = json.loads(result.read_bytes())
        assert len(actual['cases']) == 15 and all(row['passed'] is True for row in actual['cases'])
        assert actual['status'] == 'ACTUAL_PUBLIC_LINUX_PASS' and actual['linux_public_service_status_qualified'] is True
        assert actual['source_build_oracle_inputs_unchanged'] and not actual['cleanup_errors']
        report['actual_original_controls'] = PIN(result)
        report['status'] = 'ORIGINAL_LINUX15_CURRENT_SOURCE_PASS'
    except BaseException:
        report.update(status='FAIL', failure=traceback.format_exc())
    finally:
        sys.argv = saved_argv
        try:
            assert all(PIN(Path(name)) == expected for name, expected in inputs.items())
            report['inputs_unchanged'] = True
        except BaseException:
            report.update(status='FAIL', inputs_unchanged=False, input_recheck_failure=traceback.format_exc())
        WRITE(out / 'RESULT.json', report)
    return 0 if report['status'] == 'ORIGINAL_LINUX15_CURRENT_SOURCE_PASS' else 1


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    raise SystemExit(main())
