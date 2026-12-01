# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run only the two newly declared byte/interface controls, once."""
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time
import traceback
import unittest

HERE = Path(__file__).resolve().parent


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def encode(x):
    return (json.dumps(x, sort_keys=True, indent=2, allow_nan=False)+'\n').encode()


def main(output):
    start = time.monotonic()
    out = Path(output); out.mkdir(mode=0o700, exist_ok=False)
    plan_raw = (HERE/'CONTROL_PLAN.json').read_bytes()
    plan = json.loads(plan_raw)
    record = dict(schema='hepta-registered-v2-admission-controls-v1', complete=False,
        plan=pin(plan_raw), native_processes=0, original_inputs_opened=0,
        original_graph_calls=0, model_calls=0, proposal_calls=0, DP_calls=0,
        provider_authority_qualified=False, old_controls_repeated=False)

    def authenticate():
        for name, expected in plan['files'].items():
            path = HERE/name
            if path.is_symlink() or pin(path.read_bytes()) != expected:
                raise ValueError('frozen new control source mismatch: '+name)

    def timeout(signum, frame):
        raise TimeoutError('new metadata controls wall cap')

    try:
        if plan['status'] != 'FROZEN_FOR_TWO_PUBLIC_METADATA_CONTROLS' or len(plan['test_names']) != 2:
            raise ValueError('only two frozen controls')
        authenticate()
        resource.setrlimit(resource.RLIMIT_CPU, (20,25))
        os.sched_setaffinity(0,{0})
        signal.signal(signal.SIGALRM,timeout); signal.alarm(30)
        spec = importlib.util.spec_from_file_location('_registered_v2_public_admission_tests',HERE/'test_admission.py')
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        suite = unittest.TestSuite(module.AdmissionControls(name) for name in plan['test_names'])
        with (out/'CONTROLS.original.log').open('x',encoding='utf-8') as log:
            with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
                observed = unittest.TextTestRunner(stream=log,verbosity=2).run(suite)
            log.flush(); os.fsync(log.fileno())
        signal.alarm(0)
        authenticate()
        record.update(tests_run=observed.testsRun, failures=len(observed.failures), errors=len(observed.errors),
            skipped=len(observed.skipped), expected_failures=len(observed.expectedFailures),
            unexpected_successes=len(observed.unexpectedSuccesses), source_files_verified=len(plan['files']),
            test_names=plan['test_names'])
        record['complete'] = (observed.wasSuccessful() and observed.testsRun == 2 and not observed.skipped
            and not observed.expectedFailures and not observed.unexpectedSuccesses)
    except BaseException as exc:
        record['error'] = dict(type=type(exc).__name__, message=str(exc))
        (out/'ERROR.original.log').write_text(traceback.format_exc())
    finally:
        signal.alarm(0)
        usage=resource.getrusage(resource.RUSAGE_SELF)
        record.update(cpu_cumulative=usage.ru_utime+usage.ru_stime, wall_seconds=time.monotonic()-start,
            cost_scope='Whole control-process CPU through final receipt construction; final encoding/write/print tail excluded.')
        record['files']={p.name:pin(p.read_bytes()) for p in sorted(out.iterdir()) if p.is_file()}
        raw=encode(record); (out/'RESULT.json').write_bytes(raw)
        print(json.dumps(dict(complete=record['complete'],tests_run=record.get('tests_run'),result=pin(raw)),sort_keys=True))
    return 0 if record['complete'] else 1


if __name__=='__main__':
    raise SystemExit(main(sys.argv[1]))
