# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One-shot, isolated official code admission; no parameter-owner authority."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
RUNTIME = HERE.parent
sys.path.insert(0, str(RUNTIME / 'factored_batch_recovery_v1'))
from durable import DurableWriter


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def checked(item):
    raw = Path(item['path']).read_bytes()
    if pin(raw) != item['pin']:
        raise ValueError('immutable artifact identity mismatch')
    return raw


def arguments(raw, length):
    return [{'bytes_hex': raw.hex()}, {'byte_length': length, 'fill_byte': 165}]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--protocol', required=True)
    a = ap.parse_args()
    protocol_path = Path(a.protocol).resolve(strict=True)
    frozen = json.loads(protocol_path.read_bytes())
    for item in frozen['sources']:
        checked(item)
    cases = [(checked(c['input']), checked(c['output']), c['return'])
             for c in frozen['cases']]
    source = checked(frozen['program']).decode()
    out = Path(frozen['run_root'])
    out.mkdir(parents=True, exist_ok=False)
    scratch = out / 'tmp'
    scratch.mkdir(mode=0o700)
    os.environ['TMPDIR'] = str(scratch)
    writer = DurableWriter(out)
    save = writer.save
    save(out / 'START.json', {'protocol': pin(protocol_path.read_bytes()),
        'planned_native_calls': 3 * len(cases), 'scope': frozen['scope'],
        'parameter_owner_authority': False, 'new_model_DP_gradient_worlds': 0})
    result = {'completed': False, 'phase': 'setup',
        'native_calls_range': [0, 0], 'pure_native_cpu_ns': None,
        'parameter_owner_authority': False, 'production_adoption': False,
        'new_model_DP_gradient_worlds': 0, 'scope': frozen['scope']}
    start, wall = time.process_time_ns(), time.monotonic_ns()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    service = lease = None
    try:
        compiler = RUNTIME / 'compiler_62649'
        identity = json.loads(checked(frozen['compiler_identity']))
        for name, expected in identity['files'].items():
            if pin((compiler / name).read_bytes()) != {k: expected[k] for k in ('bytes', 'sha256')}:
                raise ValueError('pinned compiler closure changed')
        sys.path.insert(0, str(compiler))
        sys.path.insert(0, str(RUNTIME / 'owner'))
        from hepta.hia_agent_contract import installation_manifest
        from hepta.hia_agent_service import HIAAgentService
        from tools.hia_agent_native_qualification import Session, ToolClient
        from service_worker import Worker
        installation = installation_manifest()
        if installation != frozen['installation']:
            raise ValueError('installation identity mismatch')
        inputs = out / 'inputs'
        inputs.mkdir()
        workload = {'schema': 'hepta.hia.agent.workload.v2',
            'foreign_buffer_exports': [{'function': frozen['target'], 'max_buffer_bytes': 65536}],
            'cases': [{'function': frozen['target'], 'arguments': arguments(raw, len(expected)),
                'expected': {'status': 'returned', 'values': [code]}}
                for raw, expected, code in cases], 'warmup_iterations': 0, 'repetitions': 1}
        save(out / 'WORKLOAD.json', workload)
        worker = Worker(compiler, out, inputs, installation)
        journal_index = 0

        def journal(event):
            nonlocal journal_index
            save(out / ('TOOL_%04d_%s.json' % (journal_index, event['phase'])), event)
            journal_index += 1

        class FileSession(Session):
            def artifact(self, content):
                raw = content.encode() if isinstance(content, str) else json.dumps(
                    content, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
                if not 0 < len(raw) <= 8388608:
                    raise ValueError('official path-artifact extent exceeded')
                path = inputs / ('artifact-source-%d.bin' % self.sequence)
                save(path, raw)
                return self.client.result('hia_artifact', self.arguments(context=False,
                    artifact_profile=self.profiles['artifact'], source={'kind': 'path',
                    'path': str(path), 'expected_sha256': pin(raw)['sha256'],
                    'max_bytes': len(raw)}))['artifact']

        client = ToolClient(worker.call, journal=journal)
        session = FileSession(client, prefix=frozen['request_prefix'])
        result['phase'] = 'context'
        session.freeze(workload)
        baseline = session.import_program(source, format='hia-asm.v1')
        candidate = session.import_program(source, format='hia-asm.v1')
        core = session.verify(candidate)
        if not all(c['status'] == 'proved' for c in core['checks']):
            raise ValueError('core admission did not prove')
        basebuild = session.emit(baseline)
        build = session.emit(candidate, receipts=[core['verification_receipt']])
        encoding = session.encoding(candidate, build)
        if not all(c['status'] == 'proved' for c in encoding['checks']):
            raise ValueError('encoding did not prove')
        receipts = [core['verification_receipt'], encoding['verification_receipt']]
        n = len(cases)
        result.update(phase='evaluate', native_calls_range=[0, 2 * n])
        save(out / 'EVALUATION_INTENT.json', dict(result))
        evaluation = session.evaluate(basebuild, build, receipts=receipts)
        if evaluation['outcome'] != 'unchanged' or not evaluation['planned_workload_complete']:
            raise ValueError('finite code workload did not complete')
        result['native_calls_range'] = [2 * n, 2 * n]
        save(out / 'MEASUREMENTS.json', session.read_json(evaluation['measurements']))
        save(out / 'COST_LEDGER.json', session.read_json(evaluation['full_cost_ledger']))
        adopted = client.result('hia_adopt', session.arguments(target_slot=frozen['target_slot'],
            expected_current={'generation': '0', 'epoch': '0'},
            candidate_artifact=build['native_artifact'], evaluation_receipt=evaluation['evaluation_receipt'],
            verification_receipts=receipts))
        service = HIAAgentService(str(worker.state), artifact_roots=(str(inputs),))
        lease = service.acquire_slot(frozen['target_slot'])
        save(out / 'LEASE.json', lease)
        observed = []
        result['phase'] = 'future_lease'
        for j, (raw, expected, code) in enumerate(cases):
            result['native_calls_range'] = [2 * n + j, 2 * n + j + 1]
            save(out / ('CALL_%03d_INTENT.json' % j), {'lease': lease, 'input': pin(raw),
                'expected_output': pin(expected), 'return': code,
                'native_calls_range': result['native_calls_range']})
            invocation = service.invoke_lease(lease, frozen['target'], arguments(raw, len(expected)))
            if (invocation['status'] != 'returned' or not invocation['termination_confirmed']
                    or invocation['values'] != [code] or invocation['generation'] != lease['generation']
                    or invocation['artifact'] != lease['artifact']):
                raise ValueError('formal lease invocation did not confirm expected return')
            buffers = {r['argument']: service.store.get(r['artifact'])[0] for r in invocation['buffers']}
            if buffers[0] != raw or buffers[1] != expected:
                raise ValueError('native whole-buffer differential mismatch')
            result['native_calls_range'] = [2 * n + j + 1] * 2
            save(out / ('CALL_%03d_RESULT.json' % j), invocation)
            observed.append({'input': pin(raw), 'output': pin(buffers[1]), 'return': code})
        release = service.release_slot(lease)
        if not release['released']:
            raise ValueError('formal release not confirmed')
        save(out / 'RELEASE.json', release)
        lease = None
        result.update(completed=True, phase='qualified', installation=installation,
            worker_calls=worker.sequence, state_root=str(worker.state), artifact_root=str(inputs),
            target=frozen['target'], target_slot=frozen['target_slot'], context=session.context,
            adoption=adopted, native_artifact=build['native_artifact'], observed=observed,
            lease_released=True, protocol=pin(protocol_path.read_bytes()))
    except Exception as error:
        result['error'] = {'type': type(error).__name__, 'code': getattr(error, 'code', None),
            'detail': 'Private traceback retained; no science completion inferred.'}
        save(out / 'TRACEBACK.txt', traceback.format_exc().encode())
    finally:
        if service is not None and lease is not None:
            try:
                release = service.release_slot(lease)
                save(out / 'FAILURE_RELEASE.json', release)
                result['lease_released'] = release['released']
            except Exception as error:
                result['lease_release_unknown'] = {'type': type(error).__name__}
        if service is not None:
            service.close()
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(self_cpu_ns=time.process_time_ns() - start, wall_ns=time.monotonic_ns() - wall,
            children_cpu_seconds=(after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime))
        writer.release_reserve()
        save(out / 'RESULT.json', result)
        print(json.dumps(result, sort_keys=True))
    if not result['completed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
