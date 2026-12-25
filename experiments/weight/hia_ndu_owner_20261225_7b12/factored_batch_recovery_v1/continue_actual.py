# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""New bounded continuation revision after two proved pre-spawn IO failures."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import resource
import sys
import time
import traceback
from evidence import *
from durable import DurableWriter
from actual import prepare
from admit import arguments


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--case', type=int, required=True)
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    raw = (here / 'CONTINUATION_FREEZE.json').read_bytes()
    frozen = json.loads(raw)
    assert 3 <= args.case < 12
    for name, expected in frozen['sources'].items(): assert pin((here / name).read_bytes()) == expected
    original_raw = (BASE / 'ACTUAL_FREEZE.json').read_bytes()
    assert pin(original_raw) == frozen['original_actual_freeze']
    original = json.loads(original_raw)
    for name, expected in original['files'].items(): assert pin((BASE / name).read_bytes()) == expected
    for name, expected in original['reused_files'].items(): assert pin((BASE.parent / name).read_bytes()) == expected
    first = Path(original['run_root']) / 'case00/RESULT.json'
    assert pin(first.read_bytes()) == frozen['completed_case_pins']['0']
    assert json.loads(first.read_bytes())['completed']
    root = Path(frozen['run_root']); root.mkdir(parents=True, exist_ok=True)
    scratch = Path(frozen['scratch_root']); scratch.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.environ['TMPDIR'] = str(scratch)
    slot = None
    for index in range(2):
        handle = (root / ('execution-slot-%d.lock' % index)).open('a+b')
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            slot = handle
            break
        except BlockingIOError: handle.close()
    if slot is None: raise RuntimeError('two execution slots occupied; nothing dispatched')
    out = root / ('case%02d' % args.case)
    out.mkdir(exist_ok=False)
    durable = DurableWriter(out)
    save = durable.save
    planned = frozen['cases'][args.case]
    prefix_batches = frozen['prefixes'].get(str(args.case), {}).get('native_batches', 0)
    remaining = planned['native_batches'] - prefix_batches
    save(out / 'START.json', {'freeze': pin(raw), 'case': args.case, 'planned': planned,
         'prefix_native_batches_reused': prefix_batches, 'remaining_native_calls': [0, remaining],
         'historical_single_step_v1': 'UNKNOWN_NO_REPLAY', 'environment': frozen['environment']})
    cpu, wall = time.process_time_ns(), time.monotonic_ns()
    child = resource.getrusage(resource.RUSAGE_CHILDREN)
    service = lease = None
    confirmed = attempts = ref_steps = new_enters = new_leaves = 0
    result = {'completed': False, 'case': args.case, 'phase': 'binding',
        'original_E6_Actor_calls': 0, 'original_Bayes_DP_calls': 0, 'new_worlds': 0,
        'new_gradients': 0, 'original_E6_weight_updates': 0, 'new_parameter_updates': 0,
        'prefix_native_batches_reused': prefix_batches, 'pure_native_kernel_cpu_ns': None,
        'CPU_scope': 'measured self and full child lifecycle, not pure native kernel CPU'}
    try:
        p, chunks, params, initial_state, reference = prepare(BASE, original, args.case)
        state, prefix = original_prefix(here, frozen, args.case, p, initial_state)
        assert prefix['native_batches'] == prefix_batches
        save(out / 'PLAN.private.bin', p)
        save(out / 'INITIAL.private.bin', state)
        save(out / 'PREFIX_VERIFICATION.json', prefix)
        sys.path.insert(0, str(BASE.parent / 'compiler_62649'))
        from hepta.hia_agent_contract import installation_manifest
        from hepta.hia_agent_service import HIAAgentService
        assert installation_manifest() == frozen['installation']
        ar = Path(frozen['admission_result_path']).read_bytes()
        assert pin(ar) == frozen['admission_result']
        admission = json.loads(ar)
        assert admission['completed'] and admission['lease_released']
        service = HIAAgentService(admission['state_root'], artifact_roots=(admission['artifact_root'],))
        lease = service.acquire_slot(admission['target_slot'])
        assert lease['artifact'] == admission['native_artifact']
        save(out / 'LEASE.json', lease)
        result['phase'] = 'native_batches'
        trace_path = out / 'TRACE.private.bin'
        with trace_path.open('xb') as stream:
            while u(state, 24) != 2:
                if attempts >= remaining: raise RuntimeError('frozen remaining native-call cap')
                expected = []; cursor = state
                for _ in range(BATCH):
                    if u(cursor, 16) == 2:
                        frame = frame_at(u(cursor, 40) - 1)
                        if u(cursor, frame) == 0:
                            new_enters += 1
                            if u(p, node_at(u(cursor, frame + 8))) == 6: new_leaves += 1
                    cursor = step(p, params, cursor); expected.append(cursor); ref_steps += 1
                    if u(cursor, 24) == 2: break
                batch = prefix_batches + attempts
                intent = {'case': args.case, 'batch': batch, 'lease': lease, 'plan': pin(p),
                    'physical_parameters': original['physical_parameters'], 'input_state': pin(state),
                    'expected_steps': len(expected), 'reference_steps_completed': prefix['states'] + ref_steps,
                    'native_calls': [batch, batch + 1], 'segment_native_calls': [confirmed, attempts + 1]}
                save(out / ('BATCH_%04d_INTENT.json' % batch), intent)
                attempts += 1
                invoked = service.invoke_lease(lease, TARGET, arguments(p, chunks, state))
                assert invoked['status'] == 'returned' and invoked['termination_confirmed'] is True
                confirmed += 1
                assert invoked['artifact'] == lease['artifact'] and invoked['generation'] == lease['generation']
                assert invoked['values'] == [len(expected) << 16]
                buffers = {item['argument']: service.store.get(item['artifact'])[0] for item in invoked['buffers']}
                actual, trace = buffers[6], buffers[7]
                assert len(actual) == STATE_BYTES and actual == expected[-1]
                assert len(trace) == TRACE_BYTES
                assert [u(trace, 8 * j) for j in range(12)] == [MAGIC_TRACE, 2, len(expected), BATCH,
                    args.case, u(state, 48), u(actual, 48), int(u(actual, 24) == 2), u(state, 16), STATE_BYTES, TRACE_HEADER, 0]
                assert trace[96:128] == bytes.fromhex(PROFILE_SHA) and trace[128:256] == actual[128:256]
                for j, exp in enumerate(expected):
                    native = trace[TRACE_HEADER+j*STATE_BYTES:TRACE_HEADER+(j+1)*STATE_BYTES]
                    assert native == exp
                    validate_state(p, native, allow_done=True)
                assert trace[TRACE_HEADER+len(expected)*STATE_BYTES:] == bytes((BATCH-len(expected))*STATE_BYTES)
                stream.write(trace[TRACE_HEADER:TRACE_HEADER+len(expected)*STATE_BYTES])
                stream.flush(); os.fsync(stream.fileno())
                save(out / ('BATCH_%04d_RESULT.json' % batch), {'case': args.case, 'batch': batch,
                     'native_calls': batch + 1, 'logical_steps': prefix['states'] + ref_steps,
                     'segment_native_calls': confirmed, 'output': pin(actual), 'trace': pin(trace), 'invocation': invoked})
                state = actual
                if confirmed % 16 == 0:
                    print(json.dumps({'case': args.case, 'segment_native_batches': confirmed,
                         'combined_native_batches': prefix_batches + confirmed,
                         'combined_states': prefix['states'] + ref_steps}), flush=True)
        assert attempts == confirmed == remaining
        assert prefix['states'] + ref_steps == planned['logical_steps']
        assert prefix['enter_nodes'] + new_enters == planned['enter_nodes']
        assert prefix['terminal_nodes'] + new_leaves == planned['terminal_nodes']
        values = {}; certified = bool(u(state, 88)); selected = u(state, 80)
        for action, item in reference['values'].items():
            lo, hi = pair(state, frame_at(0) + 1120 + 16 * int(action)); expected = item['Q48']
            assert lo <= expected[0] <= expected[1] <= hi
            values[action] = {'native_Q48': [lo, hi], 'reference_Q48': expected, 'enclosed': True}
        assert selected == (reference['selected_action'] if certified else 255)
        save(out / 'FINAL.private.bin', state)
        release = service.release_slot(lease); assert release['released']
        save(out / 'RELEASE.json', release); lease = None
        assert installation_manifest() == frozen['installation']
        result.update(completed=True, phase='validated', root=reference['root'], belief=reference['belief'],
            selected_action=selected, certified=certified, reference_selected_action=reference['selected_action'],
            values=values, full_state_equalities=planned['logical_steps'], segment_state_equalities=ref_steps,
            full_reference_action_enclosures=len(values), terminal_input_constraints_checked=planned['terminal_nodes'],
            lease_released=True, trace=pin(trace_path.read_bytes()), final_state=pin(state), plan=pin(p), prefix=prefix)
    except Exception as error:
        durable.release_reserve()
        result['error'] = {'type': type(error).__name__, 'code': getattr(error, 'code', None)}
        save(out / 'TRACEBACK.private.txt', traceback.format_exc().encode())
    finally:
        durable.release_reserve()
        if lease is not None and service is not None:
            try:
                release = service.release_slot(lease); save(out / 'FAILURE_RELEASE.json', release)
                result['lease_released'] = release['released']
            except Exception as error: result['lease_release_unknown'] = {'type': type(error).__name__}
        if service is not None: service.close()
        slot.close()
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(segment_native_calls_range=[confirmed, attempts], segment_reference_steps=ref_steps,
            segment_enter_nodes=new_enters, segment_terminal_nodes=new_leaves,
            self_cpu_ns=time.process_time_ns()-cpu, wall_ns=time.monotonic_ns()-wall,
            children_cpu_seconds=(after.ru_utime+after.ru_stime)-(child.ru_utime+child.ru_stime))
        save(out / 'RESULT.json', result)
        print(json.dumps({key: result[key] for key in ['completed','case','phase','segment_native_calls_range',
            'segment_reference_steps','wall_ns','self_cpu_ns','children_cpu_seconds']}), flush=True)
    if not result['completed']: raise SystemExit(1)


if __name__ == '__main__': main()
