"""One released stdlib-only verification of the original 149-row support."""
from pathlib import Path
from array import array
from collections import defaultdict
from fractions import Fraction
import hashlib
import json
import math
import os
import resource
import struct
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'source'))
from fixed149_runtime import EVENT, need, pin, bootstrap, child_setup, source_checks, Budget
from saved_bytes_io import pinned, rational
from anchor_saved_system import AnchorSafeSystem
import concat_exact_math as exact
import fraction_free_dual as core


def digest(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def put_once(out, name, value, limits):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    need(len(raw) <= limits['single_file_bytes'], 'bounded output file')
    with (out / name).open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return digest(raw)


def main(expected):
    started, cpu = time.monotonic(), time.process_time()
    p = bootstrap(expected)
    child_setup(p)
    limits = p['resources']
    budget = Budget(p, started)
    out = ROOT / 'run'
    out.mkdir(mode=0o700, exist_ok=False)
    os.umask(0o077)
    put_once(out, 'RUN_STARTED.json',
             {'event': EVENT, 'protocol_sha256': expected, 'pid': os.getpid(),
              'unix_time': time.time()}, limits)
    counts = defaultdict(int)
    stats = core.new_stats()
    result = {
        'event': EVENT, 'status': 'FAILED', 'protocol_sha256': expected,
        'decision': 'UNDECIDED', 'fixed_support_size': 149,
        'new_optimizer_calls': 0, 'new_model_Actor_head_calls': 0,
        'new_DP_or_Bellman_advantage_calls': 0, 'new_RNG_calls': 0,
        'new_model_parameter_artifacts': 0, 'quality_admission': False,
        'scope': 'Ideal saved-H Q147 C_B baseline-anchor inner system only.',
        'safe_action_union_or_root_impossibility_claimed': False,
        'original_floating_policy_impossibility_claimed': False,
        'original_CB_result_rewritten': False,
        'prior_CB_total_CPU_seconds': p['prior_CB_total_CPU_seconds'],
    }
    system = None
    try:
        data = {}
        for key, identity in p['evidence'].items():
            data[key] = pinned(ROOT, identity)
            counts['retained_evidence_pins_before'] += 1
        cbroot = Path(p['original_CB_root'])
        oldp = json.loads(data['protocol'])
        oldresult, owner = json.loads(data['result']), json.loads(data['owner'])
        numerical = json.loads(data['numerical'])
        terminal = json.loads(data['solver_terminal'])
        olddual = json.loads(data['dual'])
        matrix_manifest = json.loads(data['matrix'])
        source_manifest = json.loads(data['source_manifest'])
        need(hashlib.sha256(data['protocol']).hexdigest() == p['original_CB_protocol_sha256'],
             'original complete CB protocol')
        need(oldresult['status'] == 'COMPLETE' and oldresult['decision'] == 'UNDECIDED'
             and oldresult['protocol_sha256'] == p['original_CB_protocol_sha256']
             and owner['passed'] is True and owner['child_reaped'] is True
             and owner['worker_result'] == digest(data['result']), 'original CB terminal')
        need(oldresult['counts']['optimizer_calls_attempted'] == 1
             and oldresult['counts']['optimizer_calls_returned'] == 1
             and oldresult['numerical_result'] == digest(data['numerical'])
             and numerical['status'] == 'COMPLETE'
             and numerical['optimizer_calls_attempted'] == numerical['optimizer_calls_returned'] == 1
             and terminal['started'] is True and terminal['reaped'] is True
             and terminal['exit_code'] == 0
             and terminal['solver_result'] == digest(data['numerical']), 'one already completed LP')
        need(oldresult['dual'] == digest(data['dual']) and olddual['passed'] is False
             and olddual['support_size'] == 149, 'unchanged incomplete reconstruction')
        need(oldresult['matrix'] == digest(data['matrix'])
             and numerical['matrix_sha256'] == hashlib.sha256(data['matrix']).hexdigest()
             and matrix_manifest['shape'] == [179461, 149], 'original numerical matrix identity')
        desc_pin = matrix_manifest['blobs']['descriptors']
        need(digest(data['descriptors']) == {k: desc_pin[k] for k in ('bytes','sha256')}
             and desc_pin['dtype'] == '<i4' and desc_pin['elements'] == 179461 * 4,
             'same complete original row order')
        need(digest(data['marginals']) == {k: numerical['marginals'][k] for k in ('bytes','sha256')}
             and len(data['marginals']) == 179461 * 8, 'same original raw numerical marginals')
        need(len(source_manifest['files']) == 11, 'original eleven-source manifest')
        for identity in source_manifest['files'].values():
            pin(cbroot / identity['path'], identity)
            counts['original_CB_source_pins_before'] += 1
        for name in p['copied_unchanged_source_names']:
            need((ROOT/'source'/name).read_bytes() == (cbroot/'source'/name).read_bytes(),
                 'unchanged original input and independent exact checker')
        support = []
        for index, (value,) in enumerate(struct.iter_unpack('<d', data['marginals'])):
            need(math.isfinite(value), 'finite original marginal')
            if value != 0.0:
                support.append(index)
            counts['saved_marginal_positions_checked'] += 1
        need(support == olddual['support_indices'] == p['expected_support_indices']
             and len(support) == 149 and all(i < 179162 for i in support),
             'exactly the same 149 nonzero comparison rows; no alternative support')
        system = AnchorSafeSystem(cbroot, oldp, counts)
        need(system.total_rows == 179461 and array('i').itemsize == 4
             and sys.byteorder == 'little', 'same CB extent and descriptor ABI')
        system.descriptors = array('i')
        system.descriptors.frombytes(data['descriptors'])
        need(len(system.descriptors) == 4 * system.total_rows, 'complete original descriptors')
        rows = []
        for index in support:
            budget()
            row = system.exact_halfspace(index)
            exact.valid_row(row)
            need(row.rhs == 0, 'this fixed support contains only homogeneous comparisons')
            rows.append(row)
            counts['selected_original_exact_rows'] += 1
        need(len({row.row_id for row in rows}) == 149, '149 unique original constraints')
        put_once(out, 'SELECTED_ORIGINAL_ROWS.private.json',
                 {'indices': support, 'rows': [
                     {'row_id': row.row_id, 'terms': [[k,rational(a)] for k,a in row.terms],
                      'rhs': rational(row.rhs)} for row in rows]}, limits)
        proof = {'attempted': True, 'passed': False, 'support_search': False,
                 'support_size': 149, 'reason': 'not_yet_verified'}
        phase_start, phase_cpu = time.monotonic(), time.process_time()

        def exact_budget():
            budget()
            need(time.monotonic() - phase_start <= p['exact_core']['wall_seconds'],
                 'fixed fraction-free phase wall budget')
            need(time.process_time() - phase_cpu <= p['exact_core']['CPU_seconds'],
                 'fixed fraction-free phase CPU budget')

        try:
            matrix, scales = core.primitive_columns(rows,149,p['exact_core'],stats)
            target = [0] * 149
            target[exact.ETA] = 1
            solution = core.bareiss_unique(matrix,target,p['exact_core'],stats,exact_budget)
            weights = tuple((row.row_id, scale * value)
                            for row,scale,value in zip(rows,scales,solution))
            need(all(max(abs(y.numerator).bit_length(),y.denominator.bit_length())
                     <= p['exact_core']['maximum_integer_bits'] for _,y in weights),
                 'mapped original multiplier bit limit')
            proposed = {
                'support_indices': support, 'support_changed': False,
                'primitive_scales': [rational(x) for x in scales],
                'primitive_solution': [rational(x) for x in solution],
                'weighted_rows': [{'row_index': i, 'row_id': row.row_id,
                    'multiplier': rational(weight)}
                    for i,row,(_,weight) in zip(support,rows,weights)],
                'not_model_parameters': True,
            }
            proof['proposed_multiplier_artifact'] = put_once(
                out, 'FIXED_SUPPORT_MULTIPLIERS.private.json', proposed, limits)
            exact_budget()
            counts['original_independent_exact_checker_calls'] += 1
            checked = exact.verify_exact_dual({row.row_id:row for row in rows},weights)
            counts['original_exact_coefficient_identities_checked'] = 149
            need(checked['objective_upper_bound'] == 0, 'homogeneous original objective bound')
            exact_budget()
            proof.update(passed=checked['passed'],
                exact_coefficient_identity=checked['exact_coefficient_identity'],
                objective_upper_bound=rational(checked['objective_upper_bound']),
                all_original_multipliers_nonnegative=all(y>=0 for _,y in weights),
                independent_checker_sha256=p['source_pins']['concat_exact_math.py']['sha256'],
                reason='original_unscaled_dual_verified' if checked['passed']
                       else 'fixed_support_did_not_prove_exclusion')
        except BaseException as error:
            proof.update(passed=False, reason='fixed_support_verification_incomplete_or_rejected',
                         error_type=type(error).__name__, error=str(error))
        finally:
            proof.update(CPU_seconds=time.process_time()-phase_cpu,
                         wall_seconds=time.monotonic()-phase_start,stats=stats)
        result['proof'] = put_once(out,'EXACT_FRACTION_FREE_RESULT.private.json',proof,limits)
        result['decision'] = 'PROVEN_IDEAL_ANCHOR_SAFE_EXCLUDED' if proof['passed'] else 'UNDECIDED'
        result['status'] = 'COMPLETE'
    except BaseException as error:
        result.update(status='FAILED',decision='UNDECIDED',error_type=type(error).__name__,
                      error=str(error),traceback=traceback.format_exc(limit=12))
    finally:
        try:
            if system is not None:
                system.check_inputs_after()
            for identity in p['evidence'].values():
                pinned(ROOT,identity)
                counts['retained_evidence_pins_after'] += 1
            sm=json.loads(pinned(ROOT,p['evidence']['source_manifest']))
            for identity in sm['files'].values():
                pin(Path(p['original_CB_root'])/identity['path'],identity)
                counts['original_CB_source_pins_after'] += 1
            counts['new_source_pins_after']=source_checks(p)
            pin(Path(sys.executable).resolve(),p['runtime_python'])
            budget(final=True)
            result['all_retained_inputs_and_sources_verified_after']=True
        except BaseException as error:
            result.update(status='FAILED',decision='UNDECIDED',terminal_identity_or_budget_error=repr(error))
        result['counts']=dict(counts)
        result['arithmetic_stats']=stats
        result['observed_peak_RSS_bytes']=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024
        result['output_bytes_before_terminal']=sum(f.stat().st_size for f in out.rglob('*') if f.is_file())
        if result['output_bytes_before_terminal']>limits['total_output_bytes']-1024*1024:
            result.update(status='FAILED',decision='UNDECIDED',output_cap_exceeded=True)
        result['CPU_seconds']=time.process_time()-cpu
        result['wall_seconds']=time.monotonic()-started
        result['cost_excludes_final_receipt_serialization_fsync_and_print']=True
        identity=put_once(out,'RESULT.json',result,limits)
        if result['status']=='COMPLETE':
            put_once(out,'COMPLETE.json',{'event':EVENT,'result':identity,
                'protocol_sha256':expected},limits)
        print(json.dumps({'status':result['status'],'decision':result['decision'],
                          'event':EVENT,'new_optimizer_calls':0}),flush=True)
    return 0 if result['status']=='COMPLETE' else 2


if __name__ == '__main__':
    need(len(sys.argv)==2,'one protocol hash')
    raise SystemExit(main(sys.argv[1]))
