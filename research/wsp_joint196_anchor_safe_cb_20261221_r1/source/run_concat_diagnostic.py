"""One C_B event: original support membership, then at most one LP."""
from pathlib import Path
import json
import os
import resource
import signal
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'source'))
from concat_runtime import bootstrap, owned_setup, runtime_checks, source_checks, Budget, need, sha
from saved_bytes_io import Writer


def solver_once(p, expected, matrix_sha, writer, budget, counts):
    limits = p['resources']
    argv = [p['runtime_python']['path'], '-I', '-B', str(ROOT / 'source/solve_concat_once.py'), expected, matrix_sha]
    env = os.environ.copy()
    env.update(p['thread_env'])
    env['WSP_CONCAT_EXPECTED_PARENT_PID'] = str(os.getpid())
    receipt = {'argv': argv, 'attempted': True, 'started': False, 'reaped': False, 'exit_code': None,
               'same_owned_process_group_as_worker': True, 'automatic_retry': False}
    writer.write('SOLVER_PROCESS_INTENT.json', receipt)
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic()
    child = None
    try:
        with (ROOT / 'run/solver.stdout').open('xb') as stdout, (ROOT / 'run/solver.stderr').open('xb') as stderr:
            # This child remains inside the original worker process group.
            child = subprocess.Popen(argv, cwd=ROOT, env=env, stdout=stdout, stderr=stderr,
                                     stdin=subprocess.DEVNULL, start_new_session=False)
            counts['solver_processes_started'] += 1
            receipt.update(started=True, pid=child.pid)
            writer.write('SOLVER_PROCESS_STARTED.json', receipt)
            while child.poll() is None:
                budget()
                if time.monotonic() - started > limits['solver_child_wall_seconds']:
                    receipt['forced_stop_reason'] = 'FIXED_SOLVER_CHILD_WALL'
                    child.kill()
                    break
                if any((ROOT / 'run' / name).stat().st_size > limits['monitored_log_bytes_per_stream']
                       for name in ('solver.stdout', 'solver.stderr')):
                    receipt['forced_stop_reason'] = 'FIXED_SOLVER_LOG_LIMIT'
                    child.kill()
                    break
                time.sleep(0.05)
            receipt['exit_code'] = child.wait(timeout=10)
            receipt['reaped'] = True
            stdout.flush(); os.fsync(stdout.fileno())
            stderr.flush(); os.fsync(stderr.fileno())
    except BaseException as error:
        receipt['error'] = repr(error)
    finally:
        if child is not None and child.poll() is None:
            child.kill()
            receipt['exit_code'] = child.wait(timeout=10)
            receipt['reaped'] = True
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        receipt['reaped_child_CPU_seconds'] = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
        receipt['wall_seconds'] = time.monotonic() - started
        receipt['logs'] = {}
        for name in ('solver.stdout', 'solver.stderr'):
            path = ROOT / 'run' / name
            if path.exists():
                raw = path.read_bytes()
                receipt['logs'][name] = {'bytes': len(raw), 'sha256': sha(raw), 'retained_complete': True}
                if len(raw) > limits['monitored_log_bytes_per_stream']:
                    receipt['forced_stop_reason'] = 'FINAL_SOLVER_LOG_LIMIT'
        result_path = ROOT / 'run/solver/RESULT.json'
        if result_path.exists():
            raw = result_path.read_bytes()
            receipt['solver_result'] = {'bytes': len(raw), 'sha256': sha(raw)}
            try:
                observed = json.loads(raw)
                counts['optimizer_calls_attempted'] = observed['optimizer_calls_attempted']
                counts['optimizer_calls_returned'] = observed['optimizer_calls_returned']
            except BaseException as error:
                receipt['result_parse_error'] = repr(error)
        else:
            receipt['optimizer_terminal_unknown'] = bool(receipt['started'])
        writer.write('SOLVER_PROCESS_TERMINAL.json', receipt)
    need(receipt['started'] and receipt['reaped'] and receipt['exit_code'] == 0
         and not receipt.get('forced_stop_reason') and not receipt.get('error'), 'one solver process complete')
    raw = result_path.read_bytes()
    result = json.loads(raw)
    need(result['status'] == 'COMPLETE' and result['protocol_sha256'] == expected
         and result['matrix_sha256'] == matrix_sha and result['event_key'] == p['event_key'], 'unique solver result identity')
    need(result['optimizer_calls_attempted'] == result['optimizer_calls_returned'] == 1, 'one and only one returned optimization')
    return result, receipt


def solver_blob(pin):
    if pin is None:
        return None
    relative = Path(pin['path'])
    need(not relative.is_absolute() and '..' not in relative.parts, 'original returned blob path')
    path = ROOT / 'run/solver' / relative
    raw = path.read_bytes()
    need(len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], 'first saved solver bytes')
    return raw


def main():
    os.umask(0o077)
    need(len(sys.argv) == 2, 'one protocol hash')
    expected = sys.argv[1]
    p = bootstrap(expected)
    started, own_cpu = time.monotonic(), time.process_time()
    owned_setup(p, 'worker')
    from anchor_saved_system import AnchorSafeSystem as SavedSystem
    from anchor_matrix import compile_anchor_matrix as compile_matrix
    from retained_support_membership import check_original_support
    from anchor_proof import positive_point, reconstruct_dual_once
    run = ROOT / 'run'
    run.mkdir(mode=0o700, exist_ok=False)
    writer = Writer(run, p['resources']['single_file_bytes'], p['resources']['total_output_bytes'])
    counts = {'input_pin_checks_before': 0, 'input_pin_checks_after': 0, 'worlds_loaded': 0, 'states_loaded': 0,
              'saved_score_pair_consistency_checks': 0, 'comparison_rows_compiled': 0, 'normalization_rows_compiled': 0,
              'strict_comparison_rows': 0, 'numeric_matrix_nonzeros': 0, 'nonzero_exact_coefficients_rounded_to_zero': 0,
              'solver_processes_started': 0, 'optimizer_calls_attempted': 0, 'optimizer_calls_returned': 0,
              'exact_primal_rows_checked': 0, 'dual_reconstruction_attempts': 0, 'exact_dual_coefficient_identities_checked': 0,
              'new_model_or_Actor_or_head_forward': 0, 'new_value_or_occupancy_DP': 0, 'new_advantage_evaluations': 0,
              'new_data_RNG_or_target_selection': 0, 'model_artifacts_written': 0,
              'safe_world_files_bound': 0, 'safe_state_records_bound': 0, 'saved_advantage_sign_checks': 0,
              'saved_baseline_zero_sign_checks': 0, 'anchor_unsafe_comparisons_expected': 0, 'safe_evidence_pins_after': 0,
              'retained_FB_rows_checked': 0, 'retained_FB_terms_checked': 0, 'retained_FB_positive_rows': 0,
              'retained_FB_zero_rows': 0, 'retained_FB_positive_rows_removed_by_CB': 0,
              'retained_FB_exact_coefficient_identities_checked': 0, 'retained_FB_evidence_pins_after': 0}
    result = {'schema': 'hepta.joint196.anchor-safe-CB-diagnostic.v1', 'event_key': p['event_key'],
              'protocol_sha256': expected, 'status': 'FAILED', 'decision': 'UNDECIDED', 'counts': counts,
              'all_177_worlds_already_design_exposed': True, 'old49_baseline': 'candidate_939b', 'fresh6_baseline': 'f32_576',
              'fixed_R3_upstream_and_Belief': True, 'scope': 'Ideal saved-H unbounded-Q147 baseline-anchor C_B inner system only.',
              'safe_action_union_infeasible_claimed': False, 'root_value_impossibility_claimed': False,
              'original_floating_policy_impossibility_claimed': False, 'actual_model_quality_claimed': False,
              'quality_admission': False, 'automatic_retry': False}
    writer.write('RUN_STARTED.json', {'event_key': p['event_key'], 'protocol_sha256': expected,
                                     'pid': os.getpid(), 'parent_pid': os.getppid(), 'process_group': os.getpgrp()})
    phase, system = 'FROZEN_INPUT_AND_RUNTIME', None
    budget = Budget(p, 'worker', started)
    phase_cost = {}
    try:
        need(sys.byteorder == 'little', 'fixed binary buffer interpretation')
        result['runtime_pin_checks_before'] = runtime_checks(p)
        system = SavedSystem(ROOT, p, counts)
        result['fixed_non_Q_canonical_sha256'] = system.nonq_sha256
        budget()
        phase = 'FIXED_ORIGINAL_SUPPORT_MEMBERSHIP'
        begin, cpu = time.monotonic(), time.process_time()
        retained = check_original_support(ROOT, system, p, counts, budget)
        result['retained_support_membership'] = writer.write('RETAINED_FB_SUPPORT_MEMBERSHIP.private.json', retained)
        phase_cost['retained_support_membership'] = {'wall_seconds': time.monotonic()-begin, 'CPU_seconds': time.process_time()-cpu}
        if retained['passed']:
            result['decision'] = 'PROVEN_IDEAL_ANCHOR_SAFE_EXCLUDED'
            result['decision_route'] = 'ORIGINAL_EXACT_SUPPORT_RETAINED_BY_CB'
        else:
            result['decision_route'] = 'ONE_FRESH_CB_LP'
            phase = 'STREAMED_EXACT_ROW_COMPILATION'
            begin, cpu = time.monotonic(), time.process_time()
            matrix = compile_matrix(system, writer, counts, budget)
            matrix_pin = writer.write('MATRIX_MANIFEST.private.json', matrix)
            phase_cost['compile'] = {'wall_seconds': time.monotonic() - begin, 'CPU_seconds': time.process_time() - cpu}
            result['matrix'] = matrix_pin
            phase = 'UNIQUE_NUMERICAL_SOLVER_PROCESS'
            solved, solver_receipt = solver_once(p, expected, matrix_pin['sha256'], writer, budget, counts)
            result['numerical_result'] = solver_receipt['solver_result']
            result['numerical_solver_status'] = solved.get('solver_status')
            result['numerical_objective'] = solved.get('objective')
            phase = 'EXACT_RETURNED_POINT_OR_SINGLE_SUPPORT_PROOF'
            begin, cpu = time.monotonic(), time.process_time()
            point_raw = solver_blob(solved['point'])
            primal = {'passed': False, 'reason': 'no_complete_returned_point'}
            if point_raw is not None:
                primal = positive_point(point_raw, system, counts, budget)
            result['primal'] = writer.write('EXACT_PRIMAL_RESULT.private.json', primal)
            if primal['passed']:
                result['decision'] = 'PROVEN_IDEAL_ANCHOR_SAFE_FEASIBLE'
            else:
                eta = solved.get('point_eta')
                eligible = (solved.get('solver_status') == 0 and eta is not None
                            and eta <= p['dual_reconstruction']['numeric_eta_eligibility_upper'])
                dual = {'attempted': False, 'passed': False, 'reason': 'fixed_dual_reconstruction_eligibility_not_met'}
                if eligible and solved.get('marginals') is not None:
                    dual = reconstruct_dual_once(solver_blob(solved['marginals']), system, p, counts, budget)
                result['dual'] = writer.write('EXACT_DUAL_RESULT.private.json', dual)
                if dual['passed']:
                    result['decision'] = 'PROVEN_IDEAL_ANCHOR_SAFE_EXCLUDED'
            phase_cost['exact_proofs'] = {'wall_seconds': time.monotonic() - begin, 'CPU_seconds': time.process_time() - cpu}
        budget()
        result['status'] = 'COMPLETE'
    except BaseException as error:
        result.update(status='FAILED', failed_phase=phase, error=repr(error), traceback=traceback.format_exc())
    finally:
        try:
            if system is not None:
                system.check_inputs_after()
            result['source_pin_checks_after'] = source_checks(p)
            result['runtime_pin_checks_after'] = runtime_checks(p)
            need(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024 <= p['resources']['worker_RSS_bytes'],
                 'terminal observed worker peak RSS acceptance')
            need(time.monotonic() - started < p['resources']['worker_wall_seconds'], 'terminal fixed worker wall')
        except BaseException as error:
            result.update(status='FAILED', terminal_identity_error=repr(error), decision='UNDECIDED')
        total_output = sum(f.stat().st_size for f in run.rglob('*') if f.is_file())
        if total_output > p['resources']['total_output_bytes'] - 1024 * 1024:
            result.update(status='FAILED', terminal_output_bound_exceeded=True, decision='UNDECIDED')
        child = resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(wall_seconds=time.monotonic() - started, worker_own_CPU_seconds=time.process_time() - own_cpu,
                      reaped_solver_CPU_seconds=child.ru_utime + child.ru_stime,
                      maximum_worker_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
                      output_bytes_before_terminal=total_output, phase_cost=phase_cost,
                      outer_owner_reaped_CPU_overlaps_worker_and_solver=True,
                      inherited_B_execution_not_rerun=True, original_B_CPU_seconds=24.508776992, original_FB_CPU_seconds=63.389801137,
                      original_dual100_explanation_CPU_seconds=4.70273563)
        if result['wall_seconds'] >= p['resources']['worker_wall_seconds']:
            result.update(status='FAILED', terminal_wall_limit_exceeded=True, decision='UNDECIDED')
        result['artifacts_before_result'] = dict(writer.artifacts)
        pin = writer.write('RESULT.json', result, final=True)
        if result['status'] == 'COMPLETE':
            writer.write('COMPLETE.json', {'status': 'COMPLETE', 'event_key': p['event_key'], 'result': pin}, final=True)
        signal.alarm(0)
        print(json.dumps({'status': result['status'], 'decision': result['decision'], 'result': pin}), flush=True)
    return 0 if result['status'] == 'COMPLETE' else 2


if __name__ == '__main__':
    raise SystemExit(main())
