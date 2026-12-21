"""One released fixed-witness Q147 plus15 construction and ordered value gates."""
from pathlib import Path
from collections import Counter
import json
import os
import resource
import signal
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'source'))
from saved_bytes_io import Writer, need, sha, pin_file
from runtime_contract import (bootstrap, owned_setup, source_checks, runtime_checks,
                              import_numeric, numerical_profile, Budget)
from saved_B_inputs import SavedB
from retained_plan import load_plan
from semantic_inputs import Features
from q162_linear import compile_matrix, exact_check_stored
from extension_layout import freeze_candidate, parameter_bytes
from tail_value_gate import baseline_preflight, values_once
from semantic_tail_gate import candidate_actions, norm_diagnostics
from child_runner import solver_once


def main():
    os.umask(0o077)
    expected = sys.argv[1]
    p = bootstrap(expected)
    started, cpu = time.monotonic(), time.process_time()
    owned_setup(p, 'worker')
    out = ROOT / 'run'
    out.mkdir(mode=0o700, exist_ok=False)
    writer = Writer(out, p['resources']['single_file_bytes'],
                    p['resources']['worker_output_bytes'], reserve=4 * 1024 * 1024)
    writer.write('RUN_STARTED.json', {'event_key': p['event_key'], 'protocol_sha256': expected,
                 'pid': os.getpid(), 'parent_pid': os.getppid()})
    counts = Counter()
    result = {'schema': 'wsp.sb15.physical-Q162-result.v1', 'event_key': p['event_key'],
        'protocol_sha256': expected, 'status': 'FAILED', 'accepted_fixed_design': False,
        'quality_admission': False, 'production_admission': False,
        'all_177_worlds_previously_exposed': True, 'new_parameter_count': 15,
        'Q147_plus15_fixed_R3_Belief_and_upstream': True,
        'new_full_Actor_represent_hidden_or_sampling_calls': 0,
        'new_native_or_F32_qualification_calls': 0,
        'failed_branch_does_not_exclude_SB_or_root_safe_family': True,
        'old_FB_CB_exclusion_and_old_failures_not_rewritten': True,
        'new_world_generation_or_evaluation': 0, 'new_family_not_legacy_joint196': True}
    budget = Budget(p, 'worker', started)
    phase, system = 'INPUT_AND_RUNTIME_IDENTITY', None
    try:
        result['runtime_pins_before'] = runtime_checks(p)
        system = SavedB(ROOT, p, counts, budget)
        pin = p['semantic_archive']
        need(pin_file(Path(pin['path'])) == {k: pin[k] for k in ('bytes', 'sha256')}, 'original semantic source provenance archive')
        phase = 'RETAIN_ORIGINAL_FIXED_TARGET_AND_WITNESSES'
        target, witnesses, forced = load_plan(system, writer, counts, budget)
        result['retained_plan_artifact'] = writer.artifacts['RETAINED_PLAN.private.json']
        if target is None:
            result.update(status='COMPLETE', decision='NO_ELIGIBLE_COMMON_POSITIVE_FIRST_ENTRY_TARGET')
        else:
            phase = 'CURRENT_RUNTIME_BASELINE_TAIL_INTEROPERABILITY'
            np = import_numeric(p, 'worker')
            result['numeric_profile_before'] = numerical_profile(p, np)
            baseline_preflight(np, system, writer, counts, budget)
            phase = 'FIXED_FIVE_OBSERVABLE_WORDS_ON_ALL_STATES'
            features = Features(system, writer, counts, budget)
            phase = 'COMPILE_SAME_BRANCH_WITH_ALL_MEMBER_FEATURES'
            matrix = compile_matrix(system, witnesses, forced, features, writer, counts, budget)
            matrix_pin = writer.write('MATRIX_MANIFEST.private.json', matrix)
            result['matrix_manifest'] = matrix_pin
            phase = 'ONE_NUMERICAL_LP'
            solved, solve_pin = solver_once(p, expected, matrix_pin['sha256'], writer, counts, budget)
            result['solver_result'] = solve_pin
            if solved['solver_status'] != 0 or not solved['solver_success'] or solved['point'] is None:
                result.update(status='COMPLETE', decision='SOLE_NUMERICAL_SOLVER_DID_NOT_RETURN_ACCEPTABLE_POINT')
            else:
                phase = 'FREEZE_UNIQUE_F64_POINT'
                point_pin = solved['point']
                raw = (out / 'solver' / point_pin['path']).read_bytes()
                need(len(raw) == point_pin['bytes'] == 163 * 8 and sha(raw) == point_pin['sha256'],
                     'unique first returned complete point')
                candidate, candidate_pin = freeze_candidate(system, raw[:162 * 8], writer)
                result['candidate_artifact'] = candidate_pin
                result['norm_diagnostics'] = norm_diagnostics(system, candidate, writer)
                phase = 'INDEPENDENT_EXACT_STORED_POINT'
                exact = exact_check_stored(system, witnesses, forced, features, parameter_bytes(candidate, system), counts, budget)
                result['exact_gate'] = exact
                writer.write('EXACT_STORED_POINT_RESULT.private.json', exact)
                if not exact['passed']:
                    result.update(status='COMPLETE', decision='UNIQUE_STORED_POINT_REJECTED_BEFORE_CANDIDATE_TAIL')
                else:
                    phase = 'ONE_COMPLETE_ACTUAL_CANDIDATE_TAIL'
                    actions = candidate_actions(np, system, candidate, features, forced, target, writer, counts, budget)
                    phase = 'ONE_COMPLETE_ORIGINAL_VALUE_GATE'
                    values_once(system, actions, target, writer, counts, budget)
                    result.update(status='COMPLETE', decision='FIXED_DESIGN_Q147_PLUS15_CONSTRUCTION_ACCEPTED',
                                  accepted_fixed_design=True,
                                  all_state_and_all_root_values_non_decreasing=True,
                                  selected_both_law_root_values_strictly_improve=True)
        budget()
    except BaseException as error:
        result.update(status='FAILED', accepted_fixed_design=False, failed_phase=phase,
                      error=repr(error), traceback=traceback.format_exc())
    finally:
        try:
            if system is not None:
                result['original_archive_members_consumed'] = system.archive.after()
                if hasattr(system, 'plan_archive'):
                    result['original_plan_archive_members_consumed'] = system.plan_archive.after()
            else:
                pin = p['B_archive']
                need(pin_file(Path(pin['path'])) == {k: pin[k] for k in ('bytes', 'sha256')},
                     'original archive final identity even on initialization failure')
            for key in ('B_archive', 'original_SB_archive', 'semantic_archive'):
                pin = p[key]
                need(pin_file(Path(pin['path'])) == {k: pin[k] for k in ('bytes', 'sha256')}, 'all original archives final identity')
            result['source_pins_after'] = source_checks(p)
            result['runtime_pins_after'] = runtime_checks(p)
            if 'np' in locals():
                result['numeric_profile_after'] = numerical_profile(p, np)
            budget()
        except BaseException as error:
            result.update(status='FAILED', accepted_fixed_design=False,
                          terminal_identity_or_resource_error=repr(error))
        if counts['solver_processes_started'] and not counts['optimizer_calls_returned']:
            # Missing/malformed return never means zero optimizer calls.
            result['optimizer_terminal_count_known'] = False
            path = out / 'solver/RESULT.json'
            try:
                observed = json.loads(path.read_bytes())
                need(observed['protocol_sha256'] == expected, 'solver terminal binding')
                for name in ('optimizer_calls_attempted', 'optimizer_calls_returned'):
                    counts[name] = observed[name]
                result['optimizer_terminal_count_known'] = True
            except BaseException:
                result['optimizer_calls_if_missing_terminal'] = None
        result.update(counts=dict(counts), CPU_seconds=time.process_time() - cpu,
            wall_seconds=time.monotonic() - started,
            peak_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
            child_CPU_already_included_in_owner_reaped_cost=True,
            final_receipt_serialization_fsync_print_excluded_from_sample=True,
            artifacts_before_result=dict(writer.artifacts))
        identity = writer.write('RESULT.json', result, final=True)
        signal.alarm(0)
        print(json.dumps({'status': result['status'], 'accepted_fixed_design': result['accepted_fixed_design'],
                          'result': identity}), flush=True)
    return 0 if result['status'] == 'COMPLETE' else 2


if __name__ == '__main__':
    raise SystemExit(main())

