"""A single fixed stage. Original compiler and five-obligation verifier are unchanged."""
import argparse
import ctypes
import os
from pathlib import Path
import resource
import signal
import sys
import time

sys.dont_write_bytecode = True
from common import ROOT, build_artifacts, check_sources, output_root, pin, put, read_json, snapshot, sync_dir


def deadline(signum, frame):
    raise TimeoutError('fixed stage signal ' + str(signum))


def cpu_children():
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return r.ru_utime + r.ru_stime


class Record:
    def __init__(self, directory, label, intent):
        self.directory = directory
        self.clock = time.monotonic()
        self.cpu = time.process_time()
        self.children = cpu_children()
        self.data = {
            'schema': 'hepta-closed59-native-stage-result-v1', 'stage': label,
            'intent': pin(intent), 'attempt_completed': False, 'qualified': False,
            'active': None, 'active_bounds': {}, 'explicit_emits_completed': 0,
            'compile_entrypoints_completed': 0, 'native_batches_completed': 0,
            'native_calls_observed': 0, 'proof_entrypoints_completed': 0,
            'solver_checks_with_returned_records': 0, 'new_model_DP_gradient_world_calls': [0, 0, 0, 0],
            'production_or_live_admission': False, 'automatic_retry': False,
        }
        put(directory / 'START.json', self.data)
        self.save()

    def save(self):
        self.data.update(self_CPU_seconds=time.process_time() - self.cpu,
                         child_lifecycle_CPU_seconds=cpu_children() - self.children,
                         wall_seconds=time.monotonic() - self.clock)
        snapshot(self.directory / 'SUMMARY.json', self.data)

    def intent(self, name, bounds, identities):
        put(self.directory / (name + '.INTENT.json'), {'name': name, 'bounds': bounds,
            'identities': identities, 'automatic_retry': False})
        self.data.update(active=name, active_bounds=bounds)
        self.save()

    def end(self):
        self.data.update(active=None, active_bounds={})
        self.save()


def build(rec, protocol, freeze):
    from hepta.hia_program import verify_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine
    source = (ROOT / 'CORE.json').read_bytes()
    plan = read_json(ROOT / 'MACHINE_PLAN.json')
    rec.intent('EMIT', {'explicit_emit_calls': [0, 1]}, {'Core': pin(source), 'plan': pin((ROOT / 'MACHINE_PLAN.json').read_bytes())})
    checked = verify_program(source)
    if checked.canonical_bytes != source:
        raise ValueError('Core bytes no longer canonical')
    image = emit_program_machine(checked, machine_plan=plan)
    rec.data['explicit_emits_completed'] = 1
    put(rec.directory / 'program.o', image.object_bytes)
    put(rec.directory / 'program.text', image.text_bytes)
    rec.end()
    commands = []
    rec.intent('LINK', {'compile_entrypoints': [0, 1], 'external_linker_processes': [0, 2]},
               {'object': pin(image.object_bytes), 'Core': pin(source), 'linker': freeze['linker_executable']})
    try:
        report = compile_program_machine(image, program=checked,
            output=rec.directory / 'program.so', kind='shared', linker=freeze['linker'],
            command_log=commands, machine_plan=plan, timeout_seconds=30,
            parent_death_guard=True)
    finally:
        put(rec.directory / 'LINK_COMMANDS.json', commands)
    rec.data['compile_entrypoints_completed'] = 1
    put(rec.directory / 'BUILD_REPORT.json', report)
    rec.data['artifacts'] = {name: pin((rec.directory / name).read_bytes())
        for name in ['program.o', 'program.text', 'program.so', 'BUILD_REPORT.json', 'LINK_COMMANDS.json']}
    rec.data['compiler_internal_rederivation'] = 'compile_program_machine re-emits and re-verifies the supplied image; entrypoint counts are not instruction counts'
    rec.data['attempt_completed'] = rec.data['qualified'] = True
    rec.end()


def native(rec, protocol, freeze):
    from hepta.hia_agent_runner import run_native_batch
    _directory, build_result, artifacts = build_artifacts(protocol)
    workload = read_json(ROOT / 'WORKLOAD.json')
    cases = workload['cases']
    if len(cases) != 2601 or workload['warmup'] != 0 or workload['repetitions'] != 1:
        raise ValueError('fixed native workload changed')
    scratch = rec.directory / 'scratch'
    scratch.mkdir(mode=0o700)
    rec.intent('NATIVE', {'native_batches': [0, 1], 'native_calls': [0, 2601]},
               {'ELF': pin(artifacts['program.so']), 'workload': pin((ROOT / 'WORKLOAD.json').read_bytes()),
                'build_result': pin((_directory / 'RESULT.json').read_bytes())})
    report = run_native_batch(artifacts['program.so'],
        {'gate': {'params': ['u64', 'u64', 'u64'], 'returns': ['u64']}}, cases,
        warmup=0, repetitions=1, timeout_ms=10000, memory_bytes=256 * 1024 * 1024,
        _temporary_root=str(scratch))
    put(rec.directory / 'NATIVE_REPORT.json', report)
    observed = report.get('report')
    if (report.get('status') != 'returned' or not report.get('termination_confirmed') or
            report.get('returncode') != 0 or not report.get('started') or type(observed) is not dict):
        raise ValueError('native attempt not fully returned; active interval retained')
    if not observed.get('complete') or observed.get('measured_calls') != 2601:
        raise ValueError('native report incomplete; active interval retained')
    rec.data['native_batches_completed'] = 1
    rec.data['native_calls_observed'] = 2601
    rec.data['native_child_wall_ns'] = report['wall_ns']
    rec.data['native_plus_ctypes_ns'] = observed['total_native_ns']
    rec.data['pure_kernel_CPU_seconds'] = None
    rec.end()
    if (observed['artifact_sha256'] != pin(artifacts['program.so'])['sha256'] or
            observed['completed_cases'] != 2601 or observed['planned_cases'] != 2601 or
            len(observed['observations']) != 2601):
        raise ValueError('native report identity/count mismatch')
    counts = {}
    for case, observation in zip(cases, observed['observations']):
        if (observation['status'] != 'returned' or observation['values'] != case['expected']['values'] or
                observation['mismatch'] is not False):
            raise ValueError('actual native finite comparison failed')
        value = str(observation['values'][0]); counts[value] = counts.get(value, 0) + 1
    controls = workload['negative_control_witnesses']
    for row in controls:
        actual = observed['observations'][row['workload_index']]['values'][0]
        if actual != row['correct_value'] or actual == row['mutant_value']:
            raise ValueError('fixed negative witness was not distinguished')
    rec.data.update(attempt_completed=True, qualified=True, Q16_original_cases=2599,
        fixed_negative_witness_calls=2, action_counts=counts, negative_witnesses=controls,
        report=pin((rec.directory / 'NATIVE_REPORT.json').read_bytes()),
        scope='Finite execution of one new 59-op Core image; no universal refinement or live adoption implied.')


def proof(rec, protocol, freeze, label):
    import z3
    from hepta.hia_safe_core import validate_safe_core_artifact, SafeCoreRejected, ARTIFACT_OBLIGATIONS
    if z3.get_version_string() != '4.15.4':
        raise ValueError('original solver version mismatch')
    subject = protocol['proof_subjects'][label]
    raw = (ROOT / subject['Core']).read_bytes()
    _directory, build_result, artifacts = build_artifacts(protocol)
    rec.intent('PROOF', {'verifier_calls': [0, 1], 'solver_checks': [0, 5]},
        {'Core': pin(raw), 'object': pin(artifacts['program.o']), 'ELF': pin(artifacts['program.so']),
         'timeout_ms_total_across_five_obligations': 15000,
         'original_five_obligations': list(ARTIFACT_OBLIGATIONS)})
    counterexample = None
    try:
        validation = validate_safe_core_artifact(raw, artifacts['program.o'], artifacts['program.so'],
            timeout_ms=15000, query_directory=rec.directory / 'queries', profile_version=1)
        status = 'returned'
    except SafeCoreRejected as error:
        validation = error.validation
        counterexample = error.counterexample
        status = 'rejected'
    rec.data['proof_entrypoints_completed'] = 1
    put(rec.directory / 'PROOF_REPORT.json', {'status': status, 'validation': validation,
                                             'counterexample': counterexample})
    queries = []
    directory = rec.directory / 'queries'
    if directory.exists():
        for path in sorted(directory.iterdir()):
            with path.open('rb') as stream:
                os.fsync(stream.fileno())
            queries.append({'name': path.name, **pin(path.read_bytes())})
        sync_dir(directory)
    rec.data['retained_query_files'] = queries
    if type(validation) is not dict:
        raise ValueError('no structured proof report; solver interval retained')
    obligations = validation['obligations']
    rec.data['solver_checks_with_returned_records'] = len(obligations)
    rec.data['proof_status'] = validation['status']
    rec.data['positive_refinement_proved'] = False
    if validation['status'] == 'smt_validated' and validation['complete']:
        if [(x['name'], x['result']) for x in obligations] != list(ARTIFACT_OBLIGATIONS):
            raise ValueError('original five-obligation result inventory changed')
        rec.data['positive_refinement_proved'] = label == 'positive'
    if label == 'positive':
        rec.data['qualified'] = rec.data['positive_refinement_proved']
    else:
        rec.data['qualified'] = (validation['status'] == 'refuted' and len(obligations) == 5 and
            [x['result'] for x in obligations[:4]] == ['sat', 'unsat', 'unsat', 'unsat'] and
            obligations[4]['name'] == ARTIFACT_OBLIGATIONS[4][0] and obligations[4]['result'] == 'sat' and
            type(counterexample) is dict)
    rec.data.update(attempt_completed=True, no_UNKNOWN_retry=True,
        subject={'Core': pin(raw), 'object': pin(artifacts['program.o']), 'ELF': pin(artifacts['program.so'])})
    rec.end()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('stage')
    parser.add_argument('--parent-pid', type=int, required=True)
    args = parser.parse_args()
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != args.parent_pid:
        raise RuntimeError('stage parent-death binding failed')
    protocol = read_json(ROOT / 'PROTOCOL.json')
    spec = protocol['stages'][args.stage]
    resource.setrlimit(resource.RLIMIT_CPU, tuple(spec['CPU_soft_hard_seconds']))
    resource.setrlimit(resource.RLIMIT_AS, (spec['address_space_bytes'],) * 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024,) * 2)
    signal.signal(signal.SIGALRM, deadline); signal.signal(signal.SIGXCPU, deadline)
    signal.alarm(spec['stage_wall_seconds'])
    target = output_root(protocol) / args.stage
    target.mkdir(mode=0o700)
    sync_dir(target.parent)
    intent = (ROOT / 'state' / args.stage / 'INTENT.json').read_bytes()
    rec = Record(target, args.stage, intent)
    try:
        is_proof = args.stage.startswith('proof_')
        freeze = check_sources(require_solver=is_proof)
        sys.pycache_prefix = str(target / 'unused_pycache')
        if Path(sys.pycache_prefix).exists():
            raise ValueError('unexpected preexisting pycache root')
        sys.path.insert(0, freeze['compiler_root'])
        if is_proof:
            sys.path.insert(0, freeze['solver_root'])
        if args.stage == 'build':
            build(rec, protocol, freeze)
        elif args.stage == 'native':
            native(rec, protocol, freeze)
        else:
            proof(rec, protocol, freeze, args.stage.removeprefix('proof_'))
        check_sources(require_solver=is_proof)
    except BaseException as error:
        rec.data.update(failure_type=type(error).__name__, attempt_completed=False, qualified=False)
        raise
    finally:
        signal.alarm(0)
        rec.save()
        try:
            put(target / 'RESULT.json', rec.data)
        except BaseException:
            rec.data.update(attempt_completed=False, qualified=False, result_persistence_failed=True)
            rec.save()
            raise
    print(__import__('json').dumps({key: rec.data[key] for key in ['stage', 'attempt_completed', 'qualified']}))


if __name__ == '__main__':
    main()
