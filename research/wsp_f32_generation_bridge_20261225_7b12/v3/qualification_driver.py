# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One frozen12-call/native plus copy-only original-ROCm owner qualification."""
from copy import deepcopy
import functools
import importlib.metadata
import inspect
import json
import os
import platform
from pathlib import Path
import resource
import shutil
import signal
import sqlite3
import struct
import sys
import traceback
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT), str(ROOT / 'reference'), str(ROOT / 'compiler_4c1b7b87')]

from snapshot_contract import SnapshotRejected, make_patch_plan, parse_snapshot, pin, need
from owned_patch_bridge import OwnedPatchBridge, canonical, digest, Unresolved
from fresh_head_loader import CandidateDiscarded, _check_head, environment, validate_profile
from generation_journal import ResidentHeads, SixTensorJournal
from quality_receipt import (derive_quality, REPORT, SOURCE_FREEZE as QUALITY_FREEZE,
                             QUALITY_ENVIRONMENT)
from qualification_support import Evidence, fresh_file, load_fixed_head_inputs, encoded
from qualify_code import qualify
from contract_preflight import preflight as contract_preflight
import head_bridge
import qualified_noop


def source_checks():
    freeze = json.loads((ROOT / 'SOURCE_FREEZE.json').read_bytes())
    for name, identity in freeze['files'].items():
        path = ROOT / name
        need(not path.is_symlink() and pin(path.read_bytes()) == identity, 'frozen source/input changed: ' + name)
    closure = json.loads((ROOT / 'RUNTIME_CLOSURE.json').read_bytes())
    compiler = ROOT / 'compiler_4c1b7b87'
    need({str(p.relative_to(compiler)) for p in compiler.rglob('*') if p.is_file()
          and '__pycache__' not in p.parts} == set(closure['files']), 'complete original compiler file set differs')
    for name, identity in closure['files'].items():
        path = compiler / name
        need(not path.is_symlink() and pin(path.read_bytes()) == identity, 'original compiler/resource changed')
    return freeze, closure['files']


def structural_negatives(parent, candidate, evidence):
    """Malformed private buffers only; no candidate/evaluator/gradient execution."""
    allowed = tuple(range(1610, 2378))
    evidence.refused('wrong_complete_file_pin', lambda: parse_snapshot(parent.raw,
        {'bytes': len(parent.raw), 'sha256': '0' * 64}), SnapshotRejected)
    bad = bytearray(candidate.raw)
    struct.pack_into('<I', bad, len(bad) - 4, 0x7fc00000)
    bad = bytes(bad)
    evidence.refused('late_nonfinite_factor_before_any_copy', lambda: parse_snapshot(bad, pin(bad)), SnapshotRejected)
    header_length = struct.unpack_from('<Q', parent.raw)[0]
    header = json.loads(parent.raw[8:8 + header_length])
    for label, field, value in [('wrong_dtype', 'dtype', 'F64'),
                                ('late_wrong_shape', 'shape', [1, 2]),
                                ('overlapping_extent', 'data_offsets', [0, 4])]:
        changed = deepcopy(header)
        changed['model.scorer.3.B'][field] = value
        text = canonical(changed)
        raw = struct.pack('<Q', len(text)) + text + parent.payload
        evidence.refused(label, lambda raw=raw: parse_snapshot(raw, pin(raw)), SnapshotRejected)
    text = b'{"duplicate":0,"duplicate":1,' + canonical(header)[1:]
    raw = struct.pack('<Q', len(text)) + text + parent.payload
    evidence.refused('duplicate_header_key', lambda: parse_snapshot(raw, pin(raw)), SnapshotRejected)
    evidence.refused('protected_word_support_missing', lambda: make_patch_plan(parent.raw, candidate.raw,
        pin(parent.raw), pin(candidate.raw), allowed[1:]), SnapshotRejected)
    evidence.refused('boolean_support_index', lambda: make_patch_plan(parent.raw, candidate.raw,
        pin(parent.raw), pin(candidate.raw), (True,)), SnapshotRejected)


def phase_events(service, operation):
    return [service.store.get_json(ref, kind='pocket-six-f32-load-phase.v1')[0]['event']
            for ref in operation['body'].get('load_phases', [])]


def main():
    assert __debug__
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CPU, (59, 60))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024**2, 16 * 1024**2))
    if hasattr(os, 'sched_getaffinity'):
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    def deadline(signum, frame):
        raise TimeoutError('FROZEN_F32_OWNER_QUALIFICATION_DEADLINE')
    signal.signal(signal.SIGALRM, deadline)
    signal.signal(signal.SIGXCPU, deadline)
    signal.alarm(89)
    out = ROOT / 'run'
    evidence = Evidence(out, {'schema': 'hepta-pocket-six-f32-owner-qualification-v1',
        'source_freeze': pin((ROOT / 'SOURCE_FREEZE.json').read_bytes()),
        'scientific_quality_recomputed': False, 'scientific_gate_both_rejected': True,
        'model_forward_attempts': 0, 'gradient_attempts': 0,
        'formal_native_calls_bound': [0, 0], 'formal_VM_calls_bound': [0, 0],
        'owned_native_calls_completed': 0, 'owned_native_unreturned_bound': [0, 0],
        'model_publications': 0, 'production_mutations': 0,
        'real_positive_quality_path_qualified': False,
        'postpublication_model_recovery_qualified': False,
        'scope': 'offline-isolated-original-head-development-owner; not installed MCP or production'})
    service = None
    tool_stream = None
    bridges = []
    journals = []
    copy_trace = {'fresh_target_attempts': 0, 'fresh_target_returns': 0,
                  'all_Python_Tensor_copy_attempts': 0, 'all_Python_Tensor_copy_returns': 0,
                  'not_a_count_of_all_device_transfers': True, 'injected_copy2_failures': 0,
                  'instrumentation_scope': 'owner-stage Python Tensor.copy_ calls; initial factory is separate'}
    forward_count = {'attempts': 0, 'gradient_attempts': 0}
    def reject_forward(*args, **kwargs):
        forward_count['attempts'] += 1
        raise AssertionError('MODEL_FORWARD_OUTSIDE_THIS_QUALIFICATION')
    def reject_gradient(*args, **kwargs):
        forward_count['gradient_attempts'] += 1
        raise AssertionError('GRADIENT_OUTSIDE_THIS_QUALIFICATION')
    try:
        with evidence.phase('SOURCE_AND_PREFLIGHT', {'native': [0, 0], 'Torch_import': [0, 0]}):
            freeze, compiler_files = source_checks()
            need(sys.platform == 'linux' and platform.machine() == 'x86_64',
                 'configured original Linux x86_64 qualification worker required')
            protocol_raw = (ROOT / 'PROTOCOL.json').read_bytes()
            protocol_pin = pin(protocol_raw)
            config = json.loads((ROOT / 'RUN_CONFIG.private.json').read_bytes())
            gate = qualified_noop.preflight(config)
            evidence.artifact('PREFLIGHT.private.json', gate)
            need(gate['passed'] is True, 'original preimport resource/identity gate failed')
            need(shutil.disk_usage(ROOT).free >= 128 * 1024**2, 'private source/evidence storage reserve')
            need(pin((ROOT / 'inputs/QUALITY_SOURCE_FREEZE.private.json').read_bytes()) == QUALITY_FREEZE,
                 'original scientific source closure differs')
            report_raw = (ROOT / 'inputs/QUALITY_RESULT.private.json').read_bytes()
            need(pin(report_raw) == REPORT, 'original complete quality receipt differs')
            need(pin((ROOT / 'inputs/QUALITY_ENVIRONMENT.private.json').read_bytes()) == QUALITY_ENVIRONMENT,
                 'original quality numeric-environment receipt differs')
            profile = validate_profile(json.loads((ROOT / 'inputs/LOAD_PROFILE.private.json').read_bytes()))
            parent_raw = (ROOT / 'inputs/current.private.safetensors').read_bytes()
            parent = parse_snapshot(parent_raw, freeze['files']['inputs/current.private.safetensors'])
            plans, qualities = {}, {}
            for name in ('original_cap', 'research_cap'):
                raw = (ROOT / ('inputs/' + name + '.private.safetensors')).read_bytes()
                plan = make_patch_plan(parent_raw, raw, pin(parent_raw), pin(raw), tuple(range(1610, 2378)))
                need(len(plan.records) == 768, 'actual full candidate changed-word count differs')
                plans[name] = plan
                qualities[name] = derive_quality(report_raw, parent, plan.candidate, profile)
                need(qualities[name]['preverified_decision'] is False, 'actual candidate must remain rejected')
            structural_negatives(parent, plans['original_cap'].candidate, evidence)
            evidence.artifact('ACTUAL_PLAN_BINDINGS.private.json', {name: plan.identity() for name, plan in plans.items()})
            evidence.artifact('FROZEN_QUALITY_PROJECTIONS.private.json', qualities)
            # Syntax/extent failures are decidable before importing Torch or
            # creating a head. Only this new isolated source process is changed.
            for key in list(os.environ):
                if key.startswith('HEPTA_'):
                    del os.environ[key]
            prepared = contract_preflight(ROOT, plans, evidence)
            evidence.state['pretorch_static_contract'] = prepared['report']
        with evidence.phase('ORIGINAL_TORCH_AND_FIXED_BASE', {'Torch_imports': [0, 1],
                'initial_factory_calls': [0, 1], 'initial_factor_copy_returns': [0, 6], 'model_forwards': [0, 0]}):
            import torch
            torch.set_num_threads(1)
            torch.set_num_interop_threads(1)
            torch.set_grad_enabled(False)
            need(environment(torch, profile['device']) == profile['numeric'], 'exact original ROCm environment differs')
            free, total = torch.cuda.mem_get_info(0)
            need(free >= 512 * 1024**2 and total > 256 * 1024**2, 'original device free memory gate')
            torch.cuda.set_per_process_memory_fraction(256 * 1024**2 / total, 0)
            evidence.artifact('ENVIRONMENT.private.json', {**environment(torch, profile['device']),
                'NumPy': importlib.metadata.version('numpy'), 'device_free_bytes': free,
                'allocator_limit_bytes': 256 * 1024**2, 'native_driver_memory_included': False,
                'affinity': sorted(os.sched_getaffinity(0))})
            spec = json.loads(head_bridge.read(config['runtime_spec'], head_bridge.SPEC_SHA))
            namespace, ast_pins = head_bridge.source_functions(spec, torch)
            need(ast_pins == profile['extracted_AST_sha256'], 'original head AST differs')
            snapshots, act0 = load_fixed_head_inputs(spec, head_bridge, torch)
            factory = functools.partial(head_bridge.make_head, namespace, snapshots, act0, profile['device'], torch)
            with patch.object(torch.nn.Module, '_call_impl', reject_forward), \
                 patch.object(torch.Tensor, 'backward', reject_gradient), \
                 patch.object(torch.autograd, 'grad', reject_gradient):
                active = factory()
                current_state = {span.name: head_bridge.tensor(torch, parent.payload[span.begin:span.end], span.shape)
                                 for span in parent.tensors}
                head_bridge.install_current(active, current_state, torch)
                torch.cuda.synchronize(0)
                initial_words = _check_head(active, torch, profile, snapshot=parent)
            evidence.state['initial_factory_calls'] = 1
            evidence.state['initial_factor_copy_returns'] = 6
            evidence.artifact('INITIAL_RESIDENT.private.json', initial_words)
        with evidence.phase('OFFICIAL_P321_SLOT_QUALIFICATION', {'formal_VM_calls': [0, 6],
                'formal_native_calls': [0, 6], 'model_forwards': [0, 0]}):
            # Only this new isolated worker selects the unchanged default source
            # backend. No installed configuration or other process is modified.
            for key in list(os.environ):
                if key.startswith('HEPTA_'):
                    del os.environ[key]
            from hepta.hia_agent_service import HIAAgentService
            service = HIAAgentService(out / 'original_service', artifact_roots=(str(out),))
            tool_stream = (out / 'TOOL_JOURNAL.private.jsonl').open('xb')
            def tool_journal(value):
                raw = encoded(value)
                need(len(raw) <= 4 * 1024**2, 'bounded original tool event')
                tool_stream.write(raw); tool_stream.flush(); os.fsync(tool_stream.fileno())
            code = qualify(service, ROOT, compiler_files, protocol_pin, plans['original_cap'], evidence, tool_journal, prepared)
        def make_bridge(name, selected_service=service):
            return OwnedPatchBridge(selected_service, compiler_root=ROOT / 'compiler_4c1b7b87',
                compiler_files=compiler_files, source_protocol=protocol_pin,
                kernel_source=(ROOT / 'reference/patch_f32.hia').read_bytes(), code_qualification=code,
                plan=plans[name], load_profile_sha256=digest(profile),
                quality_contract_sha256=digest(qualities[name]), implementation_sha256=digest(freeze['files']))
        original_copy = torch.Tensor.copy_
        inject = {'copy2': False}
        def watched_copy(tensor, *args, **kwargs):
            copy_trace['all_Python_Tensor_copy_attempts'] += 1
            frame = inspect.currentframe().f_back
            target = (Path(frame.f_code.co_filename).resolve() == ROOT / 'fresh_head_loader.py'
                      and frame.f_code.co_name == 'load_fresh')
            if target:
                copy_trace['fresh_target_attempts'] += 1
                if inject['copy2'] and frame.f_locals['returned_copies'] == 1:
                    inject['copy2'] = False
                    copy_trace['injected_copy2_failures'] += 1
                    raise RuntimeError('INJECTED_SECOND_TARGET_COPY_BEFORE_WRITE')
            result = original_copy(tensor, *args, **kwargs)
            copy_trace['all_Python_Tensor_copy_returns'] += 1
            if target:
                copy_trace['fresh_target_returns'] += 1
            return result
        with patch.object(torch.nn.Module, '_call_impl', reject_forward), \
             patch.object(torch.Tensor, 'backward', reject_gradient), \
             patch.object(torch.autograd, 'grad', reject_gradient), \
             patch.object(torch.Tensor, 'copy_', watched_copy):
            for name in ('original_cap', 'research_cap'):
                with evidence.phase(name + '_NATIVE_FRESHLOAD_REJECTION', {'owned_native_calls': [0, 3],
                        'fresh_factories': [0, 2 if name == 'original_cap' else 1], 'model_forwards': [0, 0]}):
                    bridge = make_bridge(name)
                    bridges.append(bridge)
                    registry = ResidentHeads(profile, torch)
                    journal = SixTensorJournal(bridge, registry, quality_contract=qualities[name], create=True)
                    journals.append(journal)
                    head = journal.initialize(active)
                    reader = journal.issue_ticket('old-reader', head)['ticket']
                    journal.consume_ticket(reader)
                    key = 'copy2-fault' if name == 'original_cap' else 'actual-candidate'
                    evidence.state['owned_native_unreturned_bound'] = [0, 1]
                    evidence.flush()
                    operation = journal.patch(key, head)
                    evidence.state['owned_native_calls_completed'] += 1
                    evidence.state['owned_native_unreturned_bound'] = [0, 0]
                    native = operation['body']['native_transform']
                    need(operation['new_native_calls'] == native['new_native_calls'] == 1,
                         'one new actual forward transform required')
                    repeated = journal.patch(key, head)
                    evidence.check(name + '_same_stage_key_is_historical', repeated['historical_replay'] is True
                                   and repeated['new_native_calls'] == 0 and repeated['execution_permit'] is False
                                   and repeated['body'] == operation['body'])
                    replay = bridge.apply('forward')
                    evidence.check(name + '_native_terminal_replay', replay['new_native_calls'] == 0
                                   and replay['native_snapshot'] == native['native_snapshot'])
                    if name == 'original_cap':
                        inject['copy2'] = True
                        evidence.refused('actual_copy2_failure_discards_fresh',
                            lambda: journal.load(key, factory), CandidateDiscarded)
                        need(inject['copy2'] is False, 'copy2 fixture did not reach its intended original call')
                        failed = journal._operation(key)
                        events = phase_events(service, failed)
                        evidence.check('copy2_failure_original_current_full_identity',
                            failed['phase'] == 'discarded'
                            and _check_head(active, torch, profile, snapshot=parent) == initial_words
                            and journal.inspect()['head'] == head
                            and sum(e['phase'] == 'copy_intent' for e in events) == 2
                            and sum(e['phase'] == 'copy_returned' for e in events) == 1)
                        key = 'actual-candidate'
                        operation = journal.patch(key, head)
                        evidence.check('new_generation_prepare_reuses_original_native_terminal',
                            operation['new_native_calls'] == operation['body']['native_transform']['new_native_calls'] == 0)
                    load_receipt = journal.load(key, factory)
                    evidence.check(name + '_complete_fresh_load', load_receipt['target_copy_returns'] == 6
                                   and load_receipt['active_full_parameters_unchanged'] is True)
                    bad_report = report_raw[:-1] + bytes([report_raw[-1] ^ 1])
                    evidence.refused(name + '_changed_quality_report', lambda: journal.qualify(key, bad_report), SnapshotRejected)
                    fake_quality = deepcopy(qualities[name]); fake_quality['preverified_decision'] = True
                    evidence.refused(name + '_caller_true_is_not_authority',
                        lambda: SixTensorJournal(bridge, registry, quality_contract=fake_quality), SnapshotRejected)
                    verdict = journal.qualify(key, report_raw)
                    evidence.check(name + '_actual_scientific_rejection', verdict['accepted'] is False
                                   and journal._operation(key)['phase'] == 'rejected'
                                   and journal.inspect()['head'] == head
                                   and len(registry.entries) == 1)
                    evidence.refused(name + '_rejected_candidate_cannot_publish', lambda: journal.publish(key), SnapshotRejected)
                    evidence.check(name + '_old_reader_survives_prepare_and_reject',
                        journal.complete_ticket(reader, pin(canonical(initial_words)))['head']['generation'] == 0)
                    evidence.refused(name + '_single_use_reader_cannot_redispatch',
                        lambda: journal.consume_ticket(reader), SnapshotRejected)
                    for operation_name in ('inverse', 'stale_forward'):
                        evidence.state['owned_native_unreturned_bound'] = [0, 1]; evidence.flush()
                        result = bridge.apply(operation_name, forward_artifact=native['native_snapshot'])
                        evidence.state['owned_native_calls_completed'] += 1
                        evidence.state['owned_native_unreturned_bound'] = [0, 0]
                        need(result['new_native_calls'] == 1, 'one actual owned operation required')
                        evidence.artifact(name + '_' + operation_name + '.private.json', result)
                    evidence.check(name + '_actual_inverse_restores_complete9988',
                        service.store.get(bridge.apply('inverse', forward_artifact=native['native_snapshot'])['native_snapshot'])[0]
                        == parent.raw)
                    evidence.artifact(name + '_GENERATION_OPERATION.private.json', journal._operation(key))
                    if name == 'research_cap':
                        ticket = journal.issue_ticket('fixture-fence-reader', head)['ticket']
                        journal.consume_ticket(ticket)
                        fenced = journal.fence(head, {'kind': 'isolated-mechanism-fixture',
                            'scientific_failure_in_current_claimed': False})
                        evidence.refused('fixture_fence_blocks_old_ticket_delivery',
                            lambda: journal.complete_ticket(ticket, pin(canonical(initial_words))), SnapshotRejected)
                        evidence.refused('fixture_fence_blocks_new_ticket',
                            lambda: journal.issue_ticket('after-fixture-fence', head), SnapshotRejected)
                        evidence.check('fixture_fence_is_separate_from_science', fenced['fenced'] is True
                                       and fenced['generation'] == 0 and fenced['epoch'] > 0)
                    closed = bridge.close()
                    evidence.check(name + '_original_owned_leases_closed', closed['closed'] is True)
                    evidence.artifact(name + '_OWNER_OBSERVATION.private.json', bridge.observe())
            evidence.state['model_forward_attempts'] = forward_count['attempts']
            evidence.state['gradient_attempts'] = forward_count['gradient_attempts']
        with evidence.phase('HISTORICAL_REOPEN_AND_COPY_REFUSAL', {'new_native_calls': [0, 0],
                'new_Torch_imports': [0, 0], 'new_factories': [0, 0]}):
            before_calls = service.store.db.execute('SELECT COUNT(*) FROM hia_owned_lease_calls_v1').fetchone()[0]
            need(before_calls == 6, 'exact six actual owned calls required')
            need(service.store.db.execute('SELECT COUNT(*) FROM leases WHERE active=1').fetchone()[0] == 0,
                 'unclosed real owned lease')
            old_root = service.store.root
            service.close(); service = None
            service = HIAAgentService(old_root, artifact_roots=(str(out),))
            reopened = make_bridge('original_cap', service)
            historical = reopened.apply('forward')
            evidence.check('same_original_database_terminal_replay_zero_new_native', historical['new_native_calls'] == 0)
            cold = SixTensorJournal(reopened, ResidentHeads(profile, torch), quality_contract=qualities['original_cap'])
            observed = cold.inspect()
            evidence.check('new_registry_historical_observation_only', observed['execution_permit'] is False)
            evidence.refused('new_registry_cannot_claim_old_resident',
                lambda: cold.issue_ticket('cold-reader', observed['head']), SnapshotRejected)
            clone_root = out / 'forensic_clone'
            clone_root.mkdir(mode=0o700)
            shutil.copytree(service.store.artifacts, clone_root / 'artifacts')
            database_name = Path(service.store.database).name
            with sqlite3.connect(clone_root / database_name) as clone:
                service.store.db.backup(clone)
            os.chmod(clone_root / database_name, 0o600)
            cloned = HIAAgentService(clone_root, artifact_roots=(str(out),))
            try:
                evidence.refused('copied_database_cannot_inherit_execution_origin',
                    lambda: make_bridge('original_cap', cloned), SnapshotRejected)
            finally:
                cloned.close()
            evidence.check('read_and_copy_qualification_has_no_new_native',
                service.store.db.execute('SELECT COUNT(*) FROM hia_owned_lease_calls_v1').fetchone()[0] == before_calls)
            evidence.state['host_guard_costs'] = [b.host_guard_costs for b in [*bridges, reopened]]
            evidence.state['host_guard_costs_are_inside_phase_totals'] = True
        evidence.check('complete_original_current_still_byte_exact',
            _check_head(active, torch, profile, snapshot=parent) == initial_words)
        evidence.check('copy_attempt_accounting', copy_trace['fresh_target_attempts'] == 14
                       and copy_trace['fresh_target_returns'] == 13 and copy_trace['injected_copy2_failures'] == 1)
        evidence.check('no_new_model_or_gradient_call', forward_count == {'attempts': 0, 'gradient_attempts': 0})
        need(len(evidence.state['checks']) == 44, 'complete frozen check menu required')
        evidence.state.update(completed=True, copy_trace=copy_trace,
            native_function_calls=12, formal_native_child_batches=2, owned_native_child_batches=6,
            formal_VM_child_batches=2, original_current_unchanged=True,
            actual_quality_publications=0, all_six_real_code_leases_released=True,
            unpublished_fresh_factory_calls=3, total_head_factory_calls=4,
            factory_random_initialization='original constructors run; all final factor/base bytes are overwritten or verified',
            new_scientific_randomness=0, native_refinement_universally_proved=False)
    except BaseException as error:
        evidence.state.update(completed=False, failure={'type': type(error).__name__,
            'message': str(error)[:300]}, copy_trace=copy_trace)
        try:
            evidence.artifact('FAILURE_TRACEBACK.private.txt', traceback.format_exc().encode())
        except BaseException as persistence_error:
            evidence.state['failure_traceback_persistence_error'] = type(persistence_error).__name__
    finally:
        signal.alarm(0)
        evidence.state['model_forward_attempts'] = forward_count['attempts']
        evidence.state['gradient_attempts'] = forward_count['gradient_attempts']
        evidence.state['host_RSS_high_water_bytes'] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
        if service is not None:
            try:
                evidence.state['original_service_store'] = str(service.store.root)
                evidence.state['remaining_active_leases'] = service.store.db.execute(
                    'SELECT COUNT(*) FROM leases WHERE active=1').fetchone()[0]
            except BaseException as observation_error:
                evidence.state.update(completed=False,
                    terminal_observation_error=type(observation_error).__name__)
            try:
                service.close()
            except BaseException as close_error:
                evidence.state.update(completed=False, service_close_error=type(close_error).__name__)
        if tool_stream is not None:
            try:
                tool_stream.close()
            except BaseException as close_error:
                evidence.state.update(completed=False, tool_stream_close_error=type(close_error).__name__)
        evidence.finish()
    print(json.dumps({'completed': evidence.state['completed'], 'new_model_forward_calls': 0,
        'native_completed_bounds': evidence.state['formal_native_calls_bound'],
        'owned_native_completed': evidence.state['owned_native_calls_completed']}), flush=True)
    return 0 if evidence.state['completed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
