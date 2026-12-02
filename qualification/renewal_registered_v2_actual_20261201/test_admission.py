# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Two new byte/interface controls; no original inputs or native process."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


class AdmissionControls(unittest.TestCase):
    def test_real_entry_keeps_refusal_prefix_before_any_original_or_mcp(self):
        original_prefix = {'active': None, 'opens': []}

        def audit(event, args):
            if event == 'open' and original_prefix['active'] is not None:
                path = args[0]
                if isinstance(path, (str, bytes)):
                    text = str(Path(path.decode() if isinstance(path, bytes) else path).absolute())
                    if text.startswith(original_prefix['active'] + '/'):
                        original_prefix['opens'].append(text)
                        raise AssertionError('original input read before prerequisite admission')

        sys.addaudithook(audit)
        try:
            with tempfile.TemporaryDirectory(prefix='registered-v2-admission-control-') as temp:
                root = Path(temp)
                source = root/'source'
                shutil.copytree(HERE, source)
                module = load(source/'run.py', '_actual_registered_v2_run_control')
                admission = load(source/'numeric_admission.py', '_actual_registered_v2_admission_control')
                original = root/'original'
                original.mkdir()
                # This is never invoked. Its role is to exercise the real install/read path
                # before the real prerequisite refusal without relying on a native ELF.
                runtime = root/'never-executed-public-byte-fixture'
                runtime.write_bytes(b'public manufactured runtime bytes; never executable\n')
                base = json.loads((source/'PROTOCOL.json').read_bytes())
                base['status'] = 'SEALED_BEFORE_SINGLE_EXECUTION'
                base['runtime_release_elf_sha256'] = sha(runtime.read_bytes())
                base['runtime_release_elf_bytes'] = runtime.stat().st_size
                base['source_sha256'] = {name:sha((source/name).read_bytes()) for name in
                    ('run.py','source_adapter.py','controller_sequence.py','numeric_admission.py')}
                for index, expected in enumerate(('unfrozen v2 prerequisites', 'non-null frozen prerequisite pin')):
                    p = copy.deepcopy(base)
                    if index:
                        p['prerequisites']['status'] = 'FROZEN_ORIGINAL_RECEIPTS'
                        p['prerequisites']['files'] = {role:dict(path='PREREQUISITES/'+role+'.json',
                            bytes=None, sha256=None) for role in admission.ROLES}
                    else:
                        p['prerequisites']['status'] = 'DRAFT'
                    protocol = root/('PROTOCOL_'+str(index)+'.json')
                    raw = encoded(p); protocol.write_bytes(raw)
                    attempt = root/('attempt_'+str(index))
                    config = dict(protocol=str(protocol), runtime=str(runtime), original_root=str(original),
                        base_io=str(source/'vendor/base_io.py'), base_source_bytes=str(source/'vendor/source_bytes.py'),
                        mcp_helper=str(source/'vendor/mcp_helper.py'), owned_root=str(attempt))
                    original_prefix['active'] = str(original)
                    try:
                        with patch('subprocess.Popen', side_effect=AssertionError('native process must not start')):
                            with self.assertRaisesRegex(RuntimeError, 'never retry proposal'):
                                module.execute(config, sha(raw))
                    finally:
                        original_prefix['active'] = None
                    result = json.loads((attempt/'RESULT.json').read_bytes())
                    self.assertEqual(result['phase'], 'V2_PREREQUISITE_ADMISSION')
                    self.assertEqual(result['failure_type'], 'ValueError')
                    self.assertEqual(result['failure_message_sha256'], sha(expected.encode()))
                    self.assertEqual(result['actual_roundtrip_submissions'], 0)
                    self.assertEqual(result['controller_startup_attempts'], 0)
                    self.assertEqual(result['controller_instances_tracked'], 0)
                    self.assertEqual(result['mcp_shutdowns'], [])
                    self.assertFalse(result['all_pass'])
                    self.assertFalse(result['original_inputs_unchanged'])
                    self.assertFalse((attempt/'workspace/source.safetensors').exists())
                    self.assertEqual(original_prefix['opens'], [])
        finally:
            original_prefix['active'] = None
        print(json.dumps(dict(control='real_entry_refusal', original_reads=0, native_processes=0,
            complete_failure_prefixes=2, manufactured_runtime_never_executed=True), sort_keys=True))

    def test_returned_identity_and_owner_gate_reject_changed_graph_profile_and_work(self):
        admission = load(HERE/'numeric_admission.py', '_actual_registered_v2_admission_return')
        owner = load(HERE/'owned_trial.py', '_actual_registered_v2_owner_return')
        counts = {name:1 for name in ('complete_graph_calls_attempted','complete_graph_calls_returned',
            'exact_envelope_calls_attempted','exact_envelope_calls_returned','cell_derivations_attempted',
            'cell_derivations_returned','proposal_calls_attempted','proposal_calls_returned',
            'attainment_checks_attempted','attainment_checks_returned')}
        numeric = admission.binding()
        graph_work = dict(admission.EXPECTED_WORK)
        native = dict(numeric_profile=numeric, method=admission.METHOD, complete=True,
            graph_work=graph_work, generated=dict(solver_calls=1), work_counts=counts)
        completed = dict(numeric_profile=numeric, native_execution=native,
            trial=dict(native_fixed_b_binding=dict(numeric_profile=numeric)))
        graph = dict(profile=admission.GRAPH_PROFILE, content_sha256='1'*64,
            raw4_f64_le_sha256='2'*64, numeric_math_source_sha256=admission.MATH_SHA)
        certificate = dict(numeric_profile=numeric, graph=graph)
        execution = dict(numeric_profile=numeric, work=dict(phases=dict(graph=graph_work)))
        actual_gates = admission.returned_gates(completed, certificate, execution, graph)
        self.assertTrue(all(actual_gates.values()))
        result = dict(schema='hepta.renewal.fixed-b.actual-owned-trial.v2', all_pass=True,
            gates={name:True for name in owner.GATES}, actual_roundtrip_submissions=1,
            native_execution=native, controller_startup_attempts=2, controller_instances_tracked=2,
            original_inputs_unchanged=True, original_five_parent_numeric_gate='0/5_UNCHANGED')
        result['gates'].update(actual_gates)
        for name in ('caller_candidate_or_proof_used','independent_python_dp_replay',
            'scientific_quality_remeasured','production_promotion','full_q147_optimum',
            'full32world_optimum','release_cold_sigkill_exercised','all_state_nonnegative_advantage_required'):
            result[name] = False
        process = dict(terminal='SUCCEEDED', child_exit_code=0, child_signal=None, child_reaped=True,
            cleanup_certain=True, process_group_terminated=True, scientific_cost_complete=True,
            scientific_cpu_seconds=0.1)
        self.assertTrue(owner.qualified(process, result, admission))
        corrupt = copy.deepcopy(certificate); corrupt['graph']['raw4_f64_le_sha256'] = '3'*64
        rejected = admission.returned_gates(completed, corrupt, execution, graph)
        self.assertFalse(rejected['v2_generated_graph_matches_independently_qualified_identity'])
        bad = copy.deepcopy(result); bad['gates'].update(rejected)
        self.assertFalse(owner.qualified(process, bad, admission))
        for field in ('raw4_words_retained','compatible_tanh_unfused_mul_add_returned'):
            bad = copy.deepcopy(result); bad['native_execution']['graph_work'][field] -= 1
            self.assertFalse(owner.qualified(process, bad, admission))
        bad = copy.deepcopy(result); bad['native_execution']['numeric_profile']['math_source_sha256'] = '4'*64
        self.assertFalse(owner.qualified(process, bad, admission))
        bad = copy.deepcopy(result); bad['native_execution']['method'] = 'renewal-gen0-fixed-b147-certified-candidate-v1'
        self.assertFalse(owner.qualified(process, bad, admission))
        bad_process = dict(process, child_exit_code=1)
        self.assertFalse(owner.qualified(bad_process, result, admission))
        print(json.dumps(dict(control='returned_binding_and_owner', fixture='manufactured_metadata_only',
            process_launches=0, source_generated_graphs=0, actual_provider_authority=False), sort_keys=True))


if __name__ == '__main__':
    unittest.main(verbosity=2)
