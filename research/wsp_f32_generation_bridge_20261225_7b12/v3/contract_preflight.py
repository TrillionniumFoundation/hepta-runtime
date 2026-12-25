# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Pre-Torch syntax/extent checks and the existing bounded artifact-path API.

Static references below are deliberately unissued placeholders. They only let
the unchanged catalog check deterministic request shapes. No service, context,
lease, verifier, VM, native child or model is invoked by the static recorder.
Actual execution still uses original server-issued references and all original
service checks. Neither this adapter nor a passing report grants authority.
"""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import time

from snapshot_contract import need, pin
from owned_patch_bridge import KERNEL, NAMESPACE, TARGET_SLOT, CODE_OWNER

BUDGET = {'max_candidates': 1, 'max_total_wall_ms': 30000,
          'max_native_wall_ms': 5000, 'max_memory_bytes': '536870912'}


def formal_workload(plan):
    rows = ((plan.forward, plan.parent.payload, 0),
            (plan.inverse, plan.candidate.payload, 0),
            (plan.forward, plan.candidate.payload, 13))
    return {'schema': 'hepta.hia.agent.workload.v2',
        'foreign_buffer_exports': [{'function': 'patch_f32', 'max_buffer_bytes': 65536}],
        'cases': [{'function': 'patch_f32',
            'arguments': [{'bytes_hex': patch.hex()}, {'bytes_hex': payload.hex()}],
            'expected': {'status': 'returned', 'values': [status]}}
            for patch, payload, status in rows],
        'warmup_iterations': 0, 'repetitions': 1}


def session_type():
    # Deferred until the isolated driver has cleared optional HEPTA_* selectors.
    from tools.hia_agent_native_qualification import Session

    class FileWorkloadSession(Session):
        def artifact(self, content):
            if content is not self.frozen_workload:
                return super().artifact(content)
            path = self.frozen_workload_path
            need(path.is_absolute() and not path.is_symlink()
                 and path.parent == self.frozen_root,
                 'workload must remain in the configured original artifact root')
            raw = path.read_bytes()
            need(pin(raw) == self.frozen_workload_pin
                 and json.loads(raw) == self.frozen_workload,
                 'complete frozen workload file changed')
            need(0 < len(raw) <= 8 * 1024**2, 'existing artifact-path byte limit')
            result = self.client.result('hia_artifact', self.arguments(context=False,
                artifact_profile=self.profiles['artifact'],
                source={'kind': 'path', 'path': str(path),
                        'expected_sha256': self.frozen_workload_pin['sha256'],
                        'max_bytes': len(raw)}))
            need(result['byte_length'] == str(len(raw))
                 and result['artifact']['sha256'] == self.frozen_workload_pin['sha256']
                 and result['content_admitted_as_program'] is False
                 and result['execution_authority_granted'] is False,
                 'original artifact capture did not retain the full bound workload')
            return result['artifact']

    return FileWorkloadSession


def bind_workload(session, workload, path, identity, root):
    session.frozen_workload = workload
    session.frozen_workload_path = Path(path)
    session.frozen_workload_pin = deepcopy(identity)
    session.frozen_root = Path(root)
    return session


def preflight(source_root, plans, evidence):
    """Validate all fixed request data before the first Torch import/factory."""
    cpu, wall = time.process_time(), time.monotonic()
    need(not any(name.startswith('HEPTA_') for name in os.environ),
         'optional runtime image selectors must be cleared in this isolated process')
    from hepta.hia_agent_contract import (catalog, validate, WORKLOAD_SCHEMA,
                                         OBJECTIVE_SCHEMA, COST_POLICY_SCHEMA)
    from hepta.hia_agent_store import AgentRejected, uint64
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_agent_buffers import (PROFILE, export_manifest, validate_cases,
                                         validate_arguments, MAX_WORKLOAD_BUFFER_BYTES)
    from hepta.hia_native_byte_abi import normalize_exports
    from hepta.hia_owned_leases import _identifier

    document, catalog_sha = catalog()
    tools = {item['name']: item for item in document['tools']}
    workload = formal_workload(plans['original_cap'])
    record = evidence.artifact('FORMAL_WORKLOAD.private.json', workload)
    workload_pin = {key: record[key] for key in ('bytes', 'sha256')}
    workload_path = evidence.root / record['file']
    validate(workload, WORKLOAD_SCHEMA, 'workload')
    source = (source_root / 'reference/patch_f32.hia').read_bytes()
    need(pin(source) == KERNEL, 'original complete P321 source')
    # This is one real host Core assembly, explicitly charged in the report.
    # It does not emit machine code or run the Core VM.
    program = assemble_program(source)
    exports = tuple(normalize_exports(export_manifest(workload), program))
    maximum = dict(exports)['patch_f32']
    signatures = {fn['name']: {'params': [p['type'] for p in fn['params']],
        'returns': fn['returns'], 'abi': PROFILE, 'max_buffer_bytes': maximum}
        for fn in program.as_dict()['functions'] if fn['name'] == 'patch_f32'}
    need(signatures['patch_f32']['params'] == ['readbuf', 'mutbuf']
         and signatures['patch_f32']['returns'] == ['u32'], 'exact P321 public ABI')
    total = validate_cases(signatures, workload['cases'])
    need(total <= MAX_WORKLOAD_BUFFER_BYTES and len(workload['cases']) == 3,
         'original three-case workload bounds')
    _identifier(TARGET_SLOT, 'target_slot')
    _identifier(CODE_OWNER + '/' + '0' * 64, 'owner maximum length')
    owned = []
    for name in ('original_cap', 'research_cap'):
        plan = plans[name]
        for operation, patch, payload in (('forward', plan.forward, plan.parent.payload),
                ('inverse', plan.inverse, plan.candidate.payload),
                ('stale_forward', plan.forward, plan.candidate.payload)):
            acquire, invoke = 'six-factors/' + operation, 'six-factors/' + operation + '/invoke'
            for value, label in [(acquire, 'acquire'), (invoke, 'invoke'), ('patch_f32', 'function')]:
                _identifier(value, label)
            args = [{'bytes_hex': patch.hex()}, {'bytes_hex': payload.hex()}]
            count = validate_arguments(signatures['patch_f32'], args)
            owned.append({'candidate': name, 'operation': operation, 'buffer_bytes': count,
                          'patch': pin(patch), 'payload': pin(payload)})
    need(len(owned) == 6 and uint64(BUDGET['max_memory_bytes'], 'memory') == 536870912
         and BUDGET['max_native_wall_ms'] <= BUDGET['max_total_wall_ms'],
         'unchanged six-owned-call and context budgets')

    class SchemaRecorder:
        def __init__(self):
            self.records = []

        def ref(self, label, digest=None):
            identifier = 'unissued-static-' + label
            return {'id': identifier, 'sha256': digest or hashlib.sha256(identifier.encode()).hexdigest(),
                    'uri': 'hia://artifacts/' + identifier}

        def result(self, tool, arguments):
            validate(arguments, tools[tool]['inputSchema'], tool + '.arguments')
            self.records.append({'tool': tool, 'arguments': deepcopy(arguments)})
            label = str(len(self.records))
            if tool == 'hia_artifact':
                selected = arguments['source']
                if selected['kind'] == 'path':
                    need(selected['path'] == str(workload_path)
                         and selected['max_bytes'] == workload_pin['bytes']
                         and selected['expected_sha256'] == workload_pin['sha256'],
                         'static file request must bind the full frozen workload')
                    raw = workload_path.read_bytes()
                else:
                    raw = selected['text'].encode('utf8')
                    if raw.startswith(b'{'):
                        value = json.loads(raw)
                        table = {'hepta.hia.agent.objective.v1': OBJECTIVE_SCHEMA,
                                 'hepta.hia.agent.cost-policy.v1': COST_POLICY_SCHEMA}
                        if value.get('schema') in table:
                            validate(value, table[value['schema']], value['schema'])
                return {'artifact': self.ref(label, pin(raw)['sha256']),
                        'byte_length': str(len(raw)), 'content_admitted_as_program': False,
                        'execution_authority_granted': False}
            if tool == 'hia_context':
                return {'context': {'id': 'unissued-static-context', 'sha256': 'c' * 64}}
            if tool == 'hia_candidate':
                return {'candidate': self.ref('candidate')}
            if tool == 'hia_verify':
                return {'verification_receipt': self.ref('verification-' + label)}
            if tool == 'hia_emit':
                return {'native_artifact': self.ref('native'), 'build_receipt': self.ref('build')}
            if tool == 'hia_evaluate':
                return {'evaluation_receipt': self.ref('evaluation')}
            if tool == 'hia_adopt':
                return {}
            if tool in ('hia_describe', 'hia_read'):
                return {}
            raise AssertionError('unplanned static tool')

    recorder = SchemaRecorder()
    typ = session_type()
    session = object.__new__(typ)
    session.client, session.prefix, session.sequence = recorder, NAMESPACE, 0
    session.catalog_sha256 = catalog_sha
    session.profiles = {name: {'id': 'unissued-static-' + name, 'sha256': 'a' * 64}
                        for name in ('artifact', 'compiler', 'target', 'validation', 'lowering')}
    session.discovery = {'backend_profiles': [{'id': 'unissued-static-backend', 'sha256': 'b' * 64}]}
    session.context = None
    bind_workload(session, workload, workload_path, workload_pin, evidence.root)
    recorder.result('hia_describe', {'section': 'manifest'})
    recorder.result('hia_read', {'catalog_sha256': catalog_sha,
        'artifact': recorder.ref('manifest'), 'max_bytes': 65536})
    session.freeze(workload, budget=deepcopy(BUDGET))
    candidate = session.import_program(source.decode(), format='hia-asm.v1')
    core = session.verify(candidate)
    build = session.emit(candidate, receipts=[core['verification_receipt']])
    encoding = session.encoding(candidate, build)
    receipts = [core['verification_receipt'], encoding['verification_receipt']]
    evaluation = session.evaluate(build, build, receipts=receipts)
    recorder.result('hia_read', {'catalog_sha256': catalog_sha,
        'artifact': recorder.ref('measurements'), 'max_bytes': 65536})
    recorder.result('hia_read', {'catalog_sha256': catalog_sha,
        'artifact': recorder.ref('measurements'), 'max_bytes': 65536,
        'cursor': 'unissued-static-continuation-cursor'})
    recorder.result('hia_adopt', session.arguments(target_slot=TARGET_SLOT,
        expected_current={'generation': '0', 'epoch': '0'},
        candidate_artifact=build['native_artifact'],
        evaluation_receipt=evaluation['evaluation_receipt'], verification_receipts=receipts))
    # Reproduce the confirmed v2 schema error without dispatching an artifact.
    inline = deepcopy(next(x['arguments'] for x in recorder.records
                           if x['tool'] == 'hia_artifact' and x['arguments']['source']['kind'] == 'path'))
    inline['source'] = {'kind': 'utf8', 'text': workload_path.read_text()}
    try:
        validate(inline, tools['hia_artifact']['inputSchema'], 'historical_inline')
    except AgentRejected:
        inline_refused = True
    else:
        raise AssertionError('historical oversized inline was not rejected')
    templates = evidence.artifact('STATIC_TOOL_TEMPLATES.private.json', {
        'schema': 'hepta.pocket-six-f32-static-request-shapes.v1',
        'all_references_unissued': True, 'tool_dispatches': 0, 'records': recorder.records})
    report = {'schema': 'hepta.pocket-six-f32-pretorch-contract.v1',
        'passed': True, 'catalog_sha256': catalog_sha, 'templates': templates,
        'static_tool_request_count': len(recorder.records), 'owned_invocation_shapes': owned,
        'formal_workload': workload_pin, 'formal_cases': 3,
        'formal_snapshot_bytes': total, 'max_workload_buffer_bytes': MAX_WORKLOAD_BUFFER_BYTES,
        'wrapper_extent': maximum, 'historical_inline_refused_without_dispatch': inline_refused,
        'Core_assemblies': 1, 'Core_sha256': program.sha256,
        'host_CPU_seconds': time.process_time() - cpu,
        'wall_seconds': time.monotonic() - wall,
        'new_native_VM_model_Torch_calls': [0, 0, 0, 0], 'HIA_service_instances': 0,
        'actual_issued_references_authority_and_backend_limits_still_checked_by_service': True,
        'scope': 'request syntax, fixed data/extent and host Core assembly only; no execution authority'}
    evidence.artifact('PRETORCH_CONTRACT_RESULT.private.json', report)
    return {'workload': workload, 'path': workload_path, 'pin': workload_pin, 'report': report}
