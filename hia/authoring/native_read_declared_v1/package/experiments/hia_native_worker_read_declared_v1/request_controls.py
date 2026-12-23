"""Current c245 response-schema controls, after all retained request controls.

These are finite data-schema fixtures. They neither publish artifacts nor grant
any proof, target-execution, installation or whole-Worker authority.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import copy
from pathlib import Path
import struct
from experiments.hia_native_worker_read_declared_v1 import current_profile
from experiments.hia_native_worker_read_recovery_v1 import request_controls as retained
from experiments.hia_native_worker_read_recovery_v1.request_controls import terminal_modules, original_terminal_controls
PROFILE = 'hepta.hia.program.arm64-scalar-hia-lowering-object.v4'
RESPONSE_OWNER_PROFILE = 'response'
INDEPENDENT_VERIFY_ORDINAL = 7
CURRENT_EMIT_ORDINAL = 8
UNSUPPORTED_RESPONSE_ROLE = 4294967293
require = current_profile.require

def native_response_expectation(ordinal, schema_expected):
    """Keep the original response/verify owner split explicit in these controls."""
    require(type(ordinal) is int and ordinal in (INDEPENDENT_VERIFY_ORDINAL, CURRENT_EMIT_ORDINAL) and (type(schema_expected) is int) and (schema_expected in (0, 1)), 'current response fixture is outside the declared two-tool scope')
    return UNSUPPORTED_RESPONSE_ROLE if ordinal == INDEPENDENT_VERIFY_ORDINAL else schema_expected

def schema_response_fixtures():
    from hepta.hia_agent_contract import VERSION
    artifact = {'id': 'a-c245-fixture', 'sha256': 'b' * 64, 'uri': 'hia://artifacts/a-c245-fixture'}
    identity = {'id': 'schema-fixture', 'sha256': 'c' * 64}
    subject = {'kind': 'core', 'context': identity, 'target_profile': identity, 'candidate': artifact, 'candidate_core_sha256': 'd' * 64, 'base_program': None, 'base_core_sha256': None}
    obligation = {'id': 'source-fixture', 'statement': 'Data-schema fixture, without execution authority'}
    check = {'schema': 'hepta.hia.agent.proof-result.v1', 'claim': 'core_admission', 'status': 'proved', 'domain': 'source-only response-shape fixture', 'subject': subject, 'property': {'id': 'core_admission', 'statement': 'Fixture shape'}, 'profile': identity, 'validator': identity, 'assumptions': [obligation], 'checker': {'name': 'source-schema-fixture', 'method': 'core_admission', 'installation': {'worker_sha256': 'e' * 64, 'backend_sha256': 'f' * 64, 'catalog_sha256': current_profile.CATALOG['sha256']}, 'native_selection_sha256': '1' * 64, 'python': {'implementation': 'CPython', 'version': 'fixture'}, 'auxiliary_checker_sha256': None, 'solver': None}, 'unproved_obligations': [obligation], 'global_safety_proved': False, 'execution_authority_granted': False, 'assumptions_artifact': artifact, 'evidence_artifact': artifact}
    rows = []
    for target, object_format, hosted in (('arm64-apple-macos13', 'MACHO64', 'hepta.hia.program.macos-arm64-scalar-object-hosted.v1'), ('aarch64-linux-android', 'ELF64', 'hepta.hia.program.android-arm64-scalar-object-hosted.v1')):
        common = {'hosted_scalar_object_owner_profile': PROFILE, 'target_triple': target, 'object_format': object_format}
        verify = {'candidate': artifact, 'subject': {'kind': 'core'}, 'verification_receipt': artifact, 'checks': [check], 'adopted': False, **common}
        emit = {'candidate': artifact, 'native_artifact': artifact, 'build_receipt': artifact, 'backend_profile': identity, 'target_profile': identity, 'codegen_backend': 'hia-native-arm64', 'llvm_codegen_used': False, 'external_assembler_used': False, 'linker_used': False, 'native_execution_observed': False, 'adopted': False, 'hosted_scalar_object_profile': hosted, **common}
        for ordinal, result in ((7, verify), (8, emit)):
            positive = {'contract_version': VERSION, 'request_id': 'r-' + 'a' * 64, 'status': 'completed', 'result': result}
            label = str(ordinal) + ':' + target
            rows.append((label + ':v4', ordinal, copy.deepcopy(positive), 0))
            future = copy.deepcopy(positive)
            future['result']['hosted_scalar_object_owner_profile'] = PROFILE.removesuffix('4') + '5'
            rows.append((label + ':unlisted-v5', ordinal, future, 1))
            mismatched = copy.deepcopy(positive)
            mismatched['result']['object_format'] = 'ELF64' if object_format == 'MACHO64' else 'MACHO64'
            rows.append((label + ':wrong-target-format', ordinal, mismatched, 1))
    return rows

def role_controls(executables, log, catalog):
    from experiments.hia_native_worker_read_recovery_v1.build_stdio import process_call
    original = retained.role_controls(executables, log, catalog)
    require(original['calls'] == 30, 'retained complete request-role controls changed')
    item = executables['hia-agent-mcp-response-schema']
    records = []
    for label, ordinal, value, expected in schema_response_fixtures():
        native_expected = native_response_expectation(ordinal, expected)
        payload = struct.pack('<Q', ordinal) + catalog['sha256'].encode() + retained.wire(value)
        log.group = 'c245-response-schema:' + label
        result, row = process_call(Path(item['path']), item['image'], payload, log, sealed_input=True, arguments=())
        require((result.returncode, result.stdout, result.stderr) == (0, struct.pack('<Q', native_expected), b''), 'actual c245 response schema differs: ' + label)
        records.append({**row, 'fixture': label, 'schema_data_expected': expected, 'expected': native_expected, 'owner_profile': RESPONSE_OWNER_PROFILE, 'schema_admission_available': ordinal == CURRENT_EMIT_ORDINAL, 'comparison_passed': True})
    require(len(records) == 12, 'c245 response schema control inventory differs')
    return {**original, 'retained_calls': original['calls'], 'current_response_schema_calls': len(records), 'current_hia_emit_schema_calls': 6, 'independent_verify_owner_unavailable_calls': 6, 'hia_verify_output_schema_qualified': False, 'calls': original['calls'] + len(records), 'records': original['records'] + records, 'current_v4_hia_emit_schema_controls_passed': True, 'independent_verify_owner_refusals_passed': True, 'schema_fixtures_grant_execution_authority': False}
