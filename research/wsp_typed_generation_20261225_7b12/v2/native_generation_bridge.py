# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Native control proposals through the existing durable owned-slot API.

The host verifies source, slot and original request identities. HIA computes the
bounded state proposal. Neither an accepted word nor this object grants model
publication or creates a new effect supervisor.
"""
from copy import deepcopy
import inspect
from pathlib import Path
import time

from generation_contract import TARGET, decode, word
from owned_patch_bridge import COMPILER, canonical, digest, physical_store
from snapshot_contract import need, pin
from weight_runtime.generation import GenerationPending

NAMESPACE = 'wsp-weight-generation-20261225-7b12-v2'
SLOT = NAMESPACE + '/control'
ORIGIN_TABLE = 'wsp_typed_generation_origin_v1'


def initialize_origin(service, compiler_files, protocol):
    """Only a genuinely unused isolated service can establish this new origin."""
    value = {'schema': 'hepta.weight-generation-native-origin.v1',
             'physical_store': physical_store(service), 'compiler': COMPILER,
             'compiler_files_sha256': digest(compiler_files), 'protocol': deepcopy(protocol),
             'target_slot': SLOT}
    with service.store.transaction():
        exists = service.store.db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (ORIGIN_TABLE,)).fetchone()
        need(exists is None, 'an existing origin must be observed, never initialized again')
        for table in ('contexts', 'requests', 'slots', 'versions', 'leases'):
            need(service.store.db.execute('SELECT COUNT(*) FROM ' + table).fetchone()[0] == 0,
                 'new native origin requires an unused service')
        need(service.store.db.execute(
            "SELECT COUNT(*) FROM artifacts WHERE kind NOT IN ('profile','discovery')").fetchone()[0] == 0,
             'executable artifacts cannot predate this new origin')
        need(service.store.db.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name LIKE 'hia_owned_%'").fetchone()[0] == 0,
             'existing ownership cannot be assigned a new origin')
        service.store.db.execute('CREATE TABLE ' + ORIGIN_TABLE +
                                 ' (id INTEGER PRIMARY KEY CHECK(id=1),body BLOB NOT NULL)')
        service.store.db.execute('INSERT INTO ' + ORIGIN_TABLE + ' VALUES(1,?)', (canonical(value),))
    return value


class NativeGenerationBridge:
    def __init__(self, service, *, compiler_root, compiler_files, source, qualification,
                 protocol, implementation_sha256):
        self.service = service
        self.compiler_root = Path(compiler_root).resolve(strict=True)
        self.compiler_files = deepcopy(compiler_files)
        need(type(compiler_files) is dict and len(compiler_files) == 523
             and sum(p.endswith('.py') for p in compiler_files) == 324,
             'original 324-source and 199-resource compiler closure required')
        need(type(source) is bytes and 0 < len(source) <= 65536, 'bounded exact HIA source required')
        self.source = source
        self.code = deepcopy(qualification)
        fields = {'slot', 'current', 'artifact', 'context', 'source', 'compiler', 'origin',
                  'core_receipt', 'encoding_receipt', 'evaluation_receipt', 'adoption_receipt'}
        need(type(self.code) is dict and set(self.code) == fields
             and self.code['slot'] == SLOT and self.code['source'] == pin(source)
             and self.code['compiler'] == COMPILER, 'complete new scalar qualification required')
        current = self.code['current']
        need(type(current) is dict and set(current) == {'generation', 'epoch'}
             and all(type(x) is str and x.isdecimal() and str(int(x)) == x for x in current.values()),
             'canonical original native generation and epoch required')
        need(type(implementation_sha256) is str and len(implementation_sha256) == 64
             and set(implementation_sha256) <= set('0123456789abcdef'), 'complete implementation identity required')
        self.binding = {'schema': 'hepta.weight-generation-owned-code.v1',
            'physical_store': physical_store(service), 'compiler': COMPILER,
            'compiler_files_sha256': digest(compiler_files), 'code': deepcopy(self.code),
            'protocol': deepcopy(protocol), 'implementation_sha256': implementation_sha256,
            'source': pin(source), 'production_authority': False}
        self.binding_sha256 = digest(self.binding)
        self.cost = {'guard_attempts': 0, 'guard_returns': 0, 'source_bytes_hashed': 0,
                     'Core_assembly_attempts': 0, 'Core_assembly_returns': 0,
                     'host_CPU_seconds': 0.0, 'host_wall_seconds': 0.0}
        self._guard()
        self.owner_name = NAMESPACE + '/owner/' + self.binding_sha256
        self.owner = service.owned_slot_leases(self.owner_name, self.binding)

    def _guard(self):
        cpu, wall = time.process_time(), time.monotonic()
        self.cost['guard_attempts'] += 1
        try:
            need(digest(self.binding) == self.binding_sha256
                 and self.code == self.binding['code'] and pin(self.source) == self.binding['source'],
                 'native proposal binding changed')
            need(physical_store(self.service) == self.binding['physical_store'],
                 'copied or replaced native journals are forensic only')
            need(Path(inspect.getfile(type(self.service))).resolve() ==
                 self.compiler_root / 'hepta/hia_agent_service.py', 'exact configured source service required')
            expected_origin = {'schema': 'hepta.weight-generation-native-origin.v1',
                'physical_store': self.binding['physical_store'], 'compiler': COMPILER,
                'compiler_files_sha256': self.binding['compiler_files_sha256'],
                'protocol': self.binding['protocol'], 'target_slot': SLOT}
            rows = self.service.store.db.execute('SELECT body FROM ' + ORIGIN_TABLE).fetchall()
            need(len(rows) == 1 and rows[0]['body'] == canonical(expected_origin)
                 and self.code['origin'] == expected_origin, 'original source origin differs')
            files = sorted(p.relative_to(self.compiler_root).as_posix()
                           for p in self.compiler_root.rglob('*') if p.is_file()
                           and '__pycache__' not in p.relative_to(self.compiler_root).parts)
            need(files == sorted(self.compiler_files), 'compiler closure changed')
            for name, expected in self.compiler_files.items():
                path = self.compiler_root / name
                need(not path.is_symlink(), 'compiler path is a symlink')
                raw = path.read_bytes()
                self.cost['source_bytes_hashed'] += len(raw)
                need(pin(raw) == expected, 'compiler source or resource changed')
            need(digest(self.compiler_files) == self.binding['compiler_files_sha256'],
                 'compiler manifest changed')
            adoption, _ = self.service.store.get_json(self.code['adoption_receipt'], kind='adoption-receipt')
            need(adoption['target_slot'] == SLOT and adoption['context'] == self.code['context']
                 and adoption['current'] == self.code['current']
                 and adoption['active_artifact'] == self.code['artifact']
                 and adoption['evaluation_receipt'] == self.code['evaluation_receipt']
                 and adoption['verification_receipts'] == [self.code['core_receipt'], self.code['encoding_receipt']],
                 'original code adoption differs')
            _, metadata, program = self.service._native(self.code['artifact'], self.code['context'])
            from hepta.hia_agent_assembly import assemble_program
            self.cost['Core_assembly_attempts'] += 1
            core = assemble_program(self.source)
            self.cost['Core_assembly_returns'] += 1
            need(core.canonical_bytes == program.canonical_bytes,
                 'native retained Core differs from the exact reducer source')
            for field, claim in (('core_receipt', 'core_admission'), ('encoding_receipt', 'encoding_check')):
                receipt = self.service._verification(self.code[field], self.code['context'], metadata['candidate'])
                need([v['claim'] for v in receipt['checks']] == [claim]
                     and all(v['status'] == 'proved' for v in receipt['checks']),
                     'original native qualification claim differs')
            self.cost['guard_returns'] += 1
        finally:
            self.cost['host_CPU_seconds'] += time.process_time() - cpu
            self.cost['host_wall_seconds'] += time.monotonic() - wall

    def propose(self, arguments, *, request_id, request_sha256, owner_sha256):
        self._guard()
        need(type(arguments) in (list, tuple) and len(arguments) == 3,
             'three complete u64 arguments required')
        arguments = [word(x) for x in arguments]
        need(type(request_id) is str and 1 <= len(request_id) <= 128 and request_id.isascii()
             and all(c.isalnum() or c in '_.-' for c in request_id), 'original session request ID required')
        for value in (request_sha256, owner_sha256):
            need(type(value) is str and len(value) == 64 and set(value) <= set('0123456789abcdef'),
                 'full original request and model-owner identity required')
        context = {'request_id': request_id, 'request_sha256': request_sha256,
                   'model_owner_sha256': owner_sha256, 'arguments': arguments}
        key = 'control/' + digest(context)
        acquire_key, call_key = key + '/lease', key + '/invoke'
        with self.service.store.lock:
            acquisition = self.service.store.db.execute(
                'SELECT request_id FROM hia_owned_leases_v1 WHERE owner=? AND request_id=?',
                (self.owner_name, acquire_key)).fetchone()
            call = self.service.store.db.execute(
                'SELECT state FROM hia_owned_lease_calls_v1 WHERE owner=? AND request_id=?',
                (self.owner_name, call_key)).fetchone()
        replay = acquisition is not None
        if replay and (call is None or call['state'] != 'complete'):
            raise GenerationPending('original_native_control_unresolved')
        if not replay:
            need(call is None, 'orphaned control invocation record')
            self.owner.acquire(acquire_key, SLOT,
                expected_generation=self.code['current']['generation'], expected_artifact=self.code['artifact'])
        response = self.owner.invoke(acquire_key, call_key, TARGET, arguments)
        need(type(response) is dict and response.get('status') == 'returned'
             and response.get('termination_confirmed') is True
             and response.get('artifact') == self.code['artifact']
             and response.get('generation') == self.code['current']['generation']
             and type(response.get('values')) is list and len(response['values']) == 1
             and not response.get('buffers'), 'complete original scalar native return required')
        decoded = decode(response['values'][0])
        release = self.owner.release(acquire_key)
        need(release.get('released') is True, 'original control lease release is unconfirmed')
        return {'schema': 'hepta.weight-generation-native-proposal.v1',
            'context': context, 'owner_binding_sha256': self.binding_sha256,
            'native_response': response, 'release': release, 'decoded': decoded,
            'new_native_calls': 0 if replay else 1, 'terminal_replay': replay,
            'execution_permit': False, 'production_authority': False}

    def observe(self):
        self._guard()
        return type(self.owner).observe(self.service, self.owner_name, self.binding)

    def detach(self):
        """Original owner closes; pending calls remain held by its existing API."""
        self._guard()
        result = self.owner.close()
        if result.get('closed') is not True:
            raise GenerationPending('native_control_owner_close_unresolved')
        return result
