# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Typed P321 adapter over the unchanged 4c owned-slot API.

The caller retains its request before calling this object. A prior incomplete
acquisition is observation-only; a terminal call can be read again without
executing. This host adapter does not grant model or production authority.
"""
from copy import deepcopy
import hashlib
import inspect
import json
import os
from pathlib import Path
import stat
import time
from snapshot_contract import (PatchPlan, make_patch_plan, parse_snapshot, pin,
                               verify_native_output, need)


COMPILER = '4c1b7b8775acbbf4d68b36a42a313bb3a362e7a3'
KERNEL = {'bytes': 8720,
          'sha256': '71b61f0b1e3b99183e7543f688ea76056ef1d58e0ffff5fc01cbb32b8bf61e7d'}
NAMESPACE = 'wsp-f32-six-generation-20261225-7b12-v3'
TARGET_SLOT = NAMESPACE + '/patch-operator'
CODE_OWNER = NAMESPACE + '/patch-owner'
OPERATIONS = ('forward', 'inverse', 'stale_forward')
ORIGINS = 'wsp_pocket_six_f32_native_origin_v1'


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


class Unresolved(RuntimeError):
    pass


def physical_store(service):
    root = Path(service.store.root)
    database = Path(service.store.database)
    need(not root.is_symlink() and not database.is_symlink(), 'original service paths required')
    a, b = root.stat(), database.stat()
    need(stat.S_ISDIR(a.st_mode) and stat.S_ISREG(b.st_mode)
         and a.st_uid == b.st_uid == os.geteuid()
         and not (a.st_mode | b.st_mode) & 0o022
         and (b.st_dev, b.st_ino) == service.store.database_identity,
         'original private physical service store required')
    return {'root': str(root.resolve(strict=True)), 'root_device': a.st_dev,
            'root_inode': a.st_ino, 'database': str(database.resolve(strict=True)),
            'database_device': b.st_dev, 'database_inode': b.st_ino}


def initialize_native_origin(service, source_protocol, compiler_files):
    """Record the new physical journal before discovery/context/admission.

    The frozen launcher must create its private directory with exist_ok=False.
    This never converts an old/missing request into absence. A journal with
    existing contexts, requests, slots or ownership refuses initialization.
    """
    origin = {'schema': 'hepta.pocket-six-f32-new-native-origin.v1',
              'physical_store': physical_store(service), 'compiler': COMPILER,
              'compiler_files_sha256': digest(compiler_files),
              'source_protocol': deepcopy(source_protocol), 'target_slot': TARGET_SLOT}
    with service.store.transaction():
        exists = service.store.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                                          (ORIGINS,)).fetchone()
        if exists is not None:
            rows = service.store.db.execute('SELECT body FROM ' + ORIGINS).fetchall()
            need(len(rows) == 1 and rows[0]['body'] == canonical(origin),
                 'original physical native-origin differs; copied journals cannot execute')
            return deepcopy(origin)
        for table in ('contexts', 'requests', 'slots', 'versions', 'leases'):
            need(service.store.db.execute('SELECT COUNT(*) FROM ' + table).fetchone()[0] == 0,
                 'only a newly created unused Runtime journal can establish this origin')
        # HIAAgentService.__init__ eagerly retains its source-bound discovery
        # projection. No public tool request or executable artifact may predate
        # the new origin, but those constructor artifacts necessarily do.
        need(service.store.db.execute("SELECT COUNT(*) FROM artifacts WHERE kind NOT IN ('profile','discovery')").fetchone()[0] == 0,
             'only constructor profile/discovery artifacts may predate the new origin')
        need(service.store.db.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name LIKE 'hia_owned_%'").fetchone()[0] == 0,
             'preexisting owned sessions cannot be rebound')
        service.store.db.execute('CREATE TABLE ' + ORIGINS + ' (id INTEGER PRIMARY KEY CHECK(id=1),body BLOB NOT NULL)')
        service.store.db.execute('INSERT INTO ' + ORIGINS + ' VALUES(1,?)', (canonical(origin),))
    return deepcopy(origin)


class OwnedPatchBridge:
    def __init__(self, service, *, compiler_root, compiler_files, source_protocol,
                 kernel_source, code_qualification, plan, load_profile_sha256,
                 quality_contract_sha256, implementation_sha256):
        need(type(plan) is PatchPlan, 'prepared complete six-tensor plan required')
        # Reconstruct the typed plan. A caller-created dataclass is not evidence.
        verified = make_patch_plan(plan.parent.raw, plan.candidate.raw,
            pin(plan.parent.raw), pin(plan.candidate.raw), plan.allowed_words)
        need(plan == verified, 'plan fields do not describe its exact snapshots')
        self.plan = verified
        self.service = service
        self.compiler_root = Path(compiler_root).resolve(strict=True)
        self.compiler_files = deepcopy(compiler_files)
        need(type(compiler_files) is dict and len(compiler_files) == 523
             and sum(name.endswith('.py') for name in compiler_files) == 324,
             'complete original 324 Python sources plus 199 resource/marker files required')
        self.source_protocol = deepcopy(source_protocol)
        need(pin(kernel_source) == KERNEL, 'qualified P321 source changed')
        self.kernel_source = kernel_source
        need(Path(inspect.getfile(type(service))).resolve() ==
             self.compiler_root / 'hepta/hia_agent_service.py',
             'service was not loaded from the selected exact source closure')
        for value in (load_profile_sha256, quality_contract_sha256, implementation_sha256):
            need(type(value) is str and len(value) == 64
                 and all(c in '0123456789abcdef' for c in value), 'complete contract digest required')
        q = deepcopy(code_qualification)
        need(type(q) is dict and set(q) == {'slot', 'current', 'artifact', 'source',
             'compiler', 'context', 'core_receipt', 'encoding_receipt', 'evaluation_receipt',
             'adoption_receipt', 'native_origin'}
             and q['slot'] == TARGET_SLOT and q['source'] == KERNEL and q['compiler'] == COMPILER
             and type(q['current']) is dict and set(q['current']) == {'generation', 'epoch'}
             and type(q['current']['generation']) is str and q['current']['generation'].isdigit()
             and type(q['current']['epoch']) is str and q['current']['epoch'].isdigit(),
             'new qualified code slot identity required')
        self.code = q
        self.binding = {'schema': 'hepta.pocket-six-f32-owned-code-session.v1',
            'physical_store': physical_store(service), 'source_protocol': deepcopy(source_protocol),
            'compiler': COMPILER, 'compiler_files_sha256': digest(self.compiler_files),
            'code_qualification': q, 'patch_plan': verified.identity(),
            'load_profile_sha256': load_profile_sha256,
            'quality_contract_sha256': quality_contract_sha256,
            'implementation_sha256': implementation_sha256,
            'scope': 'isolated-original-head-six-factor-development-only',
            'production_authority': False}
        self.binding_sha256 = digest(self.binding)
        self.host_guard_costs = {'guard_attempts': 0, 'guard_returns': 0,
            'source_bytes_hashed': 0, 'Core_assembly_attempts': 0, 'Core_assembly_returns': 0,
            'CPU_seconds': 0.0, 'wall_seconds': 0.0,
            'already_in_whole_host_cost': True, 'new_native_calls': 0}
        self._guard()
        # A new session is intentionally created only on its new physical store.
        # A copied old DB fails the immutable physical-store binding here.
        self.owner_name = CODE_OWNER + '/' + digest(self.binding)
        self.owner = service.owned_slot_leases(self.owner_name, self.binding)

    def _guard(self):
        started_cpu, started_wall = time.process_time(), time.perf_counter()
        self.host_guard_costs['guard_attempts'] += 1
        try:
            self._guard_body()
            self.host_guard_costs['guard_returns'] += 1
        finally:
            self.host_guard_costs['CPU_seconds'] += time.process_time() - started_cpu
            self.host_guard_costs['wall_seconds'] += time.perf_counter() - started_wall

    def _guard_body(self):
        need(digest(self.binding) == self.binding_sha256, 'immutable code-owner binding changed')
        need(physical_store(self.service) == self.binding['physical_store'],
             'physical code owner changed')
        expected_origin = {'schema': 'hepta.pocket-six-f32-new-native-origin.v1',
            'physical_store': self.binding['physical_store'], 'compiler': COMPILER,
            'compiler_files_sha256': self.binding['compiler_files_sha256'],
            'source_protocol': self.source_protocol, 'target_slot': TARGET_SLOT}
        need(self.code['native_origin'] == expected_origin, 'qualified original physical store differs')
        rows = self.service.store.db.execute('SELECT body FROM ' + ORIGINS).fetchall()
        need(len(rows) == 1 and rows[0]['body'] == canonical(expected_origin),
             'original native-origin differs; copied journals are forensic only')
        actual = sorted(str(p.relative_to(self.compiler_root))
                        for p in self.compiler_root.rglob('*') if p.is_file()
                        and '__pycache__' not in p.relative_to(self.compiler_root).parts)
        need(actual == sorted(self.compiler_files), 'compiler file closure changed')
        for name, expected in self.compiler_files.items():
            path = self.compiler_root / name
            need(not path.is_symlink(), 'compiler resource is a symlink: ' + name)
            raw = path.read_bytes()
            self.host_guard_costs['source_bytes_hashed'] += len(raw)
            need(pin(raw) == expected,
                 'compiler source changed: ' + name)
        need(digest(self.compiler_files) == self.binding['compiler_files_sha256']
             and self.code == self.binding['code_qualification']
             and self.plan.identity() == self.binding['patch_plan'], 'frozen code session changed')
        adoption, _ = self.service.store.get_json(self.code['adoption_receipt'], kind='adoption-receipt')
        need(adoption['target_slot'] == TARGET_SLOT
             and adoption['context'] == self.code['context']
             and adoption['current'] == self.code['current']
             and adoption['active_artifact'] == self.code['artifact']
             and adoption['evaluation_receipt'] == self.code['evaluation_receipt']
             and adoption['verification_receipts'] == [self.code['core_receipt'], self.code['encoding_receipt']],
             'retained official code adoption differs from the selected session')
        _image, metadata, program = self.service._native(self.code['artifact'], self.code['context'])
        # The service retains canonical Core, whose input SHA is not the HIA
        # text SHA. Bind the actual retained Core to the exact original text by
        # its unchanged source assembler; do not confuse those two identities.
        from hepta.hia_agent_assembly import assemble_program
        need(pin(self.kernel_source) == KERNEL, 'original kernel text changed')
        self.host_guard_costs['Core_assembly_attempts'] += 1
        assembled = assemble_program(self.kernel_source)
        self.host_guard_costs['Core_assembly_returns'] += 1
        need(assembled.canonical_bytes == program.canonical_bytes,
             'retained native program differs from the exact original P321 source')
        for name, claim in [('core_receipt', 'core_admission'), ('encoding_receipt', 'encoding_check')]:
            proof = self.service._verification(self.code[name], self.code['context'], metadata['candidate'])
            need([row['claim'] for row in proof['checks']] == [claim]
                 and all(row['status'] == 'proved' for row in proof['checks']),
                 'retained code qualification lacks its exact proved claim')

    def _keys(self, operation):
        need(operation in OPERATIONS, 'closed transform operation required')
        return 'six-factors/' + operation, 'six-factors/' + operation + '/invoke'

    def _input(self, operation, forward_artifact):
        if operation == 'forward':
            need(forward_artifact is None, 'forward source is the frozen parent snapshot')
            return self.plan.forward, self.plan.parent.payload, 0
        # Inverse and stale-preimage qualification consume actual retained native
        # forward bytes, rather than substituting the expected candidate array.
        raw, metadata = self.service.store.get(forward_artifact, kind='pocket-six-f32-native-snapshot.v1')
        need(metadata == {'session_sha256': digest(self.binding), 'operation': 'forward',
                          'snapshot': self.plan.candidate.identity()},
             'retained forward snapshot belongs to another session')
        actual = parse_snapshot(raw, pin(self.plan.candidate.raw))
        need(actual.raw == self.plan.candidate.raw, 'retained forward snapshot differs')
        return ((self.plan.inverse, actual.payload, 0) if operation == 'inverse'
                else (self.plan.forward, actual.payload, 13))

    def apply(self, operation, *, forward_artifact=None):
        """One new owned call, or exact terminal replay; never retry pending work."""
        self._guard()
        acquire_key, call_key = self._keys(operation)
        patch, before, wanted_status = self._input(operation, forward_artifact)
        need(operation != 'stale_forward' or bool(self.plan.records),
             'a stale preimage requires a nonzero frozen edit')
        arguments = [{'bytes_hex': patch.hex()}, {'bytes_hex': before.hex()}]
        # Reading the original fixed schema does not create authority. It stops
        # a prior acquired-but-unrecorded invocation being silently dispatched.
        with self.service.store.lock:
            acquisition = self.service.store.db.execute(
                'SELECT request_id FROM hia_owned_leases_v1 WHERE owner=? AND request_id=?',
                (self.owner_name, acquire_key)).fetchone()
            call = self.service.store.db.execute(
                'SELECT state FROM hia_owned_lease_calls_v1 WHERE owner=? AND request_id=?',
                (self.owner_name, call_key)).fetchone()
        replay = acquisition is not None
        if replay:
            if call is None or call['state'] != 'complete':
                raise Unresolved('original acquisition is incomplete; observe and retain its lease')
        else:
            need(call is None, 'orphaned invocation record')
            self.owner.acquire(acquire_key, TARGET_SLOT,
                expected_generation=self.code['current']['generation'],
                expected_artifact=self.code['artifact'])
        # OwnedSlotLeases commits its pending intent before its native child.
        # Exceptions deliberately leave that original owner in charge.
        response = self.owner.invoke(acquire_key, call_key, 'patch_f32', arguments)
        need(type(response) is dict and response.get('status') == 'returned'
             and response.get('termination_confirmed') is True
             and response.get('values') == [wanted_status]
             and response.get('generation') == self.code['current']['generation']
             and response.get('artifact') == self.code['artifact'], 'native terminal result differs')
        buffers = response.get('buffers')
        need(type(buffers) is list and len(buffers) == 2
             and [(x.get('argument'), x.get('kind')) for x in buffers] == [(0, 'readbuf'), (1, 'mutbuf')],
             'native complete buffer result required')
        after_patch, _ = self.service.store.get(buffers[0]['artifact'])
        after, _ = self.service.store.get(buffers[1]['artifact'])
        need(after_patch == patch, 'native read-only patch changed')
        if operation == 'stale_forward':
            need(after == before, 'native preimage refusal changed private payload')
            raw = self.plan.parent.header + after
            snapshot = self.plan.candidate
        else:
            raw = verify_native_output(self.plan, after_patch, after,
                                       inverse=(operation == 'inverse'))
            snapshot = self.plan.parent if operation == 'inverse' else self.plan.candidate
        metadata = {'session_sha256': digest(self.binding), 'operation': operation,
                    'snapshot': snapshot.identity()}
        with self.service.store.transaction():
            retained = self.service.store.put(raw, 'pocket-six-f32-native-snapshot.v1', metadata)
        # Complete output validation is separate from the original terminal call
        # commit. If validation/storage fails, no candidate is published.
        released = self.owner.release(acquire_key)
        need(released.get('released') is True, 'original code lease release unconfirmed')
        return {'schema': 'hepta.pocket-six-f32-native-transform.v1',
                'session_sha256': digest(self.binding), 'operation': operation,
                'code_owner': self.owner_name,
                'acquisition_request': acquire_key, 'invocation_request': call_key,
                'native_response': response, 'native_snapshot': retained,
                'snapshot': snapshot.identity(), 'release': released,
                'terminal_replay': replay, 'new_native_calls': 0 if replay else 1,
                'model_quality_or_publication': False}

    def observe(self):
        self._guard()
        return type(self.owner).observe(self.service, self.owner_name, self.binding)

    def close(self):
        self._guard()
        expected = {self._keys(operation)[0]: {'target_slot': TARGET_SLOT,
                    'expected_generation': self.code['current']['generation'],
                    'expected_artifact': self.code['artifact']} for operation in OPERATIONS}
        return type(self.owner).close_existing(self.service, self.owner_name, self.binding,
                                               expected_acquisitions=expected)
