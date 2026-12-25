# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One-shot scalar calls through existing HIA code leases, with cold observation.

An incomplete original call is never reissued. A complete retained call may be
consumed by its still-pending owner transaction without another native process.
"""
import json
import os
from pathlib import Path
import resource
import sys
import time
from transition_contract import TARGET, word, decode

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'root_lottery_v1'))
from bundle_contract import canonical, digest, pin


class Unresolved(RuntimeError):
    pass


class ScalarLeaseBridge:
    def __init__(self, runtime, qualification, output, save, *, fault=None):
        self.runtime = Path(runtime).resolve(strict=True)
        self.qualification = qualification
        self.output = Path(output).resolve(strict=True)
        self.save = save
        self.fault = fault or (lambda phase: None)
        self.completed_new_calls = 0
        self.observed_original_calls = 0
        sys.path.insert(0, str(self.runtime / 'compiler_62649'))
        from hepta.hia_agent_service import HIAAgentService
        self.service_type = HIAAgentService
        self.verify_identity()

    def verify_identity(self):
        path = Path(self.qualification['path'])
        raw = path.read_bytes()
        if path.is_symlink() or pin(raw) != self.qualification['pin']:
            raise ValueError('scalar qualification identity changed')
        q = json.loads(raw)
        if (q.get('completed') is not True or q.get('lease_released') is not True or
                q.get('parameter_owner_authority') is not False or q.get('target') != TARGET or
                q.get('signature') != {'parameters': ['u64', 'u64', 'u64'], 'results': ['u32']}):
            raise ValueError('qualified scalar trajectory code and original lease are required')
        self.q = q
        return q

    def _identity(self, arguments, binding):
        if type(arguments) is not list or len(arguments) != 3:
            raise ValueError('closed three-u64 invocation required')
        values = [word(x) for x in arguments]
        if type(binding) is not dict or set(binding) != {'owner', 'bundle', 'request_sha256', 'implementation'}:
            raise ValueError('complete typed owner request binding required')
        for value in binding.values():
            if type(value) is not str or len(value) != 64 or any(c not in '0123456789abcdef' for c in value):
                raise ValueError('lowercase full identity digest required')
        q = self.verify_identity()
        intent = {'schema': 'hepta-lottery-trajectory-native-intent-v1',
            'arguments': values, 'binding': binding, 'qualification': self.qualification['pin'],
            'function': TARGET, 'native_artifact': q['native_artifact'],
            'target_slot': q['target_slot'], 'native_calls_range': [0, 1]}
        return intent, self.output / digest(intent)

    @staticmethod
    def _read(path):
        if path.is_symlink() or not path.is_file():
            raise Unresolved('original native record is absent or not a regular file')
        return json.loads(path.read_bytes())

    def observe(self, arguments, binding):
        intent, directory = self._identity(arguments, binding)
        if self._read(directory / 'INTENT.json') != intent:
            raise Unresolved('original invocation identity differs')
        lease = self._read(directory / 'LEASE.json')
        dispatch = self._read(directory / 'DISPATCH.json')
        invocation = self._read(directory / 'INVOCATION.json')
        release = self._read(directory / 'RELEASE.json')
        done = self._read(directory / 'COMPLETION.json')
        if (dispatch != {'intent_sha256': digest(intent), 'lease': lease,
                         'native_calls_range': [0, 1]} or
                lease.get('artifact') != self.q['native_artifact'] or
                lease.get('slot') != self.q['target_slot'] or
                invocation.get('artifact') != lease['artifact'] or
                invocation.get('generation') != lease['generation'] or
                invocation.get('status') != 'returned' or invocation.get('termination_confirmed') is not True or
                type(invocation.get('values')) is not list or len(invocation['values']) != 1 or
                release != {'released': True, 'generation': lease['generation'], 'artifact_retained': True} or
                done.get('completed') is not True or done.get('intent_sha256') != digest(intent) or
                done.get('invocation') != pin((directory / 'INVOCATION.json').read_bytes()) or
                done.get('release') != pin((directory / 'RELEASE.json').read_bytes())):
            raise Unresolved('original native return and lease release are not jointly confirmed')
        value = invocation['values'][0]
        decode(value)
        self.observed_original_calls += 1
        return {'value': value, 'intent_sha256': digest(intent), 'lease': lease,
                'invocation': done['invocation'], 'release': done['release'],
                'completion': pin((directory / 'COMPLETION.json').read_bytes()),
                'native_calls_range': [1, 1], 'original_call_observation_only': True}

    def invoke_once(self, arguments, binding):
        intent, directory = self._identity(arguments, binding)
        if directory.exists():
            # Reopening an original incomplete directory is observation only.
            return self.observe(arguments, binding)
        directory.mkdir(mode=0o700)
        fd = os.open(directory.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        self.save(directory / 'INTENT.json', intent)
        self.fault('after_native_intent')
        service = self.service_type(self.q['state_root'], artifact_roots=(self.q['artifact_root'],))
        lease = invocation = release = None
        dispatched = False
        start, wall = time.process_time_ns(), time.monotonic_ns()
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        try:
            lease = service.acquire_slot(self.q['target_slot'])
            if lease['artifact'] != self.q['native_artifact']:
                raise Unresolved('active code generation differs from the frozen trajectory image')
            self.save(directory / 'LEASE.json', lease)
            self.save(directory / 'DISPATCH.json', {'intent_sha256': digest(intent),
                'lease': lease, 'native_calls_range': [0, 1]})
            dispatched = True
            invocation = service.invoke_lease(lease, TARGET, intent['arguments'])
            self.save(directory / 'INVOCATION.json', invocation)
            self.fault('after_native_return')
        finally:
            try:
                safe_to_release = not dispatched or (invocation is not None and
                                                    invocation.get('termination_confirmed') is True)
                if lease is not None and safe_to_release:
                    release = service.release_slot(lease)
                    self.save(directory / 'RELEASE.json', release)
                elif lease is not None:
                    self.save(directory / 'RELEASE_UNKNOWN.json', {'lease': lease,
                        'reason': 'original dispatched child termination is unconfirmed',
                        'released': False, 'automatic_retry': False})
            finally:
                service.close()
                after = resource.getrusage(resource.RUSAGE_CHILDREN)
                returned = (invocation is not None and invocation.get('status') == 'returned' and
                            invocation.get('termination_confirmed') is True)
                released = release is not None and release.get('released') is True
                self.save(directory / 'COMPLETION.json', {'intent_sha256': digest(intent),
                    'completed': returned and released,
                    'invocation': pin((directory / 'INVOCATION.json').read_bytes()) if invocation is not None else None,
                    'release': pin((directory / 'RELEASE.json').read_bytes()) if release is not None else None,
                    'native_calls_range': [1, 1] if returned else [0, 1],
                    'self_CPU_ns': time.process_time_ns() - start,
                    'wall_ns': time.monotonic_ns() - wall,
                    'children_CPU_seconds': after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
                    'pure_native_CPU_ns': None})
        result = self.observe(arguments, binding)
        self.completed_new_calls += 1
        result['original_call_observation_only'] = False
        self.fault('after_native_completion')
        return result
