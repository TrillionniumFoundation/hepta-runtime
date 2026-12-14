#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run actual B3-compiled wait components with explicit private effect fixtures.

This development gate proves typed timeout semantics and the actual HIA
gateway/body/preflight/binding/execution/finish/completion continuation chain.
Configuration, status-operation completion, clock and audit transport endpoints
are controlled inputs. It does not replace the retained installed/public gates
or transfer the compiler's missing complete-cold qualification.
"""
import argparse
import ctypes
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import struct
import sys
import traceback

INVALID, SHORT, CALL, GROW, DELIVERY = 0xffffffff, 0xfffffffe, 0xfffffff0, 0xffffffd0, 0xffffffcd
FIRST_ERROR = 0xffff0000
COMPILER_SHA = 'cb47c1688d72db1fa8ea6867629125a7a2332ae7af3a3135904175c891c4fc03'
MAXIMUM = (1 << 64) - 1
ACK = {'gateway': b'PJOWGA01', 'body': b'PJOWBA01', 'preflight': b'PJOGA001',
       'execution': b'PJOXOA01', 'finish': b'PJOFSA01'}


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *values)


def word(raw, at):
    return struct.unpack_from('<Q', raw, at)[0]


def changed(raw, at, value):
    result = bytearray(raw)
    struct.pack_into('<Q', result, at, value)
    return bytes(result)


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'), sort_keys=True).encode()


def message(payload=b'', status=0, magic=b'HRCFGM01'):
    return magic + words(status, 0, len(payload)) + payload


class Inputs:
    def __init__(self):
        self.files = {}

    def read(self, path):
        path = Path(path).absolute()
        assert path.resolve(strict=True) == path and path.is_file() and not path.is_symlink()
        before = path.stat()
        raw = path.read_bytes()
        after = path.stat()
        assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        assert path not in self.files or self.files[path] == raw
        self.files[path] = raw
        return raw

    def recheck(self):
        for path, raw in tuple(self.files.items()):
            assert self.read(path) == raw


class Buffer:
    """Both boundaries are inaccessible pages; source is separately checked."""
    def __init__(self, size):
        assert 0 <= size <= 16 << 20
        self.size = size
        page = mmap.PAGESIZE
        usable = (size + page - 1) // page * page
        self.mapping = mmap.mmap(-1, usable + 2 * page, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
        base = ctypes.addressof(ctypes.c_char.from_buffer(self.mapping))
        libc = ctypes.CDLL(None)
        libc.mprotect.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
        assert libc.mprotect(base, page, 0) == libc.mprotect(base + page + usable, page, 0) == 0
        self.address = base + page + usable - size

    def read(self, size=None, at=0):
        size = self.size if size is None else size
        assert 0 <= at <= at + size <= self.size
        return ctypes.string_at(self.address + at, size)

    def grow(self, size):
        assert self.size < size <= 16 << 20
        result = Buffer(size)
        if self.size:
            ctypes.memmove(result.address, self.address, self.size)
        self.close()
        return result

    def close(self):
        self.mapping.close()


class Image:
    """Diagnostic sealed RX image; it grants no production compiler admission."""
    def __init__(self, row, inputs):
        source = inputs.read(row['source'])
        image = inputs.read(row['image'])
        receipt_path = Path(row['compile_receipt'])
        receipt = json.loads(inputs.read(receipt_path))
        assert hashlib.sha256(source).hexdigest() == row['source_sha256'] == receipt['input_sha256']
        assert hashlib.sha256(image).hexdigest() == row['image_sha256'] == receipt['produced_sha256']
        assert receipt['status'] == 'returned' and receipt['abi_status'] == 0
        assert receipt['artifact_sha256'] == receipt['image_sha256'] == COMPILER_SHA
        assert receipt['core_u32'] == receipt['result_u64'] == receipt['produced_bytes'] == len(image)
        assert receipt['source_unchanged'] is True and receipt['forbidden_compiler_modules_loaded'] == []
        assert receipt['limits']['output_capacity'] == receipt['limits']['workspace_bytes'] == 1 << 20
        stem = receipt_path.name.removesuffix('.receipt.json')
        assert inputs.read(receipt_path.parent / (stem + '.input.bin')) == source
        full_output = inputs.read(receipt_path.parent / (stem + '.output.bin'))
        assert len(full_output) == 1 << 20 and full_output[:len(image)] == image
        assert hashlib.sha256(full_output).hexdigest() == receipt['output_sha256']
        self.row = row
        self.size = len(image)
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
        libc.mmap.restype = ctypes.c_void_p
        libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        libc.munmap.restype = ctypes.c_int
        self.libc = libc
        descriptor = os.memfd_create('hia-wait-component-diagnostic', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            cursor = 0
            while cursor < len(image):
                count = os.write(descriptor, image[cursor:])
                assert count > 0
                cursor += count
            # Linux UAPI values, also used by the retained runtime loader.
            # Python builds do not all export the symbolic fcntl constants.
            seals = 0x0008 | 0x0004 | 0x0002 | 0x0001
            fcntl.fcntl(descriptor, 1033, seals)
            assert fcntl.fcntl(descriptor, 1034) & seals == seals
            address = libc.mmap(None, len(image), mmap.PROT_READ | mmap.PROT_EXEC, mmap.MAP_PRIVATE, descriptor, 0)
            assert address not in (None, ctypes.c_void_p(-1).value)
            self.address = address
            self.entry = ctypes.CFUNCTYPE(ctypes.c_uint64, *([ctypes.c_void_p, ctypes.c_uint64] * 3))(address)
        finally:
            os.close(descriptor)

    def call(self, raw, out, work):
        assert len(raw) <= 1 << 20
        request = Buffer(len(raw))
        try:
            if raw:
                ctypes.memmove(request.address, raw, len(raw))
            result = self.entry(request.address, len(raw), out.address, out.size, work.address, work.size)
            assert request.read() == raw
            assert 0 <= result <= 0xffffffff
            return result
        finally:
            request.close()

    def close(self):
        self.entry = None
        assert self.libc.munmap(self.address, self.size) == 0


def extent(role, code, raw):
    if code >= FIRST_ERROR:
        return 0
    if role == 'frontend_probe':
        assert code == 16
        return 16
    if role == 'params':
        assert code == 256 and raw[:8] == b'PJOPR001' and word(raw, 8) in (0, 1)
        return 256 + (word(raw, 72) if word(raw, 8) == 1 else word(raw, 56) + word(raw, 64))
    if role == 'binding':
        assert code == 64 and raw[:8] == b'PJBOR001' and word(raw, 8) in (0, 1)
        return 64 + word(raw, 24)
    if role == 'record':
        assert code == 512 and raw[:8] == b'PJRCR001' and word(raw, 8) == 0
        return 512 + word(raw, 56)
    if role == 'value':
        assert code == 32 and raw[:8] == b'HJSVR002' and word(raw, 8) in (0, 1)
        return 32 + word(raw, 16)
    if role == 'completion':
        assert code == 32 + word(raw, 24) and raw[:8] == b'HRCFGM01'
        return code
    if role == 'preflight':
        assert code == 64 and raw[:8] == b'PJOGR001'
        return 64 + sum(word(raw, at) for at in (24, 32, 40, 48, 56))
    assert code == 32 and raw[:8] in (b'HRCFGM01', b'PJOWR001', b'PJOOR001')
    return 32 + word(raw, 24)


class Runner:
    def __init__(self, images, root):
        self.images, self.root, self.rows = images, root, []
        root.mkdir()

    def save(self, label, suffix, raw):
        path = self.root / (label + '.' + suffix)
        assert not path.exists()
        path.write_bytes(raw)
        return dict(path=str(path), **pin(raw))

    def once(self, role, wire, label, *, capacity=65536, workspace=131072):
        out, work = Buffer(capacity), Buffer(workspace)
        try:
            ctypes.memset(out.address, 0xa5, out.size)
            code = self.images[role].call(wire, out, work)
            raw = out.read()
            size = extent(role, code, raw)
            assert size <= out.size and raw[size:] == b'\xa5' * (out.size - size), (label, role, hex(code), size)
            result = raw[:size]
            self.rows.append(dict(case=label, component=role, return_word=code,
                                  request=self.save(label, 'request.bin', wire),
                                  result=self.save(label, 'result.bin', result),
                                  source_unchanged=True, output_tail_unchanged=True))
            return code, result
        finally:
            out.close()
            work.close()

    def flow(self, role, wire, label, child, *, capacity=32, workspace=4096):
        out, work = Buffer(capacity), Buffer(workspace)
        actions, deliveries, growth = [], {}, []
        try:
            for _ in range(256):
                ctypes.memset(out.address, 0xa5, out.size)
                code = self.images[role].call(wire, out, work)
                if code == GROW:
                    raw = out.read()
                    assert raw[:8] == b'HGRWS002' and word(raw, 24) == 0
                    assert raw[32:] == b'\xa5' * (out.size - 32)
                    kind, needed = word(raw, 8), word(raw, 16)
                    assert kind in (1, 2)
                    growth.append([kind, needed])
                    if kind == 1:
                        work = work.grow(needed)
                    else:
                        out = out.grow(needed)
                    continue
                if code != CALL:
                    raw = out.read()
                    size = extent(role, code, raw)
                    assert size <= out.size and raw[size:] == b'\xa5' * (out.size - size), (label, hex(code), size)
                    result = raw[:size]
                    row = dict(case=label, component=role, return_word=code,
                               request=self.save(label, 'request.bin', wire),
                               result=self.save(label, 'result.bin', result),
                               actions=actions, growth=growth, source_unchanged=True, output_tail_unchanged=True)
                    self.rows.append(row)
                    return code, result
                frame = work.read(112, 256)
                assert frame[:8] == ACK[role] and frame[64:] == bytes(48)
                sequence, index, again, at, size, dst, cap = [word(frame, offset) for offset in range(8, 64, 8)]
                assert again in (0, 1) and at + size <= work.size and dst + cap <= work.size
                child_input = work.read(size, at)
                if again:
                    old_index, old_input, child_code, child_output = deliveries[sequence]
                    assert old_index == index and old_input == child_input
                else:
                    assert sequence == len(actions) + 1 and sequence not in deliveries
                    child_code, child_output = child(index, child_input, label + '-' + str(sequence))
                    assert isinstance(child_output, bytes)
                    deliveries[sequence] = (index, child_input, child_code, child_output)
                    actions.append(dict(sequence=sequence, child=index, input=pin(child_input),
                                        output=pin(child_output), return_word=child_code))
                if len(child_output) <= cap:
                    if child_output:
                        ctypes.memmove(work.address + dst, child_output, len(child_output))
                    reply = child_code
                else:
                    reply = DELIVERY
                acknowledgement = bytearray(frame)
                for offset, value in ((64, sequence), (72, reply), (96, len(child_output))):
                    struct.pack_into('<Q', acknowledgement, offset, value)
                ctypes.memmove(work.address + 256, bytes(acknowledgement), 112)
            raise AssertionError('native continuation did not settle: ' + label)
        finally:
            out.close()
            work.close()


class Case:
    """Only installed/effect endpoints are fixtures; policy components are HIA."""
    def __init__(self, runner, kind, params, *, audit_available=True, operation_error=False):
        self.runner, self.kind, self.params = runner, kind, params
        self.audit_available, self.operation_error = audit_available, operation_error
        self.status_requests, self.audit_events = [], []
        self.host, self.job, self.target, self.root = b'fixture', b'job', b'fixture-target', b'/srv/fixture'
        self.record = dict(id='job', host='fixture', ssh_target='fixture-target', unit='fixture-unit',
                           remote_job_dir='/srv/fixture/jobs/job', executable='echo', args=[], cwd=None,
                           env_keys=[], created_unix_ms=1, idempotency_key='hia:fixture-key',
                           request_fingerprint=1, request_digest='0' * 64, system_jobctl=False,
                           launch_error=None)
        self.value = encode(dict(state='succeeded', kept=[1, True, None]))

    def run(self, label):
        argument = encode(self.params)
        magic = {1: b'PJRWGQ01', 2: b'PJSWGQ01', 4: b'PJWWGQ01'}[self.kind]
        wire = magic + words(1, len(argument), 0, 0, 0) + argument
        return self.runner.flow('gateway', wire, label, self.gateway)

    def gateway(self, child, wire, label):
        assert child == 0 and wire[:8] == b'PJOWQ001' and word(wire, 8) == self.kind
        return self.runner.flow('body', wire, label, self.body)

    def body(self, child, wire, label):
        if child == 0:
            assert wire == b'PJOPCQ01'
            return 24, b'PJOPC001' + words(0, 0)
        role = {1: 'preflight', 2: 'execution', 3: 'finish'}[child]
        assert word(wire, 8) == self.kind
        return self.runner.flow(role, wire, label, getattr(self, role))

    def preflight(self, child, wire, label):
        if child in (0, 1, 2, 6):
            role = {0: 'value', 1: 'params', 2: 'binding', 6: 'record'}[child]
            return self.runner.once(role, wire, label, workspace=1 << 20)
        if child == 3:
            assert wire[:8] == b'HRCFGQ01' and word(wire, 16) == 0
            payload = self.root if word(wire, 8) == 6 else b'HRCFGI01' + words(3, 2) + b'{}'
            result = message(payload)
            return len(result), result
        if child == 4:
            assert wire[:8] == b'PJODQ001' and wire[64:] == self.root + b'/jobs'
            result = message()
            return len(result), result
        if child == 5:
            assert wire[:8] == b'PJIOQ001' and wire[64:] == self.root + b'/jobs/job.json'
            raw = encode(self.record)
            return 64, b'PJIOR001' + words(0, 0, 0, len(raw), 0, 0, 0) + raw
        assert child == 7 and wire[:8] in (b'HPCFQ001', b'HPCNQ001')
        assert wire[32:32 + word(wire, 8)] == self.host
        if wire[:8] == b'HPCFQ001':
            result = b'PJBOP001' + words(0, 1, 0, len(self.host), len(self.target), len(self.root), 1)
            result += self.host + self.target + self.root
        else:
            result = b'PJBNP001' + words(2, 1, 0) + bytes(80)
        return len(result), result

    def execution(self, child, wire, label):
        assert child == (0 if self.kind == 1 else 1)
        self.status_requests.append(wire)
        if self.kind != 1:
            assert wire[:8] == b'PJSTQ001'
            expected = 0 if self.kind == 2 else min(10 if self.params.get('timeout_seconds') is None
                                                 else self.params['timeout_seconds'], 30)
            assert word(wire, 8) == expected and word(wire, 32) == word(wire, 40) == 0
            key_size = word(wire, 16)
            assert wire[48:48 + key_size] == b'hia:fixture-key'
            nested = wire[48 + key_size:]
            assert len(nested) == word(wire, 24) and nested[:8] == b'PJONOQ01' and word(nested, 8) == 2
        else:
            nested = wire
            assert nested[:8] == b'PJONOQ01' and word(nested, 8) == 1
        assert nested[64:64 + word(nested, 16)] == self.target
        payload = b'controlled operation error' if self.operation_error else self.value
        return 32, message(payload, int(self.operation_error), b'PJOOR001')

    def finish(self, child, wire, label):
        if child == 0:
            assert wire == b'HRCFGQ01' + words(6, 0)
            result = message(self.root) if self.audit_available else message(b'controlled unavailable audit', 1)
            return len(result), result
        if child == 1:
            assert wire == b'PJOFSC01'
            return 40, b'PJOFST01' + words(0, 0, 1234, 567000000)
        if child == 2:
            return self.runner.once('completion', wire, label)
        if child == 3:
            assert wire[:8] == b'HPOAQ001' and word(wire, 8) == 1
            root_size, event_size = word(wire, 16), word(wire, 24)
            assert wire[64:64 + root_size] == self.root and len(wire) == 64 + root_size + event_size
            event = wire[64 + root_size:]
            assert json.loads(event) == dict(action={1: 'process_read', 2: 'process_status', 4: 'process_wait'}[self.kind],
                                           at_unix_ms=1234567, host='fixture', subject='job',
                                           outcome=dict(ok=True, phase='observation'))
            assert event.endswith(b'\n') and not self.audit_events
            self.audit_events.append(event)
            return 16, b'PJOFSB01' + words(0)
        if child == 4:
            assert wire == b'PJOFSP01'
            return 16, b'PJOFSR01' + words(1)
        assert child == 5
        return self.runner.once('pretty', wire, label, workspace=1 << 20)


def params_row(artifacts, runtime, version):
    stem = artifacts / ('wait' if version == 'new' else 'prior')
    source = runtime / ('authoring/public_process_wait_v1/generated/public_process_wait_params_v1.hepta'
                        if version == 'new' else 'authoring/public_process_v1/staged/public_process_observation_params_v1.hepta')
    return dict(source=str(source), source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
                image=str(stem / 'params.image.bin'), image_sha256=hashlib.sha256((stem / 'params.image.bin').read_bytes()).hexdigest(),
                compile_receipt=str(stem / 'params.receipt.json'))


def run(args, inputs, loaded):
    original_rows = json.loads(inputs.read(args.artifacts / 'retained/IMAGES.json'))
    successor_rows = json.loads(inputs.read(args.artifacts / 'owners/IMAGES.json'))
    original_rows['params'] = params_row(args.artifacts, args.runtime, 'old')
    successor_rows['params'] = params_row(args.artifacts, args.runtime, 'new')
    probe_rows = json.loads(inputs.read(args.artifacts / 'probes/IMAGES.json'))
    original_rows['frontend_probe'] = probe_rows['prior']
    successor_rows['frontend_probe'] = probe_rows['wait']
    new, old = {}, {}
    for role, row in original_rows.items():
        old[role] = Image(row, inputs)
        loaded.append(old[role])
    for role, row in successor_rows.items():
        new[role] = Image(row, inputs)
        loaded.append(new[role])
    for role in ('record', 'value', 'pretty'):
        new[role] = old[role]
    predecessor, successor = Runner(old, args.output / 'prior'), Runner(new, args.output / 'wait')
    controls, comparisons, flows = [], [], []
    base = dict(host='fixture', job_id='job')
    declared = json.loads(inputs.read(args.runtime / 'native/migration_target.json'))['tools']
    assert len(declared) == len(set(declared)) == 136 and 'process_wait' in declared
    for index, name in enumerate(declared + ['process_wai', 'process_waitx', 'process_Wait', 'process_walt']):
        label = 'selector-' + str(index)
        a = predecessor.once('frontend_probe', name.encode(), label, capacity=16, workspace=320)
        b = successor.once('frontend_probe', name.encode(), label, capacity=16, workspace=320)
        if name == 'process_wait':
            assert word(a[1], 0) == 0 and b == (16, words(45, int.from_bytes(b'PJWWGQ01', 'little')))
        else:
            assert a == b, (name, a, b)
        comparisons.append(dict(case=label, name=name, original_selector=word(a[1], 0),
                                successor_selector=word(b[1], 0), actual_native_selector_probe=True))
    for kind in (1, 2):
        parameter_cases = [base, {}, dict(base, unknown=1), dict(base, host=None), dict(base, job_id=42),
                           dict(base, timeout_seconds=1)]
        if kind == 1:
            parameter_cases += [dict(base, limit=x, stdout_offset=7, stderr_offset=11) for x in (None, 0, 16384, MAXIMUM)]
        for index, params in enumerate(parameter_cases):
            raw = encode(params)
            wire = b'PJOPQ001' + words(len(raw), kind) + raw
            label = 'retained-params-' + str(kind) + '-' + str(index)
            a = predecessor.once('params', wire, label)
            b = successor.once('params', wire, label)
            assert a == b, label
            comparisons.append(dict(case=label, exact_return_and_output_equal=True))
        for audit, failure in ((True, False), (False, False), (True, True)):
            label = 'retained-chain-' + str(kind) + '-' + str(int(audit)) + '-' + str(int(failure))
            a, b = Case(predecessor, kind, base, audit_available=audit, operation_error=failure), Case(
                successor, kind, base, audit_available=audit, operation_error=failure)
            assert a.run(label) == b.run(label)
            assert a.status_requests == b.status_requests and a.audit_events == b.audit_events
            comparisons.append(dict(case=label, complete_chain_result_and_effect_requests_equal=True))
    for index, timeout in enumerate(('missing', None, 0, 1, 30, 31, MAXIMUM)):
        params = base if timeout == 'missing' else dict(base, timeout_seconds=timeout)
        case = Case(successor, 4, params)
        code, output = case.run('wait-chain-' + str(index))
        assert code == 32 and word(output, 8) == 0
        assert json.loads(output[32:]) == dict(state='succeeded', kept=[1, True, None], audit_recorded=True)
        assert len(case.status_requests) == len(case.audit_events) == 1
        flows.append(dict(case='wait-chain-' + str(index), timeout=timeout,
                          effective_seconds=word(case.status_requests[0], 8), one_operation_request=True,
                          one_frozen_process_wait_event=True, result=pin(output)))
    for label, audit, failure in (('audit-unavailable', False, False), ('operation-failed', True, True)):
        case = Case(successor, 4, dict(base, timeout_seconds=1), audit_available=audit, operation_error=failure)
        code, output = case.run('wait-chain-' + label)
        assert code == 32 and len(case.status_requests) == 1 and not case.audit_events
        if failure:
            assert word(output, 8) == 1 and output[32:] == b'controlled operation error'
        else:
            projected = json.loads(output[32:])
            assert word(output, 8) == 0 and projected['audit_recorded'] is False
            assert projected['state'] == 'succeeded' and projected['kept'] == [1, True, None]
            assert isinstance(projected['audit_warning'], str) and projected['audit_warning']
        controls.append(dict(case=label, retained_operation_result=True, no_audit_event_started=True))
    for label, params, wanted in (
        ('negative', dict(base, timeout_seconds=-1), b'expected u64'),
        ('string', dict(base, timeout_seconds='10'), b'expected u64'),
        ('bool', dict(base, timeout_seconds=False), b'expected u64'),
        ('unknown', dict(base, stdout_offset=1), b'unknown field'),
        ('missing-host', dict(job_id='job'), b'missing field `host`'),
        ('invalid-job', dict(base, job_id='../job'), b'invalid job id `../job`')):
        case = Case(successor, 4, params)
        code, output = case.run('wait-refused-' + label)
        assert code == 32 and word(output, 8) in (1, 2) and wanted in output[32:], (label, output)
        assert not case.status_requests and not case.audit_events
        controls.append(dict(case=label, exact_error_contains=wanted.decode(), operation_and_audit_not_started=True))
    for kind in (0, 3, 5, MAXIMUM):
        raw = encode(base)
        code, output = successor.once('params', b'PJOPQ001' + words(len(raw), kind) + raw, 'invalid-param-kind-' + str(kind))
        assert code == INVALID and not output
        controls.append(dict(case='invalid-param-kind-' + str(kind), refused=True))
    raw = encode(dict(base, timeout_seconds=30))
    _, typed = successor.once('params', b'PJOPQ001' + words(len(raw), 4) + raw, 'bound-timeout-typed')
    for at, value in ((104, 31), (104, 29), (112, 0), (112, 2), (120, 1), (128, 1)):
        malformed = changed(typed, at, value)
        wire = b'PJBOQ001' + words(len(malformed), 0, 0) + malformed
        code, output = successor.once('binding', wire, 'forged-timeout-' + str(at) + '-' + str(value))
        assert code == INVALID and not output
        controls.append(dict(case='forged-timeout-' + str(at) + '-' + str(value), refused=True))
    inputs.recheck()
    return dict(status='PASS', native_component_calls=len(predecessor.rows) + len(successor.rows),
                predecessor_comparisons=comparisons, wait_flows=flows, refusal_controls=controls,
                prior_calls=predecessor.rows, successor_calls=successor.rows,
                actual_images={'prior': original_rows, 'successor': successor_rows},
                terminal_inputs_rechecked=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ('runtime', 'artifacts', 'output'):
        parser.add_argument('--' + field, required=True, type=Path)
    args = parser.parse_args()
    args.runtime, args.artifacts = args.runtime.resolve(strict=True), args.artifacts.resolve(strict=True)
    args.output = args.output.absolute()
    args.output.mkdir(parents=True, exist_ok=False)
    inputs, loaded = Inputs(), []
    report = dict(schema='hepta.runtime.process-wait-native-component-diagnostic.v1', status='FAIL',
                  compiler_sha256=COMPILER_SHA, complete_cold_qualified=False,
                  production_loader_admission_executed=False, public_route_qualified=False,
                  installed_effects_qualified=False, complete_status_owner_executed=False,
                  whole_runtime_replaced=False, old_stack_removed=False,
                  controlled_endpoints=['configuration', 'registry-read', 'registry-directory', 'profile',
                                        'complete-status-operation', 'clock', 'audit-start', 'audit-poll'])
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode
        inputs.read(Path(__file__))
        report.update(run(args, inputs, loaded))
    except BaseException:
        report['error'] = traceback.format_exc()
        raise
    finally:
        for image in reversed(loaded):
            image.close()
        report['inputs'] = {str(path): pin(raw) for path, raw in inputs.files.items()}
        (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        print(json.dumps({key: report[key] for key in ('status', 'schema', 'public_route_qualified')}, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
