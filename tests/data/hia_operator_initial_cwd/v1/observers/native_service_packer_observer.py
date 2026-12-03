"""Rebuild the actual E service through its original native packer.

Only the normally compiled config module differs. This component cannot turn
the frozen E failure into a qualified installation or a new cold release.
"""
from __future__ import annotations
import ctypes
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import time
import traceback
import types

OWN = Path('/home/qian-qi/HeptaRuntimeTasks/hia-operator-initial-cwd-20261203-2c4ada-v1')
PRODUCT = Path('/home/qian-qi/HeptaRuntimeTasks/hia-common-D6-R6-installed-20261203-2c4ada')
SOURCE = PRODUCT / 'hepta'
HEAD = 'c981ee2e9a51406803735c230177321c5cdf59b4'
CANDIDATE = '3b95dce819d28addda3c232c971df5985c2f2c13'
DEPOT = PRODUCT / 'campaign-E-v1/acceptance/default-distribution/omitted/ordinary-depot/bb15a06f34401464522278c360ec0bc15008e6b271d1a7671fbffb1ca9ed56ab'
B3 = PRODUCT / 'campaign-E-v1/acceptance/default-distribution/omitted/work-0/cold.native-cold/cold/qualification/base/B3.flat'
OUT = OWN / 'native-service-packer-v1'

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def seal(raw, name):
    fd = os.memfd_create(name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    remaining = memoryview(raw)
    while remaining:
        remaining = remaining[os.write(fd, remaining):]
    os.fchmod(fd, 0o500)
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, 15)
    assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) == 15
    return fd

def source(rel):
    raw = (SOURCE / rel).read_bytes()
    assert raw == subprocess.check_output(['git', '--no-replace-objects', '-C', str(SOURCE), 'show', HEAD + ':' + rel])
    report.setdefault('original_source_inputs', {})[rel] = pin(raw)
    return raw

os.umask(0o077)
OUT.mkdir(mode=0o700)
report = {'schema': 'hia-operator-initial-cwd-native-service-packer.v1', 'status': 'HOLD',
          'original_parent_status': 'HOLD', 'whole_installation_qualified': False,
          'candidate_source': CANDIDATE, 'original_source': HEAD, 'model_requests': 0,
          'original_E_files_modified': False, 'refusals': []}
began = time.monotonic_ns()
fds = []
try:
    package = types.ModuleType('tools')
    package.__path__ = [str(SOURCE / 'tools')]
    sys.modules['tools'] = package
    sys.path.insert(0, str(SOURCE))
    from tools.build_hia_source_build import _compiled_sources, _source_bundle
    from tools import generate_hia_mcp_service as service
    source('tools/generate_hia_mcp_service.py')
    source('tools/hia_mcp_service_syscalls.S')
    source('tools/build_hia_source_build.py')
    original_service = (DEPOT / 'hia-mcp-service').read_bytes()
    assert pin(original_service) == {'bytes': 9416705, 'sha256': '55e5be7df24e1e46a30548caac01f1fec85593fd8dcd844051e33b737e6f3365'}
    new_config = (OWN / 'native-config-component-v1/changed-config.flat').read_bytes()
    assert pin(new_config) == {'bytes': 334045, 'sha256': '6d1a8efb6fedd6c2edab01bed738b676dde49db46b80d33513690e92bea13775'}
    new_source = (OWN / 'hepta/examples/hia_bootstrap/mcp_service_config.hepta').read_bytes()
    assert pin(new_source) == {'bytes': 260826, 'sha256': '8c2844764607d6c2bc90e0e83dc228822f84c91030b896b14f4b2169901c9eca'}
    report['changed_source'] = pin(new_source)
    report['changed_config_image'] = pin(new_config)
    prefix, holes = service.template()
    offsets = [holes[role] + 4 + struct.unpack_from('<i', original_service, holes[role])[0] for role in service.ROLES]
    assert offsets[0] == len(prefix) and offsets == sorted(set(offsets))
    ends = offsets[1:] + [len(original_service)]
    original_parts = [original_service[start:stop] for start, stop in zip(offsets, ends, strict=True)]
    assert all(0 < len(raw) <= (16 << 20 if role in ('bridge', 'audit') else 1 << 20)
               for role, raw in zip(service.ROLES, original_parts, strict=True))
    config_index = service.ROLES.index('config')
    assert original_parts[config_index] == (OWN / 'native-config-component-v1/original-config.flat').read_bytes()
    report['captured_original_roles'] = {role: {**pin(raw), 'offset': offset}
        for role, raw, offset in zip(service.ROLES, original_parts, offsets, strict=True)}
    builder = (DEPOT / 'hia-source-build').read_bytes()
    assert pin(builder) == {'bytes': 814475, 'sha256': 'd3f6ad17b19c179fa799e80d0220e2c20cfe17af2a007b40dd04c16219818073'}
    fd = seal(builder, 'hia-service-packer-compiler')
    fds.append(fd)
    sources = {'source_build_policy.hepta': source('examples/hia_bootstrap/mcp_service_packer.hepta'),
               'selfhost.hepta': source('examples/hia_bootstrap/selfhost.hepta'),
               'source_build_packer.hepta': source('examples/hia_bootstrap/source_build_packer.hepta')}
    wire = _source_bundle(list(sources.values()))
    (OUT / 'compiler.stdin').write_bytes(wire)
    start = time.monotonic_ns()
    with (OUT / 'compiler.stdout').open('xb') as stdout, (OUT / 'compiler.stderr').open('xb') as stderr:
        child = subprocess.Popen(['/proc/self/fd/' + str(fd), 'build'], cwd=OUT,
            env={'PATH': '', 'LANG': 'C.UTF-8'}, pass_fds=(fd,), stdin=subprocess.PIPE,
            stdout=stdout, stderr=stderr, start_new_session=True)
        timed_out = False
        try:
            child.communicate(wire, timeout=120)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(child.pid, signal.SIGKILL)
            child.communicate(timeout=3)
    report['native_compile'] = {'exit_code': child.returncode, 'timed_out': timed_out,
        'elapsed_ns': time.monotonic_ns() - start, 'work_budget_seconds': 120,
        'cleanup_budget_seconds': 3, 'builder': pin(builder), 'stdin': pin(wire),
        'stdout': pin((OUT / 'compiler.stdout').read_bytes()), 'stderr': pin((OUT / 'compiler.stderr').read_bytes())}
    assert not timed_out and child.returncode == 0 and (OUT / 'compiler.stderr').read_bytes() == b''
    compiled = _compiled_sources((OUT / 'compiler.stdout').read_bytes(), sources)
    assert compiled['selfhost.hepta'] == B3.read_bytes()
    packer = compiled['source_build_policy.hepta']
    (OUT / 'mcp_service_packer.flat').write_bytes(packer)
    report['packer'] = pin(packer)
    packfd = seal(packer, 'hia-service-packer-code')
    fds.append(packfd)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
    libc.mmap.restype = ctypes.c_void_p
    address = libc.mmap(None, len(packer), mmap.PROT_READ | mmap.PROT_EXEC, mmap.MAP_PRIVATE, packfd, 0)
    assert address not in (None, ctypes.c_void_p(-1).value)
    try:
        entry = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p, ctypes.c_size_t,
                                 ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t)(address)
        output = ctypes.create_string_buffer(64 << 20)
        scratch = ctypes.create_string_buffer(4096)
        def native_call(raw):
            with open('/proc/self/mem', 'rb', buffering=0) as memory:
                memory.seek(address)
                assert memory.read(len(packer)) == packer
            ib = ctypes.create_string_buffer(raw)
            rc = int(entry(ib, len(raw), output, len(output), scratch, len(scratch)))
            body = ctypes.string_at(output, rc) if rc <= len(output) else b''
            with open('/proc/self/mem', 'rb', buffering=0) as memory:
                memory.seek(address)
                assert memory.read(len(packer)) == packer
            return rc, body
        for label in ('original', 'changed'):
            parts = list(original_parts)
            if label == 'changed':
                parts[config_index] = new_config
            pins = hashlib.sha256(parts[-2]).digest() + hashlib.sha256(parts[-1]).digest()
            packet = struct.pack('<8s' + 'Q' * len(parts), b'HIAMSP03', *map(len, parts)) + pins + b''.join(parts)
            (OUT / (label + '.packet')).write_bytes(packet)
            start = time.monotonic_ns()
            rc, executable = native_call(packet)
            duration = time.monotonic_ns() - start
            assert rc == len(executable) and 176 < rc <= 64 << 20
            expected = bytearray(prefix)
            struct.pack_into('<2Q', expected, 96, rc, rc)
            target = len(prefix)
            for role, part in zip(service.ROLES, parts, strict=True):
                at = holes[role]
                struct.pack_into('<I', expected, at, target - at - 4)
                target += len(part)
            for role, part, offset in (('bridge', parts[-2], 0), ('audit', parts[-1], 32)):
                struct.pack_into('<I', expected, holes[role + '_size'], len(part))
                expected[holes[role + '_pin']:holes[role + '_pin'] + 32] = pins[offset:offset + 32]
            assert executable == bytes(expected) + b''.join(parts)
            if label == 'original':
                assert executable == original_service
            else:
                path = OUT / 'hia-mcp-service'
                path.write_bytes(executable)
                path.chmod(0o500)
                for name, bad in [('truncated', packet[:-1]), ('trailing', packet + b'\0'),
                                  ('wrong-magic', b'\0' * 8 + packet[8:])]:
                    refused, emitted = native_call(bad)
                    assert refused == 4294967295 and emitted == b''
                    report['refusals'].append({'case': name, 'input': pin(bad), 'native_return': refused})
            report[label] = {'packet': pin(packet), 'service': pin(executable),
                'elapsed_ns': duration, 'independent_complete_prefix_and_suffix_equal': True}
        report['original_pack_reproduces_actual_installed_service'] = True
        report['only_config_role_changed'] = True
        report['packer_sealed_rx_memory_before_after_equal'] = True
    finally:
        libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        assert libc.munmap(address, len(packer)) == 0
    assert (DEPOT / 'hia-mcp-service').read_bytes() == original_service
    report['status'] = 'NATIVE_SERVICE_PACKER_COMPONENT_PASS_PARENT_HOLD'
except BaseException as exc:
    report['failure'] = {'type': type(exc).__name__, 'message': str(exc), 'traceback': traceback.format_exc()}
finally:
    for fd in fds:
        os.close(fd)
    report['elapsed_ns'] = time.monotonic_ns() - began
    (OUT / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: value for key, value in report.items() if key != 'captured_original_roles'}, sort_keys=True))
    if report['status'] != 'NATIVE_SERVICE_PACKER_COMPONENT_PASS_PARENT_HOLD':
        raise SystemExit(1)
