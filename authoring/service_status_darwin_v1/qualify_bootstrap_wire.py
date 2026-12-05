#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare actual retained and platform HIA images at the borrowed boundary."""
from pathlib import Path
import argparse
import hashlib
import json
import struct
import sys

Q = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
U = lambda raw, at=0: struct.unpack_from('<Q', raw, at)[0]
PIN = lambda p: {'bytes': p.stat().st_size, 'sha256': hashlib.sha256(p.read_bytes()).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'build', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(args.runtime / 'scripts'))
    from hia_native_loader import NativeModule
    built = json.loads(args.build.read_bytes())
    assert built['status'] == 'NATIVE_COMPONENTS_BUILT'
    paths = {name: Path(path) for name, path in built['members'].items()}
    initial = {str(p): PIN(p) for p in [args.build, Path(__file__), *paths.values()]}
    modules = {name: NativeModule(path, manifest_sha256=PIN(path)['sha256']) for name, path in paths.items()}
    records = []

    def call(name, wire, output=4096, work=4096):
        return modules[name].invoke_raw(wire, output_capacity=output, workspace_capacity=work)

    def record(label, **facts):
        records.append({'case': label, 'passed': True, **facts})

    sizes = [1, 63, 64, 65535, 65536, 65537, 69912, 977536, 131072, 4294901759]
    for size in sizes:
        old = b'HSSBQ001' + Q(size) + bytes(48)
        current = b'HSSBQ001' + Q(size, 1) + bytes(40)
        for capacity in (0, 63, 64, 128, 512, 4096):
            for workspace in (0, 4095, 4096):
                expected = call('original-bootstrap', old, capacity, workspace)
                actual = call('platform-wire', current, capacity, workspace)
                assert actual == expected, (size, capacity, workspace, actual[0], expected[0])
                record('linux-original-native-exact', size=size, output=capacity, work=workspace,
                       returncode=actual[0])
        code, linux, _ = call('original-bootstrap', old)
        assert 64 <= code <= len(linux)
        linux = linux[:code]
        before = b' count=1 iflag=fullblock of="$d/h" oflag=append conv=notrunc status=none || exit 125; '
        after = b' count=1 iflag=fullblock conv=notrunc status=none >>"$d/h" || exit 125; '
        assert linux[64:].count(before) == bool(size & 65535)
        text = linux[64:].replace(before, after)
        expected = bytearray(linux[:64] + text)
        struct.pack_into('<Q', expected, 56, len(text))
        code, actual, _ = call('platform-wire', b'HSSBQ001' + Q(size, 2) + bytes(40))
        assert code == len(expected) and actual[:code] == expected
        record('darwin-only-native-append-change', size=size, output_sha256=hashlib.sha256(expected).hexdigest())

    for kind in (0, 3, (1 << 64) - 1):
        assert call('platform-wire', b'HSSBQ001' + Q(69912, kind) + bytes(40))[0] == 0xffffffff
        record('invalid-platform-kind', kind=kind)
    for at in (24, 32, 40, 48, 56):
        wire = bytearray(b'HSSBQ001' + Q(69912, 2) + bytes(40))
        struct.pack_into('<Q', wire, at, 1)
        assert call('platform-wire', bytes(wire))[0] == 0xffffffff
        record('reserved-bootstrap-field', offset=at)
    for size in (0, 4294901760, (1 << 64) - 1):
        assert call('platform-wire', b'HSSBQ001' + Q(size, 2) + bytes(40))[0] == 0xffffffff
        record('original-size-refusal', size=size)

    helper_size = 69912
    bc, bootstrap, _ = call('original-bootstrap', b'HSSBQ001' + Q(helper_size) + bytes(48))
    bootstrap = bootstrap[:bc]
    for kind in (1, 2):
        for names in (['a'], ['a', 'a'], ['a'] * 64, ['a' * 128, '-unit@.service'], [], ['invalid/name']):
            data = json.dumps({'host': 'rog', 'services': names}, separators=(',', ':')).encode()
            code, typed, _ = call('params', b'SVCPQ001' + Q(len(data), 1) + data, 16384, 4 << 20)
            assert code == 256 and U(typed, 8) == 0
            typed = typed[:256 + U(typed, 56) + U(typed, 64)]
            for target in (b'mac-ts', b'rog-ts', b'bad\0target'):
                request = b'HRSSQ001' + Q(kind, len(typed), 0, len(target), 0, 0, 0) + typed + target
                environment = [b'PATH=/usr/bin:/bin', b'BYTE=\xff', b'DUP=1', b'DUP=2']
                env = b''.join(Q(len(v)) + v + b'\0' for v in environment)
                wire = b'HRWRQ001' + Q(kind, len(request), len(bootstrap), len(env), len(environment),
                    helper_size, 0) + request + bootstrap + env
                for capacity in (63, 64, 256, 16384):
                    expected = call('original-wire', wire, capacity, 65536)
                    actual = call('platform-wire', wire, capacity, 65536)
                    assert actual == expected, (kind, names, target, capacity, actual[0], expected[0])
                    record('complete-original-wire-native-exact', kind=kind, names=len(names),
                           target=target.hex(), output=capacity, returncode=actual[0])

    assert initial == {name: PIN(Path(name)) for name in initial}
    observations = args.output / 'observations.json'
    observations.write_text(json.dumps(records, sort_keys=True, indent=2) + '\n')
    report = {'schema': 'hepta.runtime.service-platform-wire.native-qualification.v1',
        'status': 'NATIVE_BOOTSTRAP_WIRE_PASS', 'cases': len(records),
        'original_linux_command_and_full_buffers_exact': True,
        'whole_original_wire_native_comparisons_exact': True,
        'darwin_only_append_descriptor_change': True,
        'native_images_executed': True, 'inputs': initial, 'inputs_unchanged': True,
        'observations': PIN(observations), 'public_route_qualified': False,
        'actual_mac_transport_qualified': False, 'whole_runtime_replaced': False}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
