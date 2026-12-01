#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute new REA parameter/config projection images and the retained validator.

This is an explicit QA caller, not a runtime dependency. Full borrowed buffers
are captured. The roots source-view transformation is compared to the actual
unchanged current-config arena validator compiled as a separate native image.
Rust public-route comparisons belong to the public-route qualification.
"""
from pathlib import Path
import argparse
import gzip
import hashlib
import importlib.util
import json
import struct
import sys
import time

PIN = 'bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
INVALID = 0xffffffff
CAPACITY = 0xfffffffe
GROW = 0xffffffd0
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PACK = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
U64 = lambda raw, at: struct.unpack_from('<Q', raw, at)[0]
ENCODE = lambda value: (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()

OBSERVER = '''def entry(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(s)<152 or length(s)>67108888:
        return INVALID
    if read64(s,0)!=IDENTITY or read64(s,8)!=3 or read64(s,16)!=length(s)-24:
        return INVALID
    if length(w)<32768+length(s)-24:
        return CAPACITY
    fill_range(w,0,4096,0)
    schema_init(w)
    if admit_arena(s,w)==False:
        return INVALID
    return 0
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'compiler', 'build', 'output', 'params-manifest',
                 'roots-manifest', 'config-json-manifest'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    started = time.monotonic()
    root = args.runtime.resolve(strict=True)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(root / 'scripts'))
    from hia_native_build import NativeBuild
    from hia_native_loader import NativeModule
    spec = importlib.util.spec_from_file_location(
        'rea_verify_projection_support', root / 'authoring/public_publication_v1/source_support.py')
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    identity_source = (root / 'native/config_identity_current_filebytes.hepta').read_bytes()
    observer, _, proof = support.compile_new(
        support.tools(args.hepta), identity_source,
        dict(read64='f40', schema_init='f32', admit_arena='f6'), OBSERVER,
        dict(INVALID=INVALID, CAPACITY=CAPACITY, IDENTITY=support.WORD('HRCFGI01')),
        'rea_verify_original_arena_observer')
    observer_source = output / 'original_arena_observer.hepta'
    observer_source.write_bytes(observer)
    (output / 'original_arena_observer_composition.json').write_bytes(ENCODE(proof))
    build = NativeBuild(args.hepta, args.build)
    build.compiler = args.compiler.resolve(strict=True)
    build.compiler_sha256 = SHA(build.compiler.read_bytes())
    assert build.compiler_sha256 == PIN
    observer_manifest = build.compile('original_arena_observer', observer_source,
                                      standalone=None, buffer_profile='history.v1')
    manifest_paths = dict(params=args.params_manifest, roots=args.roots_manifest,
                          config=args.config_json_manifest, observer=observer_manifest)
    modules, manifests, records, groups = {}, {}, [], {}
    for name, path in manifest_paths.items():
        raw = path.read_bytes()
        manifest = json.loads(raw)
        assert manifest['compiler_sha256'] == PIN
        modules[name] = NativeModule(path, manifest_sha256=SHA(raw))
        manifests[name] = dict(path=str(path), sha256=SHA(raw), metadata=manifest)
    stream = (output / 'complete-frames.bin.gz').open('xb')
    capture = gzip.GzipFile(filename='', fileobj=stream, mode='wb', mtime=0)

    def invoke(name, wire, tag, outcap=4096, workcap=65536):
        result, out, work = modules[name].invoke_raw(
            wire, output_capacity=outcap, workspace_capacity=workcap, output_fill=0xa5)
        row = dict(sequence=len(records), module=name, tag=tag, result=result,
                   input_bytes=len(wire), input_sha256=SHA(wire),
                   output_bytes=len(out), output_sha256=SHA(out),
                   workspace_bytes=len(work), workspace_sha256=SHA(work))
        metadata = ENCODE(row)
        capture.write(PACK(len(metadata), len(wire), len(out), len(work)))
        capture.write(metadata)
        capture.write(wire)
        capture.write(out)
        capture.write(work)
        records.append(row)
        return result, out, work

    def parameter(value, tag, outcap=4096, workcap=65536+8192):
        raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()
        return invoke('params', b'HREVPP01' + PACK(len(raw), 1) + raw, tag, outcap, workcap)

    def actor_expected(path, roots):
        payload = b'HREAFPL1' + PACK(1, len(path), len(roots)) + path
        payload += b''.join(PACK(len(value)) + value for value in roots)
        return b'HRCFGM01' + PACK(0, 0, len(payload)) + payload

    def roots_wire(path, config):
        return b'HREVRI01' + PACK(len(path), len(config)) + path + config

    def projected(path, config, tag, outcap=4096, workcap=65536):
        return invoke('roots', roots_wire(path, config), tag, outcap, workcap)

    strings = ['', '/', '/tmp/evidence.json', 'relative', '../evidence', '\x00',
               'a\\b"c\n\r\t\b\f', '/λ/证据/🚀', ''.join(map(chr, range(32))), 'x' * 4097]
    parameter_cases = []
    for i, value in enumerate(strings):
        obj = {'path': value, 'ignored': {'nested': [None, False, 7, {'path': 99}]}}
        code, out, _ = parameter(obj, 'string-' + str(i), outcap=8192)
        encoded = value.encode()
        assert code == 256 and out[:8] == b'HREVPR01' and U64(out, 8) == 0
        assert U64(out, 16) == 1 and U64(out, 56) == len(encoded)
        assert out[256:256+len(encoded)] == encoded
        assert out[256+len(encoded):] == b'\xa5' * (len(out)-256-len(encoded))
        parameter_cases.append(dict(input=obj, path_hex=encoded.hex()))
    errors = [({}, 'missing field `path`'), ({'ignored': [1, 2]}, 'missing field `path`'),
              ({'path': None}, 'invalid type: null, expected a string'),
              ({'path': False}, 'invalid type: boolean `false`, expected a string'),
              ({'path': True}, 'invalid type: boolean `true`, expected a string'),
              ({'path': []}, 'invalid type: sequence, expected a string'),
              ({'path': {}}, 'invalid type: map, expected a string'),
              ({'path': 7}, 'invalid type: integer `7`, expected a string'),
              ({'path': -7}, 'invalid type: integer `-7`, expected a string')]
    for i, (obj, expected) in enumerate(errors):
        code, out, _ = parameter(obj, 'typed-error-' + str(i))
        assert code == 256 and out[:8] == b'HREVPR01' and U64(out, 8) == 1
        detail = out[256:256+U64(out, 72)].decode()
        assert detail == expected, (obj, detail, expected)
        parameter_cases.append(dict(input=obj, error=detail))
    for cap in [0, 1, 31, 255]:
        code, out, work = parameter({'path': '/x'}, 'short-param-output-' + str(cap), outcap=cap)
        assert code == CAPACITY and out == b'\xa5' * cap and not any(work)
    code, out, work = parameter({'path': '/x'}, 'param-work-growth', workcap=65535)
    assert code == 256 and U64(out, 8) == 2 and U64(out, 80) == 66048 and not any(work)
    for obj in [{'path': 'abcd'}, {}]:
        code, out, _ = parameter(obj, 'param-output-growth', outcap=256)
        assert code == 256 and U64(out, 8) == 3 and U64(out, 80) > 256
    raw = b'{"path":"/x"}'
    base_wire = b'HREVPP01' + PACK(len(raw), 1) + raw
    invalid_params = [base_wire[:n] for n in (0, 7, 8, 23, 24, 25, len(base_wire)-1)]
    invalid_params += [b'BADMAGIC'+base_wire[8:], base_wire[:8]+PACK(len(raw)+1, 1)+raw,
                       base_wire[:16]+PACK(2)+raw, base_wire+b'\0']
    for i, wire in enumerate(invalid_params):
        code, out, work = invoke('params', wire, 'param-frame-refusal-' + str(i))
        assert code == INVALID and out == b'\xa5' * len(out) and not any(work)
    groups['params'] = dict(valid_strings=len(strings), original_typed_contract_cases=len(errors),
                            framed_refusals=len(invalid_params), exact_capacity_cases=7)
    (output / 'parameter-cases.json').write_bytes(ENCODE(parameter_cases))

    configs = []
    root_lists = [[], ['/tmp'], ['/tmp', '/srv'], ['relative', '', '/a\0b', '/λ/🚀'],
                  ['/x', '/x', '/x/y'], ['/a/' + str(i) for i in range(100)]]
    for i, values in enumerate(root_lists):
        obj = dict(state_dir='/s', controller_workspace_roots=values, hosts={})
        raw = json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode()
        wire = b'HRCFGJ01' + PACK(2, 100, 2, len(raw)) + b'/s' + raw
        code, out, _ = invoke('config', wire, 'real-current-config-' + str(i), 65536, 262144)
        assert code < 0xffff0000
        config = b'HRCFGI01' + PACK(3, code) + out[:code]
        configs.append(config)
        for n, path in enumerate([b'', b'x', b'/tmp/evidence.json', b'x'*4096]):
            expected = actor_expected(path, [value.encode() for value in values])
            code, out, _ = projected(path, config, f'projection-{i}-{n}', outcap=8192)
            assert code == len(expected) and out[:code] == expected
            assert out[code:] == b'\xa5' * (len(out)-code)
    base = configs[3]
    path = b'/tmp/evidence.json'
    expected = actor_expected(path, [value.encode() for value in root_lists[3]])
    for cap in [0, 1, 31]:
        code, out, work = projected(path, base, 'roots-short-output-' + str(cap), outcap=cap)
        assert code == CAPACITY and out == b'\xa5' * cap and not any(work)
    needed_work = 32768+len(base)-24
    code, out, work = projected(path, base, 'roots-work-growth', workcap=needed_work-1)
    assert code == GROW and out[:32] == b'HGRWS002'+PACK(1, needed_work, 0) and not any(work)
    code, out, _ = projected(path, base, 'roots-output-growth', outcap=len(expected)-1)
    assert code == GROW and out[:32] == b'HGRWS002'+PACK(2, len(expected), 0)
    code, out, _ = projected(path, base, 'roots-exact-capacity', len(expected), needed_work)
    assert code == len(expected) and out == expected

    mutations = []
    for offset in range(24, len(base)-7, 8):
        for value in [0, 1, (1 << 64)-1, len(base)]:
            if U64(base, offset) != value:
                changed = bytearray(base)
                struct.pack_into('<Q', changed, offset, value)
                mutations.append((f'word-{offset}-{value}', bytes(changed)))
    for offset in [0, 8, 16, 24, 32, 40, 48, 56, len(base)-1]:
        changed = bytearray(base)
        changed[offset] ^= 0x80
        mutations.append(('byte-' + str(offset), bytes(changed)))
    for size in [0, 7, 23, 24, 151, 152, 153, len(base)-1]:
        changed = bytearray(base[:size])
        if len(changed) >= 24:
            struct.pack_into('<Q', changed, 16, len(changed)-24)
        mutations.append(('truncate-' + str(size), bytes(changed)))
    accepted = refused = 0
    for i, (tag, config) in enumerate(mutations):
        expected_code, _, _ = invoke('observer', config, 'unchanged-validator-' + tag)
        prefix = [b'', b'x', b'/tmp/evidence.json', b'\x00'*17][i % 4]
        actual_code, out, _ = projected(prefix, config, 'rebased-validator-' + tag, outcap=65536)
        assert (actual_code == INVALID) == (expected_code == INVALID), (tag, actual_code, expected_code)
        if expected_code == INVALID:
            refused += 1
        else:
            assert expected_code == 0 and actual_code < 0xffff0000
            assert out[:8] == b'HRCFGM01' and U64(out, 24) == actual_code-32
            assert out[32:40] == b'HREAFPL1' and U64(out, 48) == len(prefix)
            assert out[64:64+len(prefix)] == prefix
            accepted += 1
    valid_wire = roots_wire(path, base)
    bad_frames = [valid_wire[:n] for n in (0, 7, 23, len(valid_wire)-1)]
    bad_frames += [b'BADMAGIC'+valid_wire[8:], valid_wire[:8]+PACK((1 << 64)-1)+valid_wire[16:],
                   valid_wire[:16]+PACK(len(base)+1)+valid_wire[24:], valid_wire+b'\0']
    for i, wire in enumerate(bad_frames):
        code, out, work = invoke('roots', wire, 'root-frame-refusal-' + str(i))
        assert code == INVALID and out == b'\xa5' * len(out) and not any(work)
    groups['roots'] = dict(real_config_projection_cases=len(root_lists)*4,
                          original_validator_differential_cases=len(mutations),
                          original_validator_accepted=accepted, original_validator_refused=refused,
                          capacity_cases=6, frame_refusals=len(bad_frames))
    capture.close()
    stream.close()
    for module in modules.values():
        module.close()
    frames = output / 'complete-frames.bin.gz'
    with frames.open('rb') as stream:
        frame_pin = dict(bytes=frames.stat().st_size, sha256=hashlib.file_digest(stream, 'sha256').hexdigest())
    (output / 'calls.json').write_bytes(ENCODE(records))
    result = dict(schema='hepta.runtime.rea-verify-params-roots.qualification.v1', status='PASS',
                  manifests=manifests, groups=groups, native_calls=len(records), complete_frames=frame_pin,
                  source_immutable_and_guard_spans_checked=True,
                  original_config_validator_executed=True, original_rust_params_executed=False,
                  public_route_qualified=False, whole_runtime_replaced=False,
                  elapsed_seconds=time.monotonic()-started,
                  qualifier=support.identity(Path(__file__).read_bytes()))
    (output / 'result.json').write_bytes(ENCODE(result))
    print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
