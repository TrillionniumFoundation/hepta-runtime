#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare real HIA files and typed parameters with the unchanged Rust source.

The original public verifier function runs in the explicit roots-only QA
harness. Native file admission, UniqueJson ownership, canonicalization, hashing
and parameter errors all execute their actual compiled images. This gate does
not qualify either MCP frontend, the real configuration service or full REA.
"""
from pathlib import Path
import argparse
import gzip
import hashlib
import json
import os
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
CASES_SHA = '85890a7cec16871f0da1a37bb93b2b03f94686ee22363e0adcc47860983139a2'
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
ENCODE = lambda value: (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
PACK = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
U64 = lambda raw, at: struct.unpack_from('<Q', raw, at)[0]


def pin(path):
    raw = Path(path).read_bytes()
    return dict(bytes=len(raw), sha256=SHA(raw))


def zipped(path, raw):
    with path.open('xb') as stream, gzip.GzipFile(filename='', fileobj=stream, mode='wb', mtime=0) as output:
        output.write(raw)
    return pin(path)


def parameters():
    strings = ['', '/', '/tmp/evidence.json', 'relative', '../evidence', '\x00',
               'a\\b"c\n\r\t\b\f', '/λ/证据/🚀', ''.join(map(chr, range(32))), 'x' * 4097]
    values = [dict(path=value, ignored=dict(nested=[None, False, 7, dict(path=99)])) for value in strings]
    values += [{}, dict(ignored=[1, 2])]
    values += [dict(path=value) for value in (None, False, True, [], {}, 7, -7)]
    values += [dict(path=value) for value in (
        0, -0.0, 1.0, 1.5, 1e-6, 1e-7, 1e20, 1e21, 1e100, 5e-324,
        1.7976931348623157e308, -1.7976931348623157e308,
        2**53-1, 2**53, 2**53+1, 2**63-1, 2**63, 2**64-1, 2**64,
        -2**63, -2**63-1, True, False, None, [], {}, [1], dict(a=1),
    )]
    values += [dict(path={'$serde_json::private::RawValue': '"/raw-string"'}),
               dict(path='/normal', ignored={'$serde_json::private::RawValue': '[1,2,3]'})]
    assert len(values) == 49
    return values


def parser_cases(base):
    rows = [
        ('empty', b''), ('whitespace-only', b' \r\n\t'),
        ('bom', b'\xef\xbb\xbf' + base), ('invalid-utf8', b'{"x":"\xff"}'),
        ('truncated-utf8', b'{"x":"\xf0\x9f"}'),
        ('surrogate-escape', b'{"x":"\\ud800"}'), ('control-character', b'{"x":"\x00"}'),
        ('null', b'null'), ('true', b'true'), ('empty-array', b'[]'),
        ('empty-object', b'{}'), ('string', b'"x"'), ('integer', b'1'),
        ('finite-float', b'1e100'), ('positive-overflow', b'1e400'),
        ('negative-overflow', b'-1e400'), ('leading-zero', b'01'),
        ('leading-plus', b'+1'), ('unclosed-map', b'{"x":'),
        ('trailing-comma', b'{"x":1,}'), ('trailing-value', base + b' null'),
        ('trailing-nul', base + b'\x00'), ('valid-whitespace', b'\t\r\n ' + base + b' \t\n'),
        ('duplicate-key', b'{"x":1,"x":2}'),
        ('duplicate-escaped-key', b'{"x":1,"\\u0078":2}'),
        ('nested-duplicate', b'{"x":[{"a":null,"a":false}]}'),
        ('duplicate-invalid-value', b'{"x":1,"x":[1e400]}'),
        ('duplicate-before-missing-field', b'{"evidence_id":null,"x":1,"x":2}'),
        ('rawvalue-ordinary-key', b'{"$serde_json::private::RawValue":"null"}'),
    ]
    for depth in (124, 125, 126, 127, 128, 129, 256):
        rows.append(('array-depth-' + str(depth), b'{"evidence_id":null,"x":' + b'[' * depth + b'0' + b']' * depth + b'}'))
    for depth in (126, 127, 128):
        rows.append(('map-depth-' + str(depth), b'{"x":' * depth + b'0' + b'}' * depth))
    limit = 8 * 1024 * 1024
    assert len(base) < limit
    rows += [('file-exact-8mib', base + b' ' * (limit - len(base))),
             ('file-over-8mib', base + b' ' * (limit + 1 - len(base)))]
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'oracle-manifest', 'cases', 'core', 'params-manifest', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--core-sha256', required=True)
    parser.add_argument('--oracle-manifest-sha256', required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    files = output / 'files'
    files.mkdir(mode=0o700)
    started = time.monotonic()
    source_pin = pin(Path(__file__))
    oracle_raw = args.oracle_manifest.read_bytes()
    assert SHA(oracle_raw) == args.oracle_manifest_sha256
    oracle = json.loads(oracle_raw)
    assert oracle['passed'] and oracle['four_original_source_files_byte_identical']
    assert oracle['all_original_dependency_versions_and_checksums']
    assert all(pin(root / name) == expected for name, expected in oracle['source_inputs'].items())
    executable = Path(oracle['executable']['path'])
    executable_pin = {key: oracle['executable'][key] for key in ('bytes', 'sha256')}
    assert pin(executable) == executable_pin
    original_bytes = args.cases.read_bytes()
    assert SHA(original_bytes) == CASES_SHA
    # splitlines() on decoded text also splits valid U+2028/U+2029 string data.
    corpus = [json.loads(line) for line in original_bytes.split(b'\n') if line]
    assert len(corpus) == 1583 and [row['ordinal'] for row in corpus] == list(range(1583))
    raw_cases = parser_cases(corpus[0]['record_json'].encode())
    parameter_cases = parameters()
    requests = [dict(operation='verify', ordinal=row['ordinal'], label=row['label'],
                     record_json=row['record_json']) for row in corpus]
    requests += [dict(operation='raw_hex', ordinal=i, label=label, bytes_hex=raw.hex())
                 for i, (label, raw) in enumerate(raw_cases)]
    requests += [dict(operation='params', ordinal=i, label='typed-' + str(i), input=value)
                 for i, value in enumerate(parameter_cases)]
    request_bytes = b''.join(json.dumps(row, ensure_ascii=False, separators=(',', ':')).encode() + b'\n'
                             for row in requests)
    request_pin = zipped(output / 'original-requests.jsonl.gz', request_bytes)
    run = subprocess.run([str(executable), str(files)], input=request_bytes,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    (output / 'original.stderr').write_bytes(run.stderr)
    answer_pin = zipped(output / 'original-results.jsonl.gz', run.stdout)
    assert run.returncode == 0, ('original Rust execution failed', run.stderr)
    references = [json.loads(line) for line in run.stdout.split(b'\n') if line]
    assert len(references) == len(requests)
    for index, (request, reference) in enumerate(zip(requests, references)):
        assert reference['sequence'] == index
        assert all(reference[key] == request[key] for key in ('operation', 'ordinal', 'label'))
    sys.path.insert(0, str(root / 'tests/hia_native'))
    sys.path.insert(0, str(root / 'scripts'))
    from rea_verify_core import Core
    from hia_native_loader import NativeModule
    transport = pin(root / 'tests/hia_native/rea_verify_core.py')
    loader = pin(root / 'scripts/hia_native_loader.py')
    core = Core(args.core, args.core_sha256)
    params_pin = pin(args.params_manifest)
    params = NativeModule(args.params_manifest, manifest_sha256=params_pin['sha256'])
    calls, failures = [], []
    before = dict(fds=sorted(os.listdir('/proc/self/fd')), tasks=sorted(os.listdir('/proc/self/task')))
    terminal = dict(passed=False)
    try:
        sample = files / 'evidence.json'
        body_count = len(corpus) + len(raw_cases)
        for index, reference in enumerate(references[:body_count]):
            raw = corpus[index]['record_json'].encode() if index < len(corpus) else raw_cases[index-len(corpus)][1]
            sample.write_bytes(raw)
            status, text, detail = core.run(sample, [files])
            expected = reference['result']
            same = status == (1 if expected['ok'] else 2) and text.hex() == expected['text_hex']
            row = dict(sequence=index, operation=reference['operation'], label=reference['label'],
                       ordinal=reference['ordinal'], status=status, text_hex=text.hex(),
                       source_bytes=len(raw), source_sha256=SHA(raw), original_equal=same, **detail)
            assert sample.read_bytes() == raw
            calls.append(row)
            if not same:
                failures.append(dict(native=row, original=expected))
        parameter_records = []
        with (output / 'parameter-complete-frames.bin.gz').open('xb') as stream, gzip.GzipFile(filename='', fileobj=stream, mode='wb', mtime=0) as frames:
            for reference in references[body_count:]:
                # The public typed binder consumes an already-owned canonical
                # Value. Use the actual Rust serializer's bytes for that stage.
                raw = reference['canonical_input'].encode()
                wire = b'HREVPP01' + PACK(len(raw), 1) + raw
                code, out, work = params.invoke_raw(wire, output_capacity=16384,
                                                   workspace_capacity=73728, output_fill=0xa5)
                status = U64(out, 8) if code == 256 else None
                if status == 0:
                    end = 256 + U64(out, 56)
                    actual = dict(ok=True, path_hex=out[256:end].hex())
                elif status == 1:
                    end = 256 + U64(out, 72)
                    actual = dict(ok=False, error=out[256:end].decode())
                else:
                    end = len(out)
                    actual = dict(code=code, status=status)
                assert out[end:] == b'\xa5' * (len(out)-end)
                same = actual == reference['result']
                row = dict(ordinal=reference['ordinal'], label=reference['label'],
                           code=code, result=actual, original_equal=same)
                parameter_records.append(row)
                metadata = ENCODE(row)
                frames.write(PACK(len(metadata), len(wire), len(out), len(work)) + metadata + wire + out + work)
                if not same:
                    failures.append(dict(native=row, original=reference['result']))
        after = dict(fds=sorted(os.listdir('/proc/self/fd')), tasks=sorted(os.listdir('/proc/self/task')))
        assert before == after, ('descriptors or threads leaked', before, after)
        assert pin(executable) == executable_pin and pin(Path(__file__)) == source_pin
        assert pin(args.oracle_manifest)['sha256'] == args.oracle_manifest_sha256
        assert pin(args.core)['sha256'] == args.core_sha256 and pin(args.params_manifest) == params_pin
        assert pin(root / 'tests/hia_native/rea_verify_core.py') == transport
        assert pin(root / 'scripts/hia_native_loader.py') == loader
        assert all(pin(root / name) == expected for name, expected in oracle['source_inputs'].items())
        native_pin = zipped(output / 'native-results.jsonl.gz', b''.join(json.dumps(row, sort_keys=True).encode() + b'\n' for row in calls))
        (output / 'parameter-results.json').write_bytes(ENCODE(parameter_records))
        terminal = dict(schema='hepta.runtime.rea-verify-original-differential.v1', passed=not failures,
                        original_verify_function_executed=True, original_typed_binder_executed=True,
                        actual_native_core_executed=True, actual_native_parameters_executed=True,
                        corpus_cases=len(corpus), parser_and_size_cases=len(raw_cases), parameter_cases=len(parameter_records),
                        corpus_successes=sum(row['status'] == 1 for row in calls[:len(corpus)]),
                        corpus_business_errors=sum(row['status'] == 2 for row in calls[:len(corpus)]),
                        failures=failures, descriptors_and_threads_retired=True,
                        core_sha256=args.core_sha256, oracle_manifest_sha256=args.oracle_manifest_sha256,
                        parameter_manifest=params_pin, inputs=dict(corpus=CASES_SHA, qualifier=source_pin, transport=transport, loader=loader),
                        captured=dict(original_requests=request_pin, original_results=answer_pin, native_results=native_pin,
                                      parameter_frames=pin(output / 'parameter-complete-frames.bin.gz')),
                        elapsed_seconds=time.monotonic()-started, original_mcp_service_executed=False,
                        native_public_gateway_qualified=False, full_rea_schema_qualified=False)
        assert not failures, ('original/native differential mismatch', len(failures))
    except BaseException as error:
        terminal.update(passed=False, error=repr(error), completed_native_file_calls=len(calls), failures=failures)
        raise
    finally:
        params.close()
        core.close()
        (output / 'result.json').write_bytes(ENCODE(terminal))
        print(json.dumps(terminal))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
