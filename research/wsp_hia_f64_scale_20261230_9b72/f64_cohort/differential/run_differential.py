"""Frozen exact Fraction differential corpus; no tensor, model, or cohort execution."""
from fractions import Fraction
from pathlib import Path
from collections import Counter
import argparse
import hashlib
import json
import math
import os
import platform
import random
import resource
import select
import signal
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parents[1] / 'runtime/src/mcp/weight_norm_f64_arithmetic.rs'
SOURCE_SHA = 'f8f44b2a003b959ee20c81b9b59eb90ecef8b563478b21f53a49cde96e0ba496'
RUSTC = Path('/workspace/scratch/49ff01ede7ac/dispatch-review/rust-1.96-v1/installed/bin/rustc')
ARITHMETIC = 'exact_4224_bit_integer_F64_differences_and_exact_F64_radius_square'
SIGN, MASK, MAX = 1 << 63, (1 << 52) - 1, 0x7fefffffffffffff
SEED = 202612300612


def sha(data): return hashlib.sha256(data).hexdigest()
def encoded(value): return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
def save(path, value):
    with path.open('xb') as stream:
        stream.write(encoded(value)); stream.flush(); os.fsync(stream.fileno())
def bits(value): return struct.unpack('>Q', struct.pack('>d', value))[0]
def number(word): return struct.unpack('>d', struct.pack('>Q', word))[0]
def finite(word): return ((word >> 52) & 0x7ff) != 0x7ff
def hx(word): return f'{word:016x}'


def fraction_reference(case):
    radius = number(int(case['radius_bits'], 16))
    if not math.isfinite(radius) or radius < 0:
        return {'status': 'ERR', 'error': 'maximum update L2 norm must be finite and nonnegative'}
    total = Fraction(0)
    for index, (old, new) in enumerate(case['pairs_bits'], 1):
        if index > 1024:
            return {'status': 'ERR', 'error': 'exact F64 update budget supports at most 1024 elements'}
        old, new = number(int(old, 16)), number(int(new, 16))
        if not math.isfinite(old) or not math.isfinite(new):
            return {'status': 'ERR', 'error': 'exact F64 update budget requires finite original and replacement values'}
        difference = Fraction.from_float(new) - Fraction.from_float(old)
        total += difference * difference
    units = total * (1 << 2148)
    assert units.denominator == 1
    return {'status': 'OK', 'within_budget': total <= Fraction.from_float(radius) ** 2,
            'elements_checked': len(case['pairs_bits']), 'radius_f64_bits': case['radius_bits'],
            'squared_update_units_hex': format(units.numerator, 'x'), 'squared_update_unit_exponent': -2148,
            'arithmetic': ARITHMETIC, 'maximum_update_l2_norm_bits': case['radius_bits']}


def corpus():
    rng = random.Random(SEED); rows = []
    def add(category, radius, pairs):
        rows.append({'id': f'c{len(rows):03d}_{category}', 'category': category,
                     'radius_bits': hx(radius), 'pairs_bits': [[hx(a), hx(b)] for a, b in pairs]})
    def randfinite():
        while True:
            value = rng.getrandbits(64)
            if finite(value): return value
    for exponent in (0, 1, 2, 63, 64, 65, 127, 511, 1022, 1023, 1024, 1535, 1983, 2045, 2046):
        low = exponent << 52
        for mantissa in (1, (1 << 51) - 1, MASK - 1):
            a = low | mantissa; b = a + 1
            delta = bits(float(Fraction.from_float(number(b)) - Fraction.from_float(number(a))))
            add('adjacent_exact_boundary', delta, [(a, b), (SIGN | a, SIGN | b), (0, 1)])
            add('adjacent_borrow_mix', MAX, [(a, low), (SIGN | low, b), (b, SIGN | a)])
    for i in range(24):
        values = [rng.randrange(1 << 52) for _ in range(1 + i % 7)]
        pairs = [(v | (SIGN if j % 2 else 0), ((v + 1) % (1 << 52)) | (SIGN if j % 3 else 0))
                 for j, v in enumerate(values)]
        add('subnormal_sign_multisum', (1 << 52) + i, pairs)
    for radius in (0, SIGN, 1, 0x0010000000000000, bits(0.25), MAX):
        add('empty_or_zero_budget', radius, [] if radius & 1 else [(0, SIGN), (SIGN, 0), (0x123456789abcdef0, 0x123456789abcdef0)])
    # Distinct large corpora stress carries across the whole integer sum; these
    # do not rerun the production nine unit tests or use their exact fixtures.
    for count in (63, 64, 65, 255, 256, 1023, 1024):
        pairs = []
        for i in range(count):
            e = (2046 - (i % 17)) << 52
            a = e | (MASK - i % 127); b = SIGN | e | (MASK - (i * 3) % 193)
            pairs.append((a, b))
        add('large_fullrange_carry', MAX, pairs)
    for count in (65, 1024):
        pairs = [(SIGN | (i + 1), (i * 7 + 3)) for i in range(count)]
        squared = sum((i + 1 + i * 7 + 3) ** 2 for i in range(count))
        add('large_subnormal_radius_below', math.isqrt(squared), pairs)
        add('large_subnormal_radius_above', math.isqrt(squared) + 1, pairs)
    for invalid in (SIGN | 1, bits(-1.0), SIGN | MAX, 0x7ff0000000000000, 0xfff0000000000000,
                    0x7ff0000000000001, 0x7ff8000012345678, 0xfff8000000000001):
        add('invalid_radius', invalid, [(bits(1.25), bits(-1.75))])
    for invalid in (0x7ff0000000000000, 0xfff0000000000000, 0x7ff0000000000001, 0xfff812345678abcd):
        add('invalid_original', MAX, [(bits(0.25), bits(-0.125)), (invalid, bits(0.75))])
        add('invalid_replacement', MAX, [(0, 1), (bits(-0.25), invalid)])
    add('invalid_1025_elements', MAX, [(i + 1, SIGN | (i * 3 + 2)) for i in range(1025)])
    while len(rows) < 288:
        i = len(rows)
        size = (1, 2, 3, 7, 16, 31)[i % 6]
        pairs = [(randfinite(), randfinite()) for _ in range(size)]
        radius = (MAX, bits(1.0), bits(2.0 ** -700), randfinite() & ~SIGN)[i % 4]
        add('seeded_fullrange_finite', radius, pairs)
    assert len(rows) == 288
    return rows


def input_line(case):
    return case['id'] + '|' + case['radius_bits'] + '|' + ';'.join(','.join(pair) for pair in case['pairs_bits']) + '\n'


def prepare():
    assert sha(SOURCE.read_bytes()) == SOURCE_SHA
    cases = corpus(); expected = [fraction_reference(row) for row in cases]
    save(ROOT / 'CASES.declared.json', cases)
    save(ROOT / 'EXPECTED.fraction.json', expected)
    with (ROOT / 'INPUT.declared.txt').open('x') as stream:
        stream.writelines(input_line(row) for row in cases)
    version = subprocess.run([str(RUSTC), '--version', '--verbose'], text=True, capture_output=True, check=True)
    files = {name: sha((ROOT / name).read_bytes()) for name in
             ('exact_norm_cli.rs', 'run_differential.py', 'CASES.declared.json', 'EXPECTED.fraction.json', 'INPUT.declared.txt')}
    libdir = RUSTC.parent.parent / 'lib'
    drivers = {p.name: sha(p.read_bytes()) for p in libdir.glob('librustc_driver-*.so')}
    protocol = {'schema': 'hepta.f64-fraction-differential.v1', 'seed': SEED, 'cases': len(cases),
                'category_counts': dict(Counter(row['category'] for row in cases)),
                'expected_status_counts': dict(Counter(row['status'] for row in expected)),
                'expected_within_counts': dict(Counter(str(row['within_budget']) for row in expected if row['status'] == 'OK')),
                'source_sha256': SOURCE_SHA, 'source_bytes': SOURCE.stat().st_size,
                'compiler_sha256': sha(RUSTC.read_bytes()), 'compiler_drivers_sha256': drivers,
                'compiler_version': version.stdout, 'python_version': sys.version, 'platform': platform.platform(),
                'files_sha256': files, 'arithmetic_calls_before_run': 0, 'model_calls': 0, 'cohort_calls': 0,
                'scientific_claim': 'exact finite binary64 represented-value norm arithmetic only',
                'oracle': 'Fraction.from_float after independent IEEE byte unpack, rational difference/square/sum; entire scaled integer hexadecimal compared',
                'compile_command': [str(RUSTC), '--edition=2024', '-O', str(ROOT/'exact_norm_cli.rs'), '-o', str(ROOT/'exact_norm_cli')],
                'limits': {'cpu_affinity_count': 1, 'cpu_seconds': 40, 'wall_seconds': 55}}
    save(ROOT / 'PROTOCOL.declared.json', protocol)
    print(json.dumps({'status': 'FROZEN_NOT_EXECUTED', 'cases': len(cases), 'protocol_sha256': sha((ROOT/'PROTOCOL.declared.json').read_bytes()),
                      'categories': protocol['category_counts'], 'expected': protocol['expected_status_counts']}))


def parse_return(line):
    fields = line.rstrip('\n').split('\t')
    if len(fields) == 3 and fields[1] == 'ERR': return fields[0], {'status': 'ERR', 'error': fields[2]}
    assert len(fields) == 9 and fields[1] == 'OK' and fields[2] in ('true', 'false'), fields
    return fields[0], {'status': 'OK', 'within_budget': fields[2] == 'true', 'elements_checked': int(fields[3]),
                      'radius_f64_bits': fields[4], 'squared_update_unit_exponent': int(fields[5]),
                      'squared_update_units_hex': fields[6], 'arithmetic': fields[7], 'maximum_update_l2_norm_bits': fields[8]}


def run():
    started = time.monotonic(); cpu = time.process_time(); child = None
    protocol_raw = (ROOT/'PROTOCOL.declared.json').read_bytes(); p = json.loads(protocol_raw)
    assert sha(SOURCE.read_bytes()) == p['source_sha256'] == SOURCE_SHA
    assert sha(RUSTC.read_bytes()) == p['compiler_sha256']
    for name, expected_sha in p['files_sha256'].items(): assert sha((ROOT/name).read_bytes()) == expected_sha, name
    result = {'schema': 'hepta.f64-fraction-differential-result.v1', 'status': 'STARTED',
              'protocol_sha256': sha(protocol_raw), 'source_sha256': SOURCE_SHA, 'compiled': False,
              'dispatches': 0, 'returns': 0, 'verified': 0, 'model_calls': 0, 'cohort_calls': 0}
    save(ROOT/'RUN_STARTED.json', result)
    try:
        compiled = subprocess.run(p['compile_command'], capture_output=True, text=True, timeout=30)
        save(ROOT/'COMPILE_RESULT.json', {'command': p['compile_command'], 'returncode': compiled.returncode,
                                        'stdout': compiled.stdout, 'stderr': compiled.stderr})
        assert compiled.returncode == 0
        result.update(compiled=True, binary_sha256=sha((ROOT/'exact_norm_cli').read_bytes()))
        cases = json.loads((ROOT/'CASES.declared.json').read_bytes())
        expectations = json.loads((ROOT/'EXPECTED.fraction.json').read_bytes())
        child = subprocess.Popen([str(ROOT/'exact_norm_cli')], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 text=True, bufsize=1)
        with (ROOT/'EVENTS.ndjson').open('x') as log:
            def event(value):
                log.write(json.dumps(value, sort_keys=True, allow_nan=False)+'\n'); log.flush(); os.fsync(log.fileno())
            for case, expected in zip(cases, expectations, strict=True):
                event({'event':'dispatch', 'case':case, 'expected':expected}); result['dispatches'] += 1
                child.stdin.write(input_line(case)); child.stdin.flush()
                assert select.select([child.stdout], [], [], 10)[0], 'arithmetic return timeout'
                raw = child.stdout.readline()
                event({'event':'return', 'id':case['id'], 'raw_stdout':raw}); result['returns'] += 1
                actual_id, actual = parse_return(raw)
                assert actual_id == case['id'] and actual == expected, (case['id'], actual, expected)
                event({'event':'verified', 'id':case['id'], 'actual':actual}); result['verified'] += 1
        child.stdin.close(); code = child.wait(timeout=5)
        stderr = child.stderr.read(); extra_stdout = child.stdout.read()
        save(ROOT/'PROCESS_RESULT.json', {'returncode':code,'stderr':stderr,'extra_stdout':extra_stdout})
        assert code == 0 and not stderr and not extra_stdout
        assert result['verified'] == len(cases) == 288
        assert sha(SOURCE.read_bytes()) == SOURCE_SHA
        assert sha((ROOT/'PROTOCOL.declared.json').read_bytes()) == result['protocol_sha256']
        for name, expected_sha in p['files_sha256'].items(): assert sha((ROOT/name).read_bytes()) == expected_sha, name
        result.update(status='PASSED_FRACTION_DIFFERENTIAL', entire_integer_hex_verified=True,
                      events_sha256=sha((ROOT/'EVENTS.ndjson').read_bytes()), source_unchanged=True,
                      production_compilation_gate=False, pinned_rust_195_gate=False)
    except BaseException as error:
        result.update(status='FAILED_RETAINED', error={'type':type(error).__name__,'message':str(error)})
        raise
    finally:
        if child is not None and child.poll() is None: child.kill(); child.wait(timeout=5)
        result.update(wall_seconds=time.monotonic()-started,driver_cpu_seconds=time.process_time()-cpu,
                      peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        save(ROOT/'RESULT.json', result)
        print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(allow_abbrev=False); parser.add_argument('action', choices=('prepare','run'))
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CPU, (40,40)); resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    signal.alarm(55); os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    prepare() if args.action == 'prepare' else run()
