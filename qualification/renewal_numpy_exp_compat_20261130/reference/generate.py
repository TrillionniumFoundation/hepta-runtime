"""Frozen public exact-rational oracle; no NumPy, libm exp or model imports."""
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import struct
import time
from fractions import Fraction as F

HERE = Path(__file__).resolve().parent
START_CPU, START_WALL = time.process_time(), time.monotonic()
U = F(1, 1 << 53)
ETA = F(1, 1 << 1074)
WORK = {"public_input_words": 0, "oracle_words_completed": 0,
        "exact_fma_rounds_completed": 0, "hardware_exp_calls": 0,
        "NumPy_imports": 0, "models": 0, "hidden": 0, "heads": 0, "DP": 0}


def value(word):
    return struct.unpack('<d', struct.pack('<Q', word))[0]


def word(x):
    return struct.unpack('<Q', struct.pack('<d', x))[0]


def rounded(f, toward_zero=False):
    """Exact rational to finite binary64; RN ties-even or directed toward zero."""
    if not f:
        return 0.0
    sign = f < 0
    n, d = abs(f.numerator), f.denominator
    exponent = n.bit_length() - d.bit_length()
    if (n < d << exponent) if exponent >= 0 else (n << -exponent < d):
        exponent -= 1
    step = max(-1074, exponent - 52)
    if step >= 0:
        d <<= step
    else:
        n <<= -step
    q, r = divmod(n, d)
    if not toward_zero and (2 * r > d or (2 * r == d and q & 1)):
        q += 1
    if q >= 1 << 53:
        assert q == 1 << 53
        q >>= 1
        step += 1
    if q < 1 << 52:
        assert step == -1074
        bits = q
    else:
        biased = step + 1075
        if not 1 <= biased <= 2046:
            raise ArithmeticError('oracle overflow outside the frozen finite domain')
        bits = (biased << 52) | (q - (1 << 52))
    return value(bits | (int(sign) << 63))


def ff(x):
    return F.from_float(x)


def fma(x, y, z):
    exact = ff(x) * ff(y) + ff(z)
    out = rounded(exact)
    # Exact rational zero has no sign. RN produces -0 only when both the
    # zero product and zero addend are negative; nonzero cancellation is +0.
    if not exact and (x == 0 or y == 0) and z == 0:
        product_negative = (word(x) ^ word(y)) >> 63
        if product_negative and word(z) >> 63:
            out = value(1 << 63)
    WORK['exact_fma_rounds_completed'] += 1
    return out


def constants():
    raw = (HERE.parent / 'src/constants.rs').read_bytes()
    text = raw.decode()
    scalar = {n: value(int(w, 16)) for n, w in re.findall(r'pub const ([A-Z0-9_]+): u64 = 0x([0-9a-f]+);', text)}
    tables = {}
    for name in ('TABLE_HIGH', 'TABLE_TAIL'):
        body = text.split('pub const ' + name + ': [u64; 16] = [', 1)[1].split('];', 1)[0]
        tables[name] = [value(int(w, 16)) for w in re.findall(r'0x([0-9a-f]+)', body)]
        assert len(tables[name]) == 16
    return scalar, tables, hashlib.sha256(raw).hexdigest()


def oracle(x, c, table):
    # Deliberately emulate the original large positive RZ FMA, not Rust's
    # proposed integer floor formula. Its subtraction and table index follow
    # the original instructions as well.
    shifted = rounded(ff(c['SHIFTER']) + ff(x) * ff(c['LOG2E']), toward_zero=True)
    n = rounded(ff(shifted) - ff(c['SHIFTER']))
    index = word(shifted) & 15
    q = 16 * ff(n)
    assert q.denominator == 1
    r = fma(-n, c['LN2_HIGH'], x)
    r = fma(-n, c['LN2_LOW'], r)
    r = value(word(r) & 0xbfffffffffffffff)
    r2 = rounded(ff(r) * ff(r))
    p56 = fma(c['C6'], r, c['C5'])
    p34 = fma(c['C4'], r, c['C3'])
    p12 = fma(c['C2'], r, c['C1'])
    p36 = fma(p56, r2, p34)
    p16 = fma(p36, r2, p12)
    p = fma(p16, r, table['TABLE_TAIL'][index])
    unscaled = fma(p, table['TABLE_HIGH'][index], table['TABLE_HIGH'][index])
    scale = ff(n).numerator // ff(n).denominator
    result = rounded(ff(unscaled) * (F(1 << scale) if scale >= 0 else F(1, 1 << -scale)))
    return word(result), int(q)


def corpus(c):
    words = {0, 1 << 63, 1, (1 << 63) | 1, (1 << 52) - 1,
             (1 << 63) | ((1 << 52) - 1), 1 << 52, (1 << 63) | (1 << 52)}
    for exponent in range(-1074, 10):
        x = rounded(F(1 << exponent) if exponent >= 0 else F(1, 1 << -exponent))
        words.add(word(x)); words.add(word(-x))
    for x in range(-700, 701):
        words.add(word(float(x)))
    for k in (-16159, -16000, -8193, -16, -1, 0, 1, 15, 16, 17, 8191, 16000, 16158):
        center = word(rounded(F(k, 16) / ff(c['LOG2E'])))
        for delta in (-1, 0, 1):
            candidate = center + delta
            if 0 <= candidate < 1 << 64 and candidate & 0x7fffffffffffffff <= word(700.):
                words.add(candidate)
    state = 0x9e3779b97f4a7c15
    added = 0
    while added < 256:
        state ^= (state << 13) & ((1 << 64) - 1)
        state ^= state >> 7
        state ^= (state << 17) & ((1 << 64) - 1)
        state &= (1 << 64) - 1
        if state & 0x7fffffffffffffff <= word(700.) and state not in words:
            words.add(state); added += 1
    for x in (700., -700.):
        words.add(word(x)); words.add(word(x) - 1)
    result = sorted(words)
    assert len(result) <= 4096
    return result


def budget():
    if time.process_time() - START_CPU > 10 or time.monotonic() - START_WALL > 15:
        raise TimeoutError('one frozen public oracle budget')


def range_proof(c, tables):
    """Exact bounds only; prove the extra native guards cover the whole domain."""
    L, C, hi, lo = (ff(c[k]) for k in ('LOG2E', 'SHIFTER', 'LN2_HIGH', 'LN2_LOW'))
    assert F(1) < L < F(29, 20)
    assert C == F(3 * (1 << 47) + 1023)
    assert (16 * C).denominator == 1 and int(16 * C) % 16 == 0
    assert F(1 << 48) < C - 700 * L <= C + 700 * L < F(1 << 49)
    assert F(700) < ff(c['RARE_THRESHOLD'])
    rho = lambda bound: U * bound + ETA / 2
    m1 = 700 * abs(1 - L * hi) + hi / 16
    e1 = rho(m1)
    e2 = rho(m1 + e1 + 1016 * abs(lo))
    r = 700 * abs(1 - L * (hi + lo)) + (hi + lo) / 16 + e1 + e2
    assert r < F(1, 20)

    def fma_interval(a, b, d):
        products = [x * y for x in a for y in b]
        lower, upper = min(products) + d[0], max(products) + d[1]
        error = rho(max(abs(lower), abs(upper)))
        return lower - error, upper + error

    point = lambda name: (ff(c[name]), ff(c[name]))
    rs = (-r, r)
    r2 = (F(0), r * r + rho(r * r))
    p56 = fma_interval(point('C6'), rs, point('C5'))
    p34 = fma_interval(point('C4'), rs, point('C3'))
    p12 = fma_interval(point('C2'), rs, point('C1'))
    p36 = fma_interval(p56, r2, p34)
    p16 = fma_interval(p36, r2, p12)
    tail = tuple(ff(x) for x in tables['TABLE_TAIL'])
    high = tuple(ff(x) for x in tables['TABLE_HIGH'])
    p = fma_interval(p16, rs, (min(tail), max(tail)))
    s = fma_interval(p, (min(high), max(high)), (min(high), max(high)))
    assert F(1, 2) < s[0] <= s[1] < F(4)
    # q bounds imply scale in[-1016,1015]; a binary64 in[1/2,4]
    # remains strictly normal after all such exact power-of-two scalings.
    assert -1016 - 1 >= -1022 and 1015 + 2 <= 1023
    return {'schema': 'hepta.exp235.exact-range-proof.v1',
            'remainder_absolute_upper': str(r),
            'unscaled_lower': str(s[0]), 'unscaled_upper': str(s[1]),
            'full_input_domain': 'Every finite binary64 word in[-700,700]',
            'range_guard_unreachable_on_admitted_source': True,
            'rare_callout_unreachable_on_admitted_source': True,
            'scaling_is_exact_and_normal': True,
            'source_dispatch_proved': False, 'mathematical_exp_accuracy_proved': False}


def main():
    resource.setrlimit(resource.RLIMIT_CPU, (10, 11))
    def interrupted(signum, frame):
        raise TimeoutError('public oracle interrupted; retain prefix')
    signal.signal(signal.SIGXCPU, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    output = HERE / 'PUBLIC_REFERENCE.tsv'
    result_path = HERE / 'GENERATION_RESULT.json'
    if output.exists() or result_path.exists():
        raise FileExistsError('create-only oracle identity')
    constants_sha = None
    status = 'FAILED'
    error = None
    try:
        c, table, constants_sha = constants()
        proof = range_proof(c, table)
        with (HERE / 'RANGE_PROOF.json').open('x') as stream:
            json.dump(proof, stream, indent=2); stream.write('\n')
            stream.flush(); os.fsync(stream.fileno())
        WORK['exact_constant_range_proofs_completed'] = 1
        points = corpus(c)
        WORK['public_input_words'] = len(points)
        with output.open('x', encoding='ascii') as stream:
            for i, w in enumerate(points):
                if i % 32 == 0:
                    budget()
                answer, q = oracle(value(w), c, table)
                stream.write(struct.pack('<Q', w).hex() + ' ' + struct.pack('<Q', answer).hex() + ' ' + str(q) + '\n')
                WORK['oracle_words_completed'] += 1
            stream.flush(); os.fsync(stream.fileno())
        budget()
        status = 'COMPLETE'
    except BaseException as exc:
        error = {'type': type(exc).__name__, 'message': str(exc)}
        raise
    finally:
        raw = output.read_bytes() if output.exists() else b''
        record = {'schema': 'hepta.exp235.public-exact-oracle.v1', 'status': status,
                  'source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  'constants_sha256': constants_sha, 'work': WORK,
                  'reference': {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()},
                  'cpu_seconds': time.process_time() - START_CPU,
                  'wall_seconds': time.monotonic() - START_WALL,
                  'scope': 'Public integer/rational oracle and fixture generation; no hardware exp, NumPy, model or prior input. Final receipt write excluded.',
                  'error': error}
        with result_path.open('x') as stream:
            json.dump(record, stream, indent=2); stream.write('\n')
            stream.flush(); os.fsync(stream.fileno())
        print(json.dumps(record, sort_keys=True))


if __name__ == '__main__':
    main()
