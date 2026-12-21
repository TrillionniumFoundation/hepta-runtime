"""Exact enclosures for the non-FMA binary64 -> binary32 edit path."""
from common import F, need, finite_word
import math, struct

SIGN32 = 1 << 31
MAX32 = 0x7f7fffff

def power2(e):
    return F(1 << e) if e >= 0 else F(1, 1 << -e)

def bits32(x):
    return struct.unpack('<I', struct.pack('<f', float(x)))[0]

def word32(b):
    need(type(b) is int and 0 <= b < (1 << 32), 'binary32 bits')
    value = struct.unpack('<f', struct.pack('<I', b))[0]
    need(math.isfinite(value), 'finite binary32')
    return value

def exact32(b):
    return F(word32(b))

def bits64(x):
    return struct.unpack('<Q', struct.pack('<d', x))[0]

def check_stored32(x):
    x = finite_word(x)
    b = bits32(x)
    need(bits64(word32(b)) == bits64(x), 'stored Q exactly F32 including zero sign')
    return b

def neighbor(b, direction):
    need(direction in (-1,1), 'neighbor direction')
    if (b & 0x7fffffff) == 0:
        return 1 if direction > 0 else SIGN32+1
    return b + (direction if not (b & SIGN32) else -direction)

def cell(b):
    need((b & 0x7fffffff) != 0, 'signed zero handled separately')
    x = exact32(b)
    lo = (exact32(neighbor(b,-1))+x)/2
    hi = (exact32(neighbor(b,1))+x)/2
    return lo, hi, not bool(b & 1)

def log2_floor(x):
    need(x > 0, 'positive exact exponent input')
    e = x.numerator.bit_length()-x.denominator.bit_length()
    return e-1 if x < power2(e) else e

def rounding_bound(lo, hi, precision):
    need(lo <= hi and precision in (24,53), 'ordered supported rounding interval')
    largest = max(abs(lo), abs(hi))
    if largest == 0:
        return F(0)
    emin, emax = (-126,127) if precision == 24 else (-1022,1023)
    max_finite = (2-power2(1-precision))*power2(emax)
    need(largest <= max_finite, 'conservative finite rounding interval')
    return power2(max(log2_floor(largest)-precision, emin-precision))

def path_enclosure(e, c, U):
    """One coordinate; no alpha endpoint is evaluated or created here."""
    need(F(0) <= U <= 1, 'declared alpha range')
    ef, cf = F(e), F(c)
    d = cf-ef
    d64_word = c-e
    d64 = F(d64_word)
    plo, phi = min(F(0), U*d64), max(F(0), U*d64)
    ep = rounding_bound(plo, phi, 53)
    ez = rounding_bound(ef+plo-ep, ef+phi+ep, 53)
    E = U*abs(d64-d)+ep+ez
    zlo, zhi = ef+min(F(0),U*d)-E, ef+max(F(0),U*d)+E
    eps = E+rounding_bound(zlo,zhi,24)
    return {'d': d, 'd64': d64, 'd64_bits': bits64(d64_word),
            'subtraction_error': abs(d64-d), 'mul_bound': ep, 'add_bound': ez,
            'pre_F32_error_bound': E, 'total_error_bound': eps,
            'pre_F32_lower': zlo, 'pre_F32_upper': zhi}

def ideal_boundary(e_bits, c):
    e = exact32(e_bits)
    d = F(c)-e
    if not d:
        return {'alpha': None, 'at_boundary_changes': False,
                'reason': 'ideal reference preserves zero-direction bits'}
    if e == 0 and ((d < 0) != bool(e_bits & SIGN32)):
        return {'alpha': F(0), 'at_boundary_changes': False,
                'reason': 'ideal signed-zero change for any positive alpha'}
    adjacent = neighbor(e_bits,1 if d > 0 else -1)
    midpoint = (e+exact32(adjacent))/2
    return {'alpha': (midpoint-e)/d, 'at_boundary_changes': bool(e_bits & 1),
            'neighbor_bits': adjacent, 'reason': 'exact nearest-even midpoint'}

def unchanged_coordinate(e_bits, c, U):
    need(F(0) <= U <= 1, 'declared alpha containment range')
    e = word32(e_bits)
    if U < power2(-1074):
        return {'proved': True, 'reason': 'no positive binary64 alpha in range'}
    if e == 0:
        if F(c) == 0:
            return {'proved': e_bits == 0,
                    'reason': 'positive alpha: actual zero-direction sum is +0'}
        return {'proved': False, 'reason': 'signed-zero nonzero-direction case not certified'}
    enc = path_enclosure(e,c,U)
    lo, hi, closed = cell(e_bits)
    a, b = enc['pre_F32_lower'], enc['pre_F32_upper']
    passed = (a > lo or (closed and a == lo)) and (b < hi or (closed and b == hi))
    return {'proved': passed, 'reason': 'pre-F32 enclosure inside original rounding cell' if passed
            else 'conservative enclosure does not prove containment',
            'cell_lower': lo, 'cell_upper': hi, 'cell_endpoints_included': closed,
            'enclosure': enc}

def actual_path_for_synthetic_only(e, c, alpha):
    """Used only by fixed toy qualification; driver never calls this function."""
    if alpha == 0:
        return bits32(e)
    d64 = c-e
    product = alpha*d64
    total = e+product
    return bits32(total)
