"""Design-only exact binary64 word-box arithmetic. No IO/NumPy/dispatch at import."""
from fractions import Fraction as F
SIGN = 1 << 63
MASK = (1 << 64) - 1
MIN_KEY = 0x0010000000000000
MAX_KEY = 0xffefffffffffffff
MIN_NORMAL = F(1, 1 << 1022)
MAX_FINITE = F(((1 << 53) - 1) * (1 << 971))
def need(ok, message):
    if not ok:
        raise ValueError(message)
def word(text):
    need(type(text) is str and len(text) == 16 and
         all(c in "0123456789abcdef" for c in text), "canonical 16-hex word")
    w = int(text, 16)
    need(((w >> 52) & 2047) != 2047, "finite binary64 word only")
    return w
def hexword(w):
    need(type(w) is int and 0 <= w <= MASK and
         ((w >> 52) & 2047) != 2047, "finite word")
    return format(w, "016x")
def value(w):
    need(type(w) is int and 0 <= w <= MASK, "u64 word")
    e, m = (w >> 52) & 2047, w & ((1 << 52) - 1)
    need(e != 2047, "NaN and infinity excluded")
    power = -1074 if e == 0 else e - 1075
    if e:
        m += 1 << 52
    x = F(m << power) if power >= 0 else F(m, 1 << -power)
    return -x if w & SIGN else x
def key(w):
    value(w)
    return (~w & MASK) if w & SIGN else w ^ SIGN
def from_key(k):
    need(type(k) is int and MIN_KEY <= k <= MAX_KEY, "finite ordered-word key")
    return (~k & MASK) if k < SIGN else k ^ SIGN
def parse_key(text):
    need(type(text) is str and text.isascii() and text.isdecimal()
         and (text == "0" or not text.startswith("0")), "canonical decimal key")
    k = int(text)
    from_key(k)
    return k
def _round_integer(x):
    need(x >= 0, "nonnegative rational")
    q, r = divmod(x.numerator, x.denominator)
    return q + int(2*r > x.denominator or (2*r == x.denominator and q & 1))
def _pow2(e):
    return F(1 << e) if e >= 0 else F(1, 1 << -e)
def round_word(x, negative_exact_zero=False):
    """Exact nearest-even. Overflow rejects; no silent clipping."""
    x = F(x)
    if x == 0:
        return SIGN if negative_exact_zero else 0
    negative, y = x < 0, abs(x)
    if y < MIN_NORMAL:
        m = _round_integer(y * (1 << 1074))
        need(0 <= m <= 1 << 52, "subnormal/normal boundary")
        return (SIGN if negative else 0) | m
    e = y.numerator.bit_length() - y.denominator.bit_length()
    if y < _pow2(e):
        e -= 1
    m = _round_integer(y * _pow2(52 - e))
    if m == 1 << 53:
        m >>= 1
        e += 1
    if e > 1023:
        raise OverflowError("rounded score overflows binary64")
    need(-1022 <= e <= 1023 and (1 << 52) <= m < (1 << 53), "normal encoding")
    return (SIGN if negative else 0) | ((e + 1023) << 52) | (m - (1 << 52))
def add_word(a, b):
    """RNE finite addition, gradual underflow, no FTZ/DAZ/extended double-round."""
    x = value(a) + value(b)
    return round_word(x, negative_exact_zero=(a == SIGN and b == SIGN))

def radius_interval(parent_word, radius=F(1, 16)):
    radius = F(radius)
    need(radius >= 0, "nonnegative radius")
    center = value(parent_word)
    low, high = center - radius, center + radius
    lo, hi = MIN_KEY, MAX_KEY + 1
    while lo < hi:
        mid = (lo + hi) // 2
        if value(from_key(mid)) >= low:
            hi = mid
        else:
            lo = mid + 1
    left = lo
    lo, hi = MIN_KEY, MAX_KEY + 1
    while lo < hi:
        mid = (lo + hi) // 2
        if value(from_key(mid)) > high:
            hi = mid
        else:
            lo = mid + 1
    right = lo - 1
    need(left <= key(parent_word) <= right, "parent belongs to word domain")
    return (left, right)
def validate_box(box):
    need(type(box) in (tuple, list) and len(box) == 3, "three independent bias axes")
    out = []
    for row in box:
        need(type(row) in (tuple, list) and len(row) == 2, "closed key interval")
        a, b = row
        from_key(a)
        from_key(b)
        need(a <= b, "nonempty key interval")
        out.append((a, b))
    return tuple(out)
def split_box(box):
    b = validate_box(box)
    widths = [hi - lo for lo, hi in b]
    need(max(widths) > 0, "singleton cannot split")
    axis = max(range(3), key=lambda j: (widths[j], -j))
    lo, hi = b[axis]
    cut = (lo + hi) // 2
    left, right = list(b), list(b)
    left[axis], right[axis] = (lo, cut), (cut + 1, hi)
    return axis, cut, tuple(left), tuple(right)
def score_intervals(state, box):
    """t3 are real second-MatMult pre-bias words, never q-minus-b."""
    b = validate_box(box)
    need(set(state) == {"t3", "fixed", "mask"}, "complete captured-t view")
    need(len(state["t3"]) == 3 and len(state["mask"]) == 6 and
         all(type(x) is bool for x in state["mask"]) and any(state["mask"]), "mask6/t3")
    need(set(state["fixed"]) == {"0", "4", "5"}, "STOP and terminal words fixed")
    t = [word(x) for x in state["t3"]]
    lo, hi = [None] * 6, [None] * 6
    for j in range(3):
        lo[j + 1] = value(add_word(t[j], from_key(b[j][0])))
        hi[j + 1] = value(add_word(t[j], from_key(b[j][1])))
        need(lo[j + 1] <= hi[j + 1], "monotone score enclosure")
    for a in (0, 4, 5):
        lo[a] = hi[a] = value(word(state["fixed"][str(a)]))
    need(lo[0] == 0, "STOP score zero")
    return tuple(lo), tuple(hi)
def possible_actions(state, box):
    lo, hi = score_intervals(state, box)
    legal = [a for a, yes in enumerate(state["mask"]) if yes]
    answer = tuple(a for a in legal if
                   all(hi[a] > lo[b] if b < a else hi[a] >= lo[b]
                       for b in legal if b != a))
    need(answer, "nonempty independent box has a legal first-max action")
    return answer
def action_at(state, keys):
    need(type(keys) in (list, tuple) and len(keys) == 3, "three exact keys")
    actions = possible_actions(state, tuple((k, k) for k in keys))
    need(len(actions) == 1, "singleton unique first-index action")
    return actions[0]
