"""Anonymous F64 two-layer snapshots. No writer and no teacher outputs."""
import itertools
import json
import math
import struct

MASK = (1 << 63) - 1
INF = 0x7ff0000000000000
PRIOR = ("affine-tanh-affine", 85, 4, "aligned-feature-and-output-axes")
REJECT = 999


class Refusal(ValueError):
    pass


def ensure(ok, reason):
    if not ok:
        raise Refusal(reason)


def bits(x):
    return struct.unpack("<q", struct.pack("<d", x))[0]


def real(x):
    return struct.unpack("<d", struct.pack("<q", x))[0]


def width_ok(h):
    return 0 < h < 85 and h != 4


class Golden:
    @staticmethod
    def role(h, rows, cols):
        if not width_ok(h):
            return 0
        return {(h, 85): 1, (85, h): -1, (h, 0): 2,
                (4, h): 3, (h, 4): -3, (4, 0): 4}.get((rows, cols), 0)

    @staticmethod
    def step(state, first, second):
        i, low = divmod(state, 16384)
        codes = divmod(low, 128)
        if not 0 <= i < 90 or any(q > i and not (q == 91 and i >= 2) for q in codes):
            return -1
        a, b = real(first), real(second)
        if not math.isfinite(a) or not math.isfinite(b):
            return -1
        p, n = [q if a == b*s else (91 if q else i+1) for q, s in zip(codes, (1, -1))]
        return (i+1)*16384 + p*128 + n

    @staticmethod
    def kind(state):
        i, low = divmod(state, 16384)
        p, n = divmod(low, 128)
        if i not in (4, 86, 90) or any(q > i and q != 91 for q in (p, n)):
            return REJECT
        if i == 4:
            return p+1 if p != 91 else 0
        if i == 86:
            return int(not p or not n)
        choices = [s*(q+1) for q, s in ((p, 1), (n, -1)) if q != 91]
        return choices[0] if len(choices) == 1 else (REJECT if choices else 0)

    @staticmethod
    def decide(h, exact, witness, head):
        if width_ok(h):
            if exact == h and witness == 0 and 1 <= head <= 5:
                return 0 if head == 1 else 89+head
            if exact == h-1 and head == 1 and 2 <= abs(witness) <= 91:
                return witness - (1 if witness > 0 else -1)
        return REJECT

    @staticmethod
    def address(role, h, j, lane):
        if not width_ok(h) or not 0 <= j < h or lane < 0:
            return -1
        if abs(role) == 1 and lane < 85:
            return j*85+lane if role > 0 else lane*h+j
        if role == 2 and not lane:
            return j
        if abs(role) == 3 and lane < 4:
            return lane*h+j if role > 0 else j*4+lane
        if role == 4 and not j and lane < 4:
            return lane
        return -1


def distinct(items):
    ensure(len(dict(items)) == len(items), "duplicate_header")
    return dict(items)


def decode(raw):
    """Return shape and raw signed F64 words, sorted by physical offset. Drop all names."""
    ensure(isinstance(raw, bytes) and 8 < len(raw) <= 100000, "size")
    header = int.from_bytes(raw[:8], "little")
    ensure(0 < header <= 8192 and header % 8 == 0 and 8+header < len(raw), "header")
    try:
        record = json.loads(raw[8:8+header].decode("utf-8"), object_pairs_hook=distinct)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise Refusal("json") from None
    ensure(type(record) is dict and len(record) == 4, "tensor_count")
    data = raw[8+header:]
    indexed = []
    for desc in record.values():
        ensure(type(desc) is dict and set(desc) == {"dtype", "shape", "data_offsets"}
               and desc["dtype"] == "F64", "dtype")
        shape, offsets = desc["shape"], desc["data_offsets"]
        ensure(type(shape) is list and len(shape) in (1, 2)
               and all(type(v) is int and 1 <= v <= 85 for v in shape), "rank")
        ensure(type(offsets) is list and len(offsets) == 2
               and all(type(v) is int for v in offsets), "offsets")
        start, stop = offsets
        ensure(0 <= start < stop <= len(data) and stop-start == math.prod(shape)*8, "bounds")
        indexed.append((start, stop, tuple(shape)))
    offset = 0
    rows = []
    for start, stop, shape in sorted(indexed):
        ensure(start == offset, "coverage")
        words = struct.unpack_from(f"<{math.prod(shape)}q", data, start)
        ensure(all((x & MASK) < INF for x in words), "nonfinite")
        rows.append((shape, words))
        offset = stop
    ensure(offset == len(data), "coverage")
    return rows


def relation(ops, left, right):
    """Compare both signs simultaneously. Stop when neither can match."""
    n = len(left)
    state = 0
    for x, y in zip(left, right, strict=True):
        state = ops.step(state, x, y)
        ensure(state >= 0, "word_domain")
        p, m = divmod(state % 16384, 128)
        if (n == 86 and p and m) or (n == 90 and p == m == 91):
            return 0
    return ops.kind(state)


def topology(ops, records):
    candidates = []
    for h in set(s[0] for s, _ in records if len(s) == 1):
        roles = tuple(ops.role(h, s[0], s[1] if len(s) == 2 else 0) for s, _ in records)
        if sorted(map(abs, roles)) != [1, 2, 3, 4]:
            continue
        position = tuple(next(i for i, role in enumerate(roles) if abs(role) == k) for k in range(1, 5))
        candidates.append((h, roles, position))
    ensure(len(candidates) == 1, "graph")
    return candidates[0]


def logical(ops, records):
    h, roles, position = topology(ops, records)

    def at(which, j, lane):
        t = position[which-1]
        a = ops.address(roles[t], h, j, lane)
        ensure(0 <= a < len(records[t][1]), "address")
        return t, a

    def word(which, j, lane):
        t, a = at(which, j, lane)
        return records[t][1][a]

    units = []
    for j in range(h):
        p = tuple(word(1, j, i) for i in range(85)) + (word(2, j, 0),)
        q = tuple(word(3, j, i) for i in range(4))
        ensure(any(v & MASK for v in p[:-1]) and any(v & MASK for v in q), "dead")
        for other in units:
            ensure(relation(ops, p, other[:86]) == 0, "duplicate_incoming")
        units.append(p + q)
    return roles, units, tuple(word(4, 0, i) for i in range(4)), at


def route(index):
    if index < 85:
        return 1, index
    if index == 85:
        return 2, 0
    if index < 90:
        return 3, index-86
    return 4, index-90


def dispatch(ops, raw0, raw1, prior):
    """Return only structural correspondence and address. No label or edit authorization."""
    ensure(prior == PRIOR, "missing_interface")
    roles0, a, b, at0 = logical(ops, decode(raw0))
    roles1, x, y, at1 = logical(ops, decode(raw1))
    h = len(a)
    ensure(len(x) == h, "width")
    linked, free = {}, set(range(h))
    for i, src in enumerate(a):
        for j in sorted(free):
            code = relation(ops, src, x[j])
            if abs(code) == 1:
                linked[i] = (j+1)*code
                free.remove(j)
                break
    witness = 0
    u = v = 0
    if len(free) == 1:
        u, = set(range(h)) - set(linked)
        v, = free
        witness = relation(ops, a[u], x[v])
    head = relation(ops, b, y)
    answer = ops.decide(h, len(linked), witness, head)
    ensure(answer != REJECT, "ambiguous_or_outside_model")
    changed = None
    if answer:
        role, lane = route(abs(answer)-1)
        sign = 1 if answer > 0 else -1
        if role != 4:
            linked[u] = (v+1)*sign
        changed = (at0(role, u, lane), at1(role, v, lane), sign)
    ensure(len(linked) == h and set(map(abs, linked.values())) == set(range(1, h+1)), "bijection")
    return roles0, roles1, tuple(linked[i] for i in range(h)), changed


def reference_view(raw):
    """Independent enumeration of role orders and storage orientations."""
    pieces = decode(raw)
    accepted = []
    for order in itertools.permutations(range(4)):
        a, b, c, d = (pieces[t][0] for t in order)
        if len(b) != 1 or d != (4,):
            continue
        h, = b
        for s, t in itertools.product((1, -1), repeat=2):
            if a[::s] == (h, 85) and c[::t] == (4, h):
                codes = [0]*4
                for i, value in zip(order, (s, 2, 3*t, 4)):
                    codes[i] = value
                accepted.append((h, tuple(codes), order))
    ensure(len(accepted) == 1, "graph")
    h, codes, perm = accepted[0]
    values = []
    for i in perm:
        shape, words = pieces[i]
        vals = [(real(value), (i, k)) for k, value in enumerate(words)]
        if len(shape) == 2:
            vals = [vals[j:j+shape[1]] for j in range(0, len(vals), shape[1])]
            if codes[i] < 0:
                vals = [list(v) for v in zip(*vals)]
        values.append(vals)
    w, bias, out, head = values
    units = [w[i]+[bias[i]]+list(q) for i, q in enumerate(zip(*out))]
    keys = set()
    for u in units:
        p = tuple(v for v, _ in u[:86])
        ensure(any(p[:-1]) and any(v for v, _ in u[86:]), "dead")
        key = min(p, tuple(-v for v in p))
        ensure(key not in keys, "duplicate_incoming")
        keys.add(key)
    return codes, units, head


def reference(raw0, raw1, prior):
    """One full-signature dictionary lookup per unaffected source unit."""
    ensure(prior == PRIOR, "missing_interface")
    r, a, b = reference_view(raw0)
    s, c, d = reference_view(raw1)
    ensure(len(a) == len(c), "width")
    keys = {tuple(x*t for x, _ in u): (j+1)*t for j, u in enumerate(c) for t in (-1, 1)}
    hits = [keys.get(tuple(x for x, _ in u)) for u in a]
    delta = [(p, q, 1) for (x, p), (y, q) in zip(b, d) if x != y]
    if hits.count(None) == 1 and not delta:
        i = hits.index(None)
        j, = set(range(1, len(a)+1)) - {abs(t) for t in hits if t}
        options = []
        for sign in (-1, 1):
            loc = [(p, q, sign) for (x, p), (y, q) in zip(a[i], c[j-1]) if y != x*sign]
            if len(loc) == 1:
                options.append((j*sign, loc))
        ensure(len(options) == 1, "ambiguous_or_outside_model")
        hits[i], delta = options[0]
    ensure(None not in hits and len(delta) <= 1, "ambiguous_or_outside_model")
    return r, s, tuple(hits), delta[0] if delta else None
