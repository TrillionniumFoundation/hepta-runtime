"""Generate the quote-only preflight and a separate hindsight upper bound."""
from pathlib import Path
import sys

D = Path(__file__).resolve().parent
sys.path.insert(0, str(Path(sys.argv[1]) if len(sys.argv) > 1 else D.parents[1] / "wsp15"))
import generate as em
from generate import Writer, R, W, I, add, sub, mul, div, mod, lt, gt, eq, ne, choose, outside, either, read, store

em.D = D / "code"
Q = 2**32


def start(name):
    global g
    em.g = g = Writer(name)
    g.lines[0] = "hia-asm.v1 hepta.hia.program.v8 wsp16_" + name
    g.read("rd", 8)
    g.write(8)


def jump(name, *args):
    g.lines.append("  jump " + g.edge(name, *args))


def high(x, y):
    return choose(gt(x, y), x, y)


def clip(x):
    t = high(x, -4*Q)
    return choose(gt(t, 4*Q), 4*Q, t)


def magnitude(x):
    return high(x, sub(0, x))


def preflight():
    # Decisions and coverage bits only. No numeric payment or trial performance.
    start("preflight16")
    b, z = g.block("entry", [R, W], "preflight16", result="u32")
    size = g.length(b)
    n = div(sub(size, 24), 48)
    malformed = either(outside(n, 4, 4092), ne(mod(n, 4), 0), ne(size, add(24, mul(n, 48))),
                       ne(g.length(z), 13 * 8))
    g.br(malformed, ("bad",), ("setup", b, z, n))
    b, z, n = g.block("setup", [R, W, I])
    magic, raw, cal = [read(b, k) for k in range(3)]
    bad = either(ne(magic, 16051), outside(raw, 0, 1), outside(cal, 0, 1))
    flags = add(sub(1, raw), mul(2, sub(1, cal)))
    g.br(bad, ("bad",), ("row", b, z, n, flags, 0, 0, 0, *([0]*12)))
    args = [R, W] + [I] * 17
    b, z, n, flags, i, left, right, *counts = g.block("row", args)
    offset = add(3, mul(6, i))
    a, d, active, *known = [read(b, add(offset, k)) for k in range(6)]
    begin = eq(mod(i, 4), 0)
    x, y = magnitude(a), magnitude(d)
    lr = sub(choose(begin, 2, left), x)
    lc = sub(choose(begin, 2, right), y)
    bad = either(*(outside(t, 0, 1) for t in [active, *known]),
                 outside(a, -1, 1), outside(d, -1, 1), gt(high(x,y), active), lt(lr, 0), lt(lc, 0))
    missing = [sub(1, k) for k in known]
    hits = [x, y] + [mul(event, piece) for event in (x, y, high(x, y)) for piece in missing]
    hits.append(mul(high(x, y), high(high(missing[0], missing[1]), missing[2])))
    g.br(bad, ("bad",), ("step", b, z, n, flags, add(i, 1), lr, lc,
                         *(add(old, inc) for old, inc in zip(counts, hits))))
    b, z, n, flags, i, lr, lc, *counts = g.block("step", args)
    g.br(lt(i, n), ("row", b, z, n, flags, i, lr, lc, *counts), ("emit", z, flags, *counts))
    z, flags, *counts = g.block("emit", [W] + [I] * 13)
    for j, item in enumerate([add(flags, choose(gt(counts[-1], 0), 4, 0)), *counts]):
        store(z, j, item)
    jump("endok")
    g.done()


def capacity():
    # One four-slot episode. Values correspond to one scenario or an event-wise
    # lower envelope. The selected action tape is encoded in base three.
    start("capacity16")
    x, = g.block("entry", [I], "discount", effects="trap")
    p = mul(x, 15)
    a = magnitude(p)
    lo, rem = div(a, 16), mod(a, 16)
    tie = choose(eq(rem, 8), mod(lo, 2), 0)
    v = add(lo, choose(gt(rem, 8), 1, tie))
    g.ret(choose(lt(p, 0), sub(0, v), v))
    b, z = g.block("entry", [R, W], "capacity16", result="u32")
    size = g.length(b)
    n = div(size, 96)
    bad = either(outside(n, 1, 4096), ne(mod(size, 96), 0), ne(g.length(z), mul(16, n)))
    g.br(bad, ("bad",), ("row", b, z, n, 0))
    b, z, n, i = g.block("row", [R, W, I, I])
    jump("slot", b, z, n, i, 3, 0, 0, 0, 0)
    args = [R, W] + [I] * 7
    b, z, n, i, j, one, two, c1, c2 = g.block("slot", args)
    ix = add(mul(i, 12), mul(j, 3))
    on, call, put = [read(b, add(ix, k)) for k in range(3)]
    bad = either(outside(on, 0, 1), outside(call, -128*Q, 128*Q), outside(put, -128*Q, 128*Q))
    g.br(bad, ("bad",), ("ready", b, z, n, i, j, one, two, c1, c2, on, call, put))
    b, z, n, i, j, one, two, c1, c2, on, call, put = g.block("ready", args + [I]*3)
    nxt = [b, z, n, i, j]
    values, tapes = [], []
    d1, d2 = g.call("discount", one), g.call("discount", two)
    for stay, after, same, less in ((d1, 0, c1, 0), (d2, d1, c2, c1)):
        ca, pu = clip(add(call, after)), clip(add(put, after))
        side = choose(gt(pu, ca), 2, 1)
        exercise = choose(eq(on, 1), high(ca, pu), -4*Q)
        take = gt(exercise, stay)
        values.append(choose(take, exercise, stay))
        tapes.append(choose(take, add(side, mul(3, less)), mul(3, same)))
    g.br(gt(j, 0), ("slot", *nxt[:-1], sub(j, 1), *values, *tapes),
         ("emit", b, z, n, i, values[1], tapes[1]))
    b, z, n, i, value, tape = g.block("emit", [R, W] + [I]*4)
    store(z, mul(i, 2), value)
    store(z, add(mul(i, 2), 1), tape)
    g.br(lt(add(i, 1), n), ("row", b, z, n, add(i, 1)), ("endok",))
    g.done()


if __name__ == "__main__":
    preflight()
    capacity()
