"""Small generator helpers. Produces HIA text only; no compiler invocation."""
from dual_layout import EXP, MAG, SIGN

class Ops:
    def __init__(self, b):
        self.b = b
    def band(self, x, mask):
        return self.b.binary("bit.and", x, self.b.const(mask, "u64"))
    def neg(self, x):
        return self.b.binary("bit.xor", x, self.b.const(SIGN, "u64"))
    def finite(self, x):
        return self.b.cmp("ne", self.band(x, EXP), self.b.const(EXP, "u64"))
    def zero(self, x):
        return self.b.cmp("eq", self.band(x, MAG), self.b.const(0, "u64"))
    def nonnegative(self, x):
        b = self.b
        return b.any(self.zero(x), b.cmp("eq", self.band(x, SIGN), b.const(0, "u64")))
    def canonical_zero(self, x):
        b = self.b
        return b.op("select", [self.zero(x), b.const(0, "u64"), x], "u64")
    def less(self, x, y):
        """Strict real order of finite IEEE words; -0 and +0 compare equal."""
        b = self.b
        sx = self.band(x, SIGN); sy = self.band(y, SIGN)
        ax = self.band(x, MAG); ay = self.band(y, MAG)
        different = b.cmp("ne", sx, sy)
        negative_x = b.cmp("ne", sx, b.const(0, "u64"))
        both_zero = b.all(b.cmp("eq", ax, b.const(0, "u64")),
                          b.cmp("eq", ay, b.const(0, "u64")))
        by_sign = b.all(negative_x, b.cmp("eq", both_zero, b.const(False, "bool")))
        same_sign = b.op("select", [negative_x, b.cmp("gt", ax, ay),
                                   b.cmp("lt", ax, ay)], "bool")
        return b.op("select", [different, by_sign, same_sign], "bool")
    def fadd(self, x, y):
        return self.b.op("f64.bits.add.rne", [x,y], "u64")
    def fmul(self, x, y):
        return self.b.op("f64.bits.mul.rne", [x,y], "u64")
    def index(self, base, i, width=8):
        return self.b.add(base, self.b.mul(i, self.b.const(width)))
    def store(self, out, at, value):
        self.b.op("buffer.store.u64.le", [out, at, value])
    def header_store(self, out, offset, value):
        self.store(out, self.b.const(offset), value)
    def pass_values(self, c, spec):
        return [c[k] for k,_ in spec]

