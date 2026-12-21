"""Text-generation helpers only; no floating or native evaluation."""
from row_layout import SIGN, MAG, U64_MAX


class Ops:
    def __init__(self, builder):
        self.b = builder

    def at(self, index, start, width):
        b = self.b
        return b.add(b.const(start), b.mul(index, b.const(width)))

    def band(self, word, mask):
        b = self.b
        return b.binary("bit.and", word, b.const(mask, word.typ))

    def choose(self, condition, yes, no):
        return self.b.op("select", [condition, yes, no], yes.typ)

    def flag(self, condition):
        b = self.b
        return self.choose(condition, b.const(1, "u64"), b.const(0, "u64"))

    def store(self, out, offset, value):
        self.b.op("buffer.store.u64.le", [out, offset, value])

    def numeric_key(self, word):
        """Finite word total numeric order; both signed zeros share +0's key."""
        b = self.b
        zero = b.cmp("eq", self.band(word, MAG), b.const(0, "u64"))
        canonical = self.choose(zero, b.const(0, "u64"), word)
        negative = b.cmp("ne", self.band(canonical, SIGN), b.const(0, "u64"))
        reverse = b.binary("bit.xor", canonical, b.const(U64_MAX, "u64"))
        forward = b.binary("bit.xor", canonical, b.const(SIGN, "u64"))
        return self.choose(negative, reverse, forward)

    def next_numeric(self, word):
        """Domain |word|<2^506. No unselected checked operation can underflow."""
        b = self.b
        zero = b.cmp("eq", self.band(word, MAG), b.const(0, "u64"))
        negative = b.cmp("ne", self.band(word, SIGN), b.const(0, "u64"))
        nonzero = self.choose(zero, b.const(1, "u64"), word)
        down_bits = b.binary("int.sub.checked", nonzero, b.const(1, "u64"))
        up_bits = b.add(nonzero, b.const(1, "u64"))
        stepped = self.choose(negative, down_bits, up_bits)
        stepped_zero = b.cmp("eq", self.band(stepped, MAG), b.const(0, "u64"))
        canonical = self.choose(stepped_zero, b.const(0, "u64"), stepped)
        return self.choose(zero, b.const(1, "u64"), canonical)
