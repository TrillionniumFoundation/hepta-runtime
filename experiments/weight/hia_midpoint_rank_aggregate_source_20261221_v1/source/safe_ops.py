"""SOURCE_ONLY builder facade with distinct operation names in every block.

All generated operation names start opNNNN_; block parameters use semantic
names. No source_text, compiler, fixture or arithmetic reference runs on import.
"""
from asm_builder import Function

class Ops:
    def __init__(self, block):
        self.b = block
        self.serial = 0

    def fresh(self, hint="value"):
        self.serial += 1
        return "op%04d_%s" % (self.serial, hint)

    def v(self, name):
        return self.b.v(name)

    def values(self, names):
        return [self.v(n) for n in names]

    def c(self, value, typ="u64"):
        return self.b.c(self.fresh("constant"), value, typ)

    def op(self, code, *values):
        return self.b.op(self.fresh("result"), code, values)

    def cmp(self, relation, left, right):
        return self.b.cmp(self.fresh("condition"), relation, left, right)

    def boolean(self, operation, left, right):
        return self.b.boolean(self.fresh("boolean"), operation, left, right)

    def all(self, conditions):
        result = conditions[0]
        for condition in conditions[1:]:
            result = self.boolean("and", result, condition)
        return result

    def select(self, condition, yes, no):
        return self.b.select(self.fresh("select"), condition, yes, no)

    def call(self, name, *values):
        return self.b.call(self.fresh("call"), name, values)

    def load(self, loan, offset):
        if isinstance(offset, int):
            offset = self.c(offset)
        return self.b.load(self.fresh("read"), loan, offset)

    def store(self, loan, offset, value):
        if isinstance(offset, int):
            offset = self.c(offset)
        self.b.store(self.fresh("write"), loan, offset, value)

    def length(self, loan):
        return self.b.length(self.fresh("length"), loan)

    def fill(self, loan):
        self.b.void("buffer.fill", [loan, self.c(0, "u8")])

    def jump(self, name, *values):
        self.b.jump(name, *values)

    def branch(self, condition, yes, no):
        self.b.branch(condition, yes, no)

    def ret(self, value):
        self.b.ret(value)

def block(function, name, fields):
    return Ops(function.block(name, fields))
