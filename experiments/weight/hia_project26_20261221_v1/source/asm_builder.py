"""Text-only builder for explicit primitive HIA source. No compiler import."""
import json


def typed(parameters):
    return [(p, "u64") if isinstance(p, str) else tuple(p) for p in parameters]


class Block:
    def __init__(self, function, name, parameters):
        self.function, self.name = function, name
        self.parameters = [(self.v(p), t) for p, t in typed(parameters)]
        self.lines = []

    def v(self, name):
        return self.name + "_" + name

    def op(self, name, opcode, args=(), typ="u64", attrs=None):
        result = self.v(name)
        tail = " " + json.dumps(attrs, separators=(",", ":")) if attrs else ""
        self.lines.append("  " + result + ":" + typ + " = " + opcode +
                          "(" + ",".join(args) + ")" + tail)
        return result

    def void(self, opcode, args=()):
        self.lines.append("  _ = " + opcode + "(" + ",".join(args) + ")")

    def c(self, name, value, typ="u64"):
        return self.op(name, "const", typ=typ, attrs={"value": value})

    def cmp(self, name, kind, left, right):
        return self.op(name, "compare." + kind, (left, right), "bool")

    def boolean(self, name, kind, left, right):
        return self.op(name, "bool." + kind, (left, right), "bool")

    def select(self, name, condition, left, right):
        return self.op(name, "select", (condition, left, right))

    def call(self, name, function, args):
        return self.op(name, "call", args, attrs={"function": function})

    def load(self, name, buffer, offset):
        index = self.op(name + "_index", "int.cast", [offset], "usize", {"mode": "checked"})
        return self.op(name, "buffer.load.u64.le", [buffer, index])

    def store(self, name, buffer, offset, value):
        index = self.op(name + "_index", "int.cast", [offset], "usize", {"mode": "checked"})
        self.void("buffer.store.u64.le", [buffer, index, value])

    def length(self, name, buffer):
        size = self.op(name + "_usize", "buffer.len", [buffer], "usize")
        return self.op(name, "int.cast", [size], attrs={"mode": "checked"})

    def jump(self, target, *args):
        self.lines.append("  jump " + target + "(" + ",".join(args) + ")")

    def branch(self, condition, yes, no):
        def arm(pair):
            return pair[0] + "(" + ",".join(pair[1]) + ")"
        self.lines.append("  branch " + condition + " " + arm(yes) + " " + arm(no))

    def ret(self, value):
        self.lines.append("  ret(" + value + ")")


class Function:
    def __init__(self, name, parameters, returns="u64", effects="trap"):
        self.name, self.parameters, self.blocks = name, parameters, []
        self.returns, self.effects = returns, effects

    def block(self, name, parameters):
        block = Block(self, name, parameters)
        self.blocks.append(block)
        return block

    def render(self):
        params = ",".join("entry_" + p + ":" + t for p, t in typed(self.parameters))
        lines = ["fn " + self.name + "(" + params + ") -> (" + self.returns +
                 ") effects(" + self.effects + ") entry(entry)"]
        for b in self.blocks:
            lines.append("block " + b.name + "(" + ",".join(n + ":" + t for n, t in b.parameters) + ")")
            lines.extend(b.lines)
        return "\n".join(lines + ["end"])
