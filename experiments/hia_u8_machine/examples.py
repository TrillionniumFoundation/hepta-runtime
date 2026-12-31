# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed arithmetic programs for the offline object inspector tests."""
ADD = "int.add.wrap"
SUB = "int.sub.wrap"
MUL = "int.mul.wrap"
TARGET = b"aarch64-unknown-linux-gnu\n"


def cases():
    # Every operation count, including the identity and the 32-op limit.
    for count in range(33):
        ops = []
        for i in range(1, count + 1):
            if i % 4 == 1:
                ops.append(("const", (count * 73 + i * 31) % 256))
            elif i % 4 == 2:
                ops.append((SUB, i - 2, i - 1))
            elif i % 4 == 3:
                ops.append((MUL, i - 1, 0))
            else:
                ops.append((ADD, i - 3, i - 1))
        yield f"chain{count:02d}", tuple(ops), count
    yield "zero", (("const", 0),), 1
    yield "max", (("const", 255),), 1
    yield "square", ((MUL, 0, 0),), 1
    yield "cancel", ((SUB, 0, 0),), 1
    yield "double", ((ADD, 0, 0),), 1
    yield "reverse", (("const", 17), (SUB, 1, 0)), 2
    yield "argument", (("const", 255), (ADD, 0, 1)), 0
    yield "earlier", ((ADD, 0, 0), (MUL, 1, 1), ("const", 255)), 1


def program(ops, result):
    lines = ["hia-asm.v2 hepta.hia.program.v9 arithmetic", "exports(calc)",
             "fn calc(x:u8) -> (u8) effects() entry(start)", "block start(*)"]
    names = ["x"]
    for index, (op, *args) in enumerate(ops, 1):
        if op == "const":
            rhs = f"const {args[0]}"
        else:
            rhs = f"{op}({names[args[0]]},{names[args[1]]})"
        names.append(f"n{index}")
        lines.append(f"  {names[-1]}:u8 = {rhs}")
    lines.extend([f"  ret({names[result]})", "end"])
    return ("\n".join(lines) + "\n").encode()


def sources():
    for name, ops, result in cases():
        yield name, program(ops, result)
    # Real neighboring arithmetic profiles. No manual byte edits.
    add = program(((ADD, 0, 0),), 1)
    yield "wide", add.replace(b":u8", b":u32").replace(b"-> (u8)", b"-> (u32)")
    yield "different_name", add.replace(b"calc", b"plus")
    yield "two_inputs", add.replace(b"calc(x:u8)", b"calc(x:u8,y:u8)").replace(b"wrap(x,x)", b"wrap(x,y)")
    yield "long", program(tuple((ADD, i, 0) for i in range(33)), 33)


def scalar(ops, result, x):
    values = [x]
    for op, *args in ops:
        if op == "const":
            value, = args
        else:
            a, b = [values[i] for i in args]
            if op == ADD:
                value = a + b
            elif op == SUB:
                value = a - b
            elif op == MUL:
                value = a * b
            else:
                raise ValueError(op)
        values.append(value % 256)
    return values[result]


if __name__ == "__main__":
    import argparse
    import sys
    parser = argparse.ArgumentParser(description="Print one fixed target frame")
    data = dict(sources())
    parser.add_argument("case", choices=data)
    args = parser.parse_args()
    sys.stdout.buffer.write(TARGET + data[args.case])
