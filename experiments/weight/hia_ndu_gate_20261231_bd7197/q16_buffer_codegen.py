# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""ABI wrapper plus explicit byte lowering for an existing offline v8 toolchain.

The original v9 kernel and its UNKNOWN installed request are immutable. This
module creates separately identified v9-buffer and v8-byte compatibility inputs.
"""

from hashlib import sha256
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent
ORIGINAL_SHA = "3ae3b117c4e7add378b9e89f95d0ef47a2b7c36588100532e49f04752280cc56"
ENTRY = "ndu128_q16_buffers"


WRAPPER = '''fn ndu128_q16_buffers(w1:readbuf,w2:mutbuf) -> (u32) effects(read,write,trap) entry(wrapper_entry)
block wrapper_entry(w1:readbuf,w2:mutbuf)
  w3:usize = buffer.len(w2)
  w4:usize = const() {"value":8}
  w5:bool = compare.eq(w3,w4)
  branch w5 wrapper_call(w1,w2) wrapper_invalid()
block wrapper_call(w6:readbuf,w7:mutbuf)
  w8:u64 = call(w6) {"function":"ndu128_q16_compare"}
  w9:usize = const() {"value":0}
  _ = buffer.store.u64.le(w7,w9,w8)
  w10:u64 = const() {"value":3}
  w11:u64 = bit.and(w8,w10)
  w12:u32 = int.cast(w11) {"mode":"wrap"}
  ret(w12)
block wrapper_invalid()
  w13:u32 = const() {"value":3}
  ret(w13)
end
'''


def explicit_bytes(source):
    """Replace only u64 LE load/store; every value operation remains HIA Core."""
    serial = 0
    output = []

    def op(typ, opcode, args=(), attrs=None, named=None):
        nonlocal serial
        serial += 1
        name = named or f"byte{serial}"
        suffix = "" if attrs is None else " " + attrs
        output.append(f"  {name}:{typ} = {opcode}({','.join(args)}){suffix}")
        return name

    def constant(value, typ="u64"):
        return op(typ, "const", attrs='{"value":' + str(value) + '}')

    loads, stores = 0, 0
    for line in source.splitlines():
        load = re.fullmatch(r"  (\w+):u64 = buffer.load.u64.le\((\w+),(\w+)\)", line)
        store = re.fullmatch(r"  _ = buffer.store.u64.le\((\w+),(\w+),(\w+)\)", line)
        if load:
            loads += 1
            result, src, offset = load.groups()
            total = constant(0)
            for index in range(8):
                off = op("usize", "int.add.checked", (offset, constant(index, "usize")))
                byte = op("u8", "buffer.load", (src, off))
                wide = op("u64", "int.cast", (byte,), '{"mode":"wrap"}')
                shifted = op("u64", "int.shl.checked", (wide, constant(8 * index)))
                total = op("u64", "bit.or", (total, shifted), named=result if index == 7 else None)
        elif store:
            stores += 1
            dst, offset, value = store.groups()
            for index in range(8):
                off = op("usize", "int.add.checked", (offset, constant(index, "usize")))
                shifted = op("u64", "int.shr.checked", (value, constant(8 * index)))
                byte = op("u8", "int.cast", (shifted,), '{"mode":"wrap"}')
                output.append(f"  _ = buffer.store({dst},{off},{byte})")
        else:
            output.append(line)
    assert (loads, stores) == (1, 1)
    assert "buffer.load.u64" not in "\n".join(output)
    assert "buffer.store.u64" not in "\n".join(output)
    return "\n".join(output) + "\n"


def generate():
    original = (ROOT / "ndu128_q16.hepta").read_bytes()
    assert sha256(original).hexdigest() == ORIGINAL_SHA
    v9 = original.decode() + WRAPPER
    v8 = explicit_bytes(v9.replace("hia-asm.v1 hepta.hia.program.v9 ",
                                  "hia-asm.v1 hepta.hia.program.v8 ", 1))
    return {"ndu128_q16_buffers_v9.hepta": v9,
            "ndu128_q16_buffers_v8.hepta": v8}


if __name__ == "__main__":
    for name, source in generate().items():
        with (ROOT / name).open("x") as stream:
            stream.write(source)
        print(name, sha256(source.encode()).hexdigest())
