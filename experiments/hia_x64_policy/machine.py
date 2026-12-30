# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent decoder for one relocation-free x86-64 scalar function and its SysV wrapper."""
from hashlib import sha256
from struct import pack, unpack_from
import z3 as z


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sections(obj, name):
    """Account for every byte of this single-symbol ET_REL layout."""
    require(512 <= len(obj) <= 65536, "object extent")
    header = unpack_from("<16sHHIQQQIHHHHHH", obj)
    offset = header[6]
    require(header == (b"\x7fELF\x02\x01\x01" + bytes(9), 1, 62, 1, 0, 0, offset,
                       0, 64, 0, 0, 64, 7, 4) and offset + 7 * 64 == len(obj), "ELF header")
    table = [unpack_from("<IIQQQQIIQQ", obj, offset + i*64) for i in range(7)]
    size = table[1][5]
    sym = (64 + size + 7) & -8
    strings = b"\0" + name.encode("ascii") + b"\0"
    sections = b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0"
    names = sym + 72 + len(strings)
    end = names + len(sections)
    require(size and ((end + 7) & -8) == offset, "ELF extent")
    require(table == [
        (0,) * 10,
        (1, 1, 6, 0, 64, size, 0, 0, 16, 0),
        (7, 2, 0, 0, sym, 72, 3, 2, 8, 24),
        (15, 3, 0, 0, sym + 72, len(strings), 0, 0, 1, 0),
        (23, 3, 0, 0, names, len(sections), 0, 0, 1, 0),
        (33, 1, 0, 0, end, 0, 0, 0, 1, 0),
        (49, 4, 0, 0, offset, 0, 2, 1, 8, 24),
    ], "unexpected section or relocation")
    require(obj[sym+72:end] == strings + sections, "symbol strings")
    require(not any(obj[64+size:sym] + obj[end:offset]), "ELF padding")
    require(obj[sym:sym+48] == bytes(24) + pack("<IBBHQQ", 0, 3, 0, 1, 0, 0), "local symbols")
    key, kind, visibility, target, entry, length = unpack_from("<IBBHQQ", obj, sym+48)
    require((key, kind, visibility, target) == (1, 18, 0, 1)
            and 0 < entry < size and entry + length == size, "export binding")
    return obj[64:64+size], entry


def low(x, width):
    return z.ZeroExt(64 - width, z.Extract(width-1, 0, x))


class Cursor:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, n):
        start = self.pos
        self.pos += n
        require(self.pos <= len(self.data), "truncated instruction")
        return self.data[start:self.pos]

    def expect(self, opcode):
        raw = bytes.fromhex(opcode)
        require(self.take(len(raw)) == raw, "unexpected instruction")

    def displacement(self):
        return int.from_bytes(self.take(4), "little", signed=True)

    def prologue(self):
        self.expect("55 4889e5 4881ec")
        frame = self.displacement()
        require(16 <= frame <= 4096 and frame % 16 == 0, "unsupported frame")
        return frame


def wrapper(text, entry, width, inputs):
    """Constrain the ABI exactly, including CALL's actual signed displacement."""
    cur = Cursor(text[entry:])
    frame = cur.prologue()
    require(frame == (len(inputs)+4)*16, "wrapper frame")
    registers = ("4889f8", "4889f0", "4889d0", "4889c8", "4c89c0", "4c89c8")
    mask = "4825ff000000" if width == 8 else "89c0"
    slots = {}
    for i, x in enumerate(inputs):
        if i < 6:
            cur.expect(registers[i])
        else:
            cur.expect("488b85")
            require(cur.displacement() == 16 + 8*(i-6), "wrong stack input")
        cur.expect(mask + "488985")
        require(cur.displacement() == 16*i - frame, "wrong input slot")
        slots[16*i] = low(x, width)
    cur.expect("488dbd")
    require(cur.displacement() == -frame, "input vector")
    cur.expect("488db5")
    require(cur.displacement() == -64, "result slot")
    cur.expect("e8")
    rel = cur.displacement()
    require(entry + cur.pos + rel == 0, "wrong callee")
    cur.expect("488b85")
    require(cur.displacement() == -64, "result readback")
    cur.expect(mask + "c9c3")
    require(cur.pos == len(cur.data), "trailing wrapper bytes")
    return slots, frame


def body(code, slots):
    cur = Cursor(code)
    frame = cur.prologue()
    # The page probe reads a live stack word. Its value cannot be consumed.
    # RSI is saved privately until the single store to the result vector.
    cur.expect("488b0424 4889b5 f8ffffff")
    tail = bytes.fromhex("488b95 f8ffffff 488982 00000000 c9c3")
    stack, regs = {}, {}
    operations = 0
    while cur.pos < len(code) - len(tail):
        operations += 1
        require(operations <= 1024, "instruction budget")
        rex = code[cur.pos] == 0x48
        if rex:
            cur.take(1)
        opcode = cur.take(1)[0]
        if rex and opcode in (0xb8, 0xb9):
            regs[opcode - 0xb8] = z.BitVecVal(int.from_bytes(cur.take(8), "little"), 64)
        elif rex and opcode in (0x8b, 0x89):
            modrm, disp = cur.take(1)[0], cur.displacement()
            if opcode == 0x8b and modrm == 0x87:
                require(disp in slots, "unknown input slot")
                regs[0] = slots[disp]
                continue
            # Local 8-byte words must fit entirely inside this frame and
            # cannot overlap the result pointer, saved RBP or return address.
            require(-frame <= disp <= -16 and disp % 8 == 0, "invalid local slot")
            if opcode == 0x89:
                require(modrm == 0x85 and 0 in regs, "unsupported store")
                stack[disp] = regs[0]
            else:
                require(modrm in (0x85, 0x8d) and disp in stack, "unsupported load")
                regs[(modrm >> 3) & 7] = stack[disp]
        elif rex and opcode == 0x25:
            require(0 in regs, "undefined and")
            regs[0] = regs[0] & z.BitVecVal(cur.displacement(), 64)
        elif not rex and opcode == 0x89:
            cur.expect("c0")
            require(0 in regs, "undefined eax")
            regs[0] = low(regs[0], 32)
        elif opcode in (0x01, 0x29, 0x0f):
            cur.expect("afc1" if opcode == 0x0f else "c8")
            require(0 in regs and 1 in regs, "uninitialized arithmetic operand")
            a, b = regs[0], regs[1]
            value = a + b if opcode == 1 else a - b if opcode == 0x29 else a * b
            regs[0] = value if rex else low(value, 32)
        else:
            raise ValueError("unsupported body instruction")
    require(cur.take(len(tail)) == tail and cur.pos == len(code) and 0 in regs, "invalid return")
    return regs[0], frame


def decode(obj, symbol, width, inputs):
    require(width in (8, 32) and 1 <= len(inputs) <= 8, "interface outside model")
    text, entry = sections(obj, symbol)
    slots, outer = wrapper(text, entry, width, inputs)
    result, inner = body(text[:entry], slots)
    return low(result, width), {
        "object_bytes": len(obj), "object_sha256": sha256(obj).hexdigest(),
        "text_bytes": len(text), "text_sha256": sha256(text).hexdigest(),
        "export_offset": entry, "callee_offset": 0,
        # Two pushed frame pointers and the internal return address.
        "stack_below_entry_bytes": outer + inner + 24,
    }
