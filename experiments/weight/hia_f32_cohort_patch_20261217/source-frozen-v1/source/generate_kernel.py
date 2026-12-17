"""Emit reviewable HIA assembly; this is not a runtime implementation.

The emitted HIA performs the validation and byte mutation in the qualified
direct native backend. No floating arithmetic or model conversion is used.
"""
from pathlib import Path
import json


class Assembly:
    def __init__(self):
        self.lines = ["hia-asm.v1 hepta.hia.program.v9 weight_f32_patch_v1"]
        self.counter = 0

    def fn(self, name, params, returns, effects):
        self.lines.append(f"fn {name}({params}) -> ({returns}) effects({effects}) entry(entry)")
        self.block("entry", params)

    def block(self, name, params=""):
        self.lines.append(f"block {name}({params})")

    def op(self, typ, opcode, args=(), attrs=None):
        self.counter += 1
        name = f"v{self.counter}"
        suffix = " " + json.dumps(attrs, separators=(",", ":")) if attrs is not None else ""
        self.lines.append(f"  {name}:{typ} = {opcode}({','.join(args)}){suffix}")
        return name

    def effect(self, opcode, args):
        self.lines.append(f"  _ = {opcode}({','.join(args)})")

    def const(self, typ, value):
        return self.op(typ, "const", attrs={"value": value})

    def call(self, typ, function, *args):
        return self.op(typ, "call", args, {"function": function})

    def branch(self, condition, yes, no):
        self.lines.append(f"  branch {condition} {yes} {no}")

    def jump(self, name, *args):
        self.lines.append(f"  jump {name}({','.join(args)})")

    def ret(self, value):
        self.lines.append(f"  ret({value})")

    def end(self):
        self.lines.append("end")


def generate():
    a = Assembly()
    a.fn("finite_word", "word:u32", "bool", "")
    mask = a.const("u32", 0x7F800000)
    exponent = a.op("u32", "bit.and", ("word", mask))
    a.ret(a.op("bool", "compare.ne", (exponent, mask)))
    a.end()

    a.fn("numeric_rank", "word:u32", "u32", "")
    zero = a.const("u32", 0)
    sign = a.const("u32", 0x80000000)
    magnitude_mask = a.const("u32", 0x7FFFFFFF)
    magnitude = a.op("u32", "bit.and", ("word", magnitude_mask))
    is_zero = a.op("bool", "compare.eq", (magnitude, zero))
    normalized = a.op("u32", "select", (is_zero, zero, "word"))
    negative = a.op("bool", "compare.ge", (normalized, sign))
    reversed_word = a.op("u32", "bit.not", (normalized,))
    positive = a.op("u32", "bit.xor", (normalized, sign))
    a.ret(a.op("u32", "select", (negative, reversed_word, positive)))
    a.end()

    a.fn("load_word", "data:readbuf,at:usize", "u32", "read,trap")
    parts = []
    for i in range(4):
        offset = "at" if i == 0 else a.op("usize", "int.add.checked", ("at", a.const("usize", i)))
        byte = a.op("u8", "buffer.load", ("data", offset))
        word = a.op("u32", "int.cast", (byte,), {"mode": "wrap"})
        if i:
            word = a.op("u32", "int.shl.checked", (word, a.const("u32", 8*i)))
        parts.append(word)
    word = parts[0]
    for part in parts[1:]:
        word = a.op("u32", "bit.or", (word, part))
    a.ret(word)
    a.end()

    a.fn("store_word", "data:mutbuf,at:usize,word:u32", "u32", "write,trap")
    for i in range(4):
        offset = "at" if i == 0 else a.op("usize", "int.add.checked", ("at", a.const("usize", i)))
        word = "word" if i == 0 else a.op("u32", "int.shr.checked", ("word", a.const("u32", 8*i)))
        byte = a.op("u8", "int.cast", (word,), {"mode": "wrap"})
        a.effect("buffer.store", ("data", offset, byte))
    a.ret(a.const("u32", 0))
    a.end()

    # Internal record validation touches no output memory. All dimensions were
    # checked by the entry function before it can call this helper.
    params = "snap:readbuf,records:readbuf,row:usize,size:u64,previous_end:u64,lo:u32,hi:u32"
    a.fn("validate_record", params, "u32", "read,trap")
    base = a.op("usize", "int.mul.checked", ("row", a.const("usize", 40)))
    fields = []
    for offset in (0, 8, 16, 24, 32):
        at = base if offset == 0 else a.op("usize", "int.add.checked", (base, a.const("usize", offset)))
        fields.append(a.op("u64", "buffer.load.u64.le", ("records", at)))
    begin, end, index, offset, pair = fields
    bad_begin = a.op("bool", "compare.ge", (begin, end))
    bad_end = a.op("bool", "compare.gt", (end, "size"))
    bad_order = a.op("bool", "compare.lt", (offset, "previous_end"))
    bad_extent = a.op("bool", "bool.or", (bad_begin, bad_end))
    bad = a.op("bool", "bool.or", (bad_extent, bad_order))
    a.branch(bad, "bad_record()", f"span(snap,row,{begin},{end},{index},{offset},{pair},lo,hi)")
    a.block("span", "s_snap:readbuf,s_row:usize,s_begin:u64,s_end:u64,s_index:u64,s_offset:u64,s_pair:u64,s_lo:u32,s_hi:u32")
    width = a.const("u64", 4)
    length = a.op("u64", "int.sub.checked", ("s_end", "s_begin"))
    remainder = a.op("u64", "int.rem.checked", (length, width))
    elements = a.op("u64", "int.div.checked", (length, width))
    unaligned = a.op("bool", "compare.ne", (remainder, a.const("u64", 0)))
    out_index = a.op("bool", "compare.ge", ("s_index", elements))
    invalid = a.op("bool", "bool.or", (unaligned, out_index))
    a.branch(invalid, "bad_record()", "location(s_snap,s_row,s_begin,s_index,s_offset,s_pair,s_lo,s_hi)")
    a.block("location", "l_snap:readbuf,l_row:usize,l_begin:u64,l_index:u64,l_offset:u64,l_pair:u64,l_lo:u32,l_hi:u32")
    delta = a.op("u64", "int.mul.checked", ("l_index", a.const("u64", 4)))
    position = a.op("u64", "int.add.checked", ("l_begin", delta))
    mismatch = a.op("bool", "compare.ne", (position, "l_offset"))
    a.branch(mismatch, "bad_record()", "words(l_snap,l_row,l_pair,l_lo,l_hi)")
    a.block("words", "w_snap:readbuf,w_row:usize,w_pair:u64,w_lo:u32,w_hi:u32")
    expected = a.op("u32", "int.cast", ("w_pair",), {"mode": "wrap"})
    shifted = a.op("u64", "int.shr.checked", ("w_pair", a.const("u64", 32)))
    replacement = a.op("u32", "int.cast", (shifted,), {"mode": "wrap"})
    at = a.op("usize", "int.mul.checked", ("w_row", a.const("usize", 4)))
    actual = a.call("u32", "load_word", "w_snap", at)
    mismatch = a.op("bool", "compare.ne", (actual, expected))
    a.branch(mismatch, "bad_expected()", f"finite({expected},{replacement},w_lo,w_hi)")
    a.block("finite", "f_expected:u32,f_replacement:u32,f_lo:u32,f_hi:u32")
    before_ok = a.call("bool", "finite_word", "f_expected")
    after_ok = a.call("bool", "finite_word", "f_replacement")
    finite = a.op("bool", "bool.and", (before_ok, after_ok))
    a.branch(finite, "ranges(f_expected,f_replacement,f_lo,f_hi)", "bad_nonfinite()")
    a.block("ranges", "r_expected:u32,r_replacement:u32,r_lo:u32,r_hi:u32")
    conditions = []
    for name in ("r_expected", "r_replacement"):
        rank = a.call("u32", "numeric_rank", name)
        conditions.extend((a.op("bool", "compare.ge", (rank, "r_lo")), a.op("bool", "compare.le", (rank, "r_hi"))))
    valid = conditions[0]
    for item in conditions[1:]:
        valid = a.op("bool", "bool.and", (valid, item))
    a.branch(valid, "good()", "bad_range()")
    for name, code in (("good", 0), ("bad_record", 3), ("bad_expected", 4), ("bad_nonfinite", 5), ("bad_range", 6)):
        a.block(name)
        a.ret(a.const("u32", code))
    a.end()

    a.fn("hia_f32_patch_batch_v1", "snapshot:readbuf,records:readbuf,output:mutbuf,model_size:u64,lower:u32,upper:u32", "u32", "read,write,trap")
    record_bytes = a.op("usize", "buffer.len", ("records",))
    snapshot_bytes = a.op("usize", "buffer.len", ("snapshot",))
    output_bytes = a.op("usize", "buffer.len", ("output",))
    forty = a.const("usize", 40)
    count = a.op("usize", "int.div.checked", (record_bytes, forty))
    remainder = a.op("usize", "int.rem.checked", (record_bytes, forty))
    expected_bytes = a.op("usize", "int.mul.checked", (count, a.const("usize", 4)))
    conditions = [a.op("bool", "compare.eq", (remainder, a.const("usize", 0))),
                  a.op("bool", "compare.ge", (count, a.const("usize", 1))),
                  a.op("bool", "compare.le", (count, a.const("usize", 1024))),
                  a.op("bool", "compare.eq", (snapshot_bytes, expected_bytes)),
                  a.op("bool", "compare.eq", (output_bytes, expected_bytes)),
                  a.op("bool", "compare.ge", ("model_size", a.const("u64", 1))),
                  a.op("bool", "compare.le", ("model_size", a.const("u64", 2147483648)))]
    valid = conditions[0]
    for item in conditions[1:]:
        valid = a.op("bool", "bool.and", (valid, item))
    a.branch(valid, f"bounds(snapshot,records,output,model_size,lower,upper,{count},{snapshot_bytes})", "bad_shape()")
    a.block("bounds", "b_snap:readbuf,b_records:readbuf,b_output:mutbuf,b_size:u64,b_lower:u32,b_upper:u32,b_count:usize,b_bytes:usize")
    low_finite = a.call("bool", "finite_word", "b_lower")
    high_finite = a.call("bool", "finite_word", "b_upper")
    low_key = a.call("u32", "numeric_rank", "b_lower")
    high_key = a.call("u32", "numeric_rank", "b_upper")
    ordered = a.op("bool", "compare.le", (low_key, high_key))
    finite = a.op("bool", "bool.and", (low_finite, high_finite))
    valid = a.op("bool", "bool.and", (finite, ordered))
    zero = a.const("usize", 0)
    previous = a.const("u64", 0)
    a.branch(valid, f"validation(b_snap,b_records,b_output,b_size,{low_key},{high_key},b_count,b_bytes,{zero},{previous})", "bad_bounds()")
    a.block("validation", "v_snap:readbuf,v_records:readbuf,v_output:mutbuf,v_size:u64,v_lo:u32,v_hi:u32,v_count:usize,v_bytes:usize,v_row:usize,v_previous:u64")
    more = a.op("bool", "compare.lt", ("v_row", "v_count"))
    a.branch(more, "record(v_snap,v_records,v_output,v_size,v_lo,v_hi,v_count,v_bytes,v_row,v_previous)", "copy(v_snap,v_records,v_output,v_count,v_bytes)")
    a.block("record", "c_snap:readbuf,c_records:readbuf,c_output:mutbuf,c_size:u64,c_lo:u32,c_hi:u32,c_count:usize,c_bytes:usize,c_row:usize,c_previous:u64")
    code = a.call("u32", "validate_record", "c_snap", "c_records", "c_row", "c_size", "c_previous", "c_lo", "c_hi")
    valid = a.op("bool", "compare.eq", (code, a.const("u32", 0)))
    a.branch(valid, "advance(c_snap,c_records,c_output,c_size,c_lo,c_hi,c_count,c_bytes,c_row)", f"failure({code})")
    a.block("advance", "a_snap:readbuf,a_records:readbuf,a_output:mutbuf,a_size:u64,a_lo:u32,a_hi:u32,a_count:usize,a_bytes:usize,a_row:usize")
    base = a.op("usize", "int.mul.checked", ("a_row", a.const("usize", 40)))
    at = a.op("usize", "int.add.checked", (base, a.const("usize", 24)))
    offset = a.op("u64", "buffer.load.u64.le", ("a_records", at))
    next_end = a.op("u64", "int.add.checked", (offset, a.const("u64", 4)))
    next_row = a.op("usize", "int.add.checked", ("a_row", a.const("usize", 1)))
    a.jump("validation", "a_snap", "a_records", "a_output", "a_size", "a_lo", "a_hi", "a_count", "a_bytes", next_row, next_end)
    a.block("copy", "p_snap:readbuf,p_records:readbuf,p_output:mutbuf,p_count:usize,p_bytes:usize")
    a.effect("buffer.copy", ("p_output", "p_snap", "p_bytes"))
    a.jump("writing", "p_records", "p_output", "p_count", a.const("usize", 0))
    a.block("writing", "o_records:readbuf,o_output:mutbuf,o_count:usize,o_row:usize")
    more = a.op("bool", "compare.lt", ("o_row", "o_count"))
    a.branch(more, "write(o_records,o_output,o_count,o_row)", "success()")
    a.block("write", "u_records:readbuf,u_output:mutbuf,u_count:usize,u_row:usize")
    base = a.op("usize", "int.mul.checked", ("u_row", a.const("usize", 40)))
    at = a.op("usize", "int.add.checked", (base, a.const("usize", 32)))
    pair = a.op("u64", "buffer.load.u64.le", ("u_records", at))
    shifted = a.op("u64", "int.shr.checked", (pair, a.const("u64", 32)))
    word = a.op("u32", "int.cast", (shifted,), {"mode": "wrap"})
    at = a.op("usize", "int.mul.checked", ("u_row", a.const("usize", 4)))
    a.call("u32", "store_word", "u_output", at, word)
    next_row = a.op("usize", "int.add.checked", ("u_row", a.const("usize", 1)))
    a.jump("writing", "u_records", "u_output", "u_count", next_row)
    a.block("failure", "error:u32")
    a.ret("error")
    for name, code in (("success", 0), ("bad_shape", 1), ("bad_bounds", 2)):
        a.block(name)
        a.ret(a.const("u32", code))
    a.end()
    return "\n".join(a.lines) + "\n"


if __name__ == "__main__":
    output = Path(__file__).with_name("f32_patch_batch.hepta")
    source = generate()
    output.write_text(source)
    # A distinct actual ELF for the same-request/different-kernel challenge.
    # This unused integer marker does not alter the public byte-patch function.
    alternate = source + ("fn qualification_identity_marker() -> (u32) effects() entry(entry)\n"
        "block entry()\n  marker:u32 = const() {\"value\":77}\n  ret(marker)\nend\n")
    output.with_name("f32_patch_batch_alternate.hepta").write_text(alternate)
