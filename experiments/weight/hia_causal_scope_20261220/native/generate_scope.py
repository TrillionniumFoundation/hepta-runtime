"""Generate bounded HIA source; the runtime graph operation is native HIA."""
from pathlib import Path

def source():
    lines = [
        "hia-asm.v1 hepta.hia.program.v6 wsp_causal_scope_v1",
        "exports(wsp_scope8)",
        "fn wsp_scope8(graph:u64,changed:u64,claimed:u64) -> (u64) effects(trap) entry(entry)",
        "block entry(graph:u64,changed:u64,claimed:u64)",
    ]
    def op(name, ty, opcode, args, attrs=""):
        lines.append(f"  {name}:{ty} = {opcode}({args})" + (f" {attrs}" if attrs else ""))
    constants = {"zero": 0, "byte_mask": 255, "eight": 8, "invalid_result": 1 << 63}
    constants.update({f"bit{i}": 1 << i for i in range(8)})
    constants.update({f"shift{i}": 8 * i for i in range(1, 8)})
    for name, value in constants.items():
        op(name, "u64", "const", "", '{"value":' + str(value) + "}")
    op("high_mask", "u64", "bit.not", "byte_mask")
    op("input_union", "u64", "bit.or", "changed,claimed")
    op("high_bits", "u64", "bit.and", "input_union,high_mask")
    op("invalid_bits", "bool", "compare.ne", "high_bits,zero")
    op("empty_change", "bool", "compare.eq", "changed,zero")
    op("empty_claim", "bool", "compare.eq", "claimed,zero")
    op("empty_input", "bool", "bool.or", "empty_change,empty_claim")
    op("invalid", "bool", "bool.or", "invalid_bits,empty_input")
    op("reach0", "u64", "bit.and", "changed,byte_mask")
    for i in range(8):
        if i:
            op(f"shifted{i}", "u64", "int.shr.checked", f"graph,shift{i}")
        op(f"row{i}", "u64", "bit.and", f"{'graph' if i == 0 else f'shifted{i}'},byte_mask")
    # Eight monotone rounds include every simple path of at most seven edges.
    for r in range(8):
        current = f"reach{r}"
        accumulator = current
        for i in range(8):
            tag = f"r{r}n{i}"
            op(tag + "_bit", "u64", "bit.and", f"{current},bit{i}")
            op(tag + "_on", "bool", "compare.ne", tag + "_bit,zero")
            op(tag + "_edges", "u64", "select", tag + f"_on,row{i},zero")
            out = f"reach{r + 1}" if i == 7 else tag + "_next"
            op(out, "u64", "bit.or", f"{accumulator},{tag}_edges")
            accumulator = out
    op("not_reach", "u64", "bit.not", "reach8")
    op("unreached", "u64", "bit.and", "claimed,not_reach")
    op("missing", "u64", "bit.and", "unreached,byte_mask")
    op("missing_word", "u64", "int.shl.checked", "missing,eight")
    op("packed", "u64", "bit.or", "reach8,missing_word")
    op("result", "u64", "select", "invalid,invalid_result,packed")
    lines.extend(["  ret(result)", "end"])
    return "\n".join(lines) + "\n"

if __name__ == "__main__":
    Path(__file__).with_name("wsp_scope8.hia").write_text(source())
