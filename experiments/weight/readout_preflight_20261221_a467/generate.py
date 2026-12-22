# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate a checked HIA word-buffer diagnostic, without compiling or running."""
from pathlib import Path
import importlib.util

from preflight import MAGIC, OUT_MAGIC, MAX_ROWS, MAX_WORDS, MAX_TERM, MAX_SCALE, OUT_BYTES, TARGET


def source_text():
    path = Path(__file__).resolve().parents[1] / "hia_support_edit_reachability_20261221_0b80/source/hia_builder.py"
    spec = importlib.util.spec_from_file_location("wsp_existing_hia_builder", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    b = module.Builder()
    b.lines[0] = "hia-asm.v1 hepta.hia.program.v9 readout_preflight_v1"
    band = lambda x, y: b.binary("bit.and", x, y)
    bor = lambda x, y: b.binary("bit.or", x, y)
    select = lambda p, x, y: b.op("select", [p, x, y], x.typ)
    c = b.fn(TARGET, [("g", "readbuf"), ("out", "mutbuf")], ["read", "write", "trap"])
    c["glen"] = b.op("buffer.len", [c["g"]], "usize")
    olen = b.op("buffer.len", [c["out"]], "usize")
    c = b.guard(b.all(b.cmp("ge", c["glen"], b.const(64)),
                      b.cmp("eq", olen, b.const(OUT_BYTES))), 1, c)
    for key, offset in (("magic", 0), ("version", 8), ("nw", 16), ("dw", 24),
                        ("sw", 32), ("scale", 40), ("r0", 48), ("r1", 56)):
        c[key] = b.load(c["g"], b.const(offset))
    c = b.guard(b.all(*[b.cmp("eq", c[k], b.const(v, "u64")) for k, v in
                       (("magic", MAGIC), ("version", 1), ("r0", 0), ("r1", 0))]), 2, c)
    c = b.guard(b.all(b.cmp("ge", c["nw"], b.const(1, "u64")),
                      b.cmp("le", c["nw"], b.const(MAX_ROWS, "u64")),
                      b.cmp("ge", c["dw"], b.const(1, "u64")),
                      b.cmp("le", c["dw"], b.const(MAX_WORDS, "u64")),
                      b.cmp("ge", c["scale"], b.const(1, "u64")),
                      b.cmp("le", c["scale"], b.const(MAX_SCALE, "u64"))), 3, c)
    c["n"], c["d"] = b.cast(c["nw"], "usize"), b.cast(c["dw"], "usize")
    c["stride"] = b.add(b.const(96), b.mul(c["d"], b.const(8)))
    c = b.guard(b.cmp("eq", c["sw"], b.cast(c["stride"], "u64")), 3, c)
    c = b.guard(b.cmp("eq", c["glen"], b.add(b.const(64), b.mul(c["n"], c["stride"]))), 1, c)
    c["legal"] = b.load(c["g"], b.const(64))
    common = [("g", "readbuf"), ("out", "mutbuf"), ("n", "usize"), ("d", "usize"),
              ("stride", "usize"), ("scale", "u64"), ("legal", "u64")]
    accum = [("intersection", "u64"), ("support", "u64"), ("supported", "u64")] + [(f"sum{a}", "u64") for a in range(8)]
    row_spec = common + accum + [("i", "usize")]
    b.jump("rows", [c[k] for k, _ in common] + [c["legal"], b.const(0, "u64"), b.const(0, "u64")]
           + [b.const(0, "u64") for _ in range(8)] + [b.const(0)])
    c = b.block("rows", row_spec)
    b.branch(b.cmp("lt", c["i"], c["n"]), "row", list(c.values()),
             "finish", [c[k] for k, _ in common + accum])
    c = b.block("row", row_spec)
    c["at"] = b.add(b.const(64), b.mul(c["i"], c["stride"]))
    for name, offset in (("mask", 0), ("optimal", 8), ("flags", 16)):
        c[name] = b.load(c["g"], c["at"], offset)
    c = b.guard(b.all(b.cmp("ge", c["mask"], b.const(1, "u64")),
                      b.cmp("le", c["mask"], b.const(255, "u64")),
                      b.cmp("eq", c["mask"], c["legal"]),
                      b.cmp("ne", c["optimal"], b.const(0, "u64")),
                      b.cmp("eq", band(c["optimal"], c["mask"]), c["optimal"]),
                      b.cmp("le", c["flags"], b.const(15, "u64"))), 4, c)
    features = row_spec + [("at", "usize"), ("optimal", "u64"), ("flags", "u64"), ("j", "usize")]
    b.jump("features", [c[k] for k, _ in features[:-1]] + [b.const(0)])
    c = b.block("features", features)
    b.branch(b.cmp("lt", c["j"], c["d"]), "feature", list(c.values()),
             "terms", [c[k] for k, _ in features[:-1]])
    c = b.block("feature", features)
    offset = b.add(b.const(32), b.mul(c["j"], b.const(8)))
    word = b.load(c["g"], b.add(c["at"], offset))
    first = b.load(c["g"], b.add(b.const(64), offset))
    c = b.guard(b.cmp("eq", word, first), 5, c)
    b.jump("features", [c[k] for k, _ in features[:-1]] + [b.add(c["j"], b.const(1))])
    c = b.block("terms", features[:-1])
    c["terms_at"] = b.add(c["at"], b.add(b.const(32), b.mul(c["d"], b.const(8))))
    for action in range(8):
        c[f"term{action}"] = b.load(c["g"], c["terms_at"], 8 * action)
        bit = b.const(1 << action, "u64")
        forbidden = b.any(b.cmp("eq", band(c["legal"], bit), b.const(0, "u64")),
                          b.cmp("ne", band(c["optimal"], bit), b.const(0, "u64")))
        c = b.guard(b.all(b.cmp("le", c[f"term{action}"], b.const(MAX_TERM, "u64")),
                          b.any(b.op("bool.not", [forbidden], "bool"),
                                b.cmp("eq", c[f"term{action}"], b.const(0, "u64")))), 6, c)
    intersection = band(c["intersection"], c["optimal"])
    support = bor(c["support"], c["flags"])
    supported = b.add(c["supported"], select(b.cmp("ne", c["flags"], b.const(0, "u64")),
                                            b.const(1, "u64"), b.const(0, "u64")))
    sums = [b.add(c[f"sum{a}"], c[f"term{a}"]) for a in range(8)]
    b.jump("rows", [c[k] for k, _ in common] + [intersection, support, supported] + sums
           + [b.add(c["i"], b.const(1))])
    c = b.block("finish", common + accum)
    minimum = b.const((1 << 64) - 1, "u64")
    for action in range(8):
        allowed = b.cmp("ne", band(c["legal"], b.const(1 << action, "u64")), b.const(0, "u64"))
        lower = b.cmp("lt", c[f"sum{action}"], minimum)
        minimum = select(b.all(allowed, lower), c[f"sum{action}"], minimum)
    minimizers = b.const(0, "u64")
    for action in range(8):
        bit = b.const(1 << action, "u64")
        tied = b.all(b.cmp("ne", band(c["legal"], bit), b.const(0, "u64")),
                     b.cmp("eq", c[f"sum{action}"], minimum))
        minimizers = bor(minimizers, select(tied, bit, b.const(0, "u64")))
    conflict = select(b.cmp("eq", c["intersection"], b.const(0, "u64")),
                      b.const(1, "u64"), b.const(0, "u64"))
    values = [b.const(OUT_MAGIC, "u64"), b.const(1, "u64"), b.cast(c["n"], "u64"),
              b.cast(c["d"], "u64"), c["legal"], c["intersection"], c["support"],
              c["supported"], conflict, minimum, c["scale"], minimizers]
    values += [c[f"sum{a}"] for a in range(8)]
    # Full input validation and every bounded reduction precede the first write.
    for index, value in enumerate(values):
        b.op("buffer.store.u64.le", [c["out"], b.const(index * 8), value])
    b.ret(b.const(0, "u32"))
    b.end()
    return "\n".join(b.lines) + "\n"


if __name__ == "__main__":
    Path(__file__).with_name("readout_preflight.hepta").write_text(source_text())
