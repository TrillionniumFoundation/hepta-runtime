# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import importlib.util
from contract import MAGIC, OUT_MAGIC, TARGET, MAX_ROWS, MAX_START, OUT_BYTES


def source_text():
    path = Path(__file__).resolve().parents[1]/"hia_support_edit_reachability_20261221_0b80/source/hia_builder.py"
    spec = importlib.util.spec_from_file_location("step_gate_hia_builder", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    b = module.Builder()
    b.lines[0] = "hia-asm.v1 hepta.hia.program.v9 wsp_policy_step_sign_gate_v1"
    select = lambda p, x, y: b.op("select", [p, x, y], x.typ)
    c = b.fn(TARGET, [("g", "readbuf"), ("out", "mutbuf")], ["read", "write", "trap"])
    c["length"] = b.op("buffer.len", [c["g"]], "usize")
    outlen = b.op("buffer.len", [c["out"]], "usize")
    c = b.guard(b.all(b.cmp("ge", c["length"], b.const(64)), b.cmp("eq", outlen, b.const(OUT_BYTES))), 1, c)
    for key, at in (("magic", 0), ("version", 8), ("count", 16), ("start", 24),
                    ("r0", 32), ("r1", 40), ("r2", 48), ("r3", 56)):
        c[key] = b.load(c["g"], b.const(at))
    c = b.guard(b.all(*[b.cmp("eq", c[k], b.const(v, "u64")) for k, v in
                       (("magic", MAGIC), ("version", 1), ("r0", 0), ("r1", 0), ("r2", 0), ("r3", 0))]), 2, c)
    c = b.guard(b.all(b.cmp("ge", c["count"], b.const(1, "u64")),
                      b.cmp("le", c["count"], b.const(MAX_ROWS, "u64")),
                      b.cmp("le", c["start"], b.const(MAX_START, "u64"))), 3, c)
    c["n"] = b.cast(c["count"], "usize")
    c = b.guard(b.cmp("eq", c["length"], b.add(b.const(64), b.mul(c["n"], b.const(64)))), 1, c)
    base = [("g", "readbuf"), ("out", "mutbuf"), ("n", "usize"), ("start", "u64")]
    acc = [(key, "u64") for key in ("changed", "bad_u0", "bad_u1", "bad_c0", "bad_c1", "positive")]
    spec = base+acc+[("i", "usize")]
    b.jump("rows", [c[k] for k, _ in base]+[b.const(0, "u64") for _ in acc]+[b.const(0)])
    c = b.block("rows", spec)
    b.branch(b.cmp("lt", c["i"], c["n"]), "row", list(c.values()),
             "finish", [c[k] for k, _ in base+acc])
    c = b.block("row", spec)
    at = b.add(b.const(64), b.mul(c["i"], b.const(64)))
    for j, key in enumerate(("state", "legal", "old", "new", "u0", "u1", "c0", "c1")):
        c[key] = b.load(c["g"], at, 8*j)
    old_legal, new_legal = [], []
    for action in range(6):
        bit = b.binary("bit.and", c["legal"], b.const(1 << action, "u64"))
        allowed = b.cmp("ne", bit, b.const(0, "u64"))
        old_legal.append(b.all(allowed, b.cmp("eq", c["old"], b.const(action, "u64"))))
        new_legal.append(b.all(allowed, b.cmp("eq", c["new"], b.const(action, "u64"))))
    c = b.guard(b.all(b.cmp("eq", c["state"], b.add(c["start"], b.cast(c["i"], "u64"))),
                      b.cmp("ge", c["legal"], b.const(1, "u64")),
                      b.cmp("le", c["legal"], b.const(63, "u64")),
                      b.any(*old_legal), b.any(*new_legal)), 4, c)
    c = b.guard(b.all(*[b.cmp("le", c[k], b.const(2, "u64")) for k in ("u0", "u1", "c0", "c1")]), 5, c)
    different = b.cmp("ne", c["old"], c["new"])
    all_zero = b.all(*[b.cmp("eq", c[k], b.const(1, "u64")) for k in ("u0", "u1", "c0", "c1")])
    c = b.guard(b.any(different, all_zero), 6, c)
    different = b.cmp("ne", c["old"], c["new"])
    tests = [different, b.cmp("eq", c["u0"], b.const(0, "u64")),
             b.cmp("eq", c["u1"], b.const(0, "u64")), b.cmp("eq", c["c0"], b.const(2, "u64")),
             b.cmp("eq", c["c1"], b.const(2, "u64")),
             b.all(different, b.cmp("eq", c["u0"], b.const(2, "u64")), b.cmp("eq", c["u1"], b.const(2, "u64")))]
    sums = [b.add(c[key], select(test, b.const(1, "u64"), b.const(0, "u64"))) for (key, _), test in zip(acc, tests)]
    b.jump("rows", [c[k] for k, _ in base]+sums+[b.add(c["i"], b.const(1))])
    c = b.block("finish", base+acc)
    utility = b.all(b.cmp("eq", c["bad_u0"], b.const(0, "u64")), b.cmp("eq", c["bad_u1"], b.const(0, "u64")))
    cost = b.all(utility, b.cmp("eq", c["bad_c0"], b.const(0, "u64")), b.cmp("eq", c["bad_c1"], b.const(0, "u64")))
    mask = b.add(select(utility, b.const(1, "u64"), b.const(0, "u64")), select(cost, b.const(2, "u64"), b.const(0, "u64")))
    words = [b.const(OUT_MAGIC, "u64"), b.const(1, "u64"), b.cast(c["n"], "u64")]+[c[k] for k, _ in acc]+[mask]
    for i, word in enumerate(words):
        b.op("buffer.store.u64.le", [c["out"], b.const(8*i), word])
    b.ret(b.const(0, "u32"))
    b.end()
    return "\n".join(b.lines)+"\n"


if __name__ == "__main__":
    Path(__file__).with_name("step_gate.hepta").write_text(source_text())
