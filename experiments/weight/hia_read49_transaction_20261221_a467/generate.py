# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate native HIA staged word patches; filesystem orchestration is external."""
from pathlib import Path
import importlib.util
from word_patch import MAGIC, TARGET, MAX_WORDS, MAX_EDITS, EXPONENT


def source_text():
    path = Path(__file__).resolve().parents[1] / "hia_support_edit_reachability_20261221_0b80/source/hia_builder.py"
    spec = importlib.util.spec_from_file_location("read49_hia_builder", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    b = module.Builder()
    b.lines[0] = "hia-asm.v1 hepta.hia.program.v9 wsp_f64_words_stage_v1"
    c = b.fn(TARGET, [("g", "readbuf"), ("out", "mutbuf")], ["read", "write", "trap"])
    c["length"] = b.op("buffer.len", [c["g"]], "usize")
    c["outlen"] = b.op("buffer.len", [c["out"]], "usize")
    c = b.guard(b.cmp("ge", c["length"], b.const(64)), 1, c)
    for key, offset in (("magic", 0), ("version", 8), ("count", 16), ("changes", 24),
                        ("dtype", 32), ("r0", 40), ("r1", 48), ("r2", 56)):
        c[key] = b.load(c["g"], b.const(offset))
    c = b.guard(b.all(*[b.cmp("eq", c[k], b.const(v, "u64")) for k, v in
                       (("magic", MAGIC), ("version", 1), ("dtype", 64),
                        ("r0", 0), ("r1", 0), ("r2", 0))]), 2, c)
    c = b.guard(b.all(b.cmp("ge", c["count"], b.const(1, "u64")),
                      b.cmp("le", c["count"], b.const(MAX_WORDS, "u64")),
                      b.cmp("le", c["changes"], b.const(MAX_EDITS, "u64")),
                      b.cmp("le", c["changes"], c["count"])), 3, c)
    c["n"], c["k"] = b.cast(c["count"], "usize"), b.cast(c["changes"], "usize")
    c["patch_at"] = b.add(b.const(64), b.mul(c["n"], b.const(16)))
    c = b.guard(b.all(b.cmp("eq", c["outlen"], b.mul(c["n"], b.const(8))),
                      b.cmp("eq", c["length"], b.add(c["patch_at"], b.mul(c["k"], b.const(24))))), 1, c)
    common = [("g", "readbuf"), ("out", "mutbuf"), ("n", "usize"),
              ("k", "usize"), ("patch_at", "usize")]
    rows = common + [("i", "usize")]
    b.jump("snapshots", [c[k] for k, _ in common] + [b.const(0)])
    c = b.block("snapshots", rows)
    b.branch(b.cmp("lt", c["i"], c["n"]), "snapshot", list(c.values()),
             "edits", [c[k] for k, _ in common] + [b.const(0), b.const(0, "u64")])
    c = b.block("snapshot", rows)
    at = b.add(b.const(64), b.mul(c["i"], b.const(8)))
    c["actual"] = b.load(c["g"], at)
    prior = b.load(c["g"], b.add(at, b.mul(c["n"], b.const(8))))
    c = b.guard(b.cmp("eq", c["actual"], prior), 4, c)
    exponent = b.binary("bit.and", c["actual"], b.const(EXPONENT, "u64"))
    c = b.guard(b.cmp("ne", exponent, b.const(EXPONENT, "u64")), 7, c)
    b.jump("snapshots", [c[k] for k, _ in common] + [b.add(c["i"], b.const(1))])
    edit_spec = rows + [("previous", "u64")]
    c = b.block("edits", edit_spec)
    b.branch(b.cmp("lt", c["i"], c["k"]), "edit", list(c.values()),
             "copies", [c[k] for k, _ in common] + [b.const(0)])
    c = b.block("edit", edit_spec)
    at = b.add(c["patch_at"], b.mul(c["i"], b.const(24)))
    c["index"], c["old"], c["new"] = [b.load(c["g"], at, offset) for offset in (0, 8, 16)]
    ordered = b.any(b.cmp("eq", c["i"], b.const(0)), b.cmp("gt", c["index"], c["previous"]))
    c = b.guard(b.all(b.cmp("lt", c["index"], b.cast(c["n"], "u64")), ordered), 5, c)
    actual = b.load(c["g"], b.add(b.const(64), b.mul(b.cast(c["index"], "usize"), b.const(8))))
    c = b.guard(b.cmp("eq", c["old"], actual), 6, c)
    exponent = b.binary("bit.and", c["new"], b.const(EXPONENT, "u64"))
    c = b.guard(b.cmp("ne", exponent, b.const(EXPONENT, "u64")), 7, c)
    b.jump("edits", [c[k] for k, _ in common] + [b.add(c["i"], b.const(1)), c["index"]])
    # Every snapshot, edit, bound and finite-value check precedes the first write.
    c = b.block("copies", rows)
    b.branch(b.cmp("lt", c["i"], c["n"]), "copy", list(c.values()),
             "writes", [c[k] for k, _ in common] + [b.const(0)])
    c = b.block("copy", rows)
    at = b.mul(c["i"], b.const(8))
    value = b.load(c["g"], b.add(b.const(64), at))
    b.op("buffer.store.u64.le", [c["out"], at, value])
    b.jump("copies", [c[k] for k, _ in common] + [b.add(c["i"], b.const(1))])
    c = b.block("writes", rows)
    b.branch(b.cmp("lt", c["i"], c["k"]), "write", list(c.values()), "done", [])
    c = b.block("write", rows)
    at = b.add(c["patch_at"], b.mul(c["i"], b.const(24)))
    index, value = b.load(c["g"], at), b.load(c["g"], at, 16)
    b.op("buffer.store.u64.le", [c["out"], b.mul(b.cast(index, "usize"), b.const(8)), value])
    b.jump("writes", [c[k] for k, _ in common] + [b.add(c["i"], b.const(1))])
    b.block("done", [])
    b.ret(b.const(0, "u32"))
    b.end()
    return "\n".join(b.lines) + "\n"


if __name__ == "__main__":
    Path(__file__).with_name("word_patch.hepta").write_text(source_text())
