# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare guarded eight-byte ASCII scans on two private SDK workloads.

No installation or network access. Two independent private stores supply
training and holdout traffic. Only the in-memory request projection varies.
Run beside the earlier workload and request-edit checks.
"""
from collections import Counter
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic_ns


ROLE = "mcp_sdk_request"
SOURCE = "be3da5234d7c5058bb655f4a7be7a18ff96a2f8ecbb1eaab131e6ac8bf7175c9"
FRAGMENT = "01752c74ee9add6647b111e664fba104a2fbd37147ec9b88cdcf010861647626"
REWRITE = "37bf3e82eb331493ed239df48e48e9a11c945d4692dcb3de7c7b9bdd340a5eac"
SELECTOR = "bd02cb0de4024846b51bfa5511a068c7742fe7317c3511ccf3279a49711dd815"
BOUNDED = "f7fe3276bd5e34ab784c4acd3584c0d747e3b327160e07d5e126057f5d557501"
FLAT = ("82d0f66ecb2bf7b485b9fb55e16b47b4a1e8318d9c77765a5624f264fc771c54",
        "f3bfe563380a6eb81e570b3f4482580a5e09b3cad1457ba30f6ddc2b0fcac4ac")
OBJECT = ("fc57563512c29202c9b07869bdfaa0014efc030ae8fcef5a7742b0e24c67523e",
          "f386ce2fddb9929a009cfe05338941dba8b41be47ca7ab2deaf2a619ce5539f3")


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def pinned(path, expected):
    raw = path.read_bytes()
    need(digest(raw) == expected, "changed " + path.name)
    return raw


def execute(program, raw, refusal=False):
    p = subprocess.run([program], input=raw, capture_output=True, timeout=20, env={})
    need(not p.stderr and (p.returncode == 2 and not p.stdout if refusal
                           else p.returncode == 0 and p.stdout), "unexpected " + program.name)
    return p.stdout


def compile_image(direct, src, which):
    execute(direct/"bounded3", src, refusal=True)
    both = []
    for mode, pin in ((b"F", FLAT[which]), (b"O", OBJECT[which])):
        tagged = execute(direct/"selector", mode+src)
        need(tagged.startswith(b"HBR1"), "missing recursion profile")
        image = execute(direct/"bounded3", tagged)
        need(digest(image) == pin, "assembly differs from independent reference execution")
        both.append(image)
    code, obj = both
    table, = struct.unpack_from("<Q", obj, 40)
    stride, count = struct.unpack_from("<HH", obj, 58)
    sections = [struct.unpack_from("<IIQQQQIIQQ", obj, table+i*stride) for i in range(count)]
    text, = [s for s in sections if s[2] & 4]
    need(obj[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", obj, 16) == (1, 62)
         and obj[text[4]:text[4]+text[5]] == code, "different executable bytes")
    return code


def splice(base, here):
    fragment = pinned(here/"mcp_sdk_request_ascii.hepta.inc", FRAGMENT)
    parts = base.split(b"\nfn ")
    definitions = fragment.removesuffix(b"\n").split(b"\nfn ")
    need(len(definitions) == 5 and definitions[0] == b"", "fragment shape")
    for number, item in zip((3, 22, 28, 37), definitions[1:]):
        need(item.partition(b"\n")[0] == parts[number+1].partition(b"\n")[0], "changed signature")
        parts[number+1] = item
    result = b"\nfn ".join(parts)
    need(digest(result) == REWRITE, "different parser rewrite")
    return result


def proof(root):
    """Prove only the exact packed-byte predicate and arithmetic side conditions."""
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    import z3 as z
    sys.path.insert(0, str(root))
    from hepta.hia_safe_core import _solver_identity
    solver_id = _solver_identity(z)
    base = pinned(root/"examples/hia_bootstrap/mcp_sdk_request.hepta", SOURCE)
    changed = splice(base, Path(__file__).parent)
    # Check all three copies of the actual predicate, then translate the
    # small expression language instruction by instruction.
    functions = changed.decode("ascii").split("\nfn ")
    expressions = [functions[i+1].split("  v218:u64", 1)[1].split("  v234:u64", 1)[0]
                   for i in (22, 28, 37)]
    need(len(set(expressions)) == 1, "different packed expressions")
    x, size, index, used = z.BitVecs("chunk size index used", 64)
    values = {"v217": x}
    for line in ("  v218:u64"+expressions[0]).splitlines():
        key, statement = line.strip().split(" = ")
        name, typ = key.split(":")
        op, arg = statement.split("(", 1)
        args, _, attrs = arg.partition(")")
        if op == "const":
            value = z.BitVecVal(json.loads(attrs)["value"], 64)
        else:
            a, b = (values[k] for k in args.split(","))
            if op == "int.sub.wrap":
                value = a-b
            elif op == "bit.and":
                value = a & b
            elif op == "bit.or":
                value = a | b
            elif op == "bit.xor":
                value = a ^ b
            elif op == "compare.eq":
                value = a == b
            else:
                raise ValueError(op)
        need((z.is_bool(value) if typ == "bool" else value.size() == 64), "predicate type")
        values[name] = value
    safe = values["v233"]
    chars = [z.Extract(8*i+7, 8*i, x) for i in range(8)]
    simple = z.And(*[z.And(z.UGE(c, 32), z.ULT(c, 128), c != 34, c != 92) for c in chars])
    guard = z.And(z.ULT(index, size), z.UGE(size-index, 8), z.ULE(index, 4294967287))
    end = z.ZeroExt(1, index) + 8
    queries = []

    def expect(label, predicate, expected):
        solver = z.Solver()
        solver.set(timeout=15000)
        solver.add(predicate)
        fingerprint = digest((solver.sexpr()+"\n(check-sat)\n").encode())
        result = str(solver.check())
        need(result == expected, "undischarged "+label+" "+result)
        queries.append({"name": label, "status": result, "query_sha256": fingerprint})

    expect("possible_plain_ascii", safe, "sat")
    expect("possible_scalar_fallback", z.Not(safe), "sat")
    expect("different_from_eight_byte_specification", safe != simple, "unsat")
    expect("read_overrun_or_position_wrap",
           z.And(guard, z.Or(z.UGT(end, z.ZeroExt(1, size)), z.UGT(end, 4294967295))), "unsat")
    expect("scratch_write_exceeds_declared_region",
           z.And(z.ULE(used, 88), z.UGT(z.ZeroExt(1, used)+22000+8, 22096)), "unsat")
    expect("missing_backslash_condition_control",
           z.And(z.Not(safe), x == int.from_bytes(b"aaaa\\aaa", "little")), "sat")
    return {"schema": "hepta.audit.mcp_ascii_predicate.v1", "source_sha256": REWRITE,
            "solver": solver_id, "checks": queries, "copies_checked": len(expressions),
            "scope": "Packed predicate from pinned f22, f28 and f37 plus explicit extent lemmas. "
                     "No whole-parser, control-flow, meter or native-code proof."}


def main(root, direct, control, g3):
    started = monotonic_ns()
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    need(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 only")
    os.umask(0o077)
    here = Path(__file__).parent

    def sibling(filename, expected):
        path = here/filename
        pinned(path, expected)
        return runpy.run_path(str(path))

    sdk = sibling("check_hia_native_sdk_loop.py",
                  "58ea1873785a0ec47bab14762c4be87303bf4ee3412a177545c5d49a10bd39f7")
    ctx = sibling("check_hia_context_decision.py",
                  "abcd9680f746b62f88578496b9aa9acde44454012195a8be702c1a89d92726aa")
    shared = sibling("check_hia_request_workload.py",
                     "e059b4a4eed7e4ffeda14d7fa0f4237078dd53c664494fec1b9fc6950c91dc00")
    edit = sibling("check_hia_request_edit.py",
                   "92f22fee5cae8fe42d6a538c8869136b25da4a3f9de84f5d3f307a75779ef68c")
    capture, Batch, paired, decide = (shared[k] for k in ("capture", "Batch", "paired", "decide"))
    names, images = sdk["inputs"](root, direct, control)
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    pinned(direct/"selector", SELECTOR)
    pinned(direct/"bounded3", BOUNDED)
    pinned(g3/"flat", ctx["AGENT"])
    gate_source = pinned(here/"context_decision.hepta", ctx["SOURCE"])
    agent = subprocess.run([g3/"flat", "assemble"], input=gate_source, capture_output=True,
                           check=True, timeout=20, env={})
    need(not agent.stderr, "unexpected gate diagnostics")
    gate = NativeHiaJsonImage(agent.stdout, ctx["FLAT"])
    base = pinned(root/"examples/hia_bootstrap/mcp_sdk_request.hepta", SOURCE)
    base_code = compile_image(direct, base, 0)
    need(base_code == pinned(direct/(ROLE+".raw"), FLAT[0]), "private baseline drift")
    training, training_meta = capture(sdk, names, images, "train")
    train = Batch(training)

    preparation = monotonic_ns()
    candidate = splice(base, here)
    code = compile_image(direct, candidate, 1)
    original = images[ROLE]
    rewritten = NativeHiaJsonImage(code, FLAT[1])
    subjects = (original, rewritten)
    for image in subjects:
        train.check(image)
    local_prepare_ns = monotonic_ns() - preparation

    # Private adapter changes only. The immutable system profile and SDK
    # slot ledger do not participate in these process-local mapping timings.
    history = []
    private = dict(images)
    for _ in range(19):
        start = monotonic_ns()
        private[ROLE] = NativeHiaJsonImage(code, FLAT[1])
        train.check(private[ROLE])
        switch = monotonic_ns() - start
        start = monotonic_ns()
        private[ROLE] = original
        train.check(private[ROLE])
        restore = monotonic_ns() - start
        history.append([switch, restore])
    train_rows = paired(train, subjects)
    for image in subjects:
        train.check(image)
    observed = monotonic_ns() - started
    count = len(training)
    short = decide(ctx, gate, history, train_rows, observed, count)
    sustained = decide(ctx, gate, history, train_rows, observed, 100_000_000)
    reverse = decide(ctx, gate, history, train_rows, observed, 100_000_000, reverse=True)
    need(short["signal"] == "keep_baseline" and
         not (sustained["signal"] == reverse["signal"] == "consider_rewrite"), "contradictory gate")

    # A new independent SDK instance supplies holdout messages only after
    # every training observation and signal is frozen.
    private[ROLE] = rewritten
    holdout, holdout_meta = capture(sdk, names, private, "holdout")
    private[ROLE] = original
    batch = Batch(holdout)
    for image in subjects:
        batch.check(image)
    short_indices = range(len(holdout))
    short_a = batch.measure(original, short_indices)
    short_b = batch.measure(rewritten, short_indices)
    holdout_rows = paired(batch, subjects)
    for image in subjects:
        batch.check(image)
    validation = decide(ctx, gate, history, holdout_rows, observed, 100_000_000)
    # Validate post-observation economics separately from the forecast.
    total_a = sum(r["ab_a_ns"] + r["ba_a_ns"] for r in holdout_rows)
    total_b = sum(r["ab_b_ns"] + r["ba_b_ns"] for r in holdout_rows)
    saving = total_a - total_b
    need(saving == validation["observed_savings_ns"], "aggregate holdout mismatch")
    breakdown = edit["traffic"](holdout, subjects, Batch)
    return {"schema": "hepta.audit.native_mcp_ascii_scan.v1", "categories": breakdown,
        "source_sha256": [SOURCE, REWRITE], "flat_sha256": FLAT, "elf_sha256": OBJECT,
        "flat_bytes": [len(base_code), len(code)], "bounded_untagged_refusals": 2,
        "adapter_history_ns": history, "wall_through_training_ns": observed,
        "candidate_prepare_and_check_ns": local_prepare_ns,
        "training": training_meta, "training_blocks": train_rows,
        "one_trace": short, "sustained_forecast": sustained, "reverse_forecast": reverse,
        "holdout": holdout_meta, "holdout_blocks": holdout_rows, "holdout_projection": validation,
        "holdout_measured": {"original_ns": total_a, "rewrite_ns": total_b,
            "saving_ns": saving, "saving_ratio": saving / total_a,
            "one_trace_original_ns": short_a, "one_trace_rewrite_ns": short_b,
            "one_trace_after_preparation_ns": short_a-short_b-local_prepare_ns,
            "after_preparation_ns": saving-local_prepare_ns,
            "after_full_training_and_reserve_ns": saving-sustained["charge_ns"],
            "neither_forecast_nor_adoption": True},
        "gate_outcome_repeated": sustained["signal"] == validation["signal"],
        "projection_match": True, "worker_started": False, "server_started": False,
        "installation_changed": False,
        "scope": "Two independent local SDK traces. Projection timings include ctypes and scratch reset. "
                 "No whole-service speedup, production demand or deployment claim."}


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--prove":
        print(json.dumps(proof(Path(sys.argv[2]).resolve(strict=True)), sort_keys=True))
    else:
        need(len(sys.argv) == 5, "supply ROOT DIRECT CONTROLLER_FLAT G3_DIRECTORY or --prove ROOT")
        print(json.dumps(main(*(Path(s).resolve(strict=True) for s in sys.argv[1:])), sort_keys=True))
