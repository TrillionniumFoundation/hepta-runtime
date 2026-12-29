# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check the two exact request helper rewrites in an independent SSA model.

Model scope: unsigned 64-bit lengths and offsets, byte array, checked
shift amounts, first fault and little-endian memory. The fallback arms
must be alpha-renamings of the old straight-line bodies. Resource meters,
generated instructions, the caller and concurrent mutation are outside
this check. This script runs no input program or native parser.
"""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def pinned(path, digest):
    raw = path.read_bytes()
    need(sha256(raw).hexdigest() == digest, "wrong fixture " + path.name)
    return raw.decode("ascii")


def main(root):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    import z3 as z
    need(z.get_version_string() == "4.15.4", "use the project solver")
    source = pinned(root/"examples/hia_bootstrap/mcp_sdk_request.hepta",
        "be3da5234d7c5058bb655f4a7be7a18ff96a2f8ecbb1eaab131e6ac8bf7175c9")
    patch = pinned(Path(__file__).with_name("mcp_sdk_request_words.hepta.inc"),
        "a167bac5c50fc192a8b1b43f7471353e69c9c086e4de919a9aff4a8f010cd181")
    rewritten = source[:source.index("\nfn f7(")] + patch + source[source.index("fn f9("):]
    identity = sha256(rewritten.encode("ascii")).hexdigest()
    need(identity == "5e7ad470dc1e91784772cde0689ce8fee78945a9bfb189c2d0fc4b001f405a46",
         "different replacement")
    sys.path.insert(0, str(root))
    from hepta.hia_safe_core import _solver_identity
    solver = _solver_identity(z)
    size, offset, argument = z.BitVecs("extent offset argument", 64)
    memory = z.Array("before", z.BitVecSort(64), z.BitVecSort(8))
    byte = lambda value, i: z.Extract(i*8+7, i*8, value)
    instructions = re.compile(r"  (v\d+:(?:usize|u64|u8|bool)|_) = ([a-z0-9_.]+)\(([^)]*)\)(?: (.+))?")
    rows = []

    def query(name, assertion, required):
        engine = z.Solver()
        engine.set(timeout=15000)
        engine.add(assertion)
        script = (engine.sexpr()+"\n(check-sat)\n").encode("ascii")
        status = str(engine.check())
        need(status == required, "incomplete or invalid obligation " + name + " " + status)
        rows.append({"obligation": name, "status": status, "query_sha256": sha256(script).hexdigest()})

    def interpret(lines, first, write):
        # Each straight-line arm starts at the same logical buffer and
        # arguments. Guard-only temporaries never enter either successor.
        env = {"v"+str(first): "buffer", "v"+str(first+1): offset}
        if write:
            env["v"+str(first+2)] = argument
        state, ok, accesses = memory, z.BoolVal(True), []
        for line in lines:
            m = instructions.fullmatch(line)
            need(m is not None, "unsupported instruction")
            result, op, params, attrs = m.groups()
            args = [env[p] for p in params.split(",")] if params else []
            name, _, typ = result.partition(":")
            need(name not in env, "reassigned value")
            if op == "buffer.len":
                value = size
            elif op == "const":
                value = z.BitVecVal(json.loads(attrs)["value"], 64)
            elif op == "int.cast":
                need(json.loads(attrs) == {"mode": "wrap"}, "unsupported cast")
                bits = 8 if typ == "u8" else 64
                value = args[0]
                if bits > value.size():
                    value = z.ZeroExt(bits-value.size(), value)
                elif bits < value.size():
                    value = z.Extract(bits-1, 0, value)
            elif op == "int.add.wrap":
                value = args[0] + args[1]
            elif op == "int.sub.wrap":
                value = args[0] - args[1]
            elif op in ("int.shl.checked", "int.shr.checked"):
                ok = z.And(ok, z.ULT(args[1], 64))
                value = args[0] << args[1] if op == "int.shl.checked" else z.LShR(*args)
            elif op == "bit.or":
                value = args[0] | args[1]
            elif op == "compare.ge":
                value = z.UGE(*args)
            elif op == "compare.le":
                value = z.ULE(*args)
            elif op == "bool.and":
                value = z.And(*args)
            elif op in ("buffer.load", "buffer.store", "buffer.load.u64.le", "buffer.store.u64.le"):
                need(type(args[0]) is str and args[0] == "buffer", "different buffer")
                at = args[1]
                width = 8 if op.endswith(".le") else 1
                accesses.append((at, width))
                valid = z.ULE(z.ZeroExt(1, at) + width, z.ZeroExt(1, size))
                ok = z.And(ok, valid)
                if op.startswith("buffer.store"):
                    need(write and name == "_", "unexpected write")
                    # The equivalence obligation below verifies that no fault
                    # can occur on either optimized path. A faulting fallback
                    # takes the original sequence with the original arguments.
                    for i in range(width):
                        state = z.Store(state, at+i, byte(args[2], i))
                    continue
                need(not write, "unexpected load")
                values = [z.Select(state, at+i) for i in range(width)]
                value = values[0] if width == 1 else z.Concat(*reversed(values))
            else:
                raise ValueError("unsupported opcode " + op)
            need(name != "_" and (z.is_bool(value) if typ == "bool" else
                 value.size() == (8 if typ == "u8" else 64)), "unexpected result type")
            env[name] = value
        return env, state, ok, accesses

    def run_arm(lines, first, write):
        result = re.fullmatch(r"  ret\((v\d+)\)", lines[-1])
        need(result is not None, "no ordinary return")
        env, state, ok, accesses = interpret(lines[:-1], first, write)
        return env[result[1]], state, ok, accesses

    def body(text, f):
        start = text.index("\nfn "+f+"(")+1
        return text[start:text.index("\nend", start)].splitlines()

    for f in ("f7", "f8"):
        write = f == "f8"
        old, new = body(source, f), body(rewritten, f)
        count = 3 if write else 2
        names = ",".join("v"+str(i) for i in range(count))
        def header(index, first):
            return "block b"+str(index)+"("+",".join(
                "v"+str(first+i)+(":u64" if i else ":mutbuf") for i in range(count))+")"
        need(old[:2] == new[:2] and old[1] == header(0, 0), "entry signature")
        fast = new.index(header(1, 70))
        slow = new.index(header(2, 87))
        need(new[fast-1] == "  branch v67 b1("+names+") b2("+names+")", "different branch arguments")
        backwards = {"v"+str(87+i): "v"+str(i) for i in range(count)}
        fallback = [re.sub(r"\bv\d+\b", lambda m: backwards.get(m[0], m[0]), line)
                    for line in new[slow+1:]]
        need(fallback == old[2:], "fallback changed")
        guard, unchanged, clean, accesses = interpret(new[2:fast-1], 0, write)
        need(not accesses and z.eq(unchanged, memory) and z.is_true(clean), "guard has side effects")
        enabled = guard["v67"]
        before, bytes_before, ok_before, old_access = run_arm(old[2:], 0, write)
        after, bytes_after, ok_after, new_access = run_arm(new[fast+1:slow], 70, write)
        need([w for _, w in old_access] == [1]*8 and [w for _, w in new_access] == [8],
             "wrong access inventory")
        exact = z.ULE(z.ZeroExt(1, offset) + 8, z.ZeroExt(1, size))
        query(f+"_guard_admissible", enabled, "sat")
        query(f+"_fallback_reachable", z.Not(enabled), "sat")
        query(f+"_guard_matches_nonwrapping_extent", enabled != exact, "unsat")
        query(f+"_legal_original_and_word_access",
              z.And(enabled, z.Not(z.And(ok_before, ok_after))), "unsat")
        query(f+"_result_or_post_memory_differs",
              z.And(enabled, z.Or(before != after, bytes_before != bytes_after)), "unsat")
        query(f+"_different_return_control",
              z.And(enabled, before != (after ^ 1)), "sat")
    need(solver == _solver_identity(z), "solver identity changed")
    return {"schema": "hepta.audit.mcp_request_helper_semantics.v1",
            "candidate_sha256": identity, "solver": solver, "queries": rows,
            "alpha_equivalent_fallbacks": 2,
            "scope": "Exact f7 and f8 helper instructions in the independent uint64 and byte-array model. "
                     "No whole-parser, resource, ABI, native refinement or deployment proof."}


if __name__ == "__main__":
    need(len(sys.argv) == 2, "supply ROOT")
    print(json.dumps(main(Path(sys.argv[1]).resolve(strict=True)), sort_keys=True))
