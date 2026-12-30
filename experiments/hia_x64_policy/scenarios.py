# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Live examples. No stored object bytes or MCP replies are read."""
from pathlib import Path
import json
import re
import z3 as z
from machine import decode, require
from source import parse, reference


def exercise(tools, proofs, decide):
    template = json.loads(Path(__file__).with_name("job.json").read_bytes())
    cases = {}

    def run(label, source, *, alternatives=(), chosen="fold", verdict="eligible", **changes):
        context = {**template["context"], **changes}
        result = decide({"source": source, "context": context, "alternatives": list(alternatives)},
                        tools, proofs)
        baseline = result["baseline"]
        candidate = result["candidates"]["fold"]
        require(result["selected"] == chosen and candidate["verdict"] == verdict, label)
        events = ["retain"]
        if chosen != "original":
            events += ["select"]
            if context["rollback"]:
                events += ["rollback"]
        require([e["event"] for e in result["history"]] == events, "transitions")
        picked = baseline if chosen == "original" else result["candidates"][chosen]
        for transition in result["history"]:
            image = picked if transition["event"] == "select" else baseline
            require(transition["object_sha256"] == image["object_sha256"], "transition identity")
        current = baseline if events[-1] != "select" else picked
        require(result["active_object_sha256"] == current["object_sha256"], "active identity")
        if events[-1] != "select":
            require(result["active_source"] == source, "original source lost")
        cases[label] = {
            "bits": baseline["width"], "inputs": baseline["arity"],
            "input_space_bits": baseline["width"] * baseline["arity"],
            "constraint_changes": changes, "chosen": chosen, "events": events,
            "stack_below_entry_bytes": [baseline["stack_below_entry_bytes"],
                                        candidate["stack_below_entry_bytes"]],
            "active_object_sha256": result["active_object_sha256"],
            "text_bytes": [baseline["text_bytes"], candidate["text_bytes"]],
            "object_bytes": [baseline["object_bytes"], candidate["object_bytes"]],
            "source_sha256": [baseline["source_sha256"], candidate["source_sha256"]],
            "object_sha256": [baseline["object_sha256"], candidate["object_sha256"]],
            "fold_verdict": verdict,
            "difference_checks": [r["query_sha256"] for r in (
                baseline["source_to_object"], candidate["source_to_object"],
                candidate["source_equivalence"], candidate["object_equivalence"])],
        }
        require(all(r["different"] == "unsat" for r in (
            baseline["source_to_object"], candidate["source_to_object"],
            candidate["source_equivalence"], candidate["object_equivalence"])), "rewrite proof")
        return result

    # Derive the actual additive context from this server's live example.
    recipe, = [x for x in tools.description["examples"] if x["mode"] == "elf"]
    sample = recipe["source"]
    amount = int(re.search(r"delta:u8 = const ([0-9]+)", sample)[1])
    split = sample.replace(f"const {amount}", f"const {(amount-1) % 256}").replace(
        "ret(result)", "one:u8 = const 1\n  adjusted:u8 = int.add.wrap(result,one)\n  ret(adjusted)")
    stale = sample.replace(f"const {amount}", f"const {(amount-1) % 256}")
    changed = sample.replace("shift", "renamed")
    unsupported = sample.replace("int.add.wrap", "int.add.checked")
    result = run("from_discovery", split, alternatives=[stale, changed, unsupported])
    wrong = result["candidates"]["alternative_0"]
    require(wrong["verdict"] == "not_equivalent" and wrong["saving"] > 0
            and wrong["source_to_object"]["different"] == "unsat"
            and wrong["source_equivalence"]["different"] == "sat"
            and wrong["object_equivalence"]["different"] == "sat", "stale edit accepted")
    require(result["candidates"]["alternative_1"]["verdict"] == "changed_interface"
            and result["candidates"]["alternative_2"]["verdict"] == "outside_subset",
            "interface or effect gate")
    # Deliberately compare the current Core against the *actual*, distinct
    # old ELF, using the same signature. No stored or patched bytes.
    inp = [z.BitVec("word0", 64)]
    expected, source_info = reference(parse(sample), inp)
    actual, object_info = decode(tools.assemble(stale), "shift", 8, inp)
    mismatch = proofs.compare(expected, actual, inp, 8)
    require(mismatch["different"] == "sat"
            and object_info["object_sha256"] == wrong["object_sha256"], "mismatched object")
    mismatch.update({"source_sha256": source_info["source_sha256"],
                     "object_sha256": object_info["object_sha256"]})
    run("unchanged", sample, chosen="original", verdict="insufficient_saving")
    run("rollback", split, metric="object_bytes", rollback=True)
    run("stack_limit", split, chosen="original", verdict="stack_budget", max_stack_bytes=128)

    triple = template["source"]
    run("triple", triple)
    run("preserve_operation_policy", triple, chosen="original", verdict="extra_multiplication",
        allow_new_mul=False)
    run("object_threshold", triple, chosen="original", verdict="insufficient_saving",
        metric="object_bytes", minimum_saving=10)
    run("text_threshold", triple, minimum_saving=10)

    padded = triple.replace("ret(answer)", "none:u32 = const 0\n"
                            "  final:u32 = int.add.wrap(answer,none)\n  ret(final)")
    ranked = run("external_edit", padded, alternatives=[triple], allow_new_mul=False,
                 chosen="alternative_0", verdict="extra_multiplication")
    alternative = ranked["candidates"]["alternative_0"]
    require(ranked["active_source"] == triple and alternative["verdict"] == "eligible"
            and ranked["candidates"]["fold"]["text_bytes"] < alternative["text_bytes"],
            "contextual selection")
    cases["external_edit"]["alternative_0"] = alternative

    multi = """hia-asm.v2 hepta.hia.program.v8 eight
exports(mix)
fn mix(a:u32,b:u32,c:u32,d:u32,e:u32,f:u32,g:u32,h:u32) -> (u32) effects() entry(start)
block start(*)
  x:u32 = int.add.wrap(a,b)
  y:u32 = int.sub.wrap(x,a)
  z:u32 = int.add.wrap(y,a)
  u:u32 = int.add.wrap(z,g)
  v:u32 = int.add.wrap(u,h)
  w:u32 = int.sub.wrap(v,c)
  m:u32 = int.add.wrap(w,d)
  n:u32 = int.sub.wrap(m,f)
  o:u32 = int.add.wrap(n,e)
  max:u32 = const 4294967295
  one:u32 = const 1
  last:u32 = int.add.wrap(o,max)
  answer:u32 = int.add.wrap(last,one)
  ret(answer)
end
"""
    run("stack_arguments", multi)
    zero = """hia-asm.v2 hepta.hia.program.v8 zero
exports(cancel)
fn cancel(a:u8,b:u8) -> (u8) effects() entry(start)
block start(*)
  max:u8 = const 255
  minus:u8 = int.mul.wrap(a,max)
  zero:u8 = int.add.wrap(minus,a)
  answer:u8 = int.add.wrap(zero,b)
  ret(answer)
end
"""
    run("modular_cancellation", zero)
    run("constant_result", triple.replace("int.add.wrap(twice,x)", "int.sub.wrap(twice,twice)"))
    return {"cases": cases, "incorrect_source_object_pair": mismatch, "rejected_smaller_edit": wrong,
            "other_refusals": ["changed_interface", "outside_subset"]}
