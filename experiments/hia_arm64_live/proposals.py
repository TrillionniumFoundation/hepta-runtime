# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""All proposed register allocations and instructions are explicit in this client."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from corpus import TARGET, EVENT, CHECK, need, digest


def cases(example):
    for i, (rate, bias) in enumerate([(3,5), (0,11), (255,32), (1,1), (17,32), (2**32-1,2**31),
                                      (7,2**31+7), (9,100), (19,6), (4,0)]):
        symbol = "pair" if i == 0 else f"both{i}"
        source = (example["source"].replace("pair",symbol).replace("const 3\n",f"const {rate}\n")
                  .replace("const 5\n",f"const {bias}\n"))
        total = 2*bias & 0xffffffff
        def pair(k):
            return (f"HIAREG01 2 {symbol}\nadd r1 r2\nlit r0 {rate:08x}\nmul r0 r1\n"
                    f"lit r7 {k:08x}\nadd r0 r7\nret\n")
        yield symbol, source, pair(total), pair(total^1)
    # Conditional on the low bit, a deliberately non-leading entry block, two calls.
    for i, op in enumerate(["jump", "select"]):
        for k in (1, 31, 2**32-1):
            name = f"bitcase{i}_{k}"
            intro = f"""hia-asm.v2 hepta.hia.program.v9 conditional
exports({name})
fn inc(x:u32) -> (u32) effects() entry(b0)
block b0(*)
  step:u32 = const {k}
  result:u32 = int.add.wrap(x,step)
  ret(result)
end
fn {name}(x:u32,flag:u32) -> (u32) effects() entry(start)
block tail(y:u32)
  ret(y)
block start(*)
  one:u32 = const 1
  low:u32 = bit.and(flag,one)
  take:bool = compare.eq(low,one)
  a:u32 = call inc(x)
  b:u32 = call inc(x)
  twice:u32 = int.add.wrap(a,b)
"""
            if op == "jump":
                body = "  branch take tail(a) tail(twice)\n"
            else:
                body = "  v:u32 = select(take,a,twice)\n  jump tail(v)\n"
            plan = f"""HIAREG01 2 {name}
lit r7 {k:08x}
add r1 r7
lit r7 00000001
and r2 r7
mov r0 r1
add r0 r1
cmp r2 r7
ceq r0 r1
ret
"""
            yield name, intro+body+"end\n", plan, plan.replace("ceq r0 r1\n","")


def verify(kit):
    sys.path.insert(0, str(kit))
    import client
    from arm_client import get
    outcomes = {}
    with client.Client(kit, kit) as c:
        example = c.description["arm64"]["example"]
        for name, source, good, wrong in cases(example):
            plain = dict(source=source, target=TARGET)
            meta, baseline, before = get(c, EVENT, plain)
            request = dict(plain, proposal=good, objective="text_bytes", minimum_saving=1)
            correct, selected, after = get(c, CHECK, request)
            yes = correct["decision"]
            need(yes["action"] == "Replace" and yes["proof"] == "pure_u32_return"
                 and len(before)-len(after) == yes["saving_bytes"] > 0, (name,yes))
            verdict = yes["verification"]
            need(verdict["calls"] == 2 and verdict["original_machine"]["calls"] == 2, "calls")
            results = {}
            for key, payload in [("counterexample",dict(request, proposal=wrong)),
                                 ("explicit_baseline",dict(request, objective="baseline")),
                                 ("saving_below_threshold",dict(request, minimum_saving=yes["saving_bytes"]+1))]:
                other, kept, code = get(c, CHECK, payload)
                no = other["decision"]
                need(no["action"] == "KeepBaseline" and no["reason"] == key and kept == baseline and code == before,
                     (name, key, no))
                v = no["verification"]
                if key == "counterexample":
                    need(v["expected"] != v["observed"], "counterexample")
                    results["difference"] = [v["arguments"], v["expected"], v["observed"]]
                else:
                    need(v["status"] == "proved", "policy")
                results[key] = no["request_id"]
            outcomes[name] = dict(before=len(before), after=len(after), obj=digest(baseline),
                                  candidate=digest(selected), source=meta["source_sha256"],
                                  verification=verdict, **results)
        extra = dict(example)
        extra["source"] = extra["source"].replace("  a:u32 = call",
            '  ignored:u8 = int.cast(x) {"mode":"wrap"}\n  a:u32 = call')
        unsupported, same, _ = get(c, CHECK, extra)
        need(unsupported["decision"]["action"] == "KeepBaseline" and
             unsupported["decision"]["verification"]["status"] == "unproved", "unhandled opcode")
        ticket = dict(generation=unsupported["generation"], sha256=unsupported["sha256"], area="artifact", offset=0)
        rejects = []
        for tool, item in [(EVENT, dict(plain, target="macOS")), (EVENT, dict(plain,source="{}")),
                           (CHECK, dict(request,minimum_saving=True)), (CHECK,dict(request,proposal=good[:-3])),
                           ("hia_cross_read",ticket)]:
            rejects.append(c.call(tool, item, reject=True)["reason"])
        return dict(cases=outcomes, rejects=rejects, fallback=digest(same), pages=c.pages, tools=len(c.catalog))


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).resolve(strict=True)), sort_keys=True, indent=2))
