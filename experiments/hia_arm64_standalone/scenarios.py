# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit HIA alternatives and negative controls via a fresh stdio client."""
import json
from pathlib import Path
import sys


def cases(example):
    for i, (rate, bias) in enumerate([(3,5), (0,11), (255,32), (1,1), (17,32), (2**32-1,2**31),
                                      (7,2**31+7), (9,100), (19,6), (4,0)]):
        symbol = "pair" if i == 0 else f"both{i}"
        source = (example["source"].replace("pair",symbol).replace("const 3\n",f"const {rate}\n")
                  .replace("const 5\n",f"const {bias}\n"))
        total = 2*bias & 0xffffffff
        def candidate(value):
            return (example["candidate"].replace("pair",symbol).replace("const 3\n",f"const {rate}\n")
                    .replace("const 10\n",f"const {value}\n"))
        yield symbol,source,candidate(total),candidate(total^1)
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
            candidate = f"""hia-asm.v2 hepta.hia.program.v9 reduced
exports({name})
fn {name}(x:u32,flag:u32) -> (u32) effects() entry(start)
block start(*)
  step:u32 = const {k}
  a:u32 = int.add.wrap(x,step)
  two:u32 = int.add.wrap(a,a)
  one:u32 = const 1
  low:u32 = bit.and(flag,one)
  take:bool = compare.eq(low,one)
  v:u32 = select(take,a,two)
  ret(v)
end
"""
            yield name,intro+body+"end\n",candidate,candidate.replace("select(take,a,two)","select(take,two,a)")


def validate(kit,index):
    sys.path.insert(0,str(kit))
    import client
    from client import check,digest
    with client.Client() as c:
        target = c.description["arm64_platforms"]["targets"][index]
        example = c.description["proposals"]["example"]
        detail = {}

        def read(tool,args):
            info = c.call(client.NAMES[tool],args)
            obj = c.read(info,"artifact")
            text = c.read(info,"text")
            off = info["areas"]["text"]["offset"]
            check(info["target"] == target and not info["artifact_execution"] and
                  obj[off:off+len(text)] == text and not info["decision"]["speed_measured"],"areas")
            return info,obj,text

        count = 0
        for name,source,candidate,wrong in cases(example):
            ordinary,old,before = read("build",dict(source=source,target=target))
            improved,new,after = read("build",dict(source=candidate,target=target))
            test = dict(target=target,source=source,candidate=candidate,objective="text_bytes",minimum_saving=1)
            cases_run = {}
            for key,change in [
                ("text",{}),("object",dict(objective="artifact_bytes")),("stack",dict(objective="stack_bytes")),
                ("unchanged",dict(objective="baseline")),("threshold",dict(minimum_saving=len(before)-len(after)+1)),
                ("wrong",dict(candidate=wrong))]:
                info,selected,text = read("compare",{**test,**change})
                count += 1
                d = info["decision"]
                yes = key in ("text","object","stack")
                check(d["action"] == ("SelectCandidate" if yes else "KeepBaseline")
                      and selected == (new if yes else old) and text == (after if yes else before)
                      and info["source_sha256"] == (improved if yes else ordinary)["source_sha256"],(target,name,key,d))
                proof = d["verification"]
                if key == "wrong":
                    check(proof["status"] == "different" and proof["expected"] != proof["observed"]
                          and d["reason"] == "counterexample","counterexample")
                else:
                    check(proof["status"] == "proved" and d["proof"] == "pure_u32_return"
                          and d["savings"]["text_bytes"] == len(before)-len(after)
                          and d["savings"]["artifact_bytes"] == len(old)-len(new)
                          and d["savings"]["stack_bytes"] > 0 and d["baseline_sha256"] == digest(old)
                          and d["candidate_sha256"] == digest(new),"bytes")
                if key == "text":
                    detail[name] = dict(bytes=d["bytes"],source=digest(old),candidate=digest(new),
                                        checks=proof,actions=cases_run)
                cases_run[key] = d["reason"]
        control = dict(example,target=target)
        for change in [dict(candidate="hia-asm.v2 unfinished\n"),
                       dict(candidate=example["candidate"].replace("pair","other"))]:
            item,obj,_ = read("compare",{**control,**change})
            check(item["decision"]["action"] == "KeepBaseline" and digest(obj)==detail["pair"]["source"],"bad proposal")
        for change in [dict(target="cli"),dict(minimum_saving=True),dict(objective="time"),dict(other=1)]:
            c.call(client.NAMES["compare"],{**control,**change},reject=True)
        check(len(detail)==16 and count==96,"tests")
        return dict(target=target,pages=c.pages,verified_calls=count,
                    cases=detail,controls=6,programs_executed=False)


if __name__ == "__main__":
    print(json.dumps(validate(Path(sys.argv[1]).resolve(strict=True),int(sys.argv[2])),sort_keys=True,indent=2))
