# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Recompute the paired binding census via the public stdio tool."""
from collections import Counter
import json
from pathlib import Path
import re
import sys

kit,root,base,extra,ledger = [Path(p).resolve(strict=True) for p in sys.argv[1:6]]
group = sys.argv[6]
sys.path.insert(0,str(kit))
import client
import binding
import backend

need = client.check
pin = client.pinned
digest = client.digest
d = root/"experiments"
expected = json.loads(pin(d/"hia_arm64_entry_binding/results.json",
                         "4d14707ccc0fd3b27b54cc7e2e97fe796d6132814592820f5bd602a8149a9829"))[group]


def inputs():
    if group == "hepta":
        index = json.loads(pin(d/"hia_arm64_source_single/results.json",
                              "eb82c01329aa63f038e86069c57a12992d14a3052b9625f3110888428a744725"))["cases"]
        region = pin(d/"hia_arm64_regions/result.jsonl",
                     "bccb4b96002c5418bd3cb95cc5cb07977761613a3c58830b80f4661b5987db12")
        return [(root/r["path"],r["source"],index[r["path"]]["object"])
                for r in map(json.loads,region.splitlines()) if r["group"] == "tree"]
    data = pin(ledger,"ded3dab02a31689924cc2c9dac07c697f7faf59093cdc461469a680cbb73eae9")
    rows = list(map(json.loads,data.splitlines()))
    need(len(rows) == 796 and [i for i,r in enumerate(rows) if not r.get("object")] == [237,241],"fragments")
    return [((base if i < 791 else extra)/r["path"],r["source"],r["object"])
            for i,r in enumerate(rows) if r.get("object")]


def controls(c):
    desc = c.description["arm64_entry"]
    example = desc["example"]
    need(desc["name"] == backend.BIND and desc["binder"] == binding.TOOL,"description")
    probe = c.call(backend.BIND,example)
    need(probe["original_sha256"] == binding.TEST_OBJECT and probe["public"] == ["hia_probe"],"probe")
    c.read(probe,"artifact")
    c.read(probe,"text")
    changes = [dict(entry="f1"),dict(alias="probe"),dict(alias="hia_bad-name"),dict(alias="hia_"+"w"*60),
               dict(available_stack=8388607),dict(available_stack=True),dict(available_stack=1<<53),
               dict(original_sha256="0"*64),dict(target="aarch64-linux-android"),dict(extra=1),
               dict(source=example["source"]+"\n")]
    for change in changes:
        c.call(backend.BIND,{**example,**change},reject=True)
    c.call(client.READ,dict(generation=probe["generation"],sha256=probe["sha256"],
                            area="artifact",offset=0),reject=True)
    return len(changes)+1


def main():
    rows = inputs()
    types = Counter()
    held = []
    objects = set()
    bound = 0
    total = 0
    original_bytes = 0
    functions = 0
    words = 0
    with client.Client(kit,kit) as c:
        tests = controls(c)
        begin = c.pages
        for path,src,stamp in rows:
            data = pin(path,src)
            args = dict(target=backend.five.TARGETS[0],source=data.decode())
            original = c.call(backend.LINUX,args)
            need(original["sha256"] == stamp and original["source_sha256"] == src,"original object")
            args.update(entry="f0",alias="hia_test_entry",available_stack=binding.STACK,original_sha256=stamp)
            kind = binding.profile(data)
            if not kind:
                c.call(backend.BIND,args,reject=True)
                header = data.partition(b"\n")[2].partition(b"\n")[0]
                other = re.match(rb"fn \w+\(\w+:readbuf,\w+:mutbuf,\w+:mutbuf\) -> \(u32\)",header)
                kind = "public" if original["exports"] else "other-name" if other else "other-abi"
                held.append((src,stamp,kind,""))
            else:
                info = c.call(backend.BIND,args)
                obj = c.read(info,"artifact")
                text = c.read(info,"text")
                need(info["target"] == backend.five.TARGETS[0] and info["profile"] == kind and info["public"] == ["hia_test_entry"]
                     and info["exports"] == 1 and original["exports"] == 0 and info["source_sha256"] == src
                     and info["original_sha256"] == stamp and info["sha256"] == digest(obj) != stamp
                     and info["binder_sha256"] == binding.TOOL and not info["program_proved"]
                     and not info["artifact_execution"] and not info["stack_measured"]
                     and 0 < info["stack_bound"] <= info["available_stack"] == binding.STACK
                     and info["cumulative_arena_bytes"] == (4194288 if kind == "owned" else None)
                     and info["areas"]["text"] == original["areas"]["text"]
                     and text == obj[64:64+len(text)] and original["functions"] == info["functions"],path.name)
                bound += 1
                total += len(obj)
                words += len(text)//4
                functions += info["functions"]
                original_bytes += original["areas"]["artifact"]["bytes"]
                objects.add(info["sha256"])
                held.append((src,stamp,kind,info["sha256"]))
            types[kind] += 1
        report = dict(checked=len(rows),eligible=bound,derived_bytes=total,groups=dict(types),
                      original_bytes=original_bytes,distinct_alias_objects=len(objects),
                      checked_words=words,checked_functions=functions,
                      ordered=digest(json.dumps(held,separators=(",",":")).encode()))
        for key,value in report.items():
            need(value == expected[key],(key,value,expected[key]))
        report.update(corpus=group,controls=tests,object_pages=c.pages-begin,tools=len(c.catalog),
                      executed=False,refused=len(rows)-bound)
        print(json.dumps(report,sort_keys=True,indent=2))


if __name__ == "__main__":
    main()
