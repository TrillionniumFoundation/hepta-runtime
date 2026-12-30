# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Clean stdio session. Compare with direct HIA bytes, never load objects."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
IMAGE = "0509d9849004970579408c8db52c07ac2cabf01924055b1827ee94ee96213d60"
BOOK = "625d218810ba852fd3f85c40a84252253ca7c5dbbe574333f1004452fe92eaf3"
CLIENT = "2463bf43efef36e8ac30127d8e60c6515a7d8bab28df53fa94bece51c17975ea"


def need(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(raw):
    return sha256(raw).hexdigest()


def run(root, home):
    exp = root / "experiments"
    sys.path[:0] = [str(home), str(HERE), str(root)] + [str(exp / ("hia_"+d)) for d in (
        "win64_source", "win64_coff", "portable_flow", "register_x64")]
    need(digest((home/"client.py").read_bytes()) == CLIENT, "client identity")
    import client
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    from proposals import proposals
    raw = (HERE/"book.json").read_bytes()
    need(digest(raw) == BOOK, "ledger")
    items = {r["name"]:r for r in json.loads(raw)["cases"]}
    calls, decisions, cases = Counter(), Counter(), sha256()
    records = []

    with client.Client(home,home) as c:
        d = c.description
        need(d["plan"]["sha256"] == BOOK and d["assembler_sha256"] == IMAGE, "identity")
        targets = d["catalog"]["profiles"]["flow"]
        need(len(targets) == 6 and len(c.catalog) == 5 and d["plan"]["targets"] ==
             [targets[0],targets[1],targets[-1]], "discovery")

        def capture(args):
            m, obj, code = c.fetch(args)
            need(m["areas"]["text"]["bytes"] == len(code), "object text")
            cases.update(bytes.fromhex(m["source_sha256"]+m["wire_sha256"]+m["sha256"]))
            calls[m["mode"]] += 1
            if "objective" in args:
                decisions[m["decision"]["reason"]] += 1
            return m, obj, code

        def refuse(name, args):
            reply = c.call(name, args, True)
            calls["rejected"] += 1
            return reply["reason"]

        def page(m):
            return {"generation":m["generation"],"sha256":m["sha256"],"area":"artifact","offset":0}

        def query(q, term=None):
            calls["lookup"] += 1
            params = dict(query=q)
            if term is not None:
                params["term"] = term
            return c.call(client.LOOKUP, params)["result"]

        guide = query("help")
        starter = query("demo")
        need(starter == guide["example"] == d["example"]["source"], "guide")
        need(query("near","int.add.warp") == ["int.add.wrap"] and
             "buffer.copy" in query("find","buffer.c"), "query")
        for key in guide["opcodes"]:
            need(query("spec",key), key)
        samples = {"flow":starter, "buffer":(exp/"hia_portable_buffer/sum.hepta").read_text(),
                   "mutable":(exp/"hia_portable_mutable/prefix.hepta").read_text(),
                   "rollback":(exp/"hia_portable_mutable/prefix.hepta").read_text()}
        selected = {}
        for target in targets:
            for mode, source in samples.items():
                m, obj, code = capture(dict(target=target, mode=mode, source=source))
                frame = (mode+" "+target+"\n"+source).encode()
                other = subprocess.check_output([home/"hia-cross"], input=frame, timeout=15,
                                                env={"PATH":"", "LC_ALL":"C"})
                need(obj == other, (mode, target))
                selected[mode] = digest(obj)
            need(selected["mutable"] != selected["rollback"], "write visibility")
        for source, plan, origin in proposals(exp/"hia_register_x64"):
            name = plan.splitlines()[0].split()[2].decode()
            row = items.pop(name)
            need(digest(source) == row["v2"] and plan.decode() == row["plan"], name)
            v1 = render_assembly(assemble_program(source).as_dict())
            need(digest(v1.encode()) == row["v1"], "long spelling")
            for target in d["plan"]["targets"]:
                expect = row["targets"][target]
                args = dict(source=source.decode(),target=target,objective="text_bytes",minimum_saving=1)
                m, obj, code = capture(args)
                small = expect["reg_text"] < expect["flow_text"]
                key = "reg" if small else "flow"
                need(m["mode"] == key and digest(obj) == expect[key] and
                     len(code) == expect[key+"_text"], "size choice")
                info = m["decision"]
                need(info.get("native_receipt_sha256") == expect.get("receipt"), "bound receipt")
                m2, v1obj, _ = capture(dict(args,source=v1,proposal=plan.decode()))
                need(v1obj == obj and m2["mode"] == key, "exact proposed plan")
                m3, base, _ = capture(dict(args,objective="baseline"))
                need(m3["mode"] == "flow" and digest(base) == expect["flow"], "restored")
                records.append(dict(name=name,target=target,baseline=expect["flow_text"],
                                    selected=len(code),action=info["action"]))
        need(not items and len(records) == 99, "full ledger")

        example = d["plan_example"]
        m, best, _ = capture(example)
        need(m["decision"]["action"] == "Replace", "sample plan")
        for args, reason in [
            (dict(example,minimum_saving=1048576),"saving_below_threshold"),
            (dict(example,proposal=m["decision"]["plan"].replace("add","sub")),"unlisted_proposal"),
            (dict(example,source=starter),"unlisted_source")]:
            baseline, original, _ = capture(args)
            need(baseline["decision"]["reason"] == reason and best != original, reason)
        need(refuse(client.READ,page(m))=="stale", "stale generation")
        for bad in (dict(example,objective="time"),dict(example,minimum_saving=True),
                    dict(example,minimum_saving=0),dict(example,proposal="wrong"),
                    dict(example,source=""),dict(example,source="filename.hepta"),
                    dict(example,target=targets[3]),dict(example,profile={"trust":True})):
            refuse(client.PLAN,bad)
        need(refuse(client.READ,page(baseline))=="no_artifact", "failed attempts clear ticket")
        for bad in (dict(d["example"],mode="reg"),dict(d["example"],target="unknown"),
                    dict(d["example"],mode="buffer"),dict(d["example"],source="demo"),
                    dict(d["example"],source=starter.replace("wrap","warp"))):
            refuse(client.ASSEMBLE,bad)
        for bad in (dict(query="find"),dict(query="help",term="a"),dict(query="spec",term="unknown")):
            refuse(client.LOOKUP,bad)
        totals = {}
        for target in d["plan"]["targets"]:
            subset = [r for r in records if r["target"] == target]
            totals[target] = dict(base=sum(r["baseline"] for r in subset),
                                  chosen=sum(r["selected"] for r in subset),
                                  smaller=sum(r["action"] == "Replace" for r in subset))
        return dict(tools=sorted(c.catalog), calls=calls, choices=decisions, text_bytes=totals,
                    pairs=len(records), pages=c.pages, ledger=cases.hexdigest(),
                    assembler=IMAGE, proofs=BOOK, executed_artifacts=False, network=False)


if __name__ == "__main__":
    print(json.dumps(run(*(Path(p).resolve(strict=True) for p in sys.argv[1:])),indent=2,sort_keys=True))
