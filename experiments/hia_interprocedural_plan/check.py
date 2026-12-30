# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed examples. The native runner is separate and requires pre-recorded object identities."""
from copy import deepcopy
import json
from pathlib import Path
import random
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import planner
from planner import require


def incorrect(offer,first):
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    from hepta.hia_program import verify_program
    bad = deepcopy(offer)
    data = assemble_program(offer["context"]).as_dict()
    data["functions"][0]["blocks"][0]["term"]["values"] = [first]
    bad["context"] = render_assembly(verify_program(data))
    return bad


def oracle(name,args):
    a,*rest = args
    if name=="work":
        return (a+1)&0xffffffff
    b,*tail = rest
    if name=="unmask":
        return (a+b)&0xffffffff
    if name=="bias":
        return (b+13)&0xffffffff
    c, = tail
    if name=="sweep":
        return a|b
    if name=="polynomial":
        return b^c
    return (a^c) if name=="credit" else c


def reference(core,row):
    from hepta.hia_program_runtime import execute_program
    result = execute_program(core,core.as_dict()["exports"][0],row)
    require(result["status"]=="returned","source VM")
    value, = result["values"]
    return value


def negatives(source,offer,env,root):
    from hepta.hia_agent_assembly import assemble_program
    from rules import check,Different
    core,binding = source
    first = core.as_dict()["functions"][0]["params"][0]["name"]
    changed = incorrect(offer,first)
    try:
        check(core,binding["lock_sha256"],changed)
    except Different as exc:
        witness = exc.example
        args = witness["arguments"]
        altered = assemble_program(changed["context"])
        require(reference(core,args)==witness["left"]!=witness["right"]==reference(altered,args),
                "concrete semantic difference")
    else:
        raise ValueError("accepted different return")

    invalid = []
    def reject(name,bad,original=source):
        try:
            check(original[0],original[1]["lock_sha256"],bad)
        except ValueError:
            invalid.append(name)
            return
        raise ValueError("accepted "+name)
    reject("changed_core_pin",dict(offer,core_sha256="0"*64))
    reject("dropped_sites",dict(offer,steps=[]))
    wrong = deepcopy(offer)
    wrong["steps"][0]["sites"][0]["callee"]="unknown"
    reject("wrong_target",wrong)
    reject("local_inlining",dict(offer,local=offer["flat"]))
    reject("changed_export",dict(offer,context=offer["context"].replace("exports(","exports(absent,",1)))
    # A comment-only source update changes the package lock but preserves the semantic Core.
    app = root/"src/app.hepta"
    raw = app.read_bytes()
    try:
        app.write_bytes(raw+b"# revision\n")
        again = planner.resolve(root,env)
        require(again[0].sha256==core.sha256 and again[1]["lock_sha256"]!=binding["lock_sha256"],
                "source lock")
        reject("stale_source_bytes",offer,again)
    finally:
        app.write_bytes(raw)
    require(planner.resolve(root,env)[1]==binding,"restored exact package")
    return dict(rejected=invalid,different=witness)


def changed_context(source,offer,env,root):
    """Same helper, different real package input. Rebind the old simplification to the new proof."""
    from hepta.hia_agent_assembly import assemble_program
    from rules import check,propose,Different
    app = root/"src/app.hepta"
    raw = app.read_bytes()
    counterexamples = []
    try:
        for x in (1,2,37):
            app.write_bytes(raw.replace(b"const 0",f"const {x}".encode()))
            new,identity = planner.resolve(root,env)
            require(new.sha256!=source[0].sha256,"new specialization context")
            correct = propose(new,identity["lock_sha256"])
            check(new,identity["lock_sha256"],correct)
            wrong = dict(correct,context=offer["context"])
            try:
                check(new,identity["lock_sha256"],wrong)
            except Different as exc:
                answer = exc.example
                other = assemble_program(wrong["context"])
                row = answer["arguments"]
                require(reference(new,row)==answer["left"]!=answer["right"]==reference(other,row),
                        "context counterexample")
                counterexamples.append(dict(x=x,witness=answer))
            else:
                raise ValueError("inappropriate specialization accepted")
    finally:
        app.write_bytes(raw)
    require(planner.resolve(root,env)[1]==source[1],"restore package")
    return counterexamples


def main():
    work = Path(sys.argv.pop(1)).resolve()
    work.mkdir(mode=0o700)
    opt,env = planner.start()
    from samples import package,CASES
    from rules import propose
    client = planner.Policy(env)
    reports,pins = {},[]
    try:
        for name in CASES:
            root = work/name
            package(name,root,env.native)
            source = planner.resolve(root,env)
            core,binding = source
            offer = propose(core,binding["lock_sha256"])
            (work/(name+".json")).write_text(json.dumps(offer,sort_keys=True,separators=(",",":"))+"\n")
            report,objects = planner.lower(env,source,offer,client)
            require(report["proof"]["symbol"]==name,"name")
            arity = report["proof"]["arity"]
            rng = random.Random(73857)
            rows = [[v]*arity for v in (0,1,0x7fffffff,0x80000000,0xffffffff)]
            rows.extend([[rng.getrandbits(32) for _ in range(arity)] for _ in range(123)])
            for args in rows:
                require(reference(core,args)==oracle(name,args),"source oracle")
            decision = planner.select(report,objects)
            for item in (planner.select(report,objects,max_text=1),planner.select(report,objects,rollback=True)):
                require(item["active"]=="original" and item["active_sha256"]==planner.digest(objects["original"]),
                        "fallback")
            report.update(selected=decision["active"],controls=negatives(source,offer,env,root),vm_inputs=len(rows))
            if name=="polynomial":
                report["changed_context"] = changed_context(source,offer,env,root)
            reports[name] = report
            for tag,raw in objects.items():
                file = f"{tag}_{name}.o"
                (work/file).write_bytes(raw)
                pins.append(f"{planner.digest(raw)}  {file}\n")
    finally:
        count = client.close()
    (work/"objects.sha256").write_text("".join(pins))
    print(json.dumps(dict(rpc=count,reports=reports),sort_keys=True,indent=2))


if __name__=="__main__":
    main()
