# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the public stdio protocol and verify tickets without executing objects."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LIVE = "hia_cross_verify_proposal"


def need(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(raw):
    return sha256(raw).hexdigest()


def replay(h, home):
    exp = h/"experiments"
    sys.path[:0] = [str(HERE.parent/"hia_cross_mcp"),
                    str(exp/"hia_win64_coff"), str(exp/"hia_portable_flow"),
                    str(exp/"hia_win64_source"), str(exp/"hia_register_x64"),str(h),str(home)]
    from client import Client, PLAN, READ, ASSEMBLE
    from proposals import proposals
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    rows = {x["name"]:x for x in json.loads((home/"book.json").read_bytes())["cases"]}
    need(len(rows)==33, "ledger")
    summary = Counter()
    bindings = sha256()
    seen = set()

    with Client(home,home) as c:
        desc = c.description["verify_proposal"]
        need(LIVE in c.catalog and len(c.catalog)==6 and desc["name"]==LIVE, "catalog")
        targets = desc["targets"]
        need(targets == ["x86_64-unknown-linux-gnu","aarch64-unknown-linux-gnu",
                         "aarch64-linux-android","arm64-apple-macos13","arm64-apple-ios16.0",
                         "x86_64-pc-windows-msvc"], "scope")
        extra = targets[2:5]
        need(desc["additional_targets"]==extra,"extension")
        need(c.catalog[LIVE]["inputSchema"]["properties"]["target"]["enum"]==targets,"enum")

        def compare(req,expected,proof=True):
            meta,obj,text = c.fetch(req,live=True)
            choice = meta["decision"]
            need(choice["reason"]==expected and len(text)==meta["areas"]["text"]["bytes"]
                 and (choice["proof"]=="live_u32_return")==proof,(req["target"],req["source"][:70],choice))
            need(choice["action"] == ("Replace" if expected == "verified_text_reduction" else "KeepBaseline"),
                 "selection")
            if proof:
                seen.add(choice["solver"])
            fields = [meta["source_sha256"],choice["native_receipt_sha256"],choice["proof_input_sha256"],
                      choice["proposal_sha256"],digest(obj),digest(text)]
            for item in fields:
                bindings.update(bytes.fromhex(item))
            summary[expected] += 1
            return meta

        for i,(src,plan,_) in enumerate(proposals(exp/"hia_register_x64")):
            if plan is None:
                continue
            name = plan.splitlines()[0].decode().split()[-1]
            ref = rows.pop(name)
            v1 = render_assembly(assemble_program(src).as_dict()).encode()
            for k,target in enumerate(targets):
                raw = src if (k+i)%2 else v1
                req = dict(target=target,objective="text_bytes",minimum_saving=1,
                           source=raw.decode(),proposal=plan.decode())
                prior = ref["targets"][targets[1] if target in extra else target]
                replace = prior["flow_text"]>prior["reg_text"]
                record = compare(req, "verified_text_reduction" if replace else "saving_below_threshold")
                dec = record["decision"]
                need(dec["candidate_text"]==prior["reg_text"] and dec["baseline_text"]==prior["flow_text"],
                     "text size")
                if target in extra:
                    need(dec["reference_elf_sha256"]==prior["reg"],"register ELF")
                    need(dec["candidate_emitter_sha256"]==desc["extra_register_image"],"emitter")
                    summary["additional_targets"]+=1
                if target not in extra or target==extra[0]:
                    need(dec["baseline_sha256"]==prior["flow"] and dec["candidate_sha256"]==prior["reg"],
                         "offline cross-check")
                if "receipt" in prior:
                    need(dec["native_receipt_sha256"]==prior["receipt"], "Linux receipt")
                summary["reference"] += 1
                summary["reference_replace"] += int(replace)
        need(not rows and summary["reference"]==198 and summary["additional_targets"]==99, "full ledger")

        demo=json.loads((home/"example.json").read_bytes())
        for target in targets:
            req = {**demo,"target":target}
            if target in extra:
                c.call(PLAN,req,reject=True)
                summary["offline_scope_rejected"]+=1
                orig=c.call(ASSEMBLE,dict(mode="flow",source=req["source"],target=target))
            else:
                orig = c.call(PLAN,req)
                need(orig["decision"]["reason"]=="unlisted_source", "expected new source")
            good = compare(req,"verified_text_reduction")
            saved = good["decision"]["saving_bytes"]
            compare({**req,"objective":"baseline"},"explicit_baseline")
            compare({**req,"minimum_saving":saved+1},"saving_below_threshold")
            wrong = {**req,"proposal":req["proposal"].replace("add r0 r2","sub r0 r2")}
            bad = compare(wrong,"different_return",False)
            proof = bad["decision"]["witness"]
            a,b = proof["u32_arguments"]
            need(proof["comparison"]=="core_vs_proposal" and proof["observed"]==(a*3+b)%2**32
                 and proof["expected"]==(a*3-b)%2**32 and proof["observed"]!=proof["expected"]
                 and bad["sha256"]==orig["sha256"],"witness replay")
            need(compare(req,"verified_text_reduction")["sha256"]==good["sha256"],"repair")
            summary["repaired"]+=1
            for factor in (0,1,7,127,257,65537,2147483649,4294967295):
                source=req["source"].replace("const 3","const "+str(factor))
                plan=(f"HIAREG01 2 context_scale\nlit r0 {factor:08x}\nmul r0 r1\nadd r0 r2\nret\n")
                case={**req,"source":source,"proposal":plan}
                compare(case,"verified_text_reduction")
                summary["new_constants"]+=1

        prior = compare(demo,"verified_text_reduction")
        ticket = dict(generation=prior["generation"],sha256=prior["sha256"],area="text",offset=0)
        for change in (dict(target="unsupported-abi"),dict(minimum_saving=False),
                       dict(minimum_saving=0),dict(source="!"),dict(source="hia-asm.v2 "+" "*65536),
                       dict(proposal="HIAREG01 1 context_scale\nmov r0 r1\nret\n"),
                       dict(proposal=demo["proposal"].replace("context_scale","other")),
                       dict(proposal=demo["proposal"].replace("r1","r8")),
                       dict(proof="proved"),dict(objective="speed")):
            c.call(LIVE,{**demo,**change},reject=True)
            need(c.call(READ,ticket,reject=True)["reason"]=="no_artifact","stale")
            summary["rejected"]+=1
        c.call(LIVE,{k:v for k,v in demo.items() if k!="proposal"},reject=True)
        summary["rejected"]+=1
        need(len(seen)==1,"solver changed")
        print("solver",next(iter(seen)),file=sys.stderr)
        return dict(summary=summary,bindings=bindings.hexdigest(),pages=c.pages,application_execution=False)


if __name__ == "__main__":
    print(json.dumps(replay(*(Path(t).resolve(strict=True) for t in sys.argv[1:])),indent=2,sort_keys=True))
