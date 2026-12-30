# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Use the existing Runtime return-value models on actual MCP pages. Optional verifier client."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from client import Client, digest, pinned, check, IMAGE

FILES = {
    "hia_flow_policy/flow_core.py":"dcbc38df903dab31aad14046e54844db035911a34bde21bfd8d8c8324b46baf4",
    "hia_flow_policy/flow_machine.py":"c95fafea3644183cb24b503733833dda2b85388f50f3a3e7ead59bce16869d35",
    "hia_flow_policy/fixtures.json":"fccbfc4c232355bdcf41f65286e91e8d74374e4a2e1c7441d34bd1c89606901c",
    "hia_x64_policy/machine.py":"a9efc051845025f717f3fb246e0535a21d3cb8c5a43e52e1200b6147a51c63eb"}


def spelling(raw):
    pieces = []
    for i, line in enumerate(raw.splitlines()):
        head, quote, tail = line.partition('"')
        if i:
            pieces.append("\r\n" if i%2 else "\n")
        pieces.append(head.replace(" ","\t")+quote+tail)
    return "\t\n"+"".join(pieces)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("root","runtime","home"):
        p.add_argument("--"+name,type=lambda x:Path(x).resolve(strict=True),required=True)
    p.add_argument("--python",type=Path,default=Path(sys.executable))
    p.add_argument("--stdin", action="store_true", help="check a single UTF-8 program instead of the fixtures")
    args = p.parse_args()
    raw = {k:pinned(args.runtime/k,v) for k,v in FILES.items()}
    fixtures = json.loads(raw["hia_flow_policy/fixtures.json"])
    if args.stdin:
        source = sys.stdin.buffer.read(16385)
        check(0 < len(source) <= 16384, "verifier source bound")
        fixtures = {"input":source.decode("utf-8")}
    sys.path[:0] = [str(args.root),str(args.runtime/"hia_flow_policy"),str(args.runtime/"hia_x64_policy")]
    import z3 as z
    from hepta.hia_agent_assembly import render_assembly
    from flow_core import Flow
    from flow_machine import decode_flow

    def verdict(machine, model):
        solver = z.SolverFor("QF_BV")
        solver.set(timeout=10000)
        solver.add(machine != model)
        return str(solver.check())

    cases = {}
    with Client(args.root,args.home,python=args.python) as c:
        for label,source in fixtures.items():
            flow = Flow(source)
            words = [z.BitVec("word_"+str(i),64) for i in range(flow.arity)]
            try:
                model = flow.evaluate(words)
            except ValueError as exc:
                if args.stdin:
                    raise ValueError("outside acyclic Core model") from exc
                check(label=="loop" and "cycle" in str(exc), "unexpected verifier refusal")
                cases[label] = {"status":"outside_model","reason":"cycle"}
                continue
            receipt,obj,code = c.fetch(dict(mode="elf",source=source))
            v1 = spelling(render_assembly(flow.verified))
            check(Flow(v1).verified.canonical_bytes==flow.verified.canonical_bytes,"spelling Core")
            meta,other,second = c.fetch(dict(mode="elf",source=v1))
            check(other==obj and second==code and (args.stdin or meta["source_sha256"]!=receipt["source_sha256"]),
                  "spelling bytes")
            machine,_,profile = decode_flow(obj,flow.symbol,words)
            check(profile["text_bytes"]==len(code),"different text region")
            answer = verdict(machine,model)
            control = verdict(machine,model^1)
            check(answer=="unsat" and control=="sat","undecided or inconsistent")
            cases[label] = dict(status="checked", different=answer, flipped_bit_different=control,
                                source_sha256=receipt["source_sha256"],v1_whitespace_sha256=meta["source_sha256"],
                                object_sha256=digest(obj),text_sha256=digest(code),core_sha256=digest(flow.verified.canonical_bytes),
                                arity=flow.arity,profile=profile)
        check(sum(x["status"]=="checked" for x in cases.values())==(1 if args.stdin else 4) and not c.conn.stderr(), "coverage")
        print(json.dumps(dict(image=IMAGE,results=cases,scope="single exported pure acyclic u32 return only",
                              pages=c.pages,rpc_requests=c.conn.counter,z3=z.get_version_string(),
                              application_outputs_executed=False),sort_keys=True,indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, AssertionError, UnicodeError) as error:
        print(json.dumps({"status":"unverified","reason":str(error)[:240]}),file=sys.stderr)
        raise SystemExit(2)
