# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise real MCP, Z3 and Lean. A client-only test double covers lost evidence."""
from pathlib import Path
import json
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from guarded import Agent, KIT, TARGETS, digest, require

PLANS = [
    "HIAREG02 2 pair\nadd w0 w0 w1\nadd.lsl w0 w0 w0 1\nadd.i w0 w0 10\nret\n",
    "HIAREG02 2 pair\nadd w9 w1 w0\nlit w2 3\nlit w0 10\nmadd w0 w9 w2 w0\nret\n",
    "HIAREG02 2 pair\nadd w3 w0 w1\nadd w4 w3 w3\nadd w0 w4 w3\nadd.i w0 w0 10\nret\n"
]


def replay(kit,root,lean):
    results = {}
    reverted = {}
    with Agent(kit,root,lean) as agent:
        sample = agent.host.description["leaf"]["example"]
        baseline = {}
        for t in TARGETS:
            trial = dict(sample,target=t,objective="text_bytes",minimum_saving=1)
            base,data = agent.choose(dict(trial,objective="baseline"))
            require(base["reason"]=="explicit_baseline" and base["action"]=="KeepBaseline")
            baseline[t] = digest(data)
            results[t] = []
            for plan in PLANS:
                out,obj = agent.choose(dict(trial,plan=plan))
                require(out["frame_verified"] and out["action"]=="SelectCandidate")
                require(out["baseline"]==baseline[t] and out["artifact"]==digest(obj))
                require(out["frame"]["object"]==digest(obj) and out["frame"]["plan"]==out["plan"])
                results[t].append(dict(frame=out["frame"],core=out["comparison"]["core_sha256"],
                                       comparison=out["comparison"]["request_id"],
                                       saving=out["comparison"]["savings"]))
            for reason,change in (
                ("invalid_plan",dict(plan=PLANS[0].replace("w1","w7"))),
                ("counterexample",dict(plan=PLANS[0].replace(" 10\n"," 11\n"))),
                ("below_threshold",dict(minimum_saving=1048576))):
                out,obj = agent.choose(dict(trial,**change))
                require(out["reason"]==reason and not out["frame_verified"] and obj==data)
                require(out["action"]=="KeepBaseline" and digest(obj)==out["artifact"])
                if reason=="counterexample":
                    counter = out["comparison"]["verification"]
                    require(counter["expected"]!=counter["observed"])
        original = agent.prove
        good = results[t][0]["frame"]
        def timeout(*_):
            raise subprocess.TimeoutExpired("test",0.1)
        tests = {"timeout":timeout,"absent":lambda *_:{}}
        for key in ("model","plan","arity","target","export","object","offset","words","text"):
            tests[key] = lambda *_,k=key:dict(good,**{k:None})
        for key,bad in tests.items():
            agent.prove = bad
            out,obj = agent.choose(dict(trial,plan=PLANS[0]))
            require(not out["frame_verified"] and obj==data and out["action"]=="KeepBaseline")
            require(out["reason"]=="frame_unconfirmed" and out["comparison"]["action"]=="SelectCandidate")
            reverted[key] = digest(obj)
        agent.prove = original
        tool = agent.lean
        agent.lean = root/"no-such-lean-tool"
        out,obj = agent.choose(dict(trial,plan=PLANS[0]))
        require(out["reason"]=="frame_unconfirmed" and obj==data)
        reverted["unavailable"] = digest(obj)
        agent.lean = tool
        out,obj = agent.choose(dict(trial,plan=PLANS[0]))
        require(out["frame"]==good and out["artifact"]==digest(obj))
    return dict(kit=KIT,baseline=baseline,proposals=results,unconfirmed=reverted,
                decisions=dict(checked=15,policy_or_semantics=20,evidence_failed=len(reverted),recovery=1))


if __name__=="__main__":
    print(json.dumps(replay(*(Path(p).resolve(strict=True) for p in sys.argv[1:])),sort_keys=True,indent=2))
