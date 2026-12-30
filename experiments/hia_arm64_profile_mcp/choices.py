# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Select from two explicit proved schedules only inside the recorded M5 context."""
import json

from plugin import (BIND,COMPARE,DESCRIBE,LEAF,PAGE,READ,ROOT,Refusal,digest,need)
import plugin
import policy

PROFILE = "hia_arm64_profile_choice"


def catalog():
    tools = plugin.catalog()
    fields = next(t for t in tools if t["name"]==LEAF)["inputSchema"]["properties"]
    args = dict(source=fields["source"],target=fields["target"],prior=fields["plan"],plan=fields["plan"],
                context_sha256=dict(type="string",pattern="^[0-9a-f]{64}$"),
                minimum_ppm=dict(type="integer",minimum=50000,maximum=999999))
    tools.append(dict(name=PROFILE,description="Compare two explicit HIAREG02 plans. Require both returns "
                      "and the recorded context. Independent timing rounds can veto selection.",
                      inputSchema=dict(type="object",properties=args,required=list(args),additionalProperties=False)))
    return tools


class Backend(plugin.Backend):
    def __init__(self,pins):
        super().__init__(pins)
        self.record = json.loads((ROOT/"contexts.json").read_bytes())
        self.rounds = [policy.validate((ROOT/(tag+'.jsonl')).read_bytes(),meta,seeds)
                       for tag,meta,seeds in zip(('primary','fresh'),self.record['builds'],
                                                  (policy.PRIMARY,policy.FRESH))]
        self.evidence = pins["contexts.json"]

    def describe(self):
        info = super().describe()
        ctx = self.record
        example = dict(ctx["example"],context_sha256=self.evidence)
        info["profile"] = dict(name=PROFILE,context_sha256=self.evidence,example=example,
            machine=ctx["hardware"],contract=ctx["contract"],primary_seeds=ctx["primary"],
            fresh_seeds=ctx["fresh"],evidence=ctx["records"],cases=sorted(ctx["cases"]),
            limits="A replay of one declared environment and exact source and plans. Cannot identify your "
                   "device or measure a new program. Reject unverified deployments. Every result is data only.")
        return info

    def choose(self,args):
        source,target = args["source"],args["target"]
        obj,base = self.emit(source,target)
        initial = base["sha256"]
        stamp = args["context_sha256"]
        meta = dict(action="KeepBaseline",reason="context_mismatch",speed_measured=False,
                    baseline_sha256=initial,baseline_source=base["source_sha256"],context_sha256=stamp,
                    minimum_ppm=args["minimum_ppm"],proof="none",used_measurements=False)
        base["decision"] = meta
        if stamp!=self.evidence or target!=self.record["hardware"]["target"]:
            return obj,base
        meta["reason"] = "unregistered_source"
        if base["exports"]!=1:
            return obj,base
        name, = base["public"]
        case = self.record["cases"].get(name)
        if not case or (base["source_sha256"],initial)!=(case["source"],case["original"]):
            return obj,base
        common = dict(target=target,source=source,objective="text_bytes",minimum_saving=1)
        meta["reason"] = "prior_unverified"
        if digest(args["prior"].encode()) != case["prior_text"]:
            return obj,base
        old,prior = self.propose(dict(common,plan=args["prior"]))
        if not self.match(prior,initial,case["prior"]):
            return obj,base
        meta.update(action="KeepPrior",reason="unregistered_plan",proof="pure_u32_return",
                    prior_sha256=prior["sha256"],prior_proof=prior["decision"])
        prior["decision"] = meta
        if digest(args["plan"].encode())!=case["plan_text"]:
            return old,prior
        if case["prior"]==case["alternative"]:
            meta["reason"] = "identical"
            return old,prior
        candidate,new = self.propose(dict(common,plan=args["plan"]))
        if not self.match(new,initial,case["alternative"]):
            meta["reason"] = "proposal_unverified"
            return old,prior
        meta.update(proposal_proof=new["decision"],proposal_sha256=new["sha256"],used_measurements=True)
        results = [policy.evaluate(r,case["index"],args["minimum_ppm"]) for r in self.rounds]
        meta["primary"],meta["fresh"] = results
        if not results[0]["passed"]:
            meta["reason"] = "threshold_not_met"
        elif not results[1]["passed"]:
            meta["reason"] = "not_replicated"
        else:
            need(case["replicated"],"decision_inconsistency")
            meta.update(action="SelectCandidate",reason="measured_context")
            new["decision"] = meta
            return candidate,new
        return old,prior

    @staticmethod
    def match(entry,initial,pin):
        d = entry["decision"]
        return (entry["sha256"]==pin and d["action"]=="SelectCandidate"
                and d["baseline_sha256"]==initial and d["proof"]=="pure_u32_return"
                and d["verification"]["status"]=="proved")
