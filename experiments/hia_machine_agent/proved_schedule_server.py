# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Attach independent, per-request Core proofs to the explicit HIA schedule service."""
import asyncio
from contextvars import ContextVar
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import schedule_server as prior
from server import digest, need, wire, Declined
from proof_server import Prover, SCOPE

PINS = {
    "schedule_server.py":"abafff30e00fc79bbf3ac8ee09831f7dc30ba11262002e3d24c9d3538c6eeb88",
    "proof_server.py":"26245c8589e5b3b353ba7e498fff0013e0d2cb9290fc36330bc87f28f84b7677"
}
ACTIVE = ContextVar("scalar_proof_request")


def attest(prover, before, after, ids, plan, target_core, edits):
    """Check only Core bytes, declared order, and the chain of Core identities."""
    need(plan in prior.PLANS,"plan")
    if plan=="ordered":
        need(before==after,"ordered_core")
        order = list(range(len(prover.relation.graph(before).rows)))
        mode = "schedule"
    else:
        order = ids if plan.startswith("schedule") else None
        mode = plan
    evidence = prover.certify(before,after,mode,order)
    start = evidence["before_core_sha256"]
    end = evidence["after_core_sha256"]
    need(target_core==end,"proof_destination")
    expected = [start]
    if plan=="schedule_prune":
        expected.append(evidence["scheduled_core_sha256"])
    if plan!="ordered":
        expected.append(end)
    need(len(edits)+1==len(expected),"edit_count")
    for i,edit in enumerate(edits):
        need(edit["core"]==expected[i] and edit["target"]==expected[i+1],"proof_path")
    if plan.startswith("schedule"):
        need(edits[0]["proof"]["schedule"]==evidence["check"]["order"],"order_receipt")
    return evidence


class Engine(prior.Engine):
    def __init__(self,args,working):
        self.prover = Prover(args.hepta)
        super().__init__(args,working)
        self.identity.update(core_prover=self.prover.identity,
                             proof_adapter=digest(Path(__file__).read_bytes()))

    def check_pins(self):
        super().check_pins()
        for key,pin in PINS.items():
            need(digest((HERE/key).read_bytes())==pin,"proof_service_source")

    def construct(self,raw,ids,plan,limit):
        requested = None if ids is None else list(ids)
        result = super().construct(raw,ids,plan,limit)
        target,edited,_,_,edits = result
        try:
            proof = attest(self.prover,raw,edited,requested,plan,target,edits)
        except (ValueError, TypeError, OSError, KeyError, RecursionError) as exc:
            raise Declined("core_proof_failed") from exc
        context = ACTIVE.get()
        if context["offering"]:
            need(plan not in context["proofs"],"duplicate_proof")
            context["proofs"][plan] = proof
        else:
            need(context["proofs"].get(plan)==proof and "replayed" not in context,"proof_replay")
            context["replayed"] = (plan,proof)
        return result

    def compare(self,args):
        offer,body,kept = super().compare(args)
        ctx = ACTIVE.get()
        ctx["offering"] = False
        need(len(offer["plans"]) == len(ctx["proofs"]),"proof_count")
        for entry in offer["plans"]:
            proof = ctx["proofs"][entry["plan"]]
            need(proof["before_core_sha256"]==offer["base"]["flat_core"]
                 and proof["check"]["source"]==offer["base"]["flat_sha256"]
                 and proof["after_core_sha256"]==entry["core"],"proof_source")
            entry["scalar_proof"] = proof
        visible = {k:v for k,v in offer.items() if k not in ("offer_sha256","choices")}
        checksum = digest(wire(visible))
        choices = [dict(item,offer_sha256=checksum) for item in offer["choices"]]
        return dict(visible,offer_sha256=checksum,choices=choices),body,kept

    def dispatch(self,tool,args):
        ctx = dict(offering=True,proofs={})
        token = ACTIVE.set(ctx)
        try:
            status,result = super().dispatch(tool,args)
            if status=="guide":
                result = dict(result,proof_scope=SCOPE,proof_service=self.prover.identity)
            elif status=="object":
                plan,proof = ctx["replayed"]
                need(plan==result["choice"]["plan"] and proof["check"]["target"]==result["target_sha256"]
                     and proof["after_core_sha256"]==result["target_core"],"reconstructed_core")
                result = dict(result,scalar_proof=proof)
            return status,result
        finally:
            ACTIVE.reset(token)


if __name__=="__main__":
    try:
        args = prior.base.arguments()
        with TemporaryDirectory(prefix="hia-proofs-") as td:
            service = Engine(args,Path(td).resolve())
            if args.transport=="mcp":
                asyncio.run(prior.mcp_stdio(service))
            else:
                prior.base.json_stdio(service)
    except Declined as exc:
        raise SystemExit(str(exc))
