# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Require agreement with a HIA machine program before using the pinned M5 trials."""
from struct import pack, unpack
import subprocess

import choices
from choices import (BIND, COMPARE, DESCRIBE, LEAF, PAGE, PROFILE, READ, ROOT,
                     Refusal, digest, need)
from backend import ENV, limits


def catalog():
    tools = choices.catalog()
    slot = next(t for t in tools if t["name"]==PROFILE)
    slot["description"] += " HIA recomputes the decision from paired integer times."
    return tools


def encode(rounds, index, margin):
    blocks = [pack("<8sQ",b"HIATRL01",margin)]
    need(len(rounds)==2,"batches")
    for rows in rounds:
        need(len(rows)==192,"trials")
        for group in (rows[:96],rows[96:]):
            for link in range(4):
                samples = [r[5][index] for r in group if r[2]==link]
                need(len(samples)==24,"balance")
                for trial,_,_,prior,_ in samples:
                    need(0<trial<2**32 and 0<prior<2**32,"time")
                    blocks.append(pack("<QII",link,trial,prior))
    return b"".join(blocks)


def verify(reply, meta, wire, image):
    need(len(reply)==152,"reply")
    tag,margin,mask,*counts = unpack("<8s18Q",reply)
    need(tag==b"HIAWIN01" and margin==meta["minimum_ppm"] and mask<16,"header")
    groups = []
    for pair in (meta["primary"],meta["fresh"]):
        need(pair["margin_ppm"]==margin and len(pair["rounds"])==2,"margin")
        need(pair["passed"]==all(r["passed"] for r in pair["rounds"]),"replication")
        groups.extend(pair["rounds"])
    for i,group in enumerate(groups):
        need(counts[4*i:4*i+4]==group["wins"] and bool(mask&(1<<i))==group["passed"],"counts")
    action = "SelectCandidate" if mask==15 else "KeepPrior"
    need(meta["action"]==action,"action")
    return dict(image=image,input_sha256=digest(wire),output_sha256=digest(reply),
                group_mask=mask,counts=counts,action=action)


class Backend(choices.Backend):
    def describe(self):
        info = super().describe()
        info["profile"]["hia_trial"] = dict(image=self.pins["hia-trial"],host="Linux AArch64 via QEMU",
                input="HIATRL01",output="HIAWIN01",required_mask=15,
                disagreement="KeepBaseline",live_benchmark=False)
        return info

    def run_gate(self, wire):
        path = ROOT/"hia-trial"
        need(not path.is_symlink() and digest(path.read_bytes())==self.pins[path.name],"image")
        p = subprocess.run(["/usr/bin/qemu-aarch64",path],input=wire,capture_output=True,
                           preexec_fn=limits,env=ENV,cwd=ROOT,timeout=10)
        need(p.returncode==0 and not p.stderr,"trial")
        return p.stdout

    def choose(self,args):
        obj,info = super().choose(args)
        meta = info["decision"]
        if not meta["used_measurements"]:
            return obj,info
        try:
            name, = info["public"]
            case = self.record["cases"][name]
            wire = encode(self.rounds,case["index"],args["minimum_ppm"])
            rec = verify(self.run_gate(wire),meta,wire,self.pins["hia-trial"])
            pin = case["alternative"] if rec["action"]=="SelectCandidate" else case["prior"]
            need(info["sha256"]==digest(obj)==pin,"selected_image")
            meta["hia_trial"] = rec
            return obj,info
        except (OSError,subprocess.SubprocessError,ValueError):
            baseline,original = self.emit(args["source"],args["target"])
            need(original["sha256"]==meta["baseline_sha256"],"baseline")
            original["decision"] = dict(action="KeepBaseline",reason="trial_unconfirmed",
                speed_measured=False,used_measurements=False,proof="none",baseline_sha256=original["sha256"],
                baseline_source=original["source_sha256"],context_sha256=args["context_sha256"],
                minimum_ppm=args["minimum_ppm"])
            return baseline,original
