# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Private stdio kit. Inputs select a pinned case, never machine code or timing claims."""
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import resource
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
DESCRIBE = "hia_simd_guide"
CONDITION = "hia_condition_choice"
CHOICE = "hia_simd_context_choice"
READ = None
CPU, ABI, OS = "Apple M5", "arm64-apple-macos13", "Darwin 25.6.0"
KEYS = ("mix", "exchange", "logic", "saturate", "z")
MODES = ("batch", "batch_close")
LAYOUTS = ("base", "tail1", "tail2", "tail3", "offset", "small", "tail7", "tail11", "tail15")
PROFILES = ("legacy", "single", "block")
REASONS = ("reviewOnly", "textBudget", "trainingResolution", "trainingMargin",
           "holdoutResolution", "holdoutMargin", "verification")
SCORES = ("train2", "train4", "hold2", "hold4")


class Refusal(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Refusal(why)


def digest(b):
    return sha256(b).hexdigest()


def catalog():
    def enum(*vals):
        return dict(type="string", enum=list(vals))

    def integer(lo, hi):
        return dict(type="integer", minimum=lo, maximum=hi)

    def tool(name, note, props):
        return dict(name=name, description=note, inputSchema=dict(type="object", properties=props,
                    required=list(props), additionalProperties=False),
                    annotations=dict(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
    return [
        tool(DESCRIBE, "List pinned historical contexts and HIAVEC01 plans. No hardware probe.", {}),
        tool(CONDITION, "Compare same-Core HIAREG02 plans by text bytes. No scalar latency evidence.",
             dict(cpu=enum(CPU), os=enum(OS), target=enum(ABI), function=enum("mix", "loop", "logic", "late", "edit"),
                  objective=enum("latency", "textBytes"), minimumBytes=integer(1, 512),
                  sourceSHA256=dict(type="string", pattern="[0-9a-f]{64}"),
                  coreSHA256=dict(type="string", pattern="[0-9a-f]{64}"))),
        tool(CHOICE, "Ask the HIA selector for an advisory plan using pinned paired durations. "
             "Keep prior on a failed check. No installation, adoption or timed workload execution.",
             dict(cpu=enum(CPU), os=enum(OS), target=enum(ABI), kernel=enum(*KEYS),
                  distribution=enum(*MODES), layout=enum(*LAYOUTS), rows=integer(2051, 131087),
                  evidence=enum(*PROFILES), callsPerBlock=integer(1, 64),
                  baselineSHA256=dict(type="string", pattern="[0-9a-f]{64}"),
                  candidates=enum("u2", "u4", "both"), extraTextBytes=integer(0, 512),
                  marginBps=integer(200, 2500), chargeNsPerBlock=integer(0, 1000000)))
    ]


def limits():
    for key, value in [(resource.RLIMIT_CPU, 5), (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_CORE, 0)]:
        resource.setrlimit(key, (value, value))


class Backend:
    def __init__(self, expected):
        self.expected = expected
        self.tool = ROOT/"gate"
        raw = (ROOT/"measurements.json").read_bytes()
        need(digest(raw) == "6fb5eb20f0158eaf5e1f77da84bebba65f3b3d0168eff16c22ec30b41f217aeb", "timings")
        self.data = json.loads(raw)
        flags = (ROOT/"conditions.json").read_bytes()
        need(digest(flags) == "51d892f44dc84b04db0ba0fa4226dfc8fe4014c5cdb18e063765a497b43991cc", "conditions")
        self.conditions = json.loads(flags)
        self.plans = self.data["plans"]
        self.args = [str(self.tool)]
        if sys.platform == "linux" and platform.machine() == "x86_64":
            self.args.insert(0, "/usr/bin/qemu-aarch64")

    def describe(self):
        sample = dict(cpu=CPU, os=OS, target=ABI, kernel="mix", distribution="batch",
                      layout="base", rows=131072, evidence="block", callsPerBlock=64,
                      baselineSHA256=digest(self.plans["mix"].encode()), candidates="both",
                      extraTextBytes=512, marginBps=200, chargeNsPerBlock=0)
        selected = self.conditions["logic"]
        conditional = dict(cpu=CPU, os=OS, target=ABI, function="logic", objective="textBytes",
                           minimumBytes=8, sourceSHA256=selected["source"], coreSHA256=selected["core"])
        return dict(status="ok", advisoryOnly=True, example=sample, conditionalExample=conditional,
                    conditionalPrograms=self.conditions,
                    layouts=self.data["layouts"], profiles=dict(legacy=[3, 1], single=[2, 1], block=[2, 64]),
                    split=dict(training=list(range(7)), holdout=list(range(7, 14))),
                    plans={k: dict(plan=p, baselineSHA256=digest(p.encode())) for k, p in self.plans.items()})

    def invoke(self, frame):
        need(len(frame) <= 4096 and not self.tool.is_symlink() and
             digest(self.tool.read_bytes()) == self.expected["gate"], "selector_identity")
        run = subprocess.run(self.args, input=frame, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             cwd=ROOT, timeout=8, preexec_fn=limits, env={})
        if run.returncode == 75 and not run.stdout and not run.stderr:
            return None
        need(run.returncode == 0 and not run.stderr and 256 < len(run.stdout) < 1024, "selector")
        return run.stdout

    def frame(self, a):
        key, ev = a["kernel"], a["evidence"]
        job, dist, layout = KEYS.index(key), MODES.index(a["distribution"]), LAYOUTS.index(a["layout"])
        rows, calls = self.data["layouts"][a["layout"]], 64 if ev == "block" else 1
        plan = self.plans[key].encode()
        need(a["baselineSHA256"] == digest(plan), "baseline")
        need((a["cpu"], a["os"], a["target"]) == (CPU, OS, ABI), "target")
        trials = self.data["timings"][ev]
        need(a["callsPerBlock"] == calls, "repeat_count")
        profile = [5, 13, job+1, dist+1, layout+1, rows]
        mask = ("u2", "u4", "both").index(a["candidates"])+1
        meta = [*profile[:-1], a["rows"], mask, a["extraTextBytes"], a["marginBps"], 31,
                calls, len(trials), 1 if ev == "legacy" else 2, *profile, a["chargeNsPerBlock"]]
        buf = bytearray(struct.pack("<8s20Q8sQQ", b"HIAGAT02", *meta, b"HIAVEC01", 0, 0))
        for run, trial in enumerate(trials):
            for group, row in enumerate(trial[job*18+dist*9+layout]):
                buf.extend(struct.pack("<6Q", run*14+group, *row))
        return bytes(buf)+plan

    def choose(self, args):
        frame = self.frame(args)
        receipt = self.invoke(frame)
        need(receipt is not None and receipt[:8] == b"HIAGRC02", "context_mismatch")
        v = struct.unpack_from("<32Q", receipt)
        head = struct.unpack_from("<24Q", frame)
        trained, width, code = v[1:4]
        need(width in (1, 2, 4) and trained in (1, 2, 4) and code < len(REASONS), "decision")
        need(v[4:8] == (head[12], 7*head[12], head[7], head[8]) and
             v[20:] == (*head[1:7], head[11], head[13], head[10], head[9], head[20], head[21]), "context")
        key, proposal = args["kernel"], receipt[256:].decode("ascii")
        names = [prefix+"_batch_"+key for prefix in ("hia", "u2", "u4")]
        size = [self.data["textWords"][name]*4 for name in names]
        need(v[16:18] == (size[1]-size[0], size[2]-size[0]), "size")
        if width == 1:
            need(code != 0 and proposal == self.plans[key], "prior")
        else:
            i = (2, 4).index(width)
            need(trained == width and code == 0 and head[7] & (1 << i) and v[16+i] <= head[8] and
                 all(v[j+i] == v[5] for j in (8, 10, 12, 14)), "gain")
            need(proposal == self.plans[key].replace("hia_batch_", "u%d_batch_" % width), "candidate")
        primary = args["evidence"] == "legacy"
        return dict(status="ok", action="KeepPrior" if width == 1 else "ReviewCandidate",
                    reason=REASONS[code], adopted=False, advisoryOnly=True, targetExecuted=False,
                    context=args, frozenWidth=trained, returnedWidth=width, plan=proposal,
                    planSHA256=digest(receipt[256:]), frameSHA256=digest(frame), receiptSHA256=digest(receipt),
                    selectorSHA256=self.expected["gate"], groupsPerPartition=v[5],
                    passing=dict(zip(SCORES, v[8:12])), resolved=dict(zip(SCORES, v[12:16])),
                    trainingNs=dict(u2=v[18], u4=v[19]), extraBytes=dict(u2=v[16], u4=v[17]),
                    historicalBinary=self.data["executable"][0 if primary else 1],
                    timesSHA256=self.data["stamps"][:3] if primary else self.data["stamps"][3:],
                    linuxReference=self.data["linuxReference"][names[(1, 2, 4).index(width)]])

    def condition(self, a):
        need((a["cpu"], a["os"], a["target"]) == (CPU, OS, ABI), "target")
        key = a["function"]
        row = self.conditions[key]
        need(a["sourceSHA256"] == row["source"] and a["coreSHA256"] == row["core"], "source_or_core")
        obj = 1 if a["objective"] == "latency" else 2
        i = list(self.conditions).index(key)+1
        head = struct.pack("<8s7Q", b"HIACND01", 5, 13, i, obj, a["minimumBytes"], 31, 0)
        frame = head+bytes.fromhex(row["source"]+row["core"])+(row["baseline"]+row["candidate"]).encode()
        receipt = self.invoke(frame)
        need(receipt is not None and receipt[:8] == b"HIACNR01", "conditional")
        words = struct.unpack_from("<9Q", receipt)
        reason = words[3]
        chosen = int(reason == 0)
        need(reason in (0, 6, 7, 8) and words[1:3] == (i, obj) and
             words[4:7] == (row["priorBytes"], row["newBytes"], a["minimumBytes"]) and
             words[8] == 31 and receipt[72:256] == bytes(184), "conditional_receipt")
        need((not chosen and not words[7]) or (obj == 2 and words[7] == words[4]-words[5] >= words[6]), "savings")
        proposal = receipt[256:].decode("ascii")
        need(proposal == row["candidate" if chosen else "baseline"], "scalar_plan")
        return dict(status="ok", action="ReviewCandidate" if chosen else "KeepPrior",
                    reason={0: "reviewOnly", 6: "verification", 7: "noScalarTiming", 8: "byteMargin"}[reason],
                    adopted=False, advisoryOnly=True, targetExecuted=False, context=a, plan=proposal,
                    savedTextBytes=words[7], planSHA256=digest(receipt[256:]), frameSHA256=digest(frame),
                    receiptSHA256=digest(receipt), selectorSHA256=self.expected["gate"],
                    historicalObject=row["objects"][chosen])
