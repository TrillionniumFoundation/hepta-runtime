# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Agent proposals are data. Require a fresh Lean check before any selection."""
from pathlib import Path
import sys
import json

import backend as base
from backend import DESCRIBE, ASSEMBLE, COMPARE, BIND, READ, PAGE, Refusal, need, digest, canonical
from certify import certify
from certify_apple import certify_apple, MAC, IOS
from certify_windows import certify_windows
from experiments.hia_u8_apple.check import compare_apple
from formats import compare_other, ANDROID, WINDOWS

LINUX = base.TARGET
TARGETS = (LINUX, ANDROID, WINDOWS, MAC, IOS)


def catalog():
    entries = base.catalog()
    for item in entries:
        fields = item["inputSchema"]["properties"]
        if "target" in fields:
            fields["target"]["enum"] = list(TARGETS)
        if "objective" in fields:
            fields["objective"]["enum"] = ["textBytes", "objectBytes", "textBytesWithM5"]
        if item["name"] == BIND:
            item["description"] = "Reassemble and check the selected program with Lean 4.19.0 before readback."
    return entries


class Backend(base.Backend):
    def __init__(self, expected):
        super().__init__(expected)
        if len(sys.argv) != 2 or not Path(sys.argv[1]).is_absolute():
            raise SystemExit("trusted host must specify an absolute path to Lean")
        self.lean = Path(sys.argv[1])
        self.timing = json.loads((base.ROOT/"timing.json").read_bytes())

    def describe(self):
        guide = super().describe()
        guide.update(timing="textBytesWithM5 requires an exact macOS pair that also passed both recorded "
                            "Apple M5 comparisons against original HIA. No matching data keeps the baseline.",
                     targets=list(TARGETS), certificate="Required on select. The proof timeout is 90 seconds.",
                     limits=["One AArch64 calc(u8) function, 4096 bytes of aligned independent stack",
                             "Windows requires 4112 bytes. No exception or external-call model.",
                             "Only select produces a proof receipt. Timings are historical.",
                             "Object files require a native linker. No deployment or timing."],
                     readback="Each build attempt replaces the previous read generation.")
        return guide

    def _platform(self, target, normalized):
        return self._run("platform", target.encode("ascii") + b"\n" + normalized)

    def _build(self, source, target):
        need(target in TARGETS, "target")
        linux, values, ev = self._compile(source)
        normalized = self._run("command", self._run("h201", source.encode()))
        need(digest(normalized) == ev["normalized"], "normalized")
        obj = linux if target == LINUX else self._platform(target, normalized)
        if target == LINUX:
            pos, size, stack = 64, ev["textBytes"], 4096
        elif target in (MAC, IOS):
            info = compare_apple(target, obj, linux)
            pos, size, stack = info["text_offset"], info["apple_text_bytes"], 4096
        else:
            info = compare_other(target, linux, obj)
            pos, size, stack = info["textOffset"], info["textBytes"], info["stackBytes"]
        text = obj[pos:pos + size]
        need(len(text) == size and len(obj) <= PAGE, "layout")
        report = dict(ev, target=target, linuxSha256=digest(linux), textOffset=pos,
                      textBytes=size, text=digest(text), objectBytes=len(obj),
                      sha256=digest(obj), stackBytes=stack)
        return dict(source=source, linux=linux, normalized=normalized, obj=obj, text=text,
                    values=values, report=report)

    def _identity(self, build):
        return digest(canonical(dict(version=2, profile=self.profile, baseline=build["report"])))

    def _result(self, build, details):
        info = build["report"]
        areas = dict(object=dict(offset=0, bytes=info["objectBytes"], sha256=info["sha256"]),
                     text=dict(offset=info["textOffset"], bytes=info["textBytes"], sha256=info["text"]))
        return build["obj"], dict(status="ok", target=info["target"], selected=info,
                                  executed=False, sha256=info["sha256"], areas=areas, **details)

    def emit(self, source, target):
        original = self._build(source, target)
        return self._result(original, dict(action="Baseline", context=self._identity(original)))

    def _prove(self, target, builds, decision):
        inputs = []
        for b in builds:
            inputs.extend([b["source"], b["linux"]])
            if target == WINDOWS:
                inputs.append(b["text"])
            elif target in (MAC, IOS):
                inputs.append(b["obj"])
            elif target == ANDROID:
                # The Mach-O witness uses an identical sequence of AArch64 words.
                witness = self._platform(MAC, b["normalized"])
                apple = compare_apple(MAC, witness, b["linux"])
                i = apple["text_offset"]
                need(witness[i:i + apple["apple_text_bytes"]] == b["text"], "frame_mismatch")
                inputs.append(witness)
        model = MAC if target == ANDROID else target
        if model == LINUX:
            proof = certify(*inputs, lean=self.lean)
        elif model == WINDOWS:
            proof = certify_windows(*inputs, lean=self.lean)
        else:
            proof = certify_apple(model, *inputs, lean=self.lean)
        need(proof["kernelChecked"] is True and proof["target"] == model, "receipt")
        need(("candidate" in proof) == (len(builds) == 2), "proof_scope")
        for key, build in zip(("baseline", "candidate"), builds):
            ref = proof[key]
            observed = build["report"]
            need(all(ref[k] == observed[k] for k in ("source", "text", "textBytes", "operations", "values")),
                 "proof_binding")
            if target != LINUX:
                need(ref["linuxSha256"] == observed["linuxSha256"], "linux_reference")
            if target not in (ANDROID, WINDOWS):
                need(ref["sha256"] == observed["sha256"], "object_reference")
        record = dict(proof=proof, target=target, objects=[b["report"]["sha256"] for b in builds],
                      decision=decision, scope="return and frame of the observed instruction sequences")
        return dict(record, certificate=digest(canonical(record)))

    def _history(self, target, a, b):
        if target == MAC:
            for case in self.timing["pairs"]:
                if all(all(entry[k] == actual[k] for k in entry)
                       for entry, actual in zip(case["objects"], [a, b], strict=True)):
                    return dict(recorded=True, name=case["name"], device=self.timing["device"],
                                evidence=self.expected["timing.json"], hiaOnly=case["hiaOnly"],
                                beatsBothControls=case["beatsBothControls"], samples=case["samples"])
        return dict(recorded=False)

    def _compare(self, args, commit):
        target = args["target"]
        original = self._build(args["source"], target)
        context = self._identity(original)
        need(context == args["context"], "stale_context")
        candidate = self._build(args["candidate"], target)
        a, b = original["report"], candidate["report"]
        history = self._history(target, a, b)
        goal, limit = args["objective"], args["minimumSaving"]
        metric = "objectBytes" if goal == "objectBytes" else "textBytes"
        saving = a[metric] - b[metric]
        mismatch = next((dict(x=i, expected=x, observed=y)
                         for i, (x, y) in enumerate(zip(original["values"], candidate["values"]))
                         if x != y), None)
        if mismatch is not None:
            reason = "different_outputs"
        elif saving < limit:
            reason = "size_threshold"
        elif goal == "textBytesWithM5" and not history["recorded"]:
            reason = "no_matching_measurement"
        elif goal == "textBytesWithM5" and history["hiaOnly"] != "SelectCandidate":
            reason = "timing_threshold"
        else:
            reason = "eligible"
        passed = reason == "eligible"
        record = dict(context=context, objective=goal, minimumSaving=limit,
                      baseline=a, candidate=b, inputsCompared=256, difference=saving,
                      equivalent=mismatch is None, counterexample=mismatch, timing=history,
                      recommendation="Candidate" if passed else "Baseline", reason=reason)
        decision = digest(canonical(record))
        take = commit and passed
        record.update(action="SelectCandidate" if take else "KeepBaseline", decision=decision,
                      verification=None)
        if commit:
            need(args["decision"] == decision, "stale_decision")
            try:
                record["verification"] = self._prove(
                    target, [original, candidate] if take else [original], decision)
            except (OSError, ValueError) as exc:
                raise Refusal("certificate_unavailable") from exc
        return self._result(candidate if take else original, record)
