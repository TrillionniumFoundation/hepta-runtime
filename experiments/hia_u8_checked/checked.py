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
from decision import decide, packet, REASONS
from policy import certify_decision, SOURCE, CORE
from certify_x64 import certify_x64
from experiments.hia_u8_x64_leaf import check as x64
from certify_leaf import certify_leaf
from experiments.hia_u8_leaf.check import frame, inspect_leaf
from experiments.hia_u8_leaf_cross import check as cross
from certify_cross import certify_cross
from formats import compare_other, ANDROID, WINDOWS

LEAF_COMPARE, LEAF_SELECT = "hia_u8_leaf_compare", "hia_u8_leaf_select"
X64_EMIT = "hia_u8_x64_emit"
LEAF_TARGETS = cross.TARGETS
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
    for name, parent in ((LEAF_COMPARE, COMPARE), (LEAF_SELECT, BIND)):
        tool = next(t for t in entries if t["name"] == parent)
        fields = dict(tool["inputSchema"]["properties"])
        fields.pop("candidate")
        fields["target"] = dict(type="string", enum=list(LEAF_TARGETS))
        fields["objective"] = dict(type="string", enum=["textBytes", "objectBytes"])
        fields["shape"] = dict(type="string", enum=["affine", "square"])
        for k in ("multiplier", "offset"):
            fields[k] = dict(type="integer", minimum=0, maximum=255)
        description = ("Compare an explicit register plan with the HIA function." if name == LEAF_COMPARE
                       else "Check equivalence with Lean before staging a register plan.")
        entries.append(dict(name=name, description=description, inputSchema=dict(
            type="object", required=list(fields), properties=fields, additionalProperties=False)))
    plan = {k: fields[k] for k in ("source", "shape", "multiplier", "offset")}
    plan["target"] = dict(type="string", enum=list(x64.TARGETS))
    entries.append(dict(name=X64_EMIT, description="Prove and emit an explicit x64 plan for a HIA source.",
                        inputSchema=dict(type="object", required=list(plan), properties=plan,
                                         additionalProperties=False)))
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
                     targets=list(TARGETS), certificate="Required on select or x64 emission. Each proof has a 90 second timeout.",
                     limits=["One AArch64 calc(u8) function, 4096 bytes of aligned independent stack",
                             "Windows requires 4112 bytes. No exception or external-call model.",
                             "Select and x64 emission require proofs. Timings are historical.",
                             "Object files require a native linker. No deployment or timing."],
                     readback="Each build attempt replaces the previous read generation.")
        guide["leaf"] = dict(tools=[LEAF_COMPARE, LEAF_SELECT], targets=list(LEAF_TARGETS),
                             proposal=dict(shape="affine", multiplier=3, offset=0,
                                           objective="textBytes", minimumSaving=1),
                             semantics="affine computes multiplier*x+offset. square uses x*x+offset "
                                       "and requires multiplier=0. Coefficients and results are u8.",
                             abi="Use a u8 caller. Apple callers zero extend the argument to W0. "
                                 "Only the low byte of the result is required by the source.")
        guide["x64"] = dict(tool=X64_EMIT, targets=list(x64.TARGETS),
                            proposal=dict(target=x64.LINUX, source=base.BASE, shape="affine",
                                          multiplier=3, offset=0),
                            scope="Direct plan emission only. Requires a proof against the given source. "
                                  "No stack-based x64 baseline or timing claim. RET consumes one slot.")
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

    def emit_x64(self, args):
        target, source = args["target"], args["source"]
        plan = {k: args[k] for k in ("shape", "multiplier", "offset")}
        data = x64.frame(target, plan)
        # Bind the same HIA source and canonical Core. The AArch64 reference
        # never enters a cross-ISA cost comparison.
        _, values, ref = self._compile(source)
        obj = self._run("x64", data)
        image = x64.inspect_leaf(target, obj, plan)
        need(image["values"] == values, "different_outputs")
        code, pos = image["text"], image["offset"]
        info = dict(source=ref["source"], core=ref["core"], normalized=ref["normalized"],
                    target=target, plan=plan, input=digest(data), encoding="U8X64001",
                    operations=ref["operations"], values=digest(values),
                    sha256=digest(obj), objectBytes=len(obj), text=digest(code), textOffset=pos,
                    textBytes=len(code), stackBytes=0, returnSlotBytes=8)
        need(obj[pos:pos+len(code)] == code and len(obj) <= PAGE, "layout")
        try:
            proof = certify_x64(target, obj, plan, source, lean=self.lean)
            need(proof["kernelChecked"] is True and proof["lean"] == "4.19.0", "x64_kernel")
            need(all(proof[k] == info[k] for k in ("source", "plan", "target", "sha256",
                     "objectBytes", "operations", "text", "textBytes", "values")), "x64_receipt")
        except (OSError, ValueError) as exc:
            raise Refusal("certificate_unavailable") from exc
        bound = dict(proof=proof, profile=self.profile, selected=info, image=self.expected["x64"])
        evidence = dict(bound, certificate=digest(canonical(bound)))
        return self._result(dict(report=info, obj=obj), dict(action="EmitChecked", verification=evidence))

    def _prove(self, target, builds, decision):
        if len(builds) == 2 and "plan" in builds[1]["report"]:
            old, leaf = builds
            plan = leaf["report"]["plan"]
            if target in cross.EXTRA:
                proof = certify_cross(target, old["source"], old["linux"], old["obj"],
                                      plan, leaf["obj"], leaf["linux"], lean=self.lean)
            else:
                proof = certify_leaf(target, old["source"], old["linux"],
                                     None if target == LINUX else old["obj"],
                                     plan, leaf["obj"], lean=self.lean)
            need(proof["kernelChecked"] is True and proof["target"] == target, "leaf_receipt")
            need(proof["candidate"]["proposal"] == plan, "leaf_proposal")
            need(proof["baseline"]["source"] == old["report"]["source"], "leaf_source")
            for key, part in zip(("baseline", "candidate"), builds):
                need(all(proof[key][k] == part["report"][k]
                         for k in ("sha256", "text", "textBytes", "values")), "leaf_identity")
            record = dict(proof=proof, target=target, objects=[b["report"]["sha256"] for b in builds],
                          decision=decision, scope="observed leaf replacement under the stated argument ABI")
            return dict(record, certificate=digest(canonical(record)))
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

    def _leaf(self, target, args):
        proposal = {k: args[k] for k in ("shape", "multiplier", "offset")}
        if target in cross.EXTRA:
            data = cross.frame(target, proposal)
            obj = self._run("cross", data)
            linux = self._run("leaf", frame(LINUX, proposal))
            checked = cross.inspect_cross(target, obj, proposal, linux)
        else:
            data = frame(target, proposal)
            obj = self._run("leaf", data)
            checked = inspect_leaf(target, obj, proposal)
            linux = None
        pos, size = checked["text_offset"], checked["text_bytes"]
        values = checked["values"]
        report = dict(target=target, plan=proposal, encoding="U8LEAF01", input=digest(data),
                      textOffset=pos, textBytes=size, text=checked["text_sha256"], objectBytes=len(obj),
                      sha256=checked["object_sha256"], stackBytes=0, values=digest(values),
                      requiresExtendedArgument=checked["apple_requires_zero_extended_argument"])
        return dict(obj=obj, linux=linux, text=obj[pos:pos+size], values=values, report=report)

    def _compare(self, args, commit):
        target = args["target"]
        original = self._build(args["source"], target)
        context = self._identity(original)
        need(context == args["context"], "stale_context")
        leaf = "shape" in args
        candidate = self._leaf(target, args) if leaf else self._build(args["candidate"], target)
        a, b = original["report"], candidate["report"]
        history = dict(recorded=False) if leaf else self._history(target, a, b)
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
        selection = decide(self._run, target, goal, limit, original, candidate, history)
        need(selection["reason"] == reason, "policy_disagreement")
        need(selection["firstDifference"] == (mismatch["x"] if mismatch else None), "counterexample")
        passed = selection["reason"] == "eligible"
        record = dict(context=context, objective=goal, minimumSaving=limit,
                      nativePolicy=selection, baseline=a, candidate=b, inputsCompared=256, difference=saving,
                      equivalent=mismatch is None, counterexample=mismatch, timing=history,
                      recommendation="Candidate" if passed else "Baseline", reason=reason)
        decision = digest(canonical(record))
        take = commit and passed
        record.update(action="SelectCandidate" if take else "KeepBaseline", decision=decision,
                      verification=None)
        if commit:
            need(args["decision"] == decision, "stale_decision")
            try:
                raw = packet(target, goal, limit, original, candidate, history)
                gate = certify_decision(raw, bytes.fromhex(selection["reply"]), lean=self.lean)
                need(gate["kernelChecked"] is True and gate["lean"] == "4.19.0", "policy_kernel")
                need(gate["source"] == SOURCE and gate["core"] == CORE and
                     selection["image"] == self.expected["choose"], "policy_identity")
                need(gate["request"] == selection["request"] == digest(raw)
                     and gate["reply"] == selection["reply"], "policy_binding")
                need(gate["reason"] == REASONS.index(reason)
                     and gate["firstDifference"] == selection["firstDifference"], "policy_reason")
                checked = self._prove(target, [original, candidate] if take else [original], decision)
                checked.pop("certificate")
                checked["policy"] = gate
                checked["certificate"] = digest(canonical(checked))
                record["verification"] = checked
            except (OSError, ValueError) as exc:
                raise Refusal("certificate_unavailable") from exc
        return self._result(candidate if take else original, record)
