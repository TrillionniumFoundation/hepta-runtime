# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Keep one immutable review base. The only server state used is its transient page cache."""
from hepta.hia_agent_assembly import assemble_program_with_map
from local import digest, explain, list_sites, require, rewrite, source_view, spelling_hint, wire
from semantics import Goal, check_goal


class Editor:
    def __init__(self, guide):
        self.guide = guide
        self.base = None
        self.pending = None
        self.epoch = 0

    def describe(self):
        example = self.guide.examples["elf"]["source"]
        doc = assemble_program_with_map(example)[0].as_dict()
        fn, = doc["functions"]
        block, = fn["blocks"]
        literal = next(op for op in block["ops"] if op["op"] == "const")
        selection = dict(function=fn["name"], block=block["id"],
                         output=literal["out"][0]["name"], fields=["attrs"])
        width = int(fn["returns"][0][1:])
        goal = dict(kind="affine", coefficients=[1], bias=(literal["attrs"]["value"]+1) % (1 << width))
        return dict(status="ready", schema="hepta.agent.local-edits.v1",
                    sample=dict(action="prepare", source=example, expected_source_sha256=digest(example.encode()),
                                selections=[selection], goal=goal),
                    steps=["inspect to list sites", "prepare", "preview with unmodified binding and edits", "rollback", "close"],
                    selection_fields=["function", "block", "output", "fields"],
                    editable=["op", "args", "attrs"], goals=["preserve", "affine", "review"],
                    route=["elf", "core-elf"], assembler_sha256=self.guide.describe()["assembler_sha256"],
                    hints=["Use same_type_names as hints. Liveness and aliasing require whole-module verification.",
                           "Review does not check behavior. Preserve and affine compare only modeled scalar returns.",
                           "A suggested edit still requires preview. Keep your own reviewed original."],
                    max_sites=16, max_source_bytes=65536, max_requests=128)

    def pair(self, text, verified):
        meta, obj = self.guide.assemble(dict(mode="elf", source=text, length=173))
        require(obj is not None, "text route: " + meta.get("reason", "unavailable"))
        core, other = self.guide.assemble(dict(mode="core-elf", source=verified.canonical_bytes.decode(), length=173))
        require(other is not None, "Core route: " + core.get("reason", "unavailable"))
        require(other == obj and core["source_sha256"] == verified.sha256,
                "different objects for text and Core")
        return obj, dict(source_sha256=meta["source_sha256"], core_sha256=verified.sha256,
                         object_sha256=meta["sha256"], object_bytes=len(obj), text_pages=meta["pages"],
                         core_pages=core["pages"], generation=[meta["generation"], core["generation"]])

    def prepare(self, req):
        require(self.base is None, "close the current plan first")
        require(set(req) in ({"action", "source", "selections", "goal"},
                             {"action", "source", "selections", "goal", "expected_source_sha256"}),
                "expected source, selections and a goal")
        source = req["source"]
        require(type(source) is str and 1 <= len(source.encode()) <= 65536, "source size")
        source_sha = digest(source.encode())
        require(req.get("expected_source_sha256", source_sha) == source_sha, "stale raw source digest")
        check_goal(req["goal"])
        self.phase = "prepare_context"
        base = source_view(source, req["selections"])
        self.phase = "goal"
        model = Goal(req["goal"], base["checked"])
        self.phase = "base_assembly"
        try:
            obj, facts = self.pair(source, base["checked"])
        except ValueError as exc:
            # A v1 CRLF file can pass the hosted reader but be declined on the native text path.
            # Offer a separate source only after checking the entire Core. Never silently switch.
            if (str(exc) == "text route: source_or_mode_rejected" and "\r\n" in source
                    and source.lstrip().startswith("hia-asm.v1 ")):
                lf = source.replace("\r\n", "\n")
                check = assemble_program_with_map(lf)[0]
                if check.canonical_bytes == base["checked"].canonical_bytes:
                    return dict(status="rejected", phase=self.phase, diagnostic=explain(exc, None),
                                source_sha256=source_sha, spelling_candidate=dict(
                                    source=lf, source_sha256=digest(lf.encode()), core_sha256=check.sha256,
                                    change="CRLF_to_LF", native_checked=False, requires_new_plan=True))
            raise
        self.phase = "base_validation"
        evidence = model.evidence(base["checked"], obj)
        suggestion = model.propose(base)
        self.epoch += 1
        binding = dict(epoch=self.epoch, source_sha256=source_sha, core_sha256=base["checked"].sha256,
                       object_sha256=digest(obj), query_sha256=digest(wire(base["query"])),
                       goal_sha256=digest(wire(req["goal"])),
                       operation_sha256=[n["operation_sha256"] for n in base["nested"]])
        base.update(binding=binding, object=obj, model=model)
        self.base = base
        return dict(status="prepared", binding=binding, sites=base["sites"], context=base["context"],
                    goal=req["goal"], baseline=facts, evidence=evidence, suggestion=suggestion)

    def restore(self):
        """Explicit live reassembly. Never claim a rollback after a transport error."""
        try:
            meta, obj = self.guide.assemble(dict(mode="elf", source=self.base["raw"].decode()))
        except ValueError as exc:
            raise RuntimeError("rollback not confirmed") from exc
        if obj != self.base["object"] or meta.get("source_sha256") != self.base["binding"]["source_sha256"]:
            raise RuntimeError("could not re-establish the reviewed object")
        self.pending = None
        return dict(status="restored", generation=meta["generation"], source_sha256=meta["source_sha256"],
                    object_sha256=meta["sha256"], object_bytes=len(obj))

    def preview(self, req):
        require(self.pending is None, "roll back the pending preview first")
        require(set(req) == {"action", "binding", "edits"}, "expected binding and edits")
        self.phase = "apply_to_core"
        text, checked, splices, receipt = rewrite(self.base, req["edits"])
        model = self.base["model"]
        self.phase = "candidate_assembly"
        try:
            obj, facts = self.pair(text, checked)
            self.phase = "candidate_validation"
            evidence = model.evidence(checked, obj)
        except ValueError as exc:
            restored = self.restore()
            return dict(status="rejected", phase=self.phase, diagnostic=explain(exc, None), recovery=restored)
        if model.strict and any(evidence[k]["different"] != "unsat" for k in ("core_to_goal", "machine_to_goal")):
            return dict(status="rejected", phase="return_contract", evidence=evidence,
                        recovery=self.restore(), rejected_source_sha256=facts["source_sha256"])
        self.pending = facts["source_sha256"]
        return dict(status="preview", candidate_source=text, candidate=facts, splices=splices, receipt=receipt,
                    evidence=evidence, object_changed=(obj != self.base["object"]),
                    goal_checked=model.strict, rollback_required=True)

    def dispatch(self, req):
        self.phase = "request"
        try:
            require(type(req) is dict and type(req.get("action")) is str, "expected an action")
            action = req["action"]
            if action == "describe":
                require(set(req) == {"action"}, "describe takes no arguments")
                return self.describe()
            if action == "inspect":
                self.phase = "inspect"
                return list_sites(req)
            if action == "prepare":
                return self.prepare(req)
            require(action in ("preview", "rollback", "close"), "unknown action")
            self.phase = "binding"
            require(self.base is not None, "prepare a plan first")
            require(wire(req.get("binding")) == wire(self.base["binding"]), "stale or modified binding")
            if action == "preview":
                return self.preview(req)
            if action == "rollback":
                require(set(req) == {"action", "binding", "candidate_sha256"} and self.pending is not None
                        and req["candidate_sha256"] == self.pending, "expected pending candidate identity")
                self.phase = "rollback"
                outcome = self.restore()
                return dict(outcome, source=self.base["raw"].decode())
            require(set(req) == {"action", "binding"} and self.pending is None,
                    "close requires the binding and no pending preview")
            self.base = None
            return dict(status="closed")
        except ValueError as exc:
            if self.phase == "rollback":
                raise RuntimeError("rollback not confirmed") from exc
            context = self.base if self.phase == "apply_to_core" else None
            result = dict(status="rejected", phase=self.phase, diagnostic=explain(exc, context),
                          pending=self.pending is not None)
            if self.phase in ("inspect", "prepare_context"):
                spelling_hint(exc, req.get("source"), result)
            return result
