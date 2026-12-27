"""Optional WSP endpoint. All plan edits are supplied by the caller as text."""

from difflib import SequenceMatcher
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace

PIN = "4fb25ca4bd403b0d912bf379961ad569d98f04799eaaed2001c6279bc58a2b83"
ROOT = "v5-arm-complete/"
CCMP = "v5-arm-ccmp/"
ARCH = ("x86_64", "aarch64")
TARGETS = (
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "aarch64-linux-android",
    "arm64-apple-macos13",
    "arm64-apple-ios16",
    "arm64-apple-ios16-simulator",
)
RULES = {"quality": "wsp_quality_gate", "fosd": "wsp_local_fosd_select"}
NAMES = {
    "wsp_plans": "Inspect a full-domain HIA quality or fosd rule, its contract and two pinned plans. Optionally specify BOTH text-byte and instruction budgets for BOTH architectures. Verify each candidate without choosing.",
    "wsp_edit": "Verify one caller-specified WSP instruction change against the immutable full-domain contract. Bind the original four fields by request_sha256. Never change stored data or select a plan.",
    "wsp_locate": "Reprove a complete WSP request and match receipt_sha256. Resolve one byte PC relative to the entry's .text on an explicit target. Return plan and source provenance, never machine bytes.",
}


def inputs(action, obj):
    def text(limit, pattern=None):
        return dict(
            type="string",
            minLength=1,
            maxLength=limit,
            **({"pattern": pattern} if pattern else {}),
        )

    def one_of(items):
        return text(64, "^(" + "|".join(items) + ")$")

    def number(lo, hi):
        return dict(type="integer", minimum=lo, maximum=hi)

    h = text(64, "^[0-9a-f]{64}$")
    cap = obj(dict(text_bytes=number(1, 4096), instructions=number(1, 1024)))
    common = dict(
        source=text(32768), contract=text(4096), x86_64=text(16384), aarch64=text(16384)
    )
    edit = text(1024, "^[ -~]+$")
    return {
        "wsp_plans": obj(
            dict(
                rule=one_of(RULES),
                syntax=one_of(("v1", "v2")),
                budgets=obj({a: cap for a in ARCH}),
            ),
            ["rule"],
        ),
        "wsp_edit": obj(
            dict(
                **common,
                request_sha256=h,
                arch=one_of(ARCH),
                line=number(1, 171),
                old=edit,
                new=edit,
            )
        ),
        "wsp_locate": obj(
            dict(**common, receipt_sha256=h, target=one_of(TARGETS), pc=number(0, 4095))
        ),
    }[action]


def extend(base):
    class Evidence(WSP, base.Evidence):
        loader = base

    def schema(name, obj):
        return (inputs if name in NAMES else base.inputs)(name, obj)

    return SimpleNamespace(
        Evidence=Evidence, inputs=schema, NAMES={**base.NAMES, **NAMES}
    )


def require(test):
    if not test:
        raise ValueError("WSP evidence mismatch")


def reject(code, field, **detail):
    return False, dict(code=code, phase="wsp", field=field, **detail)


def linespan(raw, line):
    rows = raw.splitlines(keepends=True)
    start = len("".join(rows[: line - 1]).encode())
    return dict(
        line=line,
        byte_start=start,
        byte_end=start + len(rows[line - 1].rstrip("\n").encode()),
    )


def digest(q):
    return sha256(
        json.dumps(
            q,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode()
    ).hexdigest()


def diff(previous, short):
    # 1-based, exclusive-end ranges describe the two *submitted* plans.
    matcher = SequenceMatcher(
        None, previous.splitlines(), short.splitlines(), autojunk=False
    )
    return [
        dict(change=t, previous=[i + 1, j + 1], short=[k + 1, n + 1])
        for t, i, j, k, n in matcher.get_opcodes()
        if t != "equal"
    ]


class WSP:
    verifier = ROOT
    arm_ops = CCMP

    def __init__(self, path):
        self.extra_path = Path(__file__).resolve().parent / "wsp.lock.json"
        self.extra = json.loads(self.loader.fixed(self.extra_path, PIN))
        require(self.extra["base_sha256"] == self.loader.PIN)
        super().__init__(path)
        require(
            self.blobs[ROOT + "contract.py"]
            == self.blobs[self.loader.CONTRACT + "contract.py"]
        )
        for row in self.blobs[ROOT + "modules.sha256"].decode().splitlines():
            pin, name = row.split("  ")
            require(self.loader.digest(self.blobs[name]) == pin)

    def capture(self):
        base = super().capture()
        self.loader.fixed(self.extra_path, PIN)
        require(base.keys().isdisjoint(self.extra["files"]))
        return {
            **base,
            **{
                name: self.loader.fixed(self.root / name, pin)
                for name, pin in self.extra["files"].items()
            },
        }

    def boot(self, roots, api):
        super().boot(roots, api)
        r = self.review
        require((r.contract.X64, *r.arm.encoder.TARGETS) == TARGETS)
        self.cases = {}
        self.previous = {}
        self.references = {}
        frozen = json.loads(self.blobs[ROOT + "observed.json"])["cases"]
        saved = json.loads(self.blobs[self.loader.X64 + "cases/leaf.json"])
        for name in RULES.values():
            (case,) = [c for c in saved if c["name"] == name]
            self.previous[name] = self.blobs[
                self.loader.A64 + "samples/" + name + ".plan"
            ].decode()
            short = self.blobs[CCMP + name + ".plan"].decode()
            ref = r.anchors["fixed"][name]
            require(ref["objects"] == frozen[name]["receipt"]["objects"])
            for version in ("v1", "v2"):
                q = r.example(name, v2=version == "v2")
                require(
                    q
                    == dict(
                        source=case["source"]
                        if version == "v1"
                        else self.blobs[ROOT + name + ".v2.hepta"].decode(),
                        contract=self.blobs[ROOT + name + ".contract"].decode(),
                        x86_64=case["plan"],
                        aarch64=short,
                    )
                )
                self.cases[name, version] = q
                expected = (
                    digest(frozen[name]["receipt"])
                    if version == "v1"
                    else frozen[name]["v2_reply"]
                )
                self.references[digest(q)] = expected
        q = json.loads(self.blobs[ROOT + "request.json"])
        require(
            q == self.cases[r.QU, "v2"]
            and self.references[digest(q)]
            == digest(json.loads(self.blobs[ROOT + "reply.json"]))
        )
        self.verify()

    def dispatch(self, action, args):
        if action == "wsp_plans":
            return self.plans(args)
        if action in ("wsp_edit", "wsp_locate"):
            q = {key: args[key] for key in ("source", "contract", *ARCH)}

            # The general contract tool still admits explicit partial postconditions.
            # This workflow fixes all other lines of the full-domain contract.
            def fixed(contract):
                rows = contract.split("\n")
                return rows[:4] + rows[6:]

            if not any(
                fixed(q["contract"]) == fixed(self.cases[name, "v2"]["contract"])
                for name in RULES.values()
            ):
                return reject("full_contract_required", "contract")
            return self.edit(q, args) if action == "wsp_edit" else self.locate(q, args)
        ok, result = super().dispatch(action, args)
        if action == "contract_profile" and ok:
            result["approved_entries"] += list(RULES.values())
            result["wsp"] = dict(
                rules=RULES,
                next_call=dict(
                    name="hia_leaf_wsp_plans", arguments=dict(rule="quality")
                ),
                evidence_revision=self.extra["evidence_revision"],
                lock_sha256=PIN,
            )
        return ok, result

    def plans(self, args):
        name = RULES[args["rule"]]
        version = args.get("syntax", "v2")
        q = self.cases[name, version]
        lines = q["contract"].splitlines()
        declared = {}
        for i, arch in enumerate(ARCH, 4):
            tag, size, count = lines[i].split()
            require(tag == arch)
            cap = dict(text_bytes=int(size), instructions=int(count))
            if "budgets" in args:
                cap = args["budgets"][arch]
                lines[i] = f"{arch} {cap['text_bytes']} {cap['instructions']}"
            declared[arch] = cap
        base = dict(source=q["source"], contract="\n".join(lines) + "\n")
        pairs = [
            dict(x86_64=q["x86_64"], aarch64=plan)
            for plan in (self.previous[name], q["aarch64"])
        ]
        ok, result = super().dispatch(
            "contract_choices", dict(**base, candidates=pairs)
        )
        require(ok)
        result.update(
            entry=name,
            core=self.review.anchors["cores"][name],
            syntax=version,
            budgets=declared,
            candidate_labels=["previous", "short"],
            targets=list(TARGETS),
            scope="requires true",
            evidence_revision=self.extra["evidence_revision"],
            lock_sha256=PIN,
            aarch64_changed_lines=diff(self.previous[name], q["aarch64"]),
            ranges="1-based half-open plan lines; 0-based byte PC in .text",
            next_call=dict(
                name="hia_leaf_contract_choices",
                arguments=dict(**base, candidates=pairs),
            ),
        )
        return True, result

    def first_excess(self, q, error):
        """Locate the first actual instruction crossing each rejected cap, including setcc expansion."""
        arch = error["arch"]
        if arch == "aarch64":
            r = self.review.arm
            src = r.core.read_source(q["source"])
            raw, steps = r.encoder.emit(src, q[arch])
            rows = [(4 * i, 4 * i + 4, s["line"]) for i, s in enumerate(steps)]
        else:
            x = self.review.x86
            src = x.read_source(q["source"])
            _, raw, _, spans = x.emit(src, q[arch])
            events = []
            x.model.machine(
                raw, [self.review.arm.core.bv(0) for _ in src.fn["params"]], events
            )
            rows = []
            for pc, end, *_ in events:
                start = max(k for k in spans if k <= pc)
                rows.append((pc, end, spans[start][0]))
        require([len(raw), len(rows)] == error["observed"])
        size, limit = error["allowed"]
        first = {}
        for i, (pc, end, num) in enumerate(rows, 1):
            for k, bad in (("text_bytes", end > size), ("instructions", i > limit)):
                if bad and k not in first:
                    first[k] = dict(
                        index=i - 1, pc=pc, end=end, plan_span=linespan(q[arch], num)
                    )
        require(set(first) == set(error["exceeded"]))
        return first

    def diagnose(self, q, details=None):
        ok, result = super().diagnose(q, details)
        key = digest(q)
        result["request_sha256"] = key
        if ok:
            if key in self.references:
                require(result["receipt_sha256"] == self.references[key])
            return ok, result
        arch = result.get("field")
        if result["code"] == "resource":
            result["first_excess"] = self.first_excess(q, result)
        if arch in ARCH:
            # A model failure line can be a consumer, not the instruction that changed.
            rows = q[arch].splitlines()
            for name in RULES.values():
                if q["source"] not in (
                    self.cases[name, "v1"]["source"],
                    self.cases[name, "v2"]["source"],
                ):
                    continue
                ref = self.cases[name, "v2"]
                refs = (
                    [("short", ref[arch])]
                    if arch == "x86_64"
                    else [("short", ref[arch]), ("previous", self.previous[name])]
                )
                for label, text in refs:
                    expected = text.splitlines()
                    if len(expected) != len(rows):
                        continue
                    delta = [
                        i
                        for i, (a, b) in enumerate(zip(rows, expected, strict=True))
                        if a != b
                    ]
                    if len(delta) == 1:
                        i = delta[0]
                        result["single_line_difference"] = dict(
                            reference=label,
                            reference_plan_sha256=self.loader.digest(text.encode()),
                            plan_span=linespan(q[arch], i + 1),
                            old=rows[i],
                            reference_line=expected[i],
                            approval_required=True,
                        )
                        return ok, result
        return ok, result

    def edit(self, q, args):
        key = digest(q)
        if args["request_sha256"] != key:
            return reject("stale_request", "request_sha256", actual=key)
        field = args["arch"]
        line = args["line"]
        plan = q[field]
        rows = plan.split("\n")
        if (
            not plan.endswith("\n")
            or line >= len(rows)
            or args["old"] != rows[line - 1]
        ):
            return reject("stale_line", field, line=line)
        old, new = args["old"], args["new"]
        if (
            " => " not in old
            or " => " not in new
            or old.split(" => ")[0] == new.split(" => ")[0]
        ):
            return reject("instruction_only", field, line=line)
        edit = dict(
            arch=field,
            line=line,
            old=old,
            new=new,
            before_request_sha256=key,
            plan_span=linespan(plan, line),
        )
        rows[line - 1] = new
        updated = {**q, field: "\n".join(rows)}
        ok, data = self.diagnose(updated)
        if not ok:
            return False, dict(**data, attempted_edit=edit)
        return True, dict(
            **data,
            checked_edit=edit,
            selected=None,
            next_call=dict(name="hia_leaf_contract_check", arguments=updated),
        )

    def locate(self, q, args):
        info = {}
        ok, data = self.diagnose(q, info)
        if not ok:
            return False, data
        if data["receipt_sha256"] != args["receipt_sha256"]:
            return reject("stale_receipt", "receipt_sha256")
        proof = data["receipt"]
        target = args["target"]
        pc = args["pc"]
        r = self.review
        arch = "x86_64" if target == r.contract.X64 else "aarch64"
        length, count = proof["usage"][arch]
        if pc >= length:
            return reject("pc_outside_text", "pc", text_bytes=length)
        src = r.arm.core.read_source(q["source"])
        if arch == "x86_64":
            rows = info["xlist"]
            offset = rows[0]["object_start"]
            require(self.loader.digest(info["xobj"]) == proof["objects"][target])
            row = next(i for i in rows if i["pc"] <= pc < i["end"])
            end = row["end"]
            line = row["plan_line"]
            consumers = row["consumer_paths"]
            params = row["parameter_paths"]
            constant = row["constant_path"]
            require(
                (offset + row["pc"], offset + end)
                == (row["object_start"], row["object_end"])
            )
        else:
            arm = r.arm
            body, steps = arm.encoder.emit(src, q[arch])
            obj = arm.encoder.wrap(body, proof["entry"], target)
            raw, binding = arm.encoder.bind(obj, proof["entry"], target)
            require(
                raw == body and binding["object_sha256"] == proof["objects"][target]
            )
            offset = binding["text_offset"]
            forms, listing = arm.decode.inspect(body, steps)
            checked, rows = arm.machine.prove(src, forms, steps, listing)
            require(
                checked == proof["named_values"][arch] and forms == info["arm_forms"]
            )
            row = rows[pc // 4]
            line = row["line"]
            end = row["pc"] + 4
            consumers = row["consumers"]
            params = row["parameters"]
            constant = row["constant"]
        require(len(rows) == count and digest(rows) == proof["maps"][arch])
        start = row["pc"]
        require(start <= pc < end <= length)
        paths = src.locations
        return True, dict(
            target=target,
            arch=arch,
            core=proof["core"],
            entry=proof["entry"],
            object_sha256=proof["objects"][target],
            map_sha256=proof["maps"][arch],
            receipt_sha256=data["receipt_sha256"],
            request_sha256=data["request_sha256"],
            pc=pc,
            text_offset=offset,
            instruction_pc=[start, end],
            object_range=[offset + start, offset + end],
            byte_in_instruction=pc - start,
            plan_span=linespan(q[arch], line),
            plan_text=q[arch].splitlines()[line - 1],
            direct=paths.get(row["direct"]),
            consumers=[paths[k] for k in consumers],
            parameters=[paths[k] for k in params],
            constant=paths.get(constant),
            depends_on=row["depends_on"],
            runtime_mapping_checked=False,
        )
