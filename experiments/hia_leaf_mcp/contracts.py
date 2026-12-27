"""Opt-in bridge to the pinned, independently maintained two-architecture review.

No input paths are derived from requests. Only the named evidence files are loaded.
"""

import ctypes
import hashlib
import json
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace

PIN = "6ef8f98fe4f336d17d8166edf15f31739ed347e13a860fbc331355991d32b7b3"
CONTRACT = "v5-leaf-contract/"
A64 = "v5-arm-leaf/"
X64 = "v5-leaf-plan/"
LLVM = Path("/usr/lib/x86_64-linux-gnu/libLLVM.so.19.1")
NAMES = {
    "contract_profile": "Discover the two-architecture grammar and a proved inline example. Choose clock_domain, clock, clock_short, or weighted.",
    "contract_check": "Prove one shared return contract for x86-64 and AArch64 plans on identical HIA Core. Check six target bindings and both code budgets. No execution.",
    "contract_choices": "Verify 1..4 explicit x86-64/AArch64 plan pairs under one unchanged source and contract. Report accepted indices and repair diagnostics without selecting.",
}
EXAMPLES = ("clock_domain", "clock", "clock_short", "weighted")


def inputs(action, obj):
    def text(n):
        return dict(type="string", minLength=1, maxLength=n)

    base = dict(source=text(32768), contract=text(4096))
    pair = dict(x86_64=text(16384), aarch64=text(16384))
    return {
        "contract_profile": obj(
            {"example": {**text(16), "pattern": "^(" + "|".join(EXAMPLES) + ")$"}}, []
        ),
        "contract_check": obj({**base, **pair}),
        "contract_choices": obj(
            {
                **base,
                "candidates": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 4,
                    "items": obj(pair),
                    "uniqueItems": True,
                },
            }
        ),
    }[action]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def wire(v):
    return json.dumps(
        v, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode()


def require(test):
    if not test:
        raise ValueError("contract evidence identity")


def fixed(path, pin):
    require(
        path.resolve(strict=True) == path
        and path.is_file()
        and path.stat().st_size <= 131072
    )
    blob = path.read_bytes()
    require(digest(blob) == pin)
    return blob


def llvm_pin(lock):
    require(LLVM.name == lock["soname"] and LLVM.is_file())
    with LLVM.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == lock["sha256"])


def llvm_facade(lock):
    """Resolve all trusted LLVM calls before the unchanged request audit hook."""
    llvm_pin(lock)
    dl = ctypes.CDLL(str(LLVM))
    exports = [
        "LLVMGetVersion",
        "LLVMCreateDisasm",
        "LLVMDisasmInstruction",
        "LLVMDisasmDispose",
        "LLVMInitializeAArch64TargetInfo",
        "LLVMInitializeAArch64TargetMC",
        "LLVMInitializeAArch64Disassembler",
    ]
    library = SimpleNamespace(**{key: getattr(dl, key) for key in exports})

    def existing(soname):
        require(soname == lock["soname"])
        return library

    # The disassembler uses one zeroed 128-byte array per instruction.
    # Preallocate its full 128-word bound for each allowed plan pair.
    pool = [ctypes.create_string_buffer(128) for _ in range(128 * 5)]

    def buffer(size):
        require(size == 128)
        return pool.pop()

    types = ("c_uint", "byref", "c_char_p", "c_void_p", "c_int", "c_uint64", "c_size_t")
    return SimpleNamespace(
        CDLL=existing,
        create_string_buffer=buffer,
        **{key: getattr(ctypes, key) for key in types},
    )


class Evidence:
    verifier = CONTRACT
    arm_ops = A64

    def __init__(self, root):
        require(
            root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
        )
        self.root = root
        self.pinfile = Path(__file__).resolve().parent / "contracts.lock.json"
        self.lock = json.loads(fixed(self.pinfile, PIN))
        self.blobs = self.capture()
        # The independently supplied locks remain mandatory, including their full
        # lists of modules, samples and original conformance cases.
        for line in self.blobs[CONTRACT + "modules.sha256"].decode().splitlines():
            expected, name = line.split("  ")
            require(digest(self.blobs[name]) == expected)
        arm = json.loads(self.blobs[A64 + "dependencies.json"])
        for name, pin in arm["samples"].items():
            require(digest(self.blobs[A64 + name]) == pin)
        require(digest(self.blobs[A64 + "cases.json.gz"]) == arm["vectors"])
        llvm_pin(self.lock["llvm"])

    def capture(self):
        fixed(self.pinfile, PIN)
        return {
            name: fixed(self.root / name, pin)
            for name, pin in self.lock["files"].items()
        }

    def verify(self):
        require(self.capture() == self.blobs)
        llvm_pin(self.lock["llvm"])

    def _module(self, name, relative):
        # Compile the captured, verified module. Never import other code from the evidence tree.
        require(name not in sys.modules)
        mod = ModuleType(name)
        mod.__file__ = str(self.root / relative)
        mod.__package__ = name.rpartition(".")[0]
        sys.modules[name] = mod
        exec(compile(self.blobs[relative], mod.__file__, "exec"), vars(mod))
        return mod

    def x86_package(self):
        name = "hia_leaf_plan"
        require(name not in sys.modules)
        mod = ModuleType(name)
        sys.modules[name] = mod
        mod.__file__ = str(self.root / (X64 + "hia_leaf_plan/__init__.py"))
        mod.__package__ = name
        mod.__path__ = []
        for sub in ("base", "model", "compiler"):
            setattr(
                mod,
                sub,
                self._module(name + "." + sub, X64 + "hia_leaf_plan/" + sub + ".py"),
            )
        exec(
            compile(
                self.blobs[X64 + "hia_leaf_plan/__init__.py"], mod.__file__, "exec"
            ),
            vars(mod),
        )
        return mod

    def boot(self, roots, api):
        arm = {
            k: self._module(
                k, (A64 if k in ("verify", "core") else self.arm_ops) + k + ".py"
            )
            for k in ("core", "decode", "encoder", "machine", "verify")
        }
        self.grammar = self._module("contract", self.verifier + "contract.py")
        self.review = self._module("cross_review", self.verifier + "review.py")
        # All named imports are already the captured modules. Preserve the original
        # setup's module hashes, trusted Hepta inventory and solver checks.
        original = sys.path[:]
        # The upstream standalone CLI appends these source directories to sys.path.
        # Pin them as non-importable while it performs its own mandatory checks.
        denied = [
            str(self.root / name.rstrip("/"))
            for name in sorted({X64, A64, CONTRACT, self.verifier, self.arm_ops})
        ]
        require(all(item not in original for item in denied))
        cached = {
            item: sys.path_importer_cache[item]
            for item in denied
            if item in sys.path_importer_cache
        }
        sys.path_importer_cache.update({item: None for item in denied})
        try:
            self.recheck = self.review.setup(roots)
        finally:
            sys.path[:] = original
            for item in denied:
                sys.path_importer_cache.pop(item, None)
            sys.path_importer_cache.update(cached)
        require(self.review.x86 is api.compiler and self.review.arm is arm["verify"])
        require(
            all(
                getattr(self.review.arm, k) is arm[k]
                for k in ("decode", "core", "encoder", "machine")
            )
        )
        require(self.review.contract is self.grammar)
        arm["decode"].c = llvm_facade(self.lock["llvm"])
        self.request = json.loads(self.blobs[CONTRACT + "request.json"])
        self.expected = json.loads(self.blobs[CONTRACT + "reply.json"])
        self.examples = {}
        for label in EXAMPLES:
            name = "weighted" if label == "weighted" else "wsp_clock_select"
            arm_plan = name + (
                "_ccmp" if label in ("clock_short", "clock_domain") else ""
            )
            contract = "tick_domain" if label == "clock_domain" else name
            expected = {
                "source": A64 + "samples/" + name + ".hepta",
                "x86_64": X64 + "samples/" + name + ".plan",
                "aarch64": A64 + "samples/" + arm_plan + ".plan",
                "contract": CONTRACT + contract + ".contract",
            }
            q = {k: self.blobs[v].decode() for k, v in expected.items()}
            if self.verifier == CONTRACT:
                require(
                    q
                    == self.review.example(
                        name,
                        label in ("clock_short", "clock_domain"),
                        label == "clock_domain",
                    )
                )
            self.examples[label] = q
        require(self.examples["clock_domain"] == self.request)
        require(wire(self.review.checked(self.request)) == wire(self.expected))
        self.verify()

    def diagnose(self, q, details=None):
        r = self.review
        try:
            data = r.check(q) if details is None else r.check(q, details)
        except self.grammar.Error as e:
            meta = dict(e.details)
            if meta["code"] == "entry":
                field = "source"
            else:
                field = "contract"
        except r.x86.Reject as e:
            meta = dict(e.details)
            field = "source" if meta["phase"] in ("profile", "source") else "x86_64"
        except r.arm.core.Reject as e:
            meta = dict(e.details)
            field = {
                "profile": "source",
                "source": "source",
                "cross_target_return": "contract",
            }.get(meta["phase"], "aarch64")
        except (
            ValueError,
            TypeError,
            KeyError,
            IndexError,
            OverflowError,
            RecursionError,
        ):
            return False, dict(code="malformed", phase="request")
        else:
            require(
                data["ok"] and data["executed"] is False and len(data["objects"]) == 6
            )
            require(
                all(
                    v["z3"] == v["cvc5"] == "unsat"
                    for v in [data["proof"], *data["named_values"].values()]
                )
            )
            return True, dict(
                receipt=data,
                receipt_sha256=digest(wire(data)),
                witness_decimal=[str(v) for v in data["witness"]],
            )
        meta["field"] = field
        code = meta["code"]
        if code == "resource":
            meta.update(
                repair="Shorten the indicated plan within the unchanged contract.",
                exceeded=[
                    k
                    for k, u, v in zip(
                        ("text_bytes", "instructions"),
                        meta["observed"],
                        meta["allowed"],
                    )
                    if u > v
                ],
            )
        elif code == "witness_invalid":
            meta["repair"] = "Provide a concrete u64 tuple satisfying requires."
        elif code == "not_equivalent":
            meta["repair"] = (
                "Recheck the precondition and return expression."
                if field == "contract"
                else "Recheck this architecture's SSA claims and result against the full input domain."
            )
            if field == "contract" and any(
                str(v).startswith("post_") for v in meta.get("lines", [])
            ):
                meta["line"] = 8
        if field in ("x86_64", "aarch64"):
            line = meta.get("plan_line") or next(
                (n for n in meta.get("lines", []) if type(n) is int), None
            )
        else:
            line = meta.get("line") or meta.get("source_line")
        if type(line) is int and line > 0:
            lines = q[field].splitlines(keepends=True)
            if line <= len(lines):
                start = len("".join(lines[: line - 1]).encode())
                end = start + len(lines[line - 1].rstrip("\r\n").encode())
                meta["edit_span"] = {"line": line, "byte_start": start, "byte_end": end}
        return False, meta

    def dispatch(self, action, args):
        if action == "contract_profile":
            selected = args.get("example", "clock_domain")
            example = self.examples[selected]
            ok, info = self.diagnose(example)
            require(ok)
            return True, dict(
                evidence_revision=self.lock["evidence_revision"],
                lock_sha256=PIN,
                source_headers=["hia-asm.v1", "hia-asm.v2"],
                contract_header=self.grammar.HEADER,
                prefix_types=self.grammar.SIG,
                sorts=dict(w="u64", b="predicate"),
                examples=list(EXAMPLES),
                example=selected,
                approved_entries=["weighted", "wsp_clock_select"],
                limits=dict(
                    stack_local=0,
                    effects=[],
                    max_candidates=4,
                    expression_tokens=96,
                    expression_depth=16,
                    budgets=["text_bytes", "instructions"],
                    nonempty_domain_witness=True,
                ),
                scope="All inputs for machine/Core equality. Only requires inputs for ensures-return. No target execution.",
                next_call=dict(name="hia_leaf_contract_check", arguments=example),
                **info,
            )
        if action == "contract_check":
            return self.diagnose(args)
        require(action == "contract_choices")
        accepted, rejected = [], []
        for i, pair in enumerate(args["candidates"]):
            request = dict(source=args["source"], contract=args["contract"], **pair)
            ok, detail = self.diagnose(request)
            if ok:
                accepted.append(dict(index=i, **detail))
            else:
                rejected.append(dict(index=i, diagnostic=detail))
        return True, dict(
            accepted=accepted,
            rejected=rejected,
            selected=None,
            source_sha256=digest(args["source"].encode()),
            contract_sha256=digest(args["contract"].encode()),
        )
