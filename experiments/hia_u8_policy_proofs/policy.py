# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Rebuild the pinned HIA v1 Core, then lower its policy blocks to Lean terms."""
from pathlib import Path
from hashlib import sha256
import json
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
POLICY = HERE if (HERE / "choose.hepta").is_file() else HERE.parent / "hia_u8_policy"
SOURCE = "394b591e204a4dd7215f823ceb27a17a94624ba7b80db4e68c7897bf94fd5864"
CORE = "4fcdbd93cd34326361d2713f534f1e6159929a4b720e226071ee2ed81809eb9e"


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def comma(s):
    return s.split(",") if s else []


def params(s):
    return [dict(name=n, type=t) for n, t in (part.split(":") for part in comma(s))]


def edge(target, args):
    return dict(target=target, args=comma(args))


def core_of(data):
    lines = iter(data.decode("ascii").splitlines())
    check(next(lines) == "hia-asm.v1 hepta.hia.program.v9 selfhost_exec", "signature")
    functions = []
    for line in lines:
        f, ps, ret, fx, start = re.fullmatch(
            r"fn (f\d+)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\) entry\((b\d+)\)", line).groups()
        blocks = []
        functions.append(dict(name=f, params=params(ps), returns=comma(ret),
                              effects=comma(fx), entry=start, blocks=blocks))
        for line in lines:
            if line == "end":
                break
            label, args = re.fullmatch(r"block (b\d+)\(([^)]*)\)", line).groups()
            ops = []
            for line in lines:
                check(line.startswith("  "), "indent")
                line = line[2:]
                if line.startswith("ret("):
                    term = dict(op="ret", values=comma(line[4:-1]))
                    break
                if line.startswith("jump "):
                    dest, fields = re.fullmatch(r"jump (b\d+)\(([^)]*)\)", line).groups()
                    term = dict(op="jump", **edge(dest, fields))
                    break
                if line.startswith("branch "):
                    pred, t, a, f0, b = re.fullmatch(
                        r"branch (v\d+) (b\d+)\(([^)]*)\) (b\d+)\(([^)]*)\)", line).groups()
                    term = {"op": "branch", "cond": pred, "then": edge(t, a), "else": edge(f0, b)}
                    break
                dest, op, values, attrs = re.fullmatch(
                    r"([^ ]+) = ([a-z0-9.]+)\(([^)]*)\)(?: (.*))?", line).groups()
                ops.append(dict(out=[] if dest == "_" else params(dest), op=op,
                                args=comma(values), attrs=json.loads(attrs or "{}")))
            blocks.append(dict(id=label, params=params(args), ops=ops, term=term))
    obj = dict(schema="hepta.hia.program.v9", module="selfhost_exec", functions=functions)
    return json.dumps(obj, separators=(",", ":")).encode()


def binding(inst):
    x, op, args, attrs = (inst[k] for k in ("out", "op", "args", "attrs"))
    operands = " ".join(args)
    if op == "const":
        expr = str(attrs["value"])
    elif op == "call":
        expr = "call" + attrs["function"][1:] + " " + operands
    elif op == "buffer.len":
        expr = args[0]  # length-only signature for f0.b0
    elif op == "buffer.load":
        expr = f"({args[0]}.byte {args[1]}).toNat"
    elif op == "buffer.load.u64.le":
        expr = f"{args[0]}.word {args[1]}"
    elif op == "int.cast" and attrs == {"mode": "wrap"}:
        # u8 -> u64 and u64 <-> usize are identities on this 64-bit profile.
        expr = args[0] + (" % 4294967296" if x[0]["type"] == "u32" else "")
    elif op.startswith("compare."):
        sign = {"eq": "=", "lt": "<", "le": "≤", "ge": "≥"}[op[8:]]
        expr = f"decide ({args[0]} {sign} {args[1]})"
    elif op in ("bool.and", "bool.or"):
        expr = args[0] + (" && " if op == "bool.and" else " || ") + args[1]
    elif op in ("int.add.wrap", "int.mul.wrap"):
        expr = ("add64 " if op == "int.add.wrap" else "mul64 ") + operands
    elif op == "select":
        expr = f"if {args[0]} then {args[1]} else {args[2]}"
    else:
        raise ValueError(op)
    name = x[0]["name"]
    check(re.fullmatch(r"v\d+", name), name)
    ty = "Bool" if x[0]["type"] == "bool" else "Nat"
    return f"  let {name} : {ty} := {expr}"


def emit(core):
    check(digest(core) == CORE, "unexpected HIA Core")
    f0, f1, f2, f3 = json.loads(core)["functions"]
    gate, failure, write = f0["blocks"]
    start, step, final = f1["blocks"]
    check(final["term"] == {"op": "ret", "values": ["v21"]}, "loop exit")
    check(start["term"]["target"] == "b1" and start["term"]["args"][0] == "v0", "initial edge")
    check(gate["term"]["then"] == edge("b2", "v0,v1") and
          gate["term"]["else"] == edge("b1", ""), "entry")
    again = step["term"]["then"]
    finish = step["term"]["else"]
    check(again["target"] == "b1" and again["args"][0] == "v2" and
          finish["target"] == "b2", "loop edge")
    out = []

    def emit_block(header, block, tail=None):
        out.append("def " + header + " :=")
        stores = []
        for op in block["ops"]:
            if op["op"] == "buffer.store.u64.le":
                check(block is write and op["args"][0] == "v15", "output")
                stores.extend(op["args"][1:])
            else:
                out.append(binding(op))
        if tail is None:
            tail = ", ".join(stores + block["term"]["values"])
        out.extend(["  (" + tail + ")", ""])

    emit_block("sourceGate (v0 v1 : Nat) : Bool", gate, gate["term"]["cond"])
    emit_block("sourceFailure : Nat", failure)
    emit_block("sourceWrites (v14 : Packet) (call1 : Packet → Nat) "
               "(call2 : Packet → Nat → Nat) : Nat × Nat × Nat × Nat × Nat", write)
    emit_block("sourceStart : Nat", start, start["term"]["args"][1])
    emit_block("sourceStep (v2 : Packet) (v3 : Nat) : Bool × Nat × Nat", step,
               ", ".join([step["term"]["cond"], again["args"][1], finish["args"][0]]))
    emit_block("sourceDecision (v0 : Packet) (v1 : Nat) "
               "(call3 : Packet → Nat → Nat → Nat) : Nat", f2["blocks"][0])
    emit_block("sourceGroup (v0 : Packet) (v1 v2 : Nat) : Nat", f3["blocks"][0])
    return "\n".join(out) + "\n"


def generated():
    data = (POLICY / "choose.hepta").read_bytes()
    check(digest(data) == SOURCE, "unexpected HIA source")
    return emit(core_of(data))

MODEL = "17909dfeb248288e2c4b9d1d760cf010825f6ef3eaccc9c3569367725e8dd492"
LOG = "01ca9e5fce7aac795471cc2ac71650937f7cb230800719caeb68dbef539eb443"
VERSION = "4.19.0"
IMAGE = "b814dee0153803ca85c6e8a906621f7acb731d0adcd60922e6dd1f0267b7210c"


def theorem_source(request=None, reply=None):
    """General proofs alone, or also instantiate the exact frame and reply."""
    raw = (HERE / "Policy.lean.in").read_bytes()
    check(digest(raw) == MODEL, "model")
    model = raw.decode()
    check((request is None) == (reply is None), "request and reply are paired")
    sample = ""
    if request is not None:
        check(type(request) is bytes and len(request) == 1104, "request size")
        check(type(reply) is bytes and len(reply) == 16, "reply size")
        reason, index = struct.unpack("<QQ", reply)
        check(reason <= 5 and index <= 256, "reply fields")
        words = ",".join(map(str, struct.unpack("<138Q", request)))
        sample = f"""
def frame : Packet := rawPacket [{words}]
theorem receipt : choose frame = {reason} ∧ index frame = {index} := by decide +kernel
#print axioms receipt
"""
    return model.replace("-- Generated Core blocks", generated()).replace(
        "-- Concrete packet theorem", sample).encode()


def kernel(lean, module, concrete):
    tool = Path(lean)
    check(tool.is_absolute() and tool.is_file(), "lean_path")
    with tempfile.TemporaryDirectory(prefix="hia-policy-") as d:
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "TMPDIR": d, "HOME": d}
        try:
            run = subprocess.run([str(tool), "-j1", "--stdin"], cwd=d, env=env,
                                 input=module, capture_output=True, timeout=90)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError("Lean unavailable") from exc
    check(run.returncode == 0 and not run.stderr, "kernel_refusal")
    stamp = run.stdout.splitlines(keepends=True)
    check(stamp.pop() == ('"' + VERSION + '"\n').encode(), "Lean version")
    if concrete:
        check(stamp.pop() == b"'HIA.Policy.receipt' depends on axioms: [propext]\n",
              "concrete theorem")
    check(digest(b"".join(stamp)) == LOG, "unexpected theorem log")
    return dict(lean=VERSION, kernelChecked=True, declarations=len(stamp)+int(concrete),
                module=digest(module), log=digest(run.stdout))


def certify_decision(request: bytes, reply: bytes, *, lean: Path) -> dict:
    """Kernel check the two returned words, including rejections. No policy executes here."""
    check(request is not None and reply is not None, "pair")
    module = theorem_source(request, reply)
    info = kernel(lean, module, True)
    reason, index = struct.unpack("<QQ", reply)
    return dict(info, source=SOURCE, core=CORE, request=digest(request), reply=reply.hex(),
                reason=reason, firstDifference=index if index != 256 else None)
