# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check agent-proposed arithmetic without loading or running either object."""
from hashlib import sha256
import json
from pathlib import Path
import platform
import re
import subprocess
import sys

from check import inspect_object

ROOT = Path(__file__).resolve().parent
TARGET = "aarch64-unknown-linux-gnu"
DESCRIBE, ASSEMBLE, COMPARE, BIND, READ = (
    "hia_u8_" + op for op in ("guide", "assemble", "compare", "select", "read"))
PAGE = 1152
HEADER = ("hia-asm.v2 hepta.hia.program.v9 arithmetic\nexports(calc)\n"
          "fn calc(x:u8) -> (u8) effects() entry(start)\nblock start(*)\n")
NAME = r"[a-z][a-z0-9_]{0,15}"
DEFINE = re.compile(rf"({NAME}):u8 = (?:const (0|[1-9][0-9]{{0,2}})|"
                    rf"(int\.(?:add|sub|mul)\.wrap)\(({NAME}),({NAME})\))")
RETURN = re.compile(rf"ret\(({NAME})\)")
BASE = HEADER + ("  a:u8 = int.add.wrap(x,x)\n  b:u8 = int.add.wrap(a,a)\n"
                 "  c:u8 = int.sub.wrap(b,x)\n  ret(c)\nend\n")
PROPOSAL = HEADER + "  k:u8 = const 3\n  b:u8 = int.mul.wrap(x,k)\n  ret(b)\nend\n"


class Refusal(ValueError):
    pass


def need(ok, why):
    if not ok:
        raise Refusal(why)


def digest(data):
    return sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def catalog():
    source = dict(type="string", minLength=1, maxLength=4096)
    target = dict(type="string", enum=[TARGET])
    pin = dict(type="string", pattern="^[0-9a-f]{64}$")
    base = dict(source=source, target=target)
    compare = dict(**base, context=pin, candidate=source,
                   objective=dict(type="string", enum=["textBytes", "objectBytes"]),
                   minimumSaving=dict(type="integer", minimum=1, maximum=1024))
    read = dict(generation=dict(type="integer", minimum=1), sha256=pin,
                area=dict(type="string", enum=["object", "text"]),
                offset=dict(type="integer", minimum=0, maximum=1151))
    def tool(name, desc, fields):
        return dict(name=name, description=desc, inputSchema=dict(
            type="object", properties=fields, required=list(fields), additionalProperties=False))
    return [tool(DESCRIBE, "Read the grammar and a complete HIA example.", {}),
            tool(ASSEMBLE, "Assemble and independently check a baseline. Keep its context.", base),
            tool(COMPARE, "Compare your rewrite on every u8 input. Keeps the baseline available.", compare),
            tool(BIND, "Recompute a comparison and stage the selected object for reading.",
                 dict(**compare, decision=pin)),
            tool(READ, "Read verified bytes from the latest build in this session.", read)]


def contract(text):
    """Reconstruct a small Core independently from the submitted source."""
    lines = []
    for line in text.replace("\r\n", "\n").split("\n"):
        raw = line.partition("#")[0].strip(" \t")
        if raw:
            lines.append(raw)
    need(len(text.encode()) <= 4096 and 6 <= len(lines) <= 38, "source_size")
    need(lines[:4] == HEADER.splitlines() and lines[-1] == "end", "signature")
    values = {"x": bytes(range(256))}
    indices = {"x": 0}
    seq, ops = [], []
    for line in lines[4:-2]:
        m = DEFINE.fullmatch(line)
        need(m, "instruction")
        dst, literal, op, left, right = m.groups()
        need(dst not in values, "duplicate")
        if literal is not None:
            n = int(literal)
            need(n < 256, "literal_range")
            values[dst] = bytes([n]) * 256
            name, args, attrs = "const", [], {"value": n}
            seq.append(("const", n))
        else:
            need(left in values and right in values, "operand")
            def arithmetic(a, b):
                if op == "int.add.wrap":
                    return a + b
                if op == "int.sub.wrap":
                    return a - b
                return a * b
            values[dst] = bytes(arithmetic(a, b) % 256
                                for a, b in zip(values[left], values[right]))
            name, args, attrs = op, [left, right], {}
            seq.append((op, indices[left], indices[right]))
        indices[dst] = len(seq)
        ops.append(dict(out=[dict(name=dst, type="u8")], op=name, args=args, attrs=attrs))
    result = RETURN.fullmatch(lines[-2])
    need(result and result[1] in values, "return")
    params = [dict(name="x", type="u8")]
    block = dict(id="start", params=params, ops=ops, term=dict(op="ret", values=[result[1]]))
    fn = dict(name="calc", params=params, returns=["u8"], effects=[], entry="start", blocks=[block])
    doc = dict(schema="hepta.hia.program.v9", module="arithmetic", exports=["calc"], functions=[fn])
    return doc, tuple(seq), indices[result[1]], values[result[1]]


class Backend:
    def __init__(self, expected):
        self.expected = expected
        self.emulated = platform.machine() == "x86_64"
        self.profile = digest(canonical(expected))

    def describe(self):
        return dict(status="ok", profile=self.profile, target=TARGET,
                    input="Exactly one u8 parameter and result, one block and no effects.",
                    syntax=["Use the example header verbatim. Each name matches " + NAME,
                            "0 to 32 SSA definitions. Reference earlier definitions or x.",
                            "k:u8 = const 3", "v:u8 = int.add.wrap(x,k)",
                            "v:u8 = int.sub.wrap(x,k)", "v:u8 = int.mul.wrap(x,k)",
                            "ret(v) followed by end. LF or CRLF. # line comments."],
                    example=dict(source=BASE, target=TARGET),
                    proposal=dict(candidate=PROPOSAL, objective="textBytes", minimumSaving=20),
                    order=[ASSEMBLE, COMPARE, BIND, READ], inputsCompared=256,
                    execution="Only pinned HIA tools run. Objects are returned as data.",
                    limits=["Linux AArch64 ELF", "4096 usable stack bytes and aligned SP",
                            "Code size only. No timing or deployment claim."])

    def _run(self, name, data):
        path = ROOT / name
        need(not path.is_symlink() and digest(path.read_bytes()) == self.expected[name], "tool")
        command = ["/usr/bin/prlimit", "--cpu=45", "--core=0", "--stack=16777216"]
        if self.emulated:
            command.extend(["--fsize=268435456", "--", "/usr/bin/qemu-aarch64"])
        else:
            command.extend(["--fsize=0", "--as=2147483648", "--"])
        run = subprocess.run(command + [str(path)], cwd=ROOT, timeout=20, input=data,
                             capture_output=True, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        need(run.returncode == 0 and not run.stderr and 0 < len(run.stdout) <= 65536, name)
        return run.stdout

    def _compile(self, source):
        expected, seq, slot, values = contract(source)
        raw = source.encode()
        core = self._run("h201", raw)
        need(canonical(json.loads(core)) == canonical(expected), "source_core")
        need(self._run("check", core) == bytes(8), "admission")
        v1 = self._run("command", core)
        need(self._run("h201", v1) == core, "canonical_round_trip")
        obj = self._run("platform", TARGET.encode() + b"\n" + v1)
        image = inspect_object(obj)
        need(image["decoded"] == seq and image["result_slot"] == slot, "instruction_relation")
        need(image["values"] == values, "value_relation")
        evidence = dict(source=digest(raw), core=digest(core), normalized=digest(v1),
                        sha256=digest(obj), objectBytes=len(obj), textBytes=image["text_bytes"],
                        text=image["text_sha256"], operations=len(seq), values=digest(values))
        return obj, values, evidence

    def _context(self, evidence):
        return digest(canonical(dict(version=1, profile=self.profile, target=TARGET, baseline=evidence)))

    def _stage(self, built, extra):
        obj, _, data = built
        return obj, dict(status="ok", target=TARGET, sha256=data["sha256"], selected=data,
                         executed=False, areas=dict(object=dict(offset=0, bytes=len(obj), sha256=data["sha256"]),
                         text=dict(offset=64, bytes=data["textBytes"], sha256=data["text"])), **extra)

    def emit(self, source, target):
        need(target == TARGET, "target")
        built = self._compile(source)
        return self._stage(built, dict(context=self._context(built[2]), action="Baseline"))

    def _compare(self, args, commit):
        baseline = self._compile(args["source"])
        context = self._context(baseline[2])
        need(args["context"] == context, "stale_context")
        candidate = self._compile(args["candidate"])
        goal = args["objective"]
        delta = baseline[2][goal] - candidate[2][goal]
        mismatch = next((dict(x=i, expected=x, observed=y)
                         for i, (x, y) in enumerate(zip(baseline[1], candidate[1])) if x != y), None)
        passed = mismatch is None and delta >= args["minimumSaving"]
        record = dict(context=context, objective=goal, minimumSaving=args["minimumSaving"],
                      candidate=candidate[2], baseline=baseline[2], difference=delta, inputsCompared=256,
                      equivalent=mismatch is None, counterexample=mismatch,
                      recommendation="Candidate" if passed else "Baseline")
        decision = digest(canonical(record))
        if commit:
            need(args["decision"] == decision, "stale_decision")
        use = commit and passed
        return self._stage(candidate if use else baseline, dict(**record, decision=decision,
                           action="SelectCandidate" if use else "KeepBaseline"))

    def compare(self, args):
        return self._compare(args, False)

    def bind(self, args):
        return self._compare(args, True)
