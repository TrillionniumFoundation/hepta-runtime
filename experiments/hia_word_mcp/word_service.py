"""Local stdio MCP for unsigned HIA functions on five ARM64 object targets."""
from __future__ import annotations

import argparse
import asyncio
from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory

from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server
import z3

FRONT = "5f1b5ac0a22a36a5567e553f5e8e38949a11cc62dae32649abbf3cdbaf4a2cbd"
SCHEMA = "hepta.runtime.hia-word-service.v1"
METHODS = ("hia_word_guide", "hia_word_plan", "hia_word_build", "hia_word_check")
POLICY = dict(product_executed=False, deployment_authorized=False, replacement_enabled=False,
              measured_speedup=False, device_probed=False, fallback="original")
MAX = 32760


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return sha256(raw).hexdigest()


def wire(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def pinned(path, expected):
    require(path.is_file() and not path.is_symlink(), "source")
    raw = path.read_bytes()
    require(sha(raw) == expected, "identity")
    return raw


def obj(**properties):
    return dict(type="object", required=list(properties), additionalProperties=False, properties=properties)


def operate(path, raw, directory):
    # Only the reviewed local bootstrap and its two fixed products are run.
    child = subprocess.run([path], input=raw, cwd=directory, env={"LC_ALL": "C"},
                           capture_output=True, timeout=60)
    require(child.returncode == 0 and child.stdout and not child.stderr, "translation")
    return child.stdout


class Backend:
    def __init__(self, root, compiler, directory):
        require(sys.platform == "linux" and sys.flags.isolated and sys.dont_write_bytecode
                and not sys.flags.optimize and z3.get_version_string() == "4.15.4", "environment")
        self.work = directory
        path = root/"experiments/hia_portable_word"
        pinned(path/"word_input.py", FRONT)
        front = runpy.run_path(str(path/"word_input.py"))
        native = front["module"]("native_a64.py", front["NATIVE"])
        reviewed = front["module"]("trial_windows.py", native["TRIAL"])
        trial, _, self.win, self.arm, self.coff = reviewed["setup"](root)
        from hepta.hia_agent_assembly import assemble_program
        self.assemble = assemble_program
        self.native = native
        self.modes = native["MODES"]
        self.targets = sorted(self.modes)
        self.seed = sha(compiler.read_bytes())
        require(self.seed in native["SEEDS"], "unknown local bootstrap")
        self.identities = dict(bootstrap=self.seed, frontend=front["EXECUTABLE"],
                               emitter=native["EXECUTABLE"], solver=z3.get_version_string(),
                               service=sha(Path(__file__).read_bytes()), checker_driver=native["TRIAL"])
        self.images = {}
        for key, name, pin in (("frontend", "word_input.hepta", front["SOURCE"]),
                               ("emitter", "native_a64.hepta", native["EMITTER"])):
            raw = pinned(path/name, pin)
            data = operate(compiler, raw, directory)
            require(sha(data) == self.identities[key] and sha(compiler.read_bytes()) == self.seed,
                    "bootstrap output")
            self.images[key] = directory/key
            with self.images[key].open("xb") as stream:
                stream.write(data)
            self.images[key].chmod(0o500)
        self.samples = {name: pinned(path/name, pins[0]).decode("ascii")
                        for name, pins in trial["SOURCES"].items()}

    def run(self, key, data):
        image = self.images[key]
        pinned(image, self.identities[key])
        return operate(image, data, self.work)

    def guide(self):
        candidate = self.samples["weighted.hepta"]
        original = candidate.replace("  ret(total)", "  zero:u8 = const 0\n"
                                     "  kept:u8 = int.add.wrap(total,zero)\n  ret(kept)")
        return dict(status="guide", targets=self.targets, sources=self.samples, methods=list(METHODS),
                    example=dict(original=original, proposal=candidate, target="aarch64-linux-android"),
                    steps=["Choose one target, a specification and an explicit proposal.",
                           "Use identical original and proposal for direct translation without a rewrite.",
                           "Plan first. Pass exactly those inputs and plan_key to build.",
                           "Check the object SHA-256 locally. Add product to the build inputs to recheck."],
                    profile="Canonical v2, primitive v8, one exported start block, unsigned u8/u32/u64, "
                            "at most six arguments and 64 operations. Keep explicit effects and line endings.",
                    limits="One unlinked object. No external calls, deployment, timing or hardware checks.")

    def source(self, source, target):
        require(type(source) is str and 0 < len(source) <= MAX and source.isascii() and
                source.startswith("hia-asm.v2 ") and source.endswith("\n"), "canonical source")
        raw = source.encode("ascii")
        core = self.assemble(source)
        doc = core.as_dict()
        fn, = doc["functions"]
        name = fn["name"]
        require(doc.get("exports") == [name] and len(fn["params"]) <= 6 and
                len(fn["blocks"]) == 1 and len(fn["blocks"][0]["ops"]) <= 64, "profile")
        # The independent hosted profile checks operand widths, constants and totality.
        expected = self.win["emit"](core, target=target)
        mode = self.modes[target]
        packet = self.run("frontend", str(mode).encode("ascii")+b"\n"+raw)
        require(packet == self.native["package"](self.native["serialize"](core), mode, name),
                "source to SSA agreement")
        signature = dict(name=name, params=[p["type"] for p in fn["params"]],
                         returns=fn["returns"], effects=fn["effects"])
        record = dict(source_sha256=sha(raw), core_sha256=core.sha256, packet_sha256=sha(packet),
                      object_sha256=sha(expected.object_bytes), text_bytes=len(expected.text_bytes))
        return core, packet, expected, signature, record

    def proof(self, core, target, data):
        fn, = core.as_dict()["functions"]
        symbol = fn["name"]
        if target in self.win["MACHINES"]:
            text = self.coff["read_object"](data, self.win["MACHINES"][target], symbol)
        else:
            text = self.arm["extract"](data, target, symbol)
        registers = [z3.BitVec("argument"+str(i), 64) for i in range(len(fn["params"]))]
        expected, faults = self.arm["expected"](z3, fn, registers)
        result = self.arm["decoded"](z3, text, registers)
        # Serialize the property with stable argument names. Solver.to_smt2()
        # can include session-dependent node numbers even for the same input.
        bad = z3.Or(result != expected, *faults)
        lines = ["(set-logic QF_BV)"] + [
            "(declare-fun argument"+str(i)+" () (_ BitVec 64))" for i in range(len(registers))]
        lines += ["(assert "+bad.sexpr()+")", "(check-sat)", ""]
        query = "\n".join(lines)
        solver = z3.SolverFor("QF_BV")
        solver.set(timeout=15000)
        solver.from_string(query)
        require(len(solver.assertions()) == 1 and solver.check() == z3.unsat, "inconsistent_or_unproved")
        return dict(core_sha256=core.sha256, object_sha256=sha(data), text_sha256=sha(text),
                    query_sha256=sha(query.encode("ascii")), result="unsat", faults=len(faults))

    def handle(self, index, args):
        if index == 0:
            return self.guide()
        target = args["target"]
        require(target in self.targets, "unsupported_target")
        original = self.source(args["original"], target)
        candidate = self.source(args["proposal"], target) if args["proposal"] != args["original"] else original
        require(original[3] == candidate[3], "signature_change")
        plan = dict(schema=SCHEMA, target=target, signature=original[3], original=original[4],
                    proposal=candidate[4], tools=self.identities)
        key = sha(wire(plan))
        if index == 1:
            return dict(status="planned", plan_key=key, plan=plan, equivalence_checked=False)
        require(args["plan_key"] == key, "stale_plan")
        data = self.run("emitter", candidate[1])
        require(data == candidate[2].object_bytes and 0 < len(data) <= 8192, "direct object")
        # Both comparisons use the actual returned object. Equivalence to the
        # proposed source alone would accept a faithfully implemented wrong edit.
        proposed = self.proof(candidate[0], target, data)
        required = self.proof(original[0], target, data)
        receipt = dict(plan=plan, plan_key=key, proposed=proposed, original=required,
                       object_bytes=len(data), object_sha256=sha(data),
                       scope="supplied unsigned leaf object, modeled faults and return register")
        product = dict(receipt=receipt, object_b64=b64encode(data).decode("ascii"))
        digest = sha(wire(product))
        if index == 2:
            return dict(status="checked_object", product=product, product_sha256=digest)
        require(index == 3 and wire(args["product"]) == wire(product), "product_mismatch")
        return dict(status="rechecked", product_sha256=digest)


def tools(backend):
    text = dict(type="string", minLength=1, maxLength=MAX)
    selection = dict(original=text, proposal=text, target={"enum": backend.targets})
    plan = dict(**selection, plan_key=dict(type="string", pattern="^[a-f0-9]{64}$"))
    product = obj(receipt=dict(type="object"), object_b64=dict(type="string", maxLength=12000))
    schemas = [obj(), obj(**selection), obj(**plan), obj(**plan, product=product)]
    descriptions = [
        "Discover supported targets, canonical HIA samples and an example transformation.",
        "Compare public signatures, run the HIA front end and bind both programs. No equivalence claim.",
        "Emit one ARM64 object in HIA. Check its modeled result and faults against both input functions.",
        "Rebuild and check the full supplied product against both functions. Does not authorize use.",
    ]
    return [types.Tool(name=name, description=description, inputSchema=schema,
                       annotations=types.ToolAnnotations(readOnlyHint=i == 0, destructiveHint=False,
                                                         idempotentHint=True, openWorldHint=False))
            for i, (name, description, schema) in enumerate(zip(METHODS, descriptions, schemas, strict=True))]


async def serve(backend):
    server = Server("hia-word", version="1.0.0",
                    instructions="Start with hia_word_guide. Objects are offered only for offline review.")

    @server.list_tools()
    async def listing():
        return tools(backend)

    @server.call_tool()
    async def run(name, arguments):
        try:
            # The stdio worker is deliberately sequential. All Z3 objects in
            # this worker stay on the same thread.
            result = backend.handle(METHODS.index(name), arguments)
        except (ValueError, TypeError, KeyError, IndexError, OSError, AssertionError, RuntimeError,
                OverflowError, z3.Z3Exception, subprocess.SubprocessError):
            result = dict(status="retain", reason="invalid_or_unproved")
        result.update(schema=SCHEMA, tools=backend.identities, **POLICY)
        return types.CallToolResult(isError=result["status"] == "retain", structuredContent=result,
               content=[types.TextContent(type="text", text=wire(result).decode("ascii"))])

    async with stdio_server() as (reader, writer):
        await server.run(reader, writer, server.create_initialization_options())


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--hepta", type=Path, required=True)
    cli.add_argument("--compiler", type=Path, required=True)
    args = cli.parse_args()
    with TemporaryDirectory(prefix="hia-word-") as tmp:
        asyncio.run(serve(Backend(args.hepta.resolve(strict=True), args.compiler.resolve(strict=True),
                                  Path(tmp).resolve(strict=True))))
