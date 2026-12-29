# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offer explicit Linux x86-64 HIA startup profiles over stdio. Never run a submitted program."""
import argparse
import asyncio
import base64
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
MIB = 1 << 20
LIMIT = 65536
PINS = {
    "compiler": "6395ba79d3da5bebf3975076a7ffd8f3529c21f406866534e5de2fc0c230d14b",
    "full": "98404c4af865c1d4bff01f780be6023087496db651c4fb5a38dc1f3f701b1905",
    "reader": "47b14e00555023dce5f58fd2c9869172e6d07dc545b1c1e227cf507abfe0c425",
    "canonical": "9e50af221a61f2ba0187e0bdae50b806eaaaf0bf978d6f60e04664e6cd5495ec",
}
PROFILES = {
    "compact": dict(assembler="compiler", stdin=MIB, output=MIB, scratch=MIB),
    "large": dict(assembler="full", stdin=8*MIB, output=8*MIB, scratch=16*MIB),
}
TARGET = "linux-x86_64-selfhost_exec"
GUIDE, PLAN, BUILD, CHECK = ("hia_source_" + s for s in ("guide", "plan", "assemble", "check"))
FIELDS = {
    "source": dict(type="string", minLength=1, maxLength=LIMIT),
    "profile": dict(type="string", enum=list(PROFILES)),
    "plan_sha256": dict(type="string", pattern="^[a-f0-9]{64}$"),
    "elf_sha256": dict(type="string", pattern="^[a-f0-9]{64}$"),
}
TOOLS = {
    GUIDE: ("Discover syntax, process buffers, an example and call order.", ()),
    PLAN: ("Check native reader, sorted Core and hosted language meaning. Return startup choices.", ("source",)),
    BUILD: ("Choose a startup explicitly. Compare three HIA assembly paths and return Linux ELF bytes.",
            ("source", "profile", "plan_sha256")),
    CHECK: ("Repeat the three assemblies and compare an independently supplied ELF digest.",
            ("source", "profile", "plan_sha256", "elf_sha256")),
}


def digest(data):
    return sha256(data).hexdigest()


def wire(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


class Refused(ValueError):
    pass


def need(condition, reason):
    if not condition:
        raise Refused(reason)


def schema(keys):
    return dict(type="object", properties={k: FIELDS[k] for k in keys},
                additionalProperties=False, required=list(keys))


def startup(source, tool):
    result = subprocess.run([str(tool)], input=source, env={"PATH":""},
                            capture_output=True, timeout=45)
    need(result.returncode == 0 and not result.stderr and 0 < len(result.stdout) <= 8*MIB,
         "refused_" + tool.name)
    return result.stdout


class Engine:
    def __init__(self, root, tools):
        self.paths = {}
        for name, expected in PINS.items():
            path = tools / name
            need(path.is_file() and digest(path.read_bytes()) == expected, "tool_identity")
            self.paths[name] = path
        sys.path.insert(0, str(root))
        from hepta.hia_agent_assembly import assemble_program
        self.assemble = assemble_program
        self.sample = (HERE/"sum.hia.inc").read_text(encoding="ascii")

    def guide(self):
        return dict(target=TARGET, example=self.sample, surface=["hia-asm.v1", "hia-asm.v2"],
                    core="hepta.hia.program.v9", module="selfhost_exec", profile=PROFILES,
                    limits=dict(source_bytes=LIMIT, core_bytes=MIB, functions=192, blocks=3072, ops=16384),
                    steps=["Send source to " + PLAN, "Select a profile from the plan",
                           "Send source, profile and plan_sha256 to " + BUILD,
                           "Decode elf_base64 and independently compute SHA-256",
                           "Add elf_sha256 to the same request and call " + CHECK],
                    scope="Compiled bytes only. No program run, deployment or proof of behavior.",
                    cautions=["Memory lengths are observable in HIA. Preserve profile when comparing rewrites.",
                              "Both assemblies use related code. Equality tests are reproducibility checks."],
                    tools=PINS)

    def plan(self, text):
        need(type(text) is str and 0 < len(text) <= LIMIT and text.isascii(), "source_size_or_encoding")
        data = text.encode("ascii")
        need(data.split(b"\n",1)[0] in (b"hia-asm.v1 hepta.hia.program.v9 selfhost_exec",
                                         b"hia-asm.v2 hepta.hia.program.v9 selfhost_exec"), "source_header")
        try:
            hosted = self.assemble(data)
        except (ValueError, OverflowError, RecursionError) as e:
            raise Refused("hosted_language_check") from e
        obj = hosted.as_dict()
        functions = obj["functions"]
        nfun = len(functions)
        blocks = [b for f in functions for b in f["blocks"]]
        ops = sum(len(b["ops"]) for b in blocks)
        need(nfun <= 192 and len(blocks) <= 3072 and ops <= 16384 and
             len(hosted.canonical_bytes) <= MIB, "outside_comparable_shape")
        ordered = startup(data, self.paths["reader"])
        need(len(ordered) <= MIB, "reader_size")
        sorted_core = startup(ordered, self.paths["canonical"])
        need(sorted_core == hosted.canonical_bytes, "core_bytes_differ")
        entry = functions[0]
        info = dict(target=TARGET, tools=PINS, profiles=PROFILES,
                    source_sha256=digest(data), ordered_sha256=digest(ordered),
                    core_sha256=digest(sorted_core), core_bytes=len(sorted_core),
                    entry=entry["name"], effects=entry["effects"], functions=nfun,
                    blocks=len(blocks), operations=ops,
                    max_parameters=max(len(f["params"]) for f in functions),
                    max_returns=max(len(f["returns"]) for f in functions))
        info["plan_sha256"] = digest(wire(info))
        return info, (data, ordered, sorted_core)

    def dispatch(self, name, args):
        need(type(name) is str and name in TOOLS, "unknown_tool")
        need(type(args) is dict and set(args) == set(TOOLS[name][1]), "fields")
        if name == GUIDE:
            return self.guide()
        info, forms = self.plan(args["source"])
        if name == PLAN:
            return info
        label = args["profile"]
        need(type(label) is str and label in PROFILES, "profile")
        need(args["plan_sha256"] == info["plan_sha256"], "stale_plan")
        tool = self.paths[PROFILES[label]["assembler"]]
        products = [startup(form, tool) for form in forms]
        need(products[0] == products[1] == products[2], "different_images")
        elf = products[0]
        need(elf.startswith(b"\x7fELF\x02\x01") and elf[16:20] == b"\x02\x00\x3e\x00",
             "unexpected_elf_header")
        tag = digest(elf)
        result = dict(plan_sha256=info["plan_sha256"], core_sha256=info["core_sha256"],
                      target=TARGET, profile=label, capacity=PROFILES[label],
                      assembler_sha256=PINS[tool.name], elf_bytes=len(elf), elf_sha256=tag,
                      identical_outputs_from=["source", "ordered_core", "sorted_core"],
                      executed=False, machine_equivalence_proved=False)
        if name == CHECK:
            need(args["elf_sha256"] == tag, "different_digest")
            result["reproduced"] = True
        else:
            result["elf_base64"] = base64.b64encode(elf).decode("ascii")
        return result

    def answer(self, name, args):
        try:
            return dict(ok=True, result=self.dispatch(name, args))
        except Refused as exc:
            return dict(ok=False, error=str(exc))
        except (OSError, subprocess.TimeoutExpired):
            return dict(ok=False, error="helper_unavailable")


async def mcp(engine):
    need(version("mcp") == "1.29.0", "sdk_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-hia-source", version="1.0.0",
                 instructions="Call hia_source_guide with {} before selecting an output profile.")
    lock = asyncio.Lock()

    @app.list_tools()
    async def tools():
        return [types.Tool(name=name, description=doc, inputSchema=schema(keys),
                           annotations=types.ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                                                            idempotentHint=True, openWorldHint=False))
                for name, (doc, keys) in TOOLS.items()]

    @app.call_tool(validate_input=False)
    async def handle(name, arguments):
        async with lock:
            result = engine.answer(name, arguments)
            return types.CallToolResult(
                isError=not result["ok"], structuredContent=result,
                content=[types.TextContent(type="text", text=wire(result).decode("ascii"))])

    async with stdio_server() as (reader, writer):
        await app.run(reader, writer, app.create_initialization_options())


def run_lines(engine):
    for line in sys.stdin.buffer:
        try:
            obj = json.loads(line)
            need(type(obj) is dict and set(obj) == {"tool", "arguments"}, "request")
            response = engine.answer(obj["tool"], obj["arguments"])
        except (ValueError, RecursionError):
            response = dict(ok=False, error="request")
        sys.stdout.buffer.write(wire(response)+b"\n")
        sys.stdout.buffer.flush()


def options():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--hepta", type=Path, required=True)
    cli.add_argument("--tools", type=Path, required=True)
    cli.add_argument("--transport", choices=("json", "mcp"), default="json")
    return cli.parse_args()


if __name__ == "__main__":
    opts = options()
    service = Engine(opts.hepta.resolve(strict=True), opts.tools.resolve(strict=True))
    if opts.transport == "json":
        run_lines(service)
    else:
        asyncio.run(mcp(service))
