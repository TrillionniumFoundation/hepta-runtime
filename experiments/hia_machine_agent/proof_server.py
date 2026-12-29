# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Stand-alone scalar Core proof tool and shared check for the schedule service."""
import argparse
import asyncio
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import sys

from jsonschema import Draft202012Validator

HERE = Path(__file__).resolve().parent
REVISION = "acecb1191146c157c55ecd08a1c08fc1b8ba09a6"
CHECKERS = {
    "scalar_equivalence.py": "43a14f2ff42c962e973694d15f1e9f6e71232f957a5c33e7653fbd37b7efbcbc",
    "scalar_smt.py": "538d412c530f43e113a31a817da998b86602e2b40b8b098a96322aec4d2c6a83"
}
TOOL = "hia_scalar_prove"
PROFILE = "hepta.runtime.hia-scalar-proof.v1"
SCOPE = dict(observation="returned_word_with_sufficient_resources",
             start="one_flat_pure_v8_block", end="edited_pure_v8_block",
             covers=["all_typed_input_tuples", "complete_requested_order", "exact_edit"],
             excludes=["front_end", "inlining", "code_generation", "loading", "execution",
                       "latency", "resource_usage", "whole_language_safety"])
AUTHORITY = dict(compiles=False, executes_requested_function=False, adopts=False, deploys=False)
DOC = dict(type="string", minLength=1, maxLength=1 << 20)
ORDER = dict(type="array", minItems=1, maxItems=8192, items=dict(type="integer",minimum=0,maximum=8191))
SPEC = dict(type="object", additionalProperties=False,
            properties=dict(before=DOC, after=DOC, mode=dict(enum=["prune","schedule","schedule_prune"]),
                            order=ORDER),
            anyOf=[dict(maxProperties=0),dict(required=["before","after","mode"])])
OUTPUT = dict(type="object",additionalProperties=False,
              properties=dict(schema=dict(const=PROFILE),status=dict(enum=["guide","proved","rejected"]),
                              authority=dict(const=AUTHORITY),identity=dict(type="object"),result=dict(type="object")),
              required=["schema","status","authority","identity","result"])
INPUT = Draft202012Validator(SPEC)
REPLY = Draft202012Validator(OUTPUT)


def wire(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(raw):
    return sha256(raw).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def guide():
    def program(ops):
        params = [dict(name=n,type="u8") for n in ("x","y")]
        block = dict(id="entry",params=params,ops=ops,term=dict(op="ret",values=["answer"]))
        fn = dict(name="run",params=params,returns=["u8"],effects=[],entry="entry",blocks=[block])
        return wire(dict(schema="hepta.hia.program.v8",module="demo",exports=["run"],functions=[fn])).decode()
    rows = [dict(op=op,args=[x,y],out=[dict(name=dst,type="u8")],attrs={}) for dst,op,x,y in [
        ("sum","int.add.wrap","x","y"),("dead","bit.or","x","x"),("mix","bit.xor","y","x"),
        ("answer","int.sub.wrap","sum","mix"),("unused","int.mul.wrap","dead","y")]]
    example = dict(mode="schedule_prune",before=program(rows),after=program([rows[i] for i in (2,0,3)]),
                   order=[2,0,3,1,4])
    return dict(example=example,scope=SCOPE,steps=[
        "Submit the example as arguments. Both Core documents are JSON strings.",
        "Choose schedule for a permutation, prune for exact dead-code removal, or schedule_prune for both.",
        "For scheduling, include all zero-based operation IDs in dependency order, even operations to be removed.",
        "For prune omit order. A proof covers only the submitted Core pair."])


class Prover:
    def __init__(self, root):
        require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use_python_IB")
        live = root.resolve(strict=True)/"examples/hia_selfhost_capacity/live"
        for name, pin in CHECKERS.items():
            file = live/name
            require(file.is_file() and not file.is_symlink() and digest(file.read_bytes()) == pin, "checker_source")
        sys.path.insert(0, str(live))
        import scalar_equivalence as relation
        import scalar_smt as solver
        for mod in (relation,solver):
            require(Path(mod.__file__).resolve() == live/(mod.__name__+".py"), "checker_import")
        self.relation, self.solver = relation, solver
        config = dict(name="Z3", version=solver.library().Z3_get_full_version().decode("ascii"),
                      logic="QF_BV", timeout_ms=30000)
        self.identity = dict(hepta=REVISION, checker_sources=CHECKERS, solver=config,
                             solver_config_sha256=digest(wire(config)),
                             service_sha256=digest(Path(__file__).read_bytes()))

    def certify(self, before, after, mode, ids=None):
        # Both documents come directly from the service or the explicit tool request.
        # The relation checks all original ordinals before the SMT query compares the two results.
        rel = self.relation
        evidence = rel.check(before,after,mode,ids)
        src, dst = rel.read(before), rel.read(after)
        original_core, target_core = digest(wire(src)), digest(wire(dst))
        intermediate = None
        if mode == "schedule_prune":
            block = src["functions"][0]["blocks"][0]
            block["ops"] = [block["ops"][i] for i in ids]
            intermediate = digest(wire(src))
        query = self.solver.miter(rel.graph(before),rel.graph(after))
        result = self.solver.solve(query)
        require(result == "unsat","counterexample_not_excluded")
        record = dict(status="proved", scope=SCOPE, check=evidence, identity=self.identity,
                      before_core_sha256=original_core, after_core_sha256=target_core,
                      scheduled_core_sha256=intermediate, query_bytes=len(query),
                      query_sha256=digest(query), counterexample=result)
        return dict(record, proof_sha256=digest(wire(record)))

    def response(self, status, result):
        return dict(schema=PROFILE, status=status, authority=AUTHORITY, identity=self.identity, result=result)

    def handle(self, name, args):
        try:
            require(name == TOOL and type(args) is dict and INPUT.is_valid(args), "arguments")
            if not args:
                return self.response("guide",guide())
            require(("order" in args) == (args["mode"] != "prune"), "order_presence")
            proof = self.certify(args["before"].encode(),args["after"].encode(),args["mode"],args.get("order"))
            return self.response("proved",dict(request_sha256=digest(wire(args)),proof=proof))
        except (ValueError,TypeError,KeyError,OverflowError,RecursionError,OSError) as err:
            reason = str(err) if type(err) is ValueError and len(str(err)) < 64 else "invalid_core_or_solver"
            return self.response("rejected",dict(reason=reason))


def json_stdio(service):
    limit = 8 << 20
    while line := sys.stdin.buffer.readline(limit+1):
        try:
            command = service.relation.read(line, limit)
            require(type(command) is dict and set(command) == {"tool","arguments"}, "request")
            response = service.handle(command["tool"],command["arguments"])
        except (TypeError, ValueError, RecursionError, OverflowError):
            response = service.response("rejected",dict(reason="request"))
        sys.stdout.buffer.write(wire(response)+b"\n")
        sys.stdout.buffer.flush()
        if len(line)>limit:
            break


async def mcp_stdio(service):
    require(version("mcp")=="1.29.0","mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-scalar-proof",version="1.0.0",instructions="Start with hia_scalar_prove and {}.")
    lock = asyncio.Lock()

    @app.list_tools()
    async def tools():
        return [types.Tool(name=TOOL,description="Begin with {}. Prove a declared pure Core edit by checking "
                           "the complete order, exact retained operations and all word inputs with Z3.",
                           inputSchema=SPEC,outputSchema=OUTPUT,
                           annotations=types.ToolAnnotations(readOnlyHint=True,destructiveHint=False,
                                                            idempotentHint=True,openWorldHint=False))]

    @app.call_tool(validate_input=False)
    async def call(name,arguments):
        async with lock:
            result = service.handle(name,arguments)
            return types.CallToolResult(isError=result["status"]=="rejected",structuredContent=result,
                                        content=[types.TextContent(type="text",text=wire(result).decode("ascii"))])

    async with stdio_server() as (reader,writer):
        await app.run(reader,writer,app.create_initialization_options())


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta",required=True,type=Path)
    parser.add_argument("--transport",choices=("json","mcp"),required=True)
    args = parser.parse_args()
    service = Prover(args.hepta)
    if args.transport == "json":
        json_stdio(service)
    else:
        asyncio.run(mcp_stdio(service))
