# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""A client-side HIA rewrite policy. Every object comes from a fresh MCP request."""
import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import z3 as z

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from machine import decode, require
from source import Program, parse, propose, reference

DESCRIPTION = "hia_x64_describe"
ASSEMBLE = "hia_x64_assemble"
BUNDLE = "d76c15e6456c5d2ce1b2551c8728034dcc6d35ca53bade589124936ee15390c4"
EMITTER = "0e3f31e8fd4438928014c99f3427cc8d69efe61dd53d375ce43ccf381c235491"
PARSER = "2c7c2a62ec3a118f7118bc586adc6dd53ce38c9a51f7997548a0f887c9b6f2a7"
CLIENT = "86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4"


def digest(raw):
    return sha256(raw).hexdigest()


class Transport:
    def __init__(self, client):
        self.client = client
        listed = client.list_tools()
        require([x["name"] for x in listed] == [DESCRIPTION, ASSEMBLE], "unexpected MCP tool set")
        self.description = self.call(DESCRIPTION, {})
        require(self.description["cli"]["target"] == "x86_64-unknown-linux-gnu"
                and self.description["cli"]["runs_result"] is False
                and self.description["max_page_bytes"] == 4096, "unexpected target")

    def call(self, name, arguments):
        output = self.client.rpc("tools/call", {"name": name, "arguments": arguments})
        record = self.client.protocol_records[-1]
        require(record["response"]["id"] == record["request"]["id"] and output["isError"] is False,
                "MCP refusal or correlation failure")
        value = output["structuredContent"]
        content, = output["content"]
        require(content["type"] == "text" and json.loads(content["text"]) == value
                and value["toolchain_sha256"] == BUNDLE and value["emitter_sha256"] == EMITTER,
                "tool or wire identity differs")
        return value

    def assemble(self, source):
        raw = bytearray()
        total = expected = None
        while True:
            page = self.call(ASSEMBLE, {"mode": "elf", "source": source, "offset": len(raw)})
            if total is None:
                total, expected = page["total_bytes"], page["sha256"]
                require(type(total) is int and 0 < total <= 65536, "object outside policy")
            require(page["status"] == "assembled" and page["format"] == "elf64-relocatable"
                    and page["mode"] == "elf" and page["target"] == "x86_64-unknown-linux-gnu"
                    and page["source_sha256"] == digest(source.encode("ascii"))
                    and page["executed"] is False and page["proof_included"] is False
                    and page["total_bytes"] == total and page["sha256"] == expected
                    and page["offset"] == len(raw), "object binding")
            data = bytes.fromhex(page["bytes_hex"])
            require(len(data) == min(4096, total-len(raw)), "incorrect page")
            raw.extend(data)
            if len(raw) == total:
                require(page["next_offset"] is None and digest(raw) == expected, "artifact identity")
                return bytes(raw)
            require(page["next_offset"] == len(raw), "incorrect cursor")


class Proofs:
    def __init__(self, save):
        self.queries = {} if save else None
        self.count = {"sat": 0, "unsat": 0}

    def compare(self, x, y, inputs, width):
        # No constraints on any of the 64-bit register or stack inputs.
        solver = z.SolverFor("QF_BV")
        solver.set(timeout=10000)
        solver.add(x != y)
        query = "(set-logic QF_BV)\n" + solver.sexpr() + "\n(check-sat)\n"
        key = digest(query.encode())
        status = solver.check()
        require(status in (z.sat, z.unsat), "solver inconclusive, no selection")
        self.count[str(status)] += 1
        if self.queries is not None:
            entry = self.queries.setdefault(key, {
                "smt2": query, "expected": str(status), "uses": 0})
            require(entry["expected"] == str(status) and entry["smt2"] == query, "query conflict")
            entry["uses"] += 1
        result = {"different": str(status), "query_sha256": key}
        if status == z.sat:
            model = solver.model()
            def value(e):
                return model.eval(e, model_completion=True).as_long()
            result["counterexample"] = {
                "raw_words": [value(v) for v in inputs],
                "arguments": [value(v) % (1 << width) for v in inputs],
                "left": value(x), "right": value(y),
            }
            require(result["counterexample"]["left"] != result["counterexample"]["right"],
                    "witness does not distinguish results")
        return result


@dataclass
class Evidence:
    program: Program
    obj: bytes
    source_value: object
    output_value: object
    facts: dict


def examine(program, words, tools, proofs):
    value, identity = reference(program, words)
    obj = tools.assemble(program.source)
    output, measured = decode(obj, program.symbol, program.width, words)
    link = proofs.compare(value, output, words, program.width)
    require(link["different"] == "unsat", "machine disagrees with its source, no selection")
    return Evidence(program, obj, value, output, {**identity, **measured, "source_to_object": link})


def decide(job, tools, proofs):
    require(type(job) is dict and set(job) == {"source", "context", "alternatives"}, "job shape")
    context = job["context"]
    require(type(context) is dict and set(context) == {
        "metric", "minimum_saving", "max_stack_bytes", "allow_new_mul", "rollback"}, "context shape")
    metric = context["metric"]
    require(metric in ("text_bytes", "object_bytes") and type(context["allow_new_mul"]) is bool
            and type(context["rollback"]) is bool, "context choices")
    for bound in ("minimum_saving", "max_stack_bytes"):
        require(type(context[bound]) is int and 1 <= context[bound] <= 65536, "context bounds")
    alternatives = job["alternatives"]
    require(type(alternatives) is list and len(alternatives) <= 3
            and all(type(v) is str and len(v) <= 8192 for v in alternatives), "alternative bounds")
    program = parse(job["source"])
    words = [z.BitVec(f"word{i}", 64) for i in range(len(program.params))]
    original = examine(program, words, tools, proofs)
    proposals = [("fold", propose(program))]
    proposals += [(f"alternative_{i}", value) for i, value in enumerate(alternatives)]
    reports = {}
    eligible = []
    for tag, text in proposals:
        try:
            candidate = parse(text)
        except ValueError:
            reports[tag] = {"verdict": "outside_subset"}
            continue
        if candidate.interface != program.interface:
            reports[tag] = {"verdict": "changed_interface"}
            continue
        image = examine(candidate, words, tools, proofs)
        source_eq = proofs.compare(original.source_value, image.source_value, words, program.width)
        code_eq = proofs.compare(original.output_value, image.output_value, words, program.width)
        require(source_eq["different"] == code_eq["different"], "inconsistent models, no selection")
        saved = original.facts[metric] - image.facts[metric]
        if source_eq["different"] != "unsat":
            verdict = "not_equivalent"
        elif not context["allow_new_mul"] and image.facts["multiply_ops"] > original.facts["multiply_ops"]:
            verdict = "extra_multiplication"
        elif image.facts["stack_below_entry_bytes"] > context["max_stack_bytes"]:
            verdict = "stack_budget"
        elif saved < context["minimum_saving"]:
            verdict = "insufficient_saving"
        else:
            verdict = "eligible"
            eligible.append((image.facts[metric], image.facts["stack_below_entry_bytes"], tag, image))
        reports[tag] = {"verdict": verdict, **image.facts, "saving": saved,
                        "source_equivalence": source_eq, "object_equivalence": code_eq}

    # This choice belongs only to the client. A transition must reacquire the
    # full object from the MCP server before the local pointer can change.
    active = original
    selected = "original"
    chosen_source = program.source
    history = [{"event": "retain", "object_sha256": active.facts["object_sha256"]}]

    def switch(event, image):
        require(tools.assemble(image.program.source) == image.obj, "object changed during transition")
        history.append({"event": event, "object_sha256": image.facts["object_sha256"]})
        return image

    if eligible:
        _, _, selected, image = min(eligible)
        chosen_source = image.program.source
        active = switch("select", image)
        if context["rollback"]:
            active = switch("rollback", original)
    return {"context": context, "baseline": original.facts, "candidates": reports,
            "selected": selected, "selected_source": chosen_source, "history": history,
            "active_source": active.program.source,
            "active_object_sha256": active.facts["object_sha256"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta-root", type=Path, required=True)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--server-sha256", required=True)
    parser.add_argument("--queries", action="store_true", help="include SMT-LIB queries keyed by digest")
    parser.add_argument("--demo", action="store_true", help="run the regression suite instead of stdin")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    require(not any(key.startswith("HEPTA_HIA_") for key in os.environ), "clear HIA selectors")
    server = args.server.resolve(strict=True)
    hepta = args.hepta_root.resolve(strict=True)
    require(digest(server.read_bytes()) == args.server_sha256, "unexpected Rust server")
    require(digest((hepta / "tools/hia_agent_native_transport.py").read_bytes()) == CLIENT, "client")
    require(digest((hepta / "hepta/hia_agent_assembly.py").read_bytes()) == PARSER, "parser")
    sys.path.insert(1, str(hepta))
    from tools.hia_agent_native_transport import MCPStdio

    proofs = Proofs(args.queries)
    with MCPStdio([str(server)], env={"PATH": ""}, timeout=55) as client:
        tools = Transport(client)
        if args.demo:
            from scenarios import exercise
            result = exercise(tools, proofs, decide)
        else:
            raw = sys.stdin.buffer.read(65537)
            require(len(raw) <= 65536, "job exceeds byte limit")
            result = decide(json.loads(raw), tools, proofs)
        requests = len(client.protocol_records)
        require(not client.stderr(), "server diagnostics")
    require(client.process.returncode == 0 and digest(server.read_bytes()) == args.server_sha256,
            "server identity or EOF")
    record = {"schema": "hepta.hia.agent-local-fold.v1", "server_sha256": args.server_sha256,
              "client_sha256": CLIENT, "parser_sha256": PARSER,
              "emitter_sha256": EMITTER, "bundle_sha256": BUNDLE, "requests": requests,
              "z3": z.get_version_string(), "obligations": proofs.count,
              "artifact_execution": False, "performance_measured": False, "production_adoption": False,
              "result": result}
    if proofs.queries is not None:
        record["queries"] = proofs.queries
    print(json.dumps(record, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
