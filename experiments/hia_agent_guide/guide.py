# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Use an initialized MCP client's rpc(method, params) callback. Never run objects."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import re

from diagnostics import explain

RULES = json.loads(Path(__file__).with_name("guide.json").read_bytes())
SELECTION = json.loads(Path(__file__).with_name("selection.schema.json").read_bytes())
MODES = {row["mode"] for row in RULES["routes"]}
APP = "21b29fee067e4f9b6d88c1f8a52c8a2396fcc11919a80e11f541aaa3832d1cdc"
BUNDLE = "0814b87b036a8aedd4a5e95dcc4bf589ef4266dd60b5cb000bd2871cd03672a9"
DESCRIBE, ASSEMBLE, READ = ("hia_inventory_" + key for key in ("describe", "assemble", "read"))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return sha256(data).hexdigest()


def call(rpc, tool, arguments):
    result = rpc("tools/call", {"name": tool, "arguments": arguments})
    item, = result["content"]
    payload = result["structuredContent"]
    require(item["type"] == "text" and json.loads(item["text"]) == payload, "inconsistent MCP result")
    require(result["isError"] is (payload["status"] == "rejected"), "inconsistent result status")
    return payload


class Guide:
    def __init__(self, rpc, *, diagnose_assembly=None):
        self.rpc = rpc
        self.hosted = diagnose_assembly
        listing = rpc("tools/list", {})
        tools = {tool["name"]: tool for tool in listing["tools"]}
        require(set(tools) == {DESCRIBE, ASSEMBLE, READ} and len(listing["tools"]) == 3
                and not listing.get("nextCursor"), "unexpected MCP catalog")
        modes = tools[ASSEMBLE]["inputSchema"]["properties"]["mode"]["enum"]
        info = call(rpc, DESCRIBE, {})
        require(info["status"] == "ready" and info["toolchain_sha256"] == BUNDLE
                and info["emitter_sha256"] == info["core_cli_sha256"] == info["cli"]["entrypoint_sha256"] == APP
                and info["cli"]["target"] == RULES["target"] and info["cli"]["entrypoint"] == "hia-all"
                and info["cli"]["runs_result"] is info["cli"]["automatic_fallback"] is False,
                "unexpected assembler")
        self.examples = {item["mode"]: item for item in info["examples"]}
        require(set(modes) == set(self.examples) == MODES and len(info["examples"]) == len(MODES),
                "missing or duplicate live examples")
        self.limits = {k: info["max_" + k + "_bytes"] for k in ("source", "core_source", "artifact", "page")}
        require(self.limits == dict(source=1048576, core_source=262144, artifact=1048576, page=32768),
                "unexpected limits")
        for item in self.examples.values():
            self.validate(item)

    def describe(self):
        return dict(status="ready", syntax=deepcopy(RULES), examples=deepcopy(self.examples),
                    selection_schema=deepcopy(SELECTION),
                    limits_bytes=self.limits.copy(), toolchain_sha256=BUNDLE, assembler_sha256=APP)

    def select(self, goal):
        """Partial goals produce choices. Never guess an ABI, target or replacement tool."""
        keys = {"input", "product", "abi"}
        require(type(goal) is dict and set(goal) <= keys | {"targets"}, "unknown selection field")
        require(all(type(goal[k]) is str for k in keys if k in goal), "selection fields must be strings")
        targets = goal.get("targets")
        require(type(targets) is list and 1 <= len(targets) <= 5
                and all(type(t) is str for t in targets) and len(set(targets)) == len(targets),
                "explicit distinct targets required")
        portable = RULES["portable"]
        if any(t not in portable["targets"] for t in targets):
            return dict(status="unsupported", reason="unknown_target")
        if goal.get("abi") == portable["abi"]:
            if any(k in goal and goal[k] != portable[k] for k in keys):
                return dict(status="unsupported", reason="outside_portable_profile")
            return dict(status="separate_endpoint", tool=portable["assemble"],
                        discover=portable["discover"], contract=portable["contract"],
                        targets=[{"target": t} for t in targets], deployment="unknown")
        if targets != [RULES["target"]]:
            return dict(status="unsupported", reason="static_target_only",
                        alternative_to_review=portable["abi"])
        candidates = [row for row in RULES["routes"] if all(
            k not in goal or goal[k] == row[k] for k in keys)]
        if not candidates:
            return dict(status="unsupported", reason="incompatible_goal")
        if len(candidates) != 1:
            return dict(status="needs_choice", candidates=deepcopy(candidates))
        row, = candidates
        return dict(status="selected", tool=ASSEMBLE, target=targets[0], hint=row["hint"],
                    arguments=deepcopy(self.examples[row["mode"]]))

    def validate(self, args):
        require(type(args) is dict and {"mode", "source"} <= set(args)
                and set(args) <= {"mode", "source", "length", "exports", "max_bytes_per_buffer"},
                "invalid argument keys")
        mode, source, length = args["mode"], args["source"], args.get("length", self.limits["page"])
        require(type(mode) is str and mode in self.examples, "unknown mode")
        require(type(source) is str and source and "\x00" not in source, "use nonempty UTF-8 source without NUL")
        require(type(length) is int and 1 <= length <= self.limits["page"], "invalid first page length")
        core = mode.startswith("core-")
        frame = 4 if core or mode in ("bounded-flat", "v6-elf") else 0
        if mode in ("exports", "core-exports"):
            names, size = args.get("exports"), args.get("max_bytes_per_buffer")
            require(type(names) is list and 1 <= len(names) <= 128 and all(
                type(n) is str and re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]{0,127}", n) for n in names)
                and len(set(names)) == len(names), "provide distinct export identifiers")
            require(type(size) is int and 1 <= size <= 1048576, "provide an explicit byte bound")
            frame += 8 + len("exports()\n") + len(",".join(names))
        else:
            require("exports" not in args and "max_bytes_per_buffer" not in args, "unexpected external ABI")
        n = len(source.encode())
        require(n + frame <= self.limits["source"] and (not core or n <= self.limits["core_source"]),
                "source exceeds input budget including framing")

    def assemble(self, args):
        """Return (report, bytes | None). A failed candidate cannot replace an approved artifact."""
        self.validate(args)
        mode, source = args["mode"], args["source"]
        first = call(self.rpc, ASSEMBLE, args)
        if first["status"] == "rejected":
            require(set(first) == {"status", "reason"}, "unexpected content on refusal")
            return dict(first, mode=mode, diagnostic=explain(mode, source, self.hosted),
                        adoption=False, recovery=RULES["recovery"][-2]), None
        size = first["total_bytes"]
        require(first["status"] == "assembled" and first["mode"] == mode
                and first["source_sha256"] == sha(source.encode()) and first["target"] == RULES["target"]
                and first["toolchain_sha256"] == BUNDLE and first["entrypoint"] == "hia-all"
                and first["entrypoint_sha256"] == first["emitter_sha256"] == APP
                and first["exports"] == args.get("exports")
                and first["max_bytes_per_buffer"] == args.get("max_bytes_per_buffer")
                and first["executed"] is False and first["proof_included"] is False
                and type(size) is int and 1 <= size <= self.limits["artifact"]
                and type(first["generation"]) is int and 0 < first["generation"] < 2**53, "object identity")
        mutable = {"bytes_hex", "offset", "next_offset"}
        metadata = {k: v for k, v in first.items() if k not in mutable}
        cursor = {k: first[k] for k in ("generation", "sha256", "source_sha256")}
        data = bytearray()
        page, pages = first, 0
        while True:
            limit = args.get("length", self.limits["page"]) if pages == 0 else self.limits["page"]
            end = min(len(data) + limit, size)
            require(set(page) == set(first) and all(page[k] == v for k, v in metadata.items())
                    and page["offset"] == len(data) and len(page["bytes_hex"]) == 2 * (end - len(data))
                    and page["next_offset"] == (end if end < size else None), "page binding")
            data.extend(bytes.fromhex(page["bytes_hex"]))
            require(len(data) == end, "incomplete page")
            pages += 1
            if end == size:
                break
            page = call(self.rpc, READ, dict(cursor, offset=end))
        require(sha(data) == first["sha256"], "complete object digest")
        if mode in ("flat", "bounded-flat"):
            require(first["format"] == "x86_64-flat" and data.startswith(b"\x55\x48\x89\xe5"), "flat framing")
        else:
            executable = mode == "exec-wide"
            require(first["format"] == ("elf64-executable" if executable else "elf64-relocatable")
                    and len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01"
                    and data[16:20] == bytes([2 if executable else 1, 0, 62, 0]), "ELF framing")
        return dict(metadata, pages=pages, adoption=False), bytes(data)
