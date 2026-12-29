# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Local, read-only HIA declarations and checked SSA rename previews."""
import argparse
import asyncio
from hashlib import sha256
from importlib.metadata import version
import json
import os
from pathlib import Path
import subprocess
import sys

from jsonschema import Draft202012Validator

SDK = "1.29.0"
PROFILE = "hepta.runtime.hia-names.v1"
NAMES, RENAME = "hia_bindings", "hia_rename"
HEPTA = "586d7e1678220e7e73c0de4fb0be21a01cb29757"
PACKAGE = "170f183e1a29b3d0d380ad16a95cfb4441784d5a26b368128b9e1c4839c28a1d"
AUTHOR = {
    "bridge.py": "9a1f25d5aea3a03a706aad5a71545b3ca13cc48999c85903d833b2489070a673",
    "rename.py": "a164f71067ef796b360bf81bb8b7c8a522bb4bc1fa153f5ae0b599f403b082fb",
}
EDITOR = "ac6aae7a675675f50bf8766425400d94b15635607b8193a57252f533e20035d6"
BINDINGS = "bac671ad76d8ecab20e63e226d611490cef0757d2f9833a9e2e3a4f4f485f78c"
LIMIT = 1 << 20
MAX_REQUEST = 8 << 20
MAX_REPLY = 4 << 20
PAGE = 64
AUTHORITY = dict(preview_only=True, executes_submitted_code=False, writes_source=False,
                 publishes=False, installs=False, deploys=False, changes_worker=False)
HASH = {"type": "string", "minLength": 64, "maxLength": 64, "pattern": "^[0-9a-f]{64}$"}
NAME = {"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[A-Za-z_][A-Za-z0-9_]*$"}
SOURCE = {"type": "string", "minLength": 1, "maxLength": LIMIT,
          "description": "Exact primitive HIA assembly text including comments and line endings."}
REQUESTS = {
    NAMES: (
        "Start with {} for HIA examples. With source, list logical SSA bindings or visible declarations "
        "including original byte ranges. Filter by function and use next with the same source for more. "
        "Copy an item's selection into hia_rename and choose a new name.",
        {"type": "object", "additionalProperties": False,
         "properties": {"source": SOURCE, "source_sha256": HASH, "function": NAME,
                        "view": {"enum": ["bindings", "declarations"]},
                        "offset": {"type": "integer", "minimum": 0},
                        "limit": {"type": "integer", "minimum": 1, "maximum": PAGE}},
         "dependentRequired": {"source_sha256": ["source"], "function": ["source"],
                               "view": ["source"], "offset": ["source", "source_sha256"],
                               "limit": ["source"]}}),
    RENAME: (
        "Preview a function-local rename. Use the original source, all fields from one binding selection "
        "and the desired new name. Returns the revised source and all checked byte ranges. "
        "Never executes a submitted program or writes a file.",
        {"type": "object", "additionalProperties": False,
         "properties": {"source": SOURCE, "source_sha256": HASH, "function": NAME,
                        "old": NAME, "new": NAME, "binding_sha256": HASH},
         "required": ["source", "source_sha256", "function", "old", "new", "binding_sha256"]}),
}
RESPONSE = {"type": "object", "additionalProperties": False,
            "required": ["schema", "ok", "identity", "authority", "status", "result"],
            "properties": {"schema": {"const": PROFILE}, "ok": {"type": "boolean"},
                           "identity": {"type": "object"}, "authority": {"const": AUTHORITY},
                           "status": {"enum": ["guide", "bindings", "declarations", "preview", "rejected"]},
                           "result": {"type": "object"}}}
CHECK = {tool: Draft202012Validator(schema) for tool, (_, schema) in REQUESTS.items()}
OUTPUT = Draft202012Validator(RESPONSE)


def wire(data):
    return json.dumps(data, ensure_ascii=True, sort_keys=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii")


def digest(raw):
    return sha256(raw).hexdigest()


class Rejected(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise Rejected(reason)


def options(trial=False):
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("hepta", "author", "editor", "bindings"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--transport", choices=["json", "mcp", "both"] if trial else ["json", "mcp"],
                        default="both" if trial else "json")
    return parser.parse_args()


def verify(path, expected):
    need(path.is_file() and not path.is_symlink() and digest(path.read_bytes()) == expected,
         "tool_identity")


def package(root):
    files = sorted((root / "hepta").rglob("*.py"))
    need(len(files) == 329 and all(p.is_file() and not p.is_symlink() for p in files),
         "package_inventory")
    index = b"".join(p.relative_to(root).as_posix().encode() + b"\0" +
                     digest(p.read_bytes()).encode() + b"\n" for p in files)
    need(digest(index) == PACKAGE, "package_identity")


def span(node):
    return dict(start=node["byte_start"], end=node["byte_end"],
                line=node["line"], column=node["column"])


class Engine:
    def __init__(self, opts):
        need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use_python_IB")
        need(not any(k.startswith("HEPTA_") for k in os.environ), "clean_environment")
        self.root = opts.hepta.resolve(strict=True)
        author = opts.author.resolve(strict=True)
        self.editor = opts.editor.absolute()
        self.listing = opts.bindings.absolute()
        self.pins = {author / name: pin for name, pin in AUTHOR.items()}
        self.pins.update({self.editor: EDITOR, self.listing: BINDINGS})
        package(self.root)
        self.check()
        sys.path.insert(0, str(self.root))
        from hepta import hia_agent_assembly
        sys.path.insert(0, str(author))
        import rename
        self.asm = hia_agent_assembly
        self.r = rename
        self.identity = dict(reference_revision=HEPTA, package_sha256=PACKAGE,
                             author=AUTHOR, editor_sha256=EDITOR, bindings_sha256=BINDINGS,
                             server_sha256=digest(Path(__file__).read_bytes()))
        self.domain = digest(wire([PROFILE, self.identity]))

    def check(self):
        for path, pin in self.pins.items():
            verify(path, pin)

    def guide(self):
        v2 = self.r.EXAMPLE
        v1 = self.asm.canonicalize_assembly(v2)["source"]
        return dict(examples=[dict(source=v2), dict(source=v1, view="declarations")],
                    steps=["Call hia_bindings with one example or your own complete source.",
                           "Choose an item. Preserve the original source bytes and its selection.",
                           "Call hia_rename with source, the item's selection fields and new.",
                           "Review the changed spans. List the returned source again before another edit."],
                    example_choice={"function": "blend", "old": "v", "new": "difference"},
                    surface=["hia-asm.v1", "hia-asm.v2"],
                    core=self.asm.assembly_language_profile()["core_schemas"],
                    max_source_bytes=LIMIT, max_page_size=PAGE,
                    ranges="Half-open original UTF-8 byte offsets. Lines and Unicode columns start at one.",
                    roles="param, block and result are visible spellings. An explicit entry repeats formal names.",
                    local_only=True)

    def snapshot(self, raw):
        # Parse and check before the fixed listing tool sees source bytes.
        program, locations = self.asm.assemble_program_with_map(raw)
        core = program.as_dict()
        values = {}
        for fn in core["functions"]:
            for row in self.r.bindings(fn):
                key = (fn["name"], row["name"])
                values[key] = dict(function=key[0], **row, declarations=[], uses=0, loan_origins=0)
        physical = []
        table = bytearray(b"kind\tfunction\tname\ttype\n")
        for node in locations["nodes"]:
            kind = node["kind"]
            if kind not in ("value_definition", "value_use", "returned_loan_origin"):
                continue
            if node.get("value") is None:
                continue
            key = (node["function"], node["value"])
            row = values[key]
            if kind == "value_definition":
                role = ("param" if "block" not in node else
                        "result" if "/out/" in node["path"] else "block")
                item = dict(role=role, **span(node))
                row["declarations"].append(item)
                physical.append((key, item))
                table.extend(("\t".join([role, *key, row["type"]]) + "\n").encode("ascii"))
            else:
                row["uses" if kind == "value_use" else "loan_origins"] += 1
        need(all(x["declarations"] for x in values.values()), "missing_definition")
        observed = self.r.invoke(self.listing, raw)
        need(observed == bytes(table), "native_listing_mismatch")
        info = dict(source_sha256=digest(raw), core_sha256=program.sha256,
                    core_schema=core["schema"], version=self.asm.declared_assembly_header(raw),
                    listing_sha256=digest(observed), visible_declarations=len(physical),
                    logical_bindings=len(values))
        return program, locations, values, physical, info

    def selection(self, info, row):
        return dict(function=row["function"], old=row["name"], source_sha256=info["source_sha256"],
                    binding_sha256=digest(wire([self.domain, info, row])))

    def page(self, snapshot, args):
        _, _, values, physical, info = snapshot
        mode = args.get("view", "bindings")
        offset = args.get("offset", 0)
        count = args.get("limit", PAGE)
        need(type(offset) is int and type(count) is int, "page_integer")
        fn = args.get("function")
        if fn:
            need(any(x["name"] == fn for x in snapshot[0].as_dict()["functions"]), "unknown_function")
        rows = ([(k, None) for k in values] if mode == "bindings" else physical)
        if fn:
            rows = [(k, v) for k, v in rows if k[0] == fn]
        need(offset < len(rows) or offset == len(rows) == 0, "offset_range")
        items = []
        for key, visible in rows[offset:offset + count]:
            item = dict(values[key], selection=self.selection(info, values[key]))
            if visible:
                item["declaration"] = visible
            items.append(item)
        end = offset + len(items)
        following = None
        if end < len(rows):
            following = dict(source_sha256=info["source_sha256"], view=mode, offset=end, limit=count)
            if fn:
                following.update(function=fn)
        return mode, dict(**info, items=items, total=len(rows), offset=offset, next=following)

    def preview(self, snapshot, raw, args):
        before, positions, values, _, info = snapshot
        fn, old, new = (args[x] for x in ("function", "old", "new"))
        key = (fn, old)
        need(key in values and self.selection(info, values[key])["binding_sha256"] ==
             args["binding_sha256"], "binding_selection")
        mapping = {old: new}
        try:
            self.r.check_mapping([x for k, x in values.items() if k[0] == fn], mapping)
        except ValueError as exc:
            raise Rejected("rename_conflict") from exc
        target = self.r.expected_core(before, fn, mapping)
        _, expected, edits = self.r.prepare(raw, positions, fn, mapping)
        command = f"rename {fn} {old} {new}\n".encode("ascii")
        need(len(command) + len(raw) <= LIMIT, "command_bytes")
        candidate = self.r.invoke(self.editor, command + raw)
        need(candidate == expected, "native_edit_mismatch")
        after, _, updated, _, result = self.snapshot(candidate)
        need(after.canonical_bytes == target.canonical_bytes and
             self.r.expected_core(after, fn, {new: old}).canonical_bytes == before.canonical_bytes,
             "alpha_mismatch")
        inverse = self.selection(result, updated[(fn, new)])
        return "preview", dict(**result, source=candidate.decode(), edits=edits,
                               original_sha256=info["source_sha256"],
                               original_core_sha256=info["core_sha256"], alpha_checked=True,
                               inverse=dict(**inverse, new=old), requires_review=True)

    def dispatch(self, tool, args):
        need(type(tool) is str and tool in CHECK, "unknown_tool")
        need(type(args) is dict and CHECK[tool].is_valid(args), "arguments")
        self.check()
        if tool == NAMES and not args:
            return "guide", self.guide()
        raw = args["source"].encode("utf-8")
        need(len(raw) <= LIMIT, "source_bytes")
        need(args.get("source_sha256", digest(raw)) == digest(raw), "stale_source")
        state = self.snapshot(raw)
        out = self.page(state, args) if tool == NAMES else self.preview(state, raw, args)
        self.check()
        return out

    def envelope(self, status, payload):
        return dict(schema=PROFILE, ok=status != "rejected", identity=self.identity,
                    authority=AUTHORITY, status=status, result=payload)

    def answer(self, tool, args):
        try:
            out = self.envelope(*self.dispatch(tool, args))
            need(OUTPUT.is_valid(out), "reply_schema")
            need(len(wire(out)) <= MAX_REPLY, "reply_bytes")
            return out
        except Rejected as error:
            return self.envelope("rejected", dict(reason=str(error)))
        except self.asm.HIAAssemblyRejected as error:
            return self.envelope("rejected", dict(reason="assembly", code=error.code,
                                                  line=error.line, column=error.column))
        except (ValueError, KeyError, TypeError, OverflowError, RecursionError, OSError,
                subprocess.TimeoutExpired):
            return self.envelope("rejected", dict(reason="preview_unavailable"))


def json_stdio(engine):
    while line := sys.stdin.buffer.readline(MAX_REQUEST + 1):
        try:
            need(len(line) <= MAX_REQUEST, "request_bytes")
            row = engine.r.decode(line)
            need(type(row) is dict and set(row) == {"tool", "arguments"}, "request")
            out = engine.answer(row["tool"], row["arguments"])
        except (ValueError, TypeError, RecursionError, OverflowError):
            out = engine.envelope("rejected", dict(reason="request"))
        sys.stdout.buffer.write(wire(out) + b"\n")
        sys.stdout.buffer.flush()
        if len(line) > MAX_REQUEST:
            return


async def mcp_stdio(engine):
    need(version("mcp") == SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-runtime-hia-names", version="1.0.0",
                 instructions="Start with hia_bindings and {}. Local rename previews only.")
    lock = asyncio.Lock()

    @app.list_tools()
    async def tools():
        return [types.Tool(name=name, description=doc, inputSchema=schema, outputSchema=RESPONSE,
                           annotations=types.ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                                                            idempotentHint=True, openWorldHint=False))
                for name, (doc, schema) in REQUESTS.items()]

    @app.call_tool(validate_input=False)
    async def handle(name, arguments):
        async with lock:
            result = engine.answer(name, arguments)
            return types.CallToolResult(
                isError=not result["ok"], structuredContent=result,
                content=[types.TextContent(type="text", text=wire(result).decode("ascii"))])

    async with stdio_server() as (reader, writer):
        await app.run(reader, writer, app.create_initialization_options())


if __name__ == "__main__":
    try:
        opts = options()
        engine = Engine(opts)
        if opts.transport == "json":
            json_stdio(engine)
        else:
            asyncio.run(mcp_stdio(engine))
    except Rejected as exc:
        raise SystemExit(str(exc))
