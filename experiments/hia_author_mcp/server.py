# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Two local advisory HIA tools. No Worker, network, file or slot changes."""
import argparse
import asyncio
from hashlib import sha256
from importlib.metadata import version
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys

from jsonschema import Draft202012Validator
from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

SDK = "1.29.0"
HEPTA = "a3b05d17d91020620cb13b0b07c62a414d56752e"
AUTHOR = "86afad4006d4a233f120e67690049785fcbc42b0"
PINS = {
    "author.hepta": "47ff7782b87f336fd6da9a4c1d7af07a874aeae618e9f5c74270a705b34095ea",
    "bridge.py": "9a1f25d5aea3a03a706aad5a71545b3ca13cc48999c85903d833b2489070a673",
    "spelling.hepta": "fc65e316e124633893eeb940bd42afe6072e7c5b215ff9bfc643830b252b5746",
    "assist.py": "5000870eeda0ea8bece3d7a280e07144f029f556365e04651ce7f1e372e8256d",
}
G3 = "c0741c1214d58e4af2bcb2dbb51027585c329ae61f0689162f8a89982cca20f0"
PROFILE = "hepta.runtime.hia-author.v1"
HELP, REPAIR = "hia_opcode_help", "hia_opcode_repair"
LIMIT = 64 << 10
RESULT_LIMIT = 512 << 10
AUTHORITY = dict(suggestion_only=True, executes_submitted_code=False, edits_files=False,
                 publishes=False, deploys=False, changes_slot=False, proves_equivalence=False)
HASH = {"type": "string", "minLength": 64, "maxLength": 64, "pattern": "^[a-f0-9]{64}$"}
TEXT = {"type": "string", "minLength": 1, "maxLength": LIMIT,
        "description": "Complete UTF-8 assembly text, up to 65536 bytes. Preserve exact line endings."}
REQUESTS = {
    HELP: (
        "Start with {} for HIA examples. Supply source to read an exact diagnostic, typed operands, "
        "effects and reviewed spelling options. Optional source_sha256 must match. Compare blocked "
        "options too. Wrapping and checked arithmetic differ on overflow. No automatic choice.",
        {"type": "object", "additionalProperties": False,
         "properties": {"source": TEXT, "source_sha256": HASH},
         "dependentRequired": {"source_sha256": ["source"]}}),
    REPAIR: (
        "Preview one spelling on unchanged source. Use the original source plus the three fields in "
        "one exact confirmation from hia_opcode_help. Review the changed token and verified source. "
        "Changes no files, executes no submitted code and never publishes or adopts.",
        {"type": "object", "additionalProperties": False,
         "required": ["source", "source_sha256", "choice_sha256", "replacement"],
         "properties": {"source": TEXT, "source_sha256": HASH, "choice_sha256": HASH,
                        "replacement": {"type": "string", "maxLength": 128,
                                        "description": "Exact replacement. Empty means remove the token."}}}),
}
RESPONSE = {"type": "object", "additionalProperties": False,
            "required": ["schema", "status", "identity", "authority", "result"],
            "properties": {"schema": {"const": PROFILE}, "identity": {"type": "object"},
                           "status": {"enum": ["guide", "diagnosis", "preview", "rejected"]},
                           "authority": {"const": AUTHORITY}, "result": {"type": "object"}}}
CHECK = {name: Draft202012Validator(spec) for name, (_, spec) in REQUESTS.items()}
OUTPUT = Draft202012Validator(RESPONSE)


def wire(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii")


def digest(raw):
    return sha256(raw).hexdigest()


class Rejected(ValueError):
    pass


def need(condition, reason):
    if not condition:
        raise Rejected(reason)


def options():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("hepta", "author", "g3"):
        parser.add_argument("--"+key, type=Path, required=True)
    return parser.parse_args()


def clean(root):
    def git(*args):
        return subprocess.check_output(["/usr/bin/git", "--no-optional-locks", *args],
                                       cwd=root, timeout=60, env={"PATH": "/usr/bin:/bin",
                                                                 "GIT_NO_LAZY_FETCH": "1"}).strip()
    need(Path(os.fsdecode(git("rev-parse", "--show-toplevel"))) == root
         and git("rev-parse", "HEAD").decode("ascii") == HEPTA
         and not git("status", "--porcelain"), "clean_hepta_required")


def verify(path, pin):
    need(path.is_file() and not path.is_symlink() and digest(path.read_bytes()) == pin,
         "source_identity")


class Advisory:
    def __init__(self, opts):
        need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use_python_IB")
        need(version("mcp") == SDK, "mcp_version")
        need(not any(k.startswith("HEPTA_") for k in os.environ), "clean_environment")
        root = opts.hepta.resolve(strict=True)
        author = opts.author.resolve(strict=True)
        g3 = opts.g3.resolve(strict=True)
        clean(root)
        self.direct = {author / k: v for k, v in PINS.items()}
        self.direct[g3 / "flat"] = G3
        self.check()
        owner = runpy.run_path(str(author / "assist.py"))
        self.app = owner["Assistant"](root, g3)
        base = owner["base"]
        self.direct.update({root / k: v for k, v in base["PINS"].items()})
        self.direct[root / "hepta/hia_opcodes.py"] = owner["OPCODES"]
        self.check()
        self.route = base["route"]
        self.identity = dict(hepta=HEPTA, author=AUTHOR, sources=PINS, g3_sha256=G3,
                             author_image_sha256=base["IMAGE"], matcher_image_sha256=owner["IMAGE"],
                             opcodes_sha256=owner["OPCODES"])
        self.guide = dict(
            examples=[dict(source=s) for s in (owner["MISSING_MODE"], owner["EXAMPLE"],
                       base["EXAMPLE"].replace("const 1", "const +1"))],
            accepted_example=base["EXAMPLE"], versions=[base["V1"], base["V2"]],
            core_schemas=self.app.asm.assembly_language_profile()["core_schemas"],
            instructions=["Submit one example to "+HELP+".",
                          "Read effects, choices and blocked. Decide the intended behavior.",
                          "Only if appropriate, submit the unchanged source and a confirmation to "+REPAIR+".",
                          "Compare the old and new token ranges. Keep or discard the preview independently."],
            overflow="At u8(255)+1, wrapping returns 0. Checked arithmetic traps.",
            ranges="UTF-8 bytes, zero-based and half-open. Lines and columns start at one.",
            max_source_bytes=LIMIT)

    def check(self):
        for path, pin in self.direct.items():
            verify(path, pin)

    def suggest(self, source, key):
        data = self.app.dispatch(self.route("opcode_help", source=source, source_sha256=key))
        original = data["diagnosis"]
        need(original["source_sha256"] == key, "source_identity")
        report = dict(source_sha256=key, version=original["version"], accepted=original["accepted"],
                      status=data["status"], choices=[], blocked=[], auto_apply=False)
        candidates = {}
        if original["accepted"]:
            report.update(core_sha256=original["core_sha256"], core_schema=original["core_schema"])
            return report, candidates
        error = original["diagnostic"]
        report.update(diagnostic=dict(code=error["code"], phase=error["phase"],
                                      message=error["message"][:512]),
                      location=original["primary"], advice=original["advice"])
        for field in ("context", "signature_rules", "definition", "catalog_sha256", "since"):
            if field in data:
                report[field] = data[field]
        for item in data["blocked"]:
            report["blocked"].append(dict(replacement=item["replacement"], code=item["code"],
                                          message=item["message"], definition=item["definition"]))
        proposals = [("opcode", item) for item in data["choices"]]
        if original["proposal"] is not None:
            proposals.append(("syntax", original["proposal"]))
        for kind, item in proposals:
            need(item["source_sha256"] == key, "proposal_identity")
            binding = digest(wire([PROFILE, self.identity, kind, item]))
            need(binding not in candidates, "ambiguous_choice")
            confirmation = dict(source_sha256=key, choice_sha256=binding,
                                replacement=item["replacement"])
            option = dict(kind=kind, span=item["span"], confirmation=confirmation,
                          revised_sha256=item["revised_sha256"])
            if kind == "opcode":
                option.update(reason=item["reason"], definition=item["definition"],
                              core_sha256=item["core_sha256"])
            else:
                option.update(reason=original["advice"])
            report["choices"].append(option)
            candidates[binding] = (kind, item)
        if candidates:
            report["status"] = "review_required"
        return report, candidates

    def dispatch(self, name, args):
        need(name in REQUESTS, "unknown_tool")
        need(type(args) is dict and CHECK[name].is_valid(args), "arguments")
        self.check()
        if name == HELP and not args:
            return "guide", self.guide
        source = args["source"]
        raw = source.encode("utf-8")
        need(0 < len(raw) <= LIMIT, "source_bytes")
        key = digest(raw)
        need(args.get("source_sha256", key) == key, "stale_source")
        report, choices = self.suggest(source, key)
        if name == HELP:
            return "diagnosis", report
        selection = args["choice_sha256"]
        need(selection in choices, "choice_unavailable")
        kind, item = choices[selection]
        need(item["replacement"] == args["replacement"], "replacement_changed")
        original = dict(source=source, source_sha256=key)
        if kind == "opcode":
            request = self.route("opcode_repair", **original, choice=item)
        else:
            request = self.route("repair", **original, proposal=item)
        revision = self.app.dispatch(request)
        old = item["span"]
        start, end = old["start_byte"], old["end_byte"]
        inserted = item["replacement"].encode()
        updated = revision["source"].encode()
        need(revision["requires_review"] and not revision["equivalence_proved"] and
             self.app.span(raw, start, end) == old and
             updated == raw[:start]+inserted+raw[end:] and
             digest(updated) == revision["source_sha256"] == item["revised_sha256"],
             "preview_identity")
        need(len(updated) <= LIMIT, "preview_bytes")
        checked = self.app.asm.diagnose_assembly(updated)
        need(checked["accepted"] and checked["core_sha256"] == revision["core_sha256"],
             "preview_admission")
        self.check()
        return "preview", dict(source=revision["source"], source_sha256=revision["source_sha256"],
                               core_sha256=checked["core_sha256"], core_schema=checked["core_schema"],
                               version=revision["version"], original_sha256=key, kind=kind,
                               choice_sha256=selection, requires_review=True,
                               old=old, new=self.app.span(updated, start, start+len(inserted)))

    def answer(self, name, arguments):
        def envelope(status, payload):
            return dict(schema=PROFILE, identity=self.identity, authority=AUTHORITY,
                        status=status, result=payload)
        try:
            out = envelope(*self.dispatch(name, arguments))
            need(OUTPUT.is_valid(out), "result_schema")
            need(len(wire(out)) <= RESULT_LIMIT, "result_too_large")
        except Rejected as exc:
            out = envelope("rejected", dict(reason=str(exc)))
        except Exception:
            out = envelope("rejected", dict(reason="advisory_unavailable"))
        return types.CallToolResult(isError=out["status"] == "rejected", structuredContent=out,
                                    content=[types.TextContent(type="text", text=wire(out).decode("ascii"))])


async def serve(opts):
    os.umask(0o077)
    engine = Advisory(opts)
    app = Server("hepta-runtime-hia-author", version="1.0.0",
                 instructions="Call hia_opcode_help with {} to see examples. Review-only previews.")
    lock = asyncio.Lock()

    @app.list_tools()
    async def tools():
        return [types.Tool(name=name, description=doc, inputSchema=spec, outputSchema=RESPONSE,
                           annotations=types.ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                                                            idempotentHint=True, openWorldHint=False))
                for name, (doc, spec) in REQUESTS.items()]

    # Validate the advertised schema in dispatch so even a malformed source
    # gets one bounded error without echoing a potentially large input.
    @app.call_tool(validate_input=False)
    async def handle(name, arguments):
        async with lock:
            return engine.answer(name, arguments)

    async with stdio_server() as (reader, writer):
        await app.run(reader, writer, app.create_initialization_options())


if __name__ == "__main__":
    try:
        asyncio.run(serve(options()))
    except Rejected as refusal:
        raise SystemExit(str(refusal))
