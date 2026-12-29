# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Add checked, reversible v2 previews to the compact HIA lesson interface."""
import argparse
import asyncio
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
LEARN = "d39499a65a8d9e525e8e9c107356fe9f1959c166bd3e7734139a2b28f4d53d66"
DRIVER = "7dfe407dda980e40338c9f2e3e9f05b7709bed83b19e3331a0486d96b5a1dd3b"
IMAGE = "ad15e01d7d94aa9c013e966af304314eaf0ceb95d0f0b8a22f11280479824a91"
if sha256((HERE / "learn.py").read_bytes()).hexdigest() != LEARN:
    raise SystemExit("unexpected learn.py")
sys.path.insert(0, str(HERE))
import learn
from server import HASH, SOURCE, Draft202012Validator, digest, need, wire

COMPACT = "hia_compact_v2"
RESTORE = "hia_restore_spelling"
COMMON = dict(source=SOURCE, source_sha256=HASH, check={"enum": ["core", "direct"]})
INVERSE = {"type": "array", "maxItems": 16384, "items": {
    "type": "array", "minItems": 3, "maxItems": 3,
    "prefixItems": [{"type": "integer", "minimum": 0}, {"type": "integer", "minimum": 1},
                    {"type": "string", "minLength": 1}]}}
FIELDS = {COMPACT: COMMON, RESTORE: dict(COMMON, original_sha256=HASH, inverse=INVERSE)}
SCHEMAS = {name: dict(type="object", additionalProperties=False, required=list(fields), properties=fields)
           for name, fields in FIELDS.items()}
VALIDATE = {name: Draft202012Validator(schema) for name, schema in SCHEMAS.items()}


class Migration(learn.Tutor):
    def __init__(self, tools):
        engine = learn.engine_at(tools)
        author = Path(json.loads((tools / "settings.json").read_bytes())["author"])
        self.operator = tools / "compact" / "compact_v2"
        engine.pins.update({author / "compact_v2.py": DRIVER, self.operator: IMAGE})
        engine.check()
        import compact_v2
        self.bridge = compact_v2
        engine.identity = dict(engine.identity, migration=dict(
            launcher=digest(Path(__file__).read_bytes()), learn=LEARN, driver=DRIVER, operator=IMAGE))
        super().__init__(engine)

    def direct(self, raw, other):
        def compile_one(source):
            result = subprocess.run([self.engine.compiler], input=source, capture_output=True,
                                    timeout=180, env={"PATH": ""})
            need(result.returncode == 0 and result.stdout and not result.stderr, "direct_unavailable")
            return result.stdout

        original = compile_one(raw)
        if raw != other:
            need(original == compile_one(other), "direct_mismatch")
        return dict(bytes=len(original), sha256=digest(original), compiler_calls=1+int(raw != other),
                    same_bytes=True, route="ordinary_pinned_FRAMES_unprefixed",
                    products_written=False, products_loaded=False, speedup_claimed=False)

    def migrate(self, name, args):
        need(VALIDATE[name].is_valid(args), "arguments")
        raw, pin = args["source"].encode(), args["source_sha256"]
        need(digest(raw) == pin, "stale_source")
        self.engine.check()
        try:
            if name == COMPACT:
                result = self.bridge.preview(self.operator, raw, pin)
            else:
                result = self.bridge.restore(self.operator, raw, pin, args["original_sha256"], args["inverse"])
        except self.engine.asm.HIAAssemblyRejected as exc:
            return self.reply("rejected", dict(reason="assembly", code=exc.code, line=exc.line, column=exc.column))
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return self.reply("rejected", dict(reason="restore_refused" if name == RESTORE else "compact_refused"))
        direct = args["check"] == "direct"
        try:
            evidence = self.direct(raw, result["source"].encode()) if direct else None
        except (OSError, subprocess.TimeoutExpired):
            return self.reply("rejected", dict(reason="direct_unavailable"))
        self.engine.check()
        return self.reply("preview", dict(result, action=name, check=args["check"], machine_code_checked=direct,
                                          direct=evidence, backend_equivalence_proved=False))

    def dispatch(self, request):
        need(type(request) is dict and learn.CHECK.is_valid(request), "request")
        if not request:
            start = super().dispatch({})
            start["result"]["lessons"].append("migration")
            return start
        if request.get("lesson") == "migration":
            self.engine.check()
            source = self.examples()["examples"][1]["source"]
            example = dict(source=source, source_sha256=digest(source.encode()), check="direct")
            return self.reply("lesson", dict(
                lesson="migration", calls=[dict(tool=COMPACT, arguments=example)], restore=RESTORE,
                restore_fields=list(FIELDS[RESTORE]),
                note="Forward the call. For your own source get its digest from hia_bindings. Choose core for "
                     "a source check, direct for an additional exact unprefixed FRAMES product comparison. "
                     "For recovery copy restore_fields from the preview into the restore tool's arguments. "
                     "Keep all inverse records in order and review both sources."))
        if request.get("schema") in SCHEMAS:
            name = request["schema"]
            return self.reply("schema", dict(tool=name, inputSchema=SCHEMAS[name]))
        if request.get("tool") in SCHEMAS:
            need("expand" not in request, "arguments")
            return self.migrate(request["tool"], request["arguments"])
        result = super().dispatch(request)
        if "identity" in request:
            result["result"]["tools"].extend(SCHEMAS)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["json", "mcp", "config"])
    parser.add_argument("--tools", required=True, type=Path)
    opts = parser.parse_args()
    tools = opts.tools.resolve(strict=True)
    tutor = Migration(tools)
    if opts.mode == "json":
        learn.lines(tutor)
    elif opts.mode == "mcp":
        asyncio.run(learn.mcp(tutor))
    else:
        params = dict(command=sys.executable, args=["-IB", str(Path(__file__).resolve()), "mcp", "--tools", str(tools)])
        print(json.dumps(dict(mcpServers=dict(hia=params)), indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        raise SystemExit(str(exc))
