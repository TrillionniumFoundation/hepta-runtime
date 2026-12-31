# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Regenerate two closed test fixtures on Mac, with the historical digests required."""
import importlib.util
import json
import lzma
from hashlib import sha256
from pathlib import Path
import sys


def require(ok, label):
    if not ok:
        raise ValueError(label)


def checked(path, digest):
    data = path.read_bytes()
    require(sha256(data).hexdigest() == digest, path.name)
    return data


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    imported = importlib.util.module_from_spec(spec)
    sys.modules[name] = imported
    spec.loader.exec_module(imported)
    return imported


def reconstruct(root, kit, destination):
    runtime = Path(__file__).resolve().parents[1]
    syntax = root / "experiments/hia_darwin_syntax"
    session = root / "experiments/hia_darwin_mcp_session"
    live = runtime / "hia_six_live"
    adapter = module("session_adapter", session / "adapter.py")
    require((kit / "agent.py").read_bytes() == adapter.source(syntax), "session adapter")
    checked(kit / adapter.NAME, adapter.HOST)
    agent = module("agent", kit / "agent.py")
    checked(syntax / "reference.py",
            "7d069b46694e486418bb34d09235c3076a02df0ce56be32571d3c4aff852546b")
    factory = module("linux_fixtures", syntax / "reference.py")
    MAC, WIN = agent.MAC, agent.WIN

    class Corpus:
        # Reuse only the public fixture construction methods. Execution is
        # the local adapter's one-shot API on its own verified Mac image.
        record = factory.Reference.record
        guide = factory.Reference.guide
        fixed = factory.Reference.fixed
        typed = factory.Reference.typed
        choice = factory.Reference.choice

        def __init__(self):
            self.local = agent.Syntax(kit)
            self.catalog = self.local.catalog
            self.trace = []

        def call(self, name, args):
            return self.local.call(name, args)

    r = Corpus()
    guide = r.guide()
    src = guide["example"]
    demo = r.record("hia_core", source=src)
    require(demo["sorted_json_sha256"] == guide["example_core"], "demo Core")
    typo = src.replace("int.add.wrap", "int.add.warp")
    bad = r.record("hia_core", source=typo)
    require(bad["unknown_opcodes"][0]["near"] == ["int.add.wrap"], "suggestion")
    corpus = r.fixed(root)
    r.typed()
    choices = r.choice(live)
    source, plan = choices["source"], choices["plans"][1]
    failures = [
        ["hia_lookup", dict(query="spec int.add.warp")],
        ["hia_lookup", dict(query="spec")],
        ["hia_lookup", dict(query="spec int.add.wrap\n")],
        ["hia_lookup", dict(query="help", path=".")],
        ["hia_core", dict(source="")],
        ["hia_core", dict(source="hia-asm.v2\n")],
        ["hia_core", dict(source="x"*65537)],
        ["hia_emit", dict(source=src, profile="flow")],
        ["hia_emit", dict(source=src, target=MAC, profile="unknown")],
        ["hia_emit", dict(source=src, target="arm64-apple-ios16.0-simulator", profile="flow")],
        ["hia_pair", dict(source=source, target=WIN, plan=plan.replace("01 2", "01 1"))],
        ["hia_pair", dict(source=source, target=MAC, plan=plan[:-1])],
        ["hia_pair", dict(source=source, target=MAC, plan=plan.replace("r2", "r9"))],
        ["hia_pair", dict(source=source.replace("add.wrap", "add.warp"), target=MAC, plan=plan)],
        ["hia_pair", dict(source=source, target=MAC, plan=plan, execute=True)]
    ]
    for name, args in failures:
        try:
            r.call(name, args)
        except ValueError:
            r.trace.append([name, args, None])
        else:
            raise AssertionError(name)
    require(len(r.trace) == 412, "request count")
    host, = [value["result"] for name, args, value in r.trace
             if name == "hia_lookup" and args == {"query": "targets"}]
    require(host["host"] == MAC, "actual Mac target")
    host["host"] = agent.X64
    raw = agent.compact(dict(corpus=corpus, linux=factory.IMAGES, trace=r.trace))
    book = json.loads(checked(runtime / "hia_cross_mcp/book.json",
                      "625d218810ba852fd3f85c40a84252253ca7c5dbbe574333f1004452fe92eaf3"))
    history = json.loads(checked(syntax / "result.json",
                         "c281da4ef5fc959ebd6592e3ba760ada2a174656341c36b81b42e47771a42a32"))
    wire = agent.compact(dict(plans=[row["plan"] for row in book["cases"]],
                              expected=history["mcp"]["raw"]))
    for name, data, expected in [
        ("trace.xz", raw, "270c841f122358da3cf495eda93e547358658b0ed82a22ee8360c0a3650ef4c8"),
        ("trace.wire.xz", wire, "ead45175f772541e1b018b46c6a2221122d62579069ccbe4f9c4df651b758df1"),
    ]:
        require(sha256(data).hexdigest() == expected, "historical digest " + name)
        with (destination / name).open("xb") as output:
            output.write(lzma.compress(data))
        print("HIA-FIXTURE", name, len(data), expected)


if __name__ == "__main__":
    reconstruct(*(Path(arg).resolve(strict=True) for arg in sys.argv[1:]))
