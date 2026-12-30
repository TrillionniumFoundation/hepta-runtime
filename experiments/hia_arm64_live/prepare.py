# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Prepare a private extension of the exact Linux x86-64 six-target MCP installation."""
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def digest(raw):
    return sha256(raw).hexdigest()


def pin(path, wanted):
    raw = path.read_bytes()
    if path.is_symlink() or digest(raw) != wanted:
        raise ValueError(path)
    return raw


def once(text, marker, new):
    if text.count(marker) != 1:
        raise ValueError(marker)
    return text.replace(marker, new)


def prepare(six, prior, binary, out):
    listing = pin(six/"SHA256SUMS", "d7c2ad612c8268304987a66e28221505104f3fa6d462fb59cb57e6c6f02a2653")
    data = {}
    for record in listing.decode().splitlines():
        stamp, name = record.split()
        data[name] = pin(six/name, stamp)
    data["hia-as"] = pin(binary, "546204ab1e9fbf7b5de595aa82f6ba0e28785c60a0dca564bafe13d729bb0e02")
    for name in ["objects.py", "typed_model.py", "typed_worker.py", "typed.py"]:
        data[name] = (HERE/name).read_bytes()
    src = pin(prior/"graph.py", "d9fce718c1f750bd3161ef631349a60161786a6d4b788c7aa1a31c1ba5cca213").decode()
    start = src.index("    def __init__(self,raw):")
    body = src.index('        need(obj["schema"]')
    end = src.index("def equivalent(")
    # The same HIA source enters the native frontend and the ARM64 assembler.
    # Graph receives the frontend result directly. No Hepta Python parser at runtime.
    data["call_graph.py"] = (src[:start]+"    def __init__(self,obj):\n"+src[body:end].rstrip()+"\n").encode()
    src = data["server.py"].decode()
    extra = {n:digest(data[n]) for n in ["objects.py", "typed_model.py", "typed_worker.py",
                                         "typed.py", "call_graph.py"]}
    src = once(src, "class Session:", f"""EXTENSION = {extra!r}

class Session:""")
    src = once(src, "    session = Session(limited)", """    global typed
    for filename, stamp in EXTENSION.items():
        verify(ROOT/filename, stamp)
    import typed
    TOOLS.extend(typed.catalog(sys.modules[__name__]))
    session = Session(limited)""")
    src = once(src, "(DESCRIBE, LOOKUP, ASSEMBLE, PLAN, LIVE, READ)",
               "(DESCRIBE, LOOKUP, ASSEMBLE, PLAN, LIVE, READ, typed.OBJECT, typed.COMPARE)")
    src = once(src, "        self.generation += 1\n        self.current = None", """        self.generation += 1
        self.current = None
        if name in (typed.OBJECT, typed.COMPARE):
            for filename, stamp in EXTENSION.items():
                verify(ROOT/filename, stamp)
            return typed.produce(sys.modules[__name__], self, name, args)""")
    src = once(src, '"hia-agent-proof","version":"1.1.0"', '"hia-agent-proof","version":"1.2.0"')
    src = once(src, "            if name == DESCRIBE:\n                value = self.describe(args)", """            if name == DESCRIBE:
                value = self.describe(args)
                value["arm64"] = dict(target=typed.TARGET, object_tool=typed.OBJECT,
                                      comparison_tool=typed.COMPARE, image=typed.IMAGE,
                                      example=json.loads((ROOT/"calls.json").read_bytes()),
                                      modes=["assembly", "core_json"], execution=False,
                                      host="Linux x86-64 + QEMU AArch64")""")
    data["server.py"] = src.encode()
    client = once(data["client.py"].decode(), digest(pin(six/"server.py", "7f811cf376bffce31b96650e0a79a30208fbae874940a133d153e5bf9e9a28ca")), digest(data["server.py"]))
    client = once(client, "{DESCRIBE, ASSEMBLE, READ, LOOKUP, PLAN, LIVE}",
                  '{DESCRIBE, ASSEMBLE, READ, LOOKUP, PLAN, LIVE, "hia_arm64_object", "hia_arm64_verify_calls"}')
    data["client.py"] = once(client, "0 < size <= 1048576", "0 < size <= 4194304").encode()
    case = json.loads(pin(prior/"pair.json", "ceed5105e83b9eaafe42adc35d3fabb806265f97b8152973596097e6e0e54885"))
    data["calls.json"] = (json.dumps(dict(source=case["original"], proposal=case["plans"][1],
        objective="text_bytes", minimum_saving=1, target="aarch64-unknown-linux-gnu"), indent=2)+"\n").encode()
    out.mkdir(mode=0o700)
    (out/"tools").mkdir(mode=0o700)
    files = "".join(f"{digest(b)}  {n}\n" for n, b in sorted(data.items()))
    data["SHA256SUMS"] = files.encode()
    for name, raw in data.items():
        dest = out/name
        dest.write_bytes(raw)
        dest.chmod(0o400 if "." in name or name=="SHA256SUMS" else 0o500)
    print(digest(data["SHA256SUMS"]))


if __name__ == "__main__":
    os.umask(0o077)
    prepare(*(Path(p).absolute() for p in sys.argv[1:]))
