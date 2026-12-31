# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check the three AArch64 lesson objects as data, starting at their exported symbols."""
import argparse
import base64
import json
import os
from pathlib import Path
import sys

import z3
sys.path.insert(0, str(Path(__file__).resolve().parent))
from machine import digest, prove, require

HEPTA = "b271d618d9af23d38eef3e37c2ad7e91a6f90739"
RUNTIME = "8b07bff9b93c96f3b43f16ea1b7a76a66caf2b9a"
ARCHIVE = "04ee94f6b831b5927a5b4dbd38777711333faf27762b2f6dbc37f6851d9d802f"
# Original v2, explicitly exported v9, observed AArch64 ET_REL
PINS = {
    "inc": (
        "8363e003bf760e9b38fc49f16d3dbf844ebdacf120070ac863e312dff411b27d",
        "b0ffc2edbf1b0bffb8eb998eb42afc6de81f3fb921e3c756c9dcc975c81c96be",
        "0ab6ce62c320f5454b8f9cfe0611e5c9ce31e33678f0cb078c40c5f0fc54c397"),
    "dec_sat": (
        "00a884b0dd1c56f17430109482807e70dddbd8e6e6af9417afb367b690804201",
        "791e58daf6baeb4c796b5179c8740d1ba5d8309e3797870d922aee5e1bdfb342",
        "27ef785395cbbb6ddd82bb17bc24eab3d6879e95691046c962309b5e7926fe43"),
    "double_plus_one": (
        "e0e496b3a2ac3e599d829f496b51d14a479e72cd9f59904edf6a3d438ebf9661",
        "e0e496b3a2ac3e599d829f496b51d14a479e72cd9f59904edf6a3d438ebf9661",
        "3b5a960dc2b8b2354ab5f3ef6d360e0807296a028ff8168197415e2790b7333c"),
}


def specification(name, x):
    if name == "inc":
        return x + 1
    if name == "dec_sat":
        return z3.If(x == 0, z3.BitVecVal(0, 8), x - 1)
    if name == "double_plus_one":
        return 2 * x + 1
    raise ValueError(name)


def core_function(doc, export):
    """Translate the accepted one-argument acyclic Core subset to BV8 and Bool."""
    require(doc["schema"] == "hepta.hia.program.v9" and doc["exports"] == [export], export)
    fns = {f["name"]: f for f in doc["functions"]}

    def call(name, arg, stack):
        f = fns[name]
        require(name not in stack and f["effects"] == [] and f["returns"] == ["u8"]
                and len(f["params"]) == 1 and f["params"][0]["type"] == "u8", name)
        body = {b["id"]: b for b in f["blocks"]}

        def block(label, value, visited):
            require(label not in visited, "loop")
            b = body[label]
            param, = b["params"]
            require(param["type"] == "u8" and value.size() == 8, "block argument")
            env = {param["name"]: value}
            for node in b["ops"]:
                dest, = node["out"]
                args = [env[k] for k in node["args"]]
                op = node["op"]
                if op == "const":
                    literal = node["attrs"]["value"]
                    require(type(literal) is int and 0 <= literal < 256, "u8 literal")
                    res = z3.BitVecVal(literal, 8)
                elif op == "int.add.wrap":
                    res = args[0] + args[1]
                elif op == "int.sub.wrap":
                    res = args[0] - args[1]
                elif op == "compare.eq":
                    res = args[0] == args[1]
                elif op == "call":
                    actual, = args
                    res = call(node["attrs"]["function"], actual, stack + (name,))
                else:
                    raise ValueError(op)
                require(dest["type"] == ("bool" if z3.is_bool(res) else "u8"), "result type")
                env[dest["name"]] = res

            def edge(arm):
                param, = arm["args"]
                return block(arm["target"], env[param], visited + (label,))

            term = b["term"]
            if term["op"] == "ret":
                result, = term["values"]
                return env[result]
            require(term["op"] == "branch", "terminator")
            return z3.If(env[term["cond"]], edge(term["then"]), edge(term["else"]))

        return block(f["entry"], arg, ())

    return lambda x: call(export, x, ())


def exported(raw, name):
    if name != "double_plus_one":
        header, tail = raw.split(b"\n", 1)
        require(header.startswith(b"hia-asm.v2 hepta.hia.program.v8 "), name)
        raw = header.replace(b"program.v8", b"program.v9") + b"\nexports(" + name.encode() + b")\n" + tail
    return raw


def verify(root, objects):
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "use clean hosted frontend")
    sys.path.insert(0, str(root.resolve()))
    from hepta.hia_agent_assembly import assemble_program

    frozen = Path(__file__).with_name("observed.json").read_bytes()
    require(digest(frozen) == ARCHIVE, "frozen inputs")
    inputs = json.loads(frozen)
    results = {}
    for name, (old, new, obj_sha) in PINS.items():
        raw = (root / "experiments/hia_v2_examples" / (name + ".v2.hepta")).read_bytes()
        require(digest(raw) == old, name)
        explicit = exported(raw, name)
        require(digest(explicit) == new, "exported source")
        core = assemble_program(explicit)
        row = inputs[name]
        require(core.as_dict() == row["core"], "public and HIA frontend Core mismatch")
        elf = base64.b64decode(row["object_base64"], validate=True)
        require(digest(elf) == obj_sha, "ELF digest")
        if objects is not None:
            real = (objects / (name + ".exp.o")).read_bytes()
            require(real == elf, "observed object mismatch")
            elf = real
        reference = lambda x: specification(name, x)
        contrast = (lambda x: x - 1) if name == "dec_sat" else (lambda x: reference(x) - 1)
        result = prove(elf, name, core_function(core.as_dict(), name), reference, contrast)
        result.update(original=old, exported=new, core=core.sha256, elf=obj_sha, elf_bytes=len(elf))
        results[name] = result
    return {"hepta": HEPTA, "runtime": RUNTIME, "target": "aarch64-unknown-linux-gnu",
            "solver": z3.get_version_string(), "cases": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hepta", type=Path, help="trusted Hepta checkout")
    parser.add_argument("--objects", type=Path, help="also require and verify three NAME.exp.o files")
    args = parser.parse_args()
    print(json.dumps(verify(args.hepta, args.objects), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
