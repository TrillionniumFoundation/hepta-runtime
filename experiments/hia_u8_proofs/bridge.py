# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind the 41 frozen ELF text sections and result tables to concrete Lean theorems."""
import base64
import json
from hashlib import sha256
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
DIR = HERE.parent / "hia_u8_machine"
PINS = {
    "check.py": "c579eb6c083ab71ddf9935f5753a9d4be0893479e460bec9a2d37d863e837abe",
    "examples.py": "5676cd7592ae2f68495ff9ea8dd960c2b7a27e54c65119a66bec3188b80da3a2",
    "fixtures.json": "6f10a7f2a9be62cda990ea570201937dcc0ee09292dd043e66cade3323f6530b",
    "report.json": "f071f1bea807610999ac10331141f21eb4fed693e1dbdba4f021887693dfe4b2"
}


def digest(data):
    return sha256(data).hexdigest()


def require(condition, case):
    if not condition:
        raise ValueError(case)


def render(op):
    names = {"int.add.wrap": ".add", "int.sub.wrap": ".sub", "int.mul.wrap": ".mul"}
    if op[0] == "const":
        return f".lit {op[1]}"
    return f".bin {names[op[0]]} {op[1]} {op[2]}"


def theorem(name, words, ops, slot, values):
    body = ",".join(f"0x{w:08x}" for w in words)
    plan = ",".join(map(render, ops))
    outputs = ",".join(map(str, values))
    return f"""theorem object_{name} : bound
    [{body}]
    [{plan}] {slot}
    [{outputs}] := by
  constructor
  · exact sound (by decide +kernel)
  · rfl
#print axioms object_{name}
"""


def main():
    for file, pin in PINS.items():
        require(digest((DIR / file).read_bytes()) == pin, file)
    sys.path.insert(0, str(DIR))
    from check import inspect_object
    from examples import cases, program, scalar

    fixtures = json.loads((DIR / "fixtures.json").read_bytes())
    report = json.loads((DIR / "report.json").read_bytes())
    texts = []
    seen = set()
    records = {}
    for name, ops, slot in cases():
        require(name not in seen and name.isascii() and name.isalnum(), name)
        seen.add(name)
        raw = fixtures[name]
        require(digest(program(ops, slot)) == raw["source"], name)
        elf = base64.b64decode(raw["object"], validate=True)
        checked = inspect_object(elf)
        # Independently extract the first non-null section's offset, length
        # and little-endian words. Plans come from the source-side fixtures.
        sh = struct.unpack_from("<Q", elf, 40)[0]
        start, size = struct.unpack_from("<QQ", elf, sh + 64 + 24)
        text = elf[start:start + size]
        words = [w for w, in struct.iter_unpack("<I", text)]
        row = report["cases"][name]
        require(digest(elf) == row["object_sha256"] and size == row["bytes"], name)
        require(checked["text_sha256"] == digest(text), name)
        require(checked["decoded"] == ops and checked["result_slot"] == slot, name)
        values = checked["values"]
        require(values == bytes(scalar(ops, slot, x) for x in range(256)), name)
        require(digest(values) == row["output_sha256"], name)
        texts.append(theorem(name, words, ops, slot, values))
        records[name] = (ops, slot, words, values)
    require(seen == set(report["cases"]) and len(seen) == 41, "case inventory")
    # In each pair a shorter machine program realizes the longer plan.
    for original, shorter in (("earlier", "double"), ("argument", "chain00")):
        plan, slot, prior_words, table = records[original]
        _, _, new_words, other = records[shorter]
        require(table == other and len(new_words) < len(prior_words), original)
        body = ",".join(f"0x{w:08x}" for w in new_words)
        terms = ",".join(map(render, plan))
        texts.append(f"""theorem replace_{original} : realizes
    [{body}] (spec [{terms}] {slot}) :=
  sameTable object_{original} object_{shorter}
#print axioms replace_{original}
""")
    source = (HERE / "ByteBlock.lean").read_text(encoding="utf-8")
    print(source + "\nnamespace HIA.ByteBlock\nset_option maxRecDepth 8192\n"
          "set_option maxHeartbeats 3000000\n" + "\n".join(texts) + "\nend HIA.ByteBlock")


if __name__ == "__main__":
    main()
