# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Install an explicit two-target MCP variant alongside the existing checked policy."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
BASE = {
    "client.py": "24fad4d972a596834313169aade67fc996e2bea77f2441c706f0547319e81d32",
    "hia-reg-check": "5da8f3ba469cc3e9d0cb2d29795a207b1e561a92cf830b2a98cc73e6fa92c955",
    "job.json": "b44891c7f9b935277a47997aeabb2e56c33e5f77d900983b243c34aee4604c17",
    "mcp.json": "2fa35848a93ee760932154a4982626880fbb0cec57cb50f0e4f5e764d15f3c59",
    "native_gate.py": "c7fefb5b9c15f688d68dd74da43197aacb32540a10212d4ab93c422e22baac9b",
    "observed.json": "a21963487e7c5e09965c33fff3959608c87fca4ce29e2cfc49c72eeafe71fbe0",
    "plan.py": "77c086795aeec66d15ba5e7e1a9e93fe8792c8b48f2059a4950d0bbb1b15af07",
    "replay.py": "97783283f068f36a3ee7fd72e8e539beecb1ebd2b20a13276cbc60f713b8f4a5",
    "schedules.py": "1a938195e872c459bebe23e3252fec2af31b7f6b6946d8fac5205d1b61e2abbf",
    "server.py": "8b24f6fa16ab8ed998dd968c151ad97b082651ec9e48c4ee1310c10d13747288"
}
ARM = {
    "hia-reg-arm64": "f59de527ae018eab37ac774c3a8851e090775f83168b581616f5247f38d9a764",
    "hia-reg-arm64-check": "662850c71fe81983ea50286b0c3238ba8181bc71dcc933db9c0f2dbc5a412e9f",
}
ADDED = {
    "arm_read.py": "ce91349b5d7f3b46471d2d5b029ed81ad9c01629d1eb13236dc82b8a83fad7f9",
    "paired.py": "84705b9e31fd99b3bca73c330d2ef702c95a4c724de92bbd62d7f518561368a6",
    "paired_server.py": "dfb72ec55e881ceb09575a95f263d475edee0b17b39a6d471979cfafba408ed2",
}


def digest(data):
    return sha256(data).hexdigest()


def checked(path, pin):
    if not path.is_file() or path.is_symlink():
        raise ValueError(path.name)
    data = path.read_bytes()
    if digest(data) != pin:
        raise ValueError("different " + path.name)
    return data


def server(original):
    # Keep the existing protocol, framing and rejection paths unmodified.
    text = original.decode()
    edits = [
        ("from plan import paths, request, require, sha",
         "from plan import require, sha\nfrom paired import paths, request, targets, TARGETS, X64"),
        ('required=["source","objective","profile"]', 'required=["target","source","objective","profile"]'),
        ('properties=dict(source=', 'properties=dict(target=dict(type="string",enum=list(TARGETS)),source='),
        ('sample=json.loads((HERE/"job.json").read_text()),\n                register_checker=env.gate.identity(),',
         'sample=dict(json.loads((HERE/"job.json").read_text()),target=X64), targets=targets(env),'),
        ('backend="Linux x86-64 SysV ET_REL",', 'backend="Linux ET_REL, explicit target required",'),
        ('assembler=sha(env.hia.read_bytes()),register_assembler=sha(env.reg.read_bytes()),',
         'reference_assembler=sha(env.hia.read_bytes()),'),
        ('format="active object in object_base64, verify active_sha256 before use",',
         'format="Check target, machine and active_sha256 after decoding object_base64. "\n'
         '                       "ARM has no baseline. NoUpdate contains no artifact. Preserve the original.",\n'
         '                ranking="x86-64 requires improvement over the baseline. AArch64 ranks only its "\n'
         '                        "eligible plans. max_text limits target .text bytes. Ties keep the first.",'),
        ('name="hia-register",version="1"', 'name="hia-paired-register",version="1"'),
        ('"use plan.py for replay"', '"use verify.py for paired replay"'),
    ]
    for old, new in edits:
        if text.count(old) != 1:
            raise ValueError("unexpected original MCP source")
        text = text.replace(old, new)
    compile(text, "paired_server.py", "exec")
    return text.encode()


def verify(home):
    for name, pin in (BASE | ARM | ADDED).items():
        checked(home / name, pin)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ("checked", "arm-tools", "arm-source", "out"):
        p.add_argument("--"+flag, type=Path, required=True)
    args = p.parse_args()
    if not sys.flags.isolated or not sys.dont_write_bytecode or sys.flags.optimize:
        raise ValueError("use python3 -IB")
    data = {k:checked(args.checked/k,v) for k,v in BASE.items()}
    data.update({k:checked(args.arm_tools/k,v) for k,v in ARM.items()})
    data["arm_read.py"] = checked(args.arm_source/"arm_read.py", ADDED["arm_read.py"])
    data["paired.py"] = checked(HERE/"paired.py", ADDED["paired.py"])
    data["paired_server.py"] = server(data["server.py"])
    if digest(data["paired_server.py"]) != ADDED["paired_server.py"]:
        raise ValueError("unexpected paired MCP application")
    os.umask(0o077)
    out = args.out.resolve()
    if any(src.resolve() in out.parents for src in (HERE, args.checked, args.arm_tools, args.arm_source)):
        raise ValueError("separate output directory")
    out.mkdir(mode=0o700)
    for name, raw in data.items():
        target = out / name
        with target.open("xb") as f:
            f.write(raw)
        target.chmod(0o500 if name in ARM or name == "hia-reg-check" else 0o400)
    verify(out)
    print(json.dumps(ADDED | ARM, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
