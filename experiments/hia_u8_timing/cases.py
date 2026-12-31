# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed agent submissions, pinned round trip and independent object verification."""
from base64 import b64decode, b64encode
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
AGENT = HERE.parent / "hia_u8_agent"
MACHINE = HERE.parent / "hia_u8_machine"
TARGET = "arm64-apple-macos13"
TASKS = ("triple", "square", "identity")


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    need(not path.is_symlink() and digest(data) == expected, path.name)
    return data


checked(AGENT / "install.py", "a82fa951572c8c6a8ff7219750c44f669ea94d9877c3235437974401ae0be57f")
checked(AGENT / "backend.py", "22d24398fd5c8b630fc2718e1b2ebf5df66687e5511341f018e8ca9c8148f7df")
checked(AGENT / "verify.py", "b9fc15246fe7c9d5f4f693290eaa54ecb3dbb5b3d4ef9308adc8b5e399231b76")
RECEIPTS = json.loads(checked(AGENT / "results.json", "e9974cc063849c66f2b5242ba024cc2b7d4a725866695e706129bb77d0ca263b"))
checked(MACHINE / "check.py", "c579eb6c083ab71ddf9935f5753a9d4be0893479e460bec9a2d37d863e837abe")
checked(HERE.parent / "hia_u8_apple/check.py", "9d0a4e794cc3cf0555e6434c79d188db5bc0350bea64420da327029e5c195414")
sys.path[:0] = [str(HERE.parents[1]), str(MACHINE)]
from experiments.hia_u8_agent import backend, install
from experiments.hia_u8_apple.check import compare_apple


def cases():
    def program(*lines):
        return backend.HEADER + "".join("  " + line + "\n" for line in lines) + "end\n"

    square = program("s:u8 = int.mul.wrap(x,x)", "n:u8 = const 255", "j:u8 = int.add.wrap(s,n)",
                     "one:u8 = const 1", "r:u8 = int.add.wrap(j,one)", "ret(r)")
    sub = program("a:u8 = int.sub.wrap(x,x)", "b:u8 = int.add.wrap(x,a)", "ret(b)")
    sources = [(backend.BASE, backend.PROPOSAL),
               (square, program("v:u8 = int.mul.wrap(x,x)", "ret(v)")),
               (("# 例子\n" + sub).replace("\n", "\r\n"), program("ret(x)"))]
    selected = [r for r in RECEIPTS["comparisons"] if r["action"] == "SelectCandidate"]
    need([r["delta"] for r in selected] == [20, 80, 40], "size objectives")
    for i, task in enumerate(TASKS):
        want = bytes((3*x, x*x, x)[i] & 255 for x in range(256))
        for tag, source in zip(("original", "result"), sources[i]):
            receipt = selected[i][tag]
            need(digest(source.encode()) == receipt["source"], "source including line endings")
            need(backend.contract(source)[3] == want and digest(want) == receipt["values"], task)
            yield task + "_" + tag, source, receipt


def inspect(objects):
    result = {}
    for name, source, receipt in cases():
        elf, mac = (b64decode(objects[name][k], validate=True) for k in ("linux", "apple"))
        need(len(elf) == receipt["objectBytes"] and digest(elf) == receipt["sha256"], name)
        info = compare_apple(TARGET, mac, elf)
        _, seq, slot, values = backend.contract(source)
        need((info["decoded"], info["result_slot"], info["values"]) == (seq, slot, values), name)
        need((info["text_bytes"], info["text_sha256"], info["operations"]) ==
             (receipt["textBytes"], receipt["text"], receipt["operations"]), name)
        start = info["text_offset"]
        result[name] = mac[start:start + info["apple_text_bytes"]]
        need(digest(result[name]) == info["apple_text_sha256"], name)
    need(len(result) == 6 and set(objects) == set(result), "six objects per target")
    return result


def generate(tools):
    os.umask(0o077)
    need(sys.platform == "linux", "Linux only")
    with TemporaryDirectory(dir=Path.cwd()) as workspace:
        backend.ROOT = Path(workspace)
        for name, key in install.PINS.items():
            path = backend.ROOT / name
            raw = checked(tools / name, key)
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700), "wb") as f:
                f.write(raw)
        agent = backend.Backend(install.PINS)
        cases_out = {}
        for name, source, receipt in cases():
            elf, _, replay = agent._compile(source)
            need(replay == receipt, "all agent evidence including Core and normalized text")
            core = agent._run("h201", source.encode())
            v1 = agent._run("command", core)
            need(digest(v1) == receipt["normalized"] and digest(core) == receipt["core"], name)
            mac = agent._run("platform", TARGET.encode() + b"\n" + v1)
            cases_out[name] = {"linux": b64encode(elf).decode(), "apple": b64encode(mac).decode()}
        inspect(cases_out)
        print(json.dumps(cases_out, sort_keys=True, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("cases.py PINNED_TOOLS_DIRECTORY")
    generate(Path(sys.argv[1]).resolve(strict=True))
