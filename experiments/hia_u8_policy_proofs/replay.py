# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Recheck theorems and optional native behavior, never execute proposals."""
from base64 import b64decode
from pathlib import Path
from tempfile import TemporaryDirectory
import argparse
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import policy as p

EXP = HERE.parent
PINS = {
    "hia_u8_policy/decision.py": "03062d9b637b65ec4533b716cfd58e1fcc5875a579fbdd7e8a2ffd1408199209",
    "hia_u8_policy/verify.py": "8188966afe0b4ef53bbaf10d085a249ae7a62a09757323a71b2ada2fe480a625",
    "hia_u8_machine/check.py": "c579eb6c083ab71ddf9935f5753a9d4be0893479e460bec9a2d37d863e837abe",
    "hia_u8_apple/check.py": "9d0a4e794cc3cf0555e6434c79d188db5bc0350bea64420da327029e5c195414",
    "hia_u8_agent/backend.py": "22d24398fd5c8b630fc2718e1b2ebf5df66687e5511341f018e8ca9c8148f7df",
    "hia_u8_leaf/check.py": "06e672e82e64ffac37fab66b345495743c5a5f37aa374c4841fdb1d9f3aaba1e",
    "hia_u8_timing/objects.json": "fbcc58ce74492815994cc4864cccf7fb743e0c82cc4a7d2675598961ecbc63db",
    "hia_u8_timing/raw.csv": "c63e844c472ae706b3027b003cb91076f2b009f3ca797e24436963f9c775adad",
}
for file, pin in PINS.items():
    p.check(p.digest((EXP / file).read_bytes()) == pin, file)

sys.path[:0] = [str(EXP.parent), str(EXP / "hia_u8_policy"), str(EXP / "hia_u8_machine")]
from experiments.hia_u8_apple.check import compare_apple
from experiments.hia_u8_agent import backend
from experiments.hia_u8_policy.verify import audit
from decision import samples, POLICY, LEAF

TOOLS = {
    "h201": "afca96bab2d53b29d8e272f34425dcd7d0b7a7da9ccd8208fc1ae74bcb72d2a5",
    "check": "862bd621bee66aa3eab5658ecebd9dcb55217436679419cc45def3a37d4df506",
    "command": "19f184cbc976851e334c823ed6246e936f520d2f868622002031d361801db277",
    "builder": "54c6f1dc152e09303f7c5bd792201782e206e0d76acf10020d2979f4d542b47a",
    "choose": POLICY, "leaf": LEAF,
}


def frames():
    original = json.loads((EXP / "hia_u8_timing/objects.json").read_bytes())
    raw = (EXP / "hia_u8_timing/raw.csv").read_bytes()
    for task, expected in (("triple", 0), ("square", 0), ("identity", 4)):
        step, groups = samples(raw, task)
        records = []
        for tag in ("original", "result"):
            row = original[task + "_" + tag]
            mac, linux = [b64decode(row[k], validate=True) for k in ("apple", "linux")]
            records.append(compare_apple("arm64-apple-macos13", mac, linux))
        x, y = records
        header = struct.pack("<10Q", 0x31553848, 4, 3, 1, x["apple_text_bytes"],
                             y["apple_text_bytes"], x["apple_bytes"], y["apple_bytes"], 1, step)
        packet = header + x["values"] + y["values"] + groups
        yield task, packet, struct.pack("<QQ", expected, 256)
    header = [0x31553848, 4, 3, 84, 96, 12, 440, 360, 1, 41]
    table = bytes(range(256))
    good = struct.pack("<QQ", 100000, 95000)
    slow = struct.pack("<QQ", 100000, 100000)

    def example(name, reason, head=header, right=table, index=256, timing=good*32):
        frame = struct.pack("<10Q", *head) + table + right + timing
        return name, frame, struct.pack("<QQ", reason, index)

    changed = bytearray(table)
    changed[17] = 31
    changed[255] = 0
    yield example("first", 1, right=changed, index=17)
    yield example("one_byte_short", 2, header[:3] + [85] + header[4:])
    yield example("no_history", 3, header[:8] + [0, 0], timing=bytes(512))
    yield example("seven_ties", 0, timing=(good*7 + slow)*4)
    yield example("out_of_order", 5, timing=(slow + good*7)*4)
    yield example("max_u64_rejected", 5, timing=bytes([255])*512)


def live(build, tools, leaf):
    with TemporaryDirectory(prefix="hia-live-") as d:
        kit = Path(d)

        def install(name, data):
            p.check(p.digest(data) == TOOLS[name], name)
            f = kit / name
            f.write_bytes(data)
            f.chmod(0o500)

        for name in ("h201", "check", "command"):
            install(name, (tools / name).read_bytes())
        install("builder", build.read_bytes())
        install("leaf", leaf.read_bytes())
        backend.ROOT = kit
        agent = backend.Backend(TOOLS)
        src = (p.POLICY / "choose.hepta").read_bytes()
        p.check(p.digest(src) == p.SOURCE, "source")
        core = agent._run("h201", src)
        p.check(core == p.core_of(src) and p.digest(core) == p.CORE, "canonical Core")
        p.check(agent._run("check", core) == bytes(8), "admission")
        rendered = agent._run("command", core)
        p.check(rendered == src and agent._run("h201", rendered) == core, "render")
        image = agent._run("builder", src)
        p.check(image == agent._run("builder", rendered), "independent rebuild")
        install("choose", image)
        for name, packet, expected in frames():
            p.check(agent._run("choose", packet) == expected, name)
        result = audit(kit)
        return dict(coreBytes=len(core), image=p.digest(image), imageBytes=len(image),
                    directFrames=9, upstream=result)


def refuse(lean, module, concrete):
    try:
        p.kernel(lean, module, concrete)
    except ValueError as exc:
        p.check(str(exc) == "kernel_refusal", "unexpected negative result")
        return str(exc)
    raise AssertionError("expected a kernel refusal")


def replay(lean):
    module = p.theorem_source()
    result = p.kernel(lean, module, False)
    data = {}
    for name, request, reply in frames():
        entry = p.certify_decision(request, reply, lean=lean)
        data[name] = {k: entry[k] for k in ("request", "reply", "module", "log")}
    # Mutate only a Lean claim. Source, actual decisions and images are unchanged.
    wrong = b"let v241 : Nat := 7"
    p.check(module.count(wrong) == 1, "threshold")
    six = refuse(lean, module.replace(wrong, b"let v241 : Nat := 6"), False)
    _, request, _ = next(iter(frames()))
    bad = p.theorem_source(request, struct.pack("<QQ", 1, 0))
    incorrect = refuse(lean, bad, True)
    return dict(general=result, source=p.SOURCE, core=p.CORE, frames=data,
                controls=dict(sixWins=six, wrongReply=incorrect))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("lean", type=Path)
    ap.add_argument("--native", nargs=3, type=Path, metavar=("BUILDER", "TOOLS", "LEAF"))
    args = ap.parse_args()
    result = replay(args.lean)
    if args.native:
        result["native"] = live(*args.native)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
