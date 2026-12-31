# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reuse the frozen timing protocol. Five methods, balanced over paired forward/reverse groups."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent/"hia_u8_timing"
sys.path.insert(0, str(HERE.parents[1]))
from experiments.hia_u8_leaf.verify import fixtures, verify
from experiments.hia_u8_leaf.check import TARGETS, inspect_leaf, need
from experiments.hia_u8_timing.cases import checked


def adapt(text, changes):
    for before, after in changes:
        need(text.count(before) == 1, before)
        text = text.replace(before, after)
    return text


def wrappers():
    raw = checked(BASE/"time.cpp", "8d9d70c91b10c99028b897ea54e6c3411c4d9587e81a4670e1caec998b5a7c20").decode()
    return adapt(raw, [
        ("G(rst##I)", "G(rst##I) G(reg##I)"),
        ("loops[3][2][4]", "loops[3][2][5]"),
        ("scalars[3][4]", "scalars[3][5]"),
        ("base[4] = {0, 1, 3, 2}", "base[5] = {0, 1, 4, 2, 3}"),
        ("group < 0 ? 1 : 4", "group < 0 ? 1 : 5"),
        ("j < 4;", "j < 5;"),
        ("(base[j] + row + group + profile + phase + 4) % 4",
         "(base[group % 2 == 1 ? 4-j : j] + row + group + profile + phase + 5) % 5"),
        ("u8.1,%zu", "u8.2,%zu"),
    ]).encode()


def load_scope(filename, text):
    # Only checked local harness code and fixed edits, never an Agent request.
    env = {"__name__": "leaf_protocol", "__file__": str(BASE/filename)}
    exec(compile(text, filename, "exec"), env)
    return env


def builder():
    raw = checked(BASE/"build.py", "092fbfe64b3d8abd17f4d65dae8e0c5e5a954a663a312698a78c4b712a98bd9f").decode()
    text = adapt(raw, [
        ('("org", "alt", "cpp", "rst")', '("org", "alt", "cpp", "rst", "reg")'),
        ('for k in ("time", "baseline"):',
         '(root/"time.cpp").write_bytes(wrappers())\n    for k in ("time", "baseline"):'),
        ('str(HERE/(k + ".cpp"))', 'str((root if k == "time" else HERE)/(k + ".cpp"))'),
        ('sources=SOURCES', 'sources=SOURCES, wrappers=digest(wrappers())'),
    ])
    build = load_scope("build.py", text)
    old = build["fixtures"]

    def all_objects():
        aliases, bodies = old()
        _, fresh = fixtures()
        for i, task in enumerate(build["TASKS"]):
            key = "reg" + str(i)
            entry = fresh[task]
            mac = b64decode(entry["objects"][TARGETS[1]], validate=True)
            info = inspect_leaf(TARGETS[1], mac, entry["proposal"])
            need(mac.endswith(b"\0_calc\0\0"), "symbol")
            aliases[key + ".o"] = mac[:-6] + key.encode() + b"\0\0"
            bodies[key] = mac[320:320+info["text_bytes"]]
        return aliases, bodies
    build.update(wrappers=wrappers, fixtures=all_objects)
    return build


def equal_code(image):
    leaves = image["bodies"]
    need(len(leaves) == 15 and len(image["loops"]) == 30, "coverage")
    for i in range(3):
        need(leaves[f"reg{i}"] == leaves[f"cpp{i}"] == leaves[f"rst{i}"], "identical fast code")
    for mode in ("map_", "dep_"):
        shapes = set()
        for name in leaves:
            row = image["loops"][mode+name]
            words = row["words"].split()
            need(int(words[row["call"]], 16) >> 26 == 0x25, "direct BL")
            words[row["call"]] = "BL"
            shapes.add(tuple(words))
        need(len(shapes) == 1, "matching wrappers")


def reviewer():
    raw = checked(BASE/"review.py", "33f1b9b339b4ef5c86ba4253f17488e8739151d8dc7102ac78269a1d261877f7").decode()
    text = adapt(raw, [
        ('"candidate", "cpp", "rust"', '"rewrite", "cpp", "rust", "leaf"'),
        ('"u8.1"', '"u8.2"'), ("len(row) == 22", "len(row) == 31"),
        ("[[], [], [], []]", "[[], [], [], [], []]"),
        ("divmod(k, 4)", "divmod(k, 5)"),
        ("((0, 1, 3, 2)[j] + rotation + group + index + phase) % 4",
         "((0, 1, 4, 2, 3)[4-j if group%2 else j] + rotation + group + index + phase) % 5"),
        ("len(s) == 4", "len(s) == 5"),
        ("len(times) == 1536", "len(times) == 2400"),
        ("(r[i], r[1])", "(r[i], r[4])"), ("(0, 2, 3)", "(0, 1, 2, 3)"),
        ('s.endswith("/original")', 's.endswith(("/original", "/rewrite"))'),
        ('"u8.timing.v1"', '"u8.leaf.timing.v1"'), ("3*4*256", "3*5*256"),
        ("2*6*4*N", "2*6*5*N"), ("1536*N", "2400*N"), ("timedBlocks=1536", "timedBlocks=2400"),
    ])
    return load_scope("review.py", text)


def analyze(raw):
    old = json.loads(checked(BASE/"results.json", "31e472f785d21437c5ffbc481111e58f06efe21e22b21bb8ed01eac7dd3df796"))
    report = reviewer()["analyze"](raw)
    for name, row in report["results"].items():
        prior = old["results"][name]["hiaOnly"]
        selected = "rewrite" if prior == "SelectCandidate" else "original"
        row["priorDecision"] = selected
        row["passesPrior"] = all(c["versus"][selected]["passed"] for c in row["contexts"].values())
        row["strictBothHia"] = row.pop("hiaOnly")
        row["speedClaimOverPeers"] = False  # Same linked code; no instruction advantage to attribute.
    return report


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("build", "review"):
        raise SystemExit("derive.py build NEW_DIR | review RAW_CSV")
    arg = Path(sys.argv[2]).resolve()
    if sys.argv[1] == "build":
        verify()
        result = builder()["build"](arg)
        equal_code(result["image"])
    else:
        result = analyze(arg.read_bytes())
    print(json.dumps(result, indent=2, sort_keys=True))
