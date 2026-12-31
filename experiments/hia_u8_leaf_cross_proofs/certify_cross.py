# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Directly bind the Android or Windows baseline and leaf to one HIA request."""
from __future__ import annotations

from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
FLAT = (HERE / "ByteBlock.lean").is_file()
ROOT = HERE if FLAT else HERE.parents[1]
EXP = ROOT / "experiments"


def _pin(path, digest):
    if not path.is_file() or path.is_symlink() or sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(path.name)
    return path


def _load(name, path, digest):
    filename = _pin(path, digest)
    spec = importlib.util.spec_from_file_location(name, filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _deps():
    prior = (HERE if FLAT else EXP / "hia_u8_leaf_proofs") / "certify_leaf.py"
    leaf = _load("_cross_leaf", prior,
                 "aaf7aa8b22848eabf4b440e94bfbf88e79d1aa1ed13a1d8cf0685d669397fe9d")
    path = HERE / "formats.py" if FLAT and (HERE / "formats.py").is_file() else (
        EXP / "hia_u8_portable/formats.py")
    layouts = _load("_cross_formats", path,
                    "57d2750f3bf9d1d734c22488dd81629799f84a0b45e00dc2bcf63b1b0b0330c3")
    sys.path.insert(0, str(ROOT))
    try:
        checker = _load("_cross_check", EXP / "hia_u8_leaf_cross/check.py",
                        "00b65f2b0fc0aefdd2e6219fa749d815f93396b31dac2e8e636b2db78a816a84")
    finally:
        sys.path.pop(0)
    return leaf, layouts, checker


l, formats, x = _deps()
c = l.c
_WIN = _pin((HERE if FLAT else EXP / "hia_u8_windows_proofs") / "WindowsFrame.lean.inc",
            "4e6c398cd1871a273f98766c2a835db30e18abe6bb973d3c4957ad3d304825b4").read_bytes()
_FRAME = _pin(HERE / "Cross.lean.inc",
              "9903f74a701ec7bf08023f37c4167b999694b1ccdb0914728e18c5124805c082").read_bytes()
_NAMES = l.a._COMMON + ["winSound", "winSameTable", "leafSound", "compareLinux",
                        "compareApple", "compareCross"]


def _module(body):
    return (b"\n".join((c._BASE, l.a._FRAME, _WIN, l._BODY, _FRAME)) +
            b"\nnamespace HIA.ByteBlock\nset_option maxRecDepth 8192\n"
            b"set_option maxHeartbeats 3000000\n" + body.encode() +
            b"\nend HIA.ByteBlock\n#eval Lean.versionString\n")


def _words(image, start, size, digest):
    code = image[start:start+size]
    c._need(size == len(code) and size % 4 == 0 and c._sha(code) == digest, "text")
    return "[" + ",".join(f"0x{w:08x}" for w, in struct.iter_unpack("<I", code)) + "]"


def _build(target, source, linux, baseline, plan, obj, linux_leaf):
    c._need(type(target) is str and target in x.EXTRA, "cross target")
    c._need(type(plan) is dict, "plan")
    plan = plan.copy()
    refs, _, spec, values, row = c._bind("linuxReference", source, linux)
    stack = formats.compare_other(target, linux, baseline)
    leaf = x.inspect_cross(target, obj, plan, linux_leaf)
    c._need(leaf["values"] == values, "different_outputs")
    # Both literal word lists come from the target's actual objects.
    base = _words(baseline, stack["textOffset"], stack["textBytes"], stack["text"])
    words = _words(obj, leaf["text_offset"], leaf["text_bytes"], leaf["text_sha256"])
    table = "[" + ",".join(map(str, values)) + "]"
    if target == x.WINDOWS:
        tag, sound = ".windows", "winSound"
    else:
        tag, sound = ".android", "appleSound"
    body = refs + f"""
theorem targetBaseline : baseBound {tag}
    {base}
    {spec}
    {table} := by
  constructor
  · exact {sound} (by decide +kernel)
  · exact linuxReference.2
#print axioms targetBaseline

theorem targetLeaf : leafBound false
    {words}
    {l._term(plan)}
    {table} := by
  constructor
  · exact leafSound (by decide +kernel)
  · rfl
#print axioms targetLeaf

theorem agreement : crossMatches {tag}
    {base}
    {words}
    (spec {spec}) :=
  compareCross targetBaseline targetLeaf
#print axioms agreement
"""
    module = _module(body)
    names = _NAMES + ["linuxReference", "targetBaseline", "targetLeaf", "agreement"]
    info = dict(target=target, domain="arbitrary X0", returnAgreement="X0", theorems=names,
                baseline=dict(row, sha256=c._sha(baseline), text=stack["text"],
                              textBytes=stack["textBytes"], stackBytes=stack["stackBytes"],
                              linuxSha256=c._sha(linux), linuxText=row["text"]),
                candidate=dict(proposal=plan, sha256=c._sha(obj), text=leaf["text_sha256"],
                               textBytes=leaf["text_bytes"], instructions=leaf["instructions"],
                               stackBytes=0, values=c._sha(values), linuxSha256=c._sha(linux_leaf)),
                proofSha256=c._sha(module), proofBytes=len(module))
    return module, info


def theorem_source(target, source, linux, baseline, plan, obj, linux_leaf) -> bytes:
    """Preview the actual Lean module. No positive receipt is issued."""
    return _build(target, source, linux, baseline, plan, obj, linux_leaf)[0]


def certify_cross(target: str, source: str, linux: bytes, baseline: bytes,
                  plan: dict, obj: bytes, linux_leaf: bytes, *, lean: Path) -> dict:
    """Both baseline and obj are complete target objects. No objects execute."""
    module, info = _build(target, source, linux, baseline, plan, obj, linux_leaf)
    try:
        stamp = c._kernel(lean, module, info["theorems"])
    except (OSError, subprocess.SubprocessError, TypeError) as exc:
        raise ValueError("lean_unavailable") from exc
    return dict(info, kernelChecked=True, lean=c.VERSION, logSha256=stamp)
