# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check a new u8 source, stack baseline and explicit leaf candidate as data."""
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


def _deps():
    path = (HERE if FLAT else EXP / "hia_u8_apple_proofs") / "certify_apple.py"
    _pin(path, "1cba9cb2412cd1b9a1bf768c4053f029816d3fc7c276c2951fafc4fae81759a5")
    spec = importlib.util.spec_from_file_location("_leaf_apple", path)
    apple = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(apple)
    expected = _pin(EXP / "hia_u8_leaf/check.py",
                    "06e672e82e64ffac37fab66b345495743c5a5f37aa374c4841fdb1d9f3aaba1e")
    sys.path.insert(0, str(ROOT))
    try:
        from experiments.hia_u8_leaf import check
        apple.c._need(Path(check.__file__).resolve() == expected, "leaf_origin")
        return apple, check.inspect_leaf
    finally:
        sys.path.pop(0)


a, _inspect_leaf = _deps()
c = a.c
_BODY = _pin(HERE / "Leaf.lean.inc",
             "f2b41a762e01ee1f41168913e63534e202f6f6b1ae8cd0527abb6d983bb490bc").read_bytes()
_COMMON = a._COMMON + ["leafSound", "compareLinux", "compareApple"]


def _term(proposal):
    # _inspect_leaf has already checked the exact field types and bounds.
    m, b = proposal["multiplier"], proposal["offset"]
    if proposal["shape"] == "square":
        return f"(.square {b})"
    if m == 0:
        return f"(.constant {b})"
    if m == 1:
        return ".identity" if b == 0 else f"(.plus {b})"
    for k in range(8):
        if m == 1 + (1 << k):
            return f"(.shift {k} {b})"
    return f"(.product {m} {b})"


def _module(body):
    return (c._BASE + b"\n" + a._FRAME + b"\n" + _BODY +
            b"\nnamespace HIA.ByteBlock\nset_option maxRecDepth 8192\n"
            b"set_option maxHeartbeats 3000000\n" + body.encode() +
            b"\nend HIA.ByteBlock\n#eval Lean.versionString\n")


def _build(target, source, linux, apple, proposal, leaf):
    image = _inspect_leaf(target, leaf, proposal)
    mac = target != c.TARGET
    c._need(mac == (apple is not None), "baseline_target")
    body, base, spec, values, row = c._bind("original", source, linux)
    label = "original"
    names = _COMMON + [label]
    if mac:
        part, base, label, row = a._apple(label, target, linux, apple, spec, values, row)
        body += part
        names.append(label)
    c._need(values == image["values"], "different_outputs")
    start, size = image["text_offset"], image["text_bytes"]
    code = leaf[start:start+size]
    actual = tuple(w for w, in struct.iter_unpack("<I", code))
    c._need(actual == image["words"] and c._sha(code) == image["text_sha256"], "leaf_words")
    block = "[" + ",".join(f"0x{w:08x}" for w in actual) + "]"
    table = "[" + ",".join(map(str, values)) + "]"
    flag, theorem = ("true", "compareApple") if mac else ("false", "compareLinux")
    body += f"""
theorem candidate : leafBound {flag}
    {block}
    {_term(proposal)}
    {table} := by
  constructor
  · exact leafSound (by decide +kernel)
  · rfl
#print axioms candidate

theorem agreement : matchesLeaf {flag}
    {base}
    {block}
    (spec {spec}) :=
  {theorem} {label} candidate
#print axioms agreement
"""
    names.extend(["candidate", "agreement"])
    module = _module(body)
    info = dict(target=target, baseline=row, theorems=names,
                domain="zero-extended W0" if mac else "arbitrary X0",
                returnAgreement="W0" if mac else "X0",
                candidate=dict(proposal=dict(proposal), sha256=c._sha(leaf), text=c._sha(code),
                               textBytes=size, instructions=len(actual), values=c._sha(values)),
                proofSha256=c._sha(module), proofBytes=len(module))
    return module, info


def theorem_source(target, source, linux, apple, proposal, leaf) -> bytes:
    """Generate a reviewable module, without granting a positive receipt."""
    return _build(target, source, linux, apple, proposal, leaf)[0]


def certify_leaf(target: str, source: str, linux: bytes, apple: bytes | None,
                 proposal: dict, leaf: bytes, *, lean: Path) -> dict:
    """apple is None on Linux and the actual baseline Mach-O on each Apple target."""
    module, info = _build(target, source, linux, apple, proposal, leaf)
    try:
        stamp = c._kernel(lean, module, info["theorems"])
    except (OSError, subprocess.SubprocessError, TypeError) as exc:
        raise ValueError("lean_unavailable") from exc
    return dict(info, kernelChecked=True, lean=c.VERSION, logSha256=stamp)
