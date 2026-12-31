# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Kernel-check a pair of HIA Apple calc objects. No object is executed."""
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
MAC = "arm64-apple-macos13"
IOS = "arm64-apple-ios16.0"
_LABEL = {MAC: "Mac", IOS: "Ios"}
_COMMON = ["appleSound", "appleSameTable"]


def _pin(path, digest):
    if not path.is_file() or path.is_symlink() or sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(path.name)
    return path


def _deps():
    path = (HERE if FLAT else EXP / "hia_u8_certify") / "certify.py"
    _pin(path, "5239e7948afdd4e8df096aaa4ae601133ab627de26524c58b536e26c3c47c36c")
    spec = importlib.util.spec_from_file_location("_linux_u8", path)
    linux = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(linux)
    checker = _pin(EXP / "hia_u8_apple/check.py",
                   "9d0a4e794cc3cf0555e6434c79d188db5bc0350bea64420da327029e5c195414")
    machine = _pin(EXP / "hia_u8_machine/check.py", linux.PINS["check.py"][1])
    sys.path.insert(0, str(ROOT))
    try:
        from experiments.hia_u8_apple import check as ac
        from experiments.hia_u8_machine import check as mc
        linux._need(Path(ac.__file__).resolve() == checker and
                    Path(mc.__file__).resolve() == machine, "checker_origin")
        return linux, ac.compare_apple
    finally:
        sys.path.pop(0)


c, _compare = _deps()
_FRAME = _pin(HERE / "AppleFrame.lean.inc",
              "e65633045e05040eb7d155250c256283a01eae1ca7db2d4414148b42f8ac767c").read_bytes()


def _apple(label, target, linux, apple, plan, values, left):
    image = _compare(target, apple, linux)
    start, size = image["text_offset"], image["apple_text_bytes"]
    code = apple[start:start+size]
    c._need(image["values"] == values and c._sha(code) == image["apple_text_sha256"],
            "mach_relation")
    words = "[" + ",".join(f"0x{w:08x}" for w, in struct.iter_unpack("<I", code)) + "]"
    table = "[" + ",".join(map(str, values)) + "]"
    name = label + _LABEL[target]
    proof = f"""
theorem {name} : appleBound
    {words}
    {plan}
    {table} := by
  constructor
  · exact appleSound (by decide +kernel)
  · exact {label}.2
#print axioms {name}
"""
    receipt = dict(left, linuxSha256=left["sha256"], linuxText=left["text"],
                   textBytes=size, text=c._sha(code), sha256=c._sha(apple))
    return proof, words, name, receipt


def _module(body):
    return (c._BASE + b"\n" + _FRAME + b"\nnamespace HIA.ByteBlock\nset_option maxRecDepth 8192\n"
            b"set_option maxHeartbeats 3000000\n" + body.encode() +
            b"\nend HIA.ByteBlock\n#eval Lean.versionString\n")


def _build(target, source, linux, apple, candidate, replacement_linux, replacement_apple):
    c._need(type(target) is str and target in _LABEL, "target")
    c._need((candidate is None) == (replacement_linux is None) == (replacement_apple is None),
            "incomplete_pair")
    body, _, plan, values, first = c._bind("original", source, linux)
    part, _, name, baseline = _apple("original", target, linux, apple, plan, values, first)
    names = _COMMON + ["original", name]
    body += part
    info = {"target": target, "baseline": baseline}
    if candidate is not None:
        second, _, new, other, right = c._bind("proposal", candidate, replacement_linux)
        addition, words, proposed, info["candidate"] = _apple(
            "proposal", target, replacement_linux, replacement_apple, new, other, right)
        c._need(values == other, "different_outputs")
        body += second + addition + f"""
theorem replacement : appleRealizes
    {words}
    (spec {plan}) :=
  appleSameTable {name} {proposed}
#print axioms replacement
"""
        names.extend(["proposal", proposed, "replacement"])
    module = _module(body)
    info.update(theorems=names, proofSha256=c._sha(module), proofBytes=len(module))
    return module, info


def theorem_source(target, source, linux, apple, candidate=None,
                   replacement_linux=None, replacement_apple=None) -> bytes:
    """Generate Lean for review. A preview alone is not a receipt."""
    return _build(target, source, linux, apple, candidate, replacement_linux, replacement_apple)[0]


def certify_apple(target: str, source: str, linux: bytes, apple: bytes,
                  candidate: str | None = None, replacement_linux: bytes | None = None,
                  replacement_apple: bytes | None = None, *, lean: Path) -> dict:
    """Check a build or equivalent replacement. Keep the original on any failure."""
    module, info = _build(target, source, linux, apple, candidate, replacement_linux, replacement_apple)
    try:
        stamp = c._kernel(lean, module, info["theorems"])
    except (OSError, subprocess.SubprocessError, TypeError) as exc:
        raise ValueError("lean_unavailable") from exc
    return dict(info, kernelChecked=True, lean=c.VERSION, logSha256=stamp)
