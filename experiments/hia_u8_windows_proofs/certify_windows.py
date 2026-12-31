# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Kernel-check a pair of HIA Windows ARM64 calc .text objects. No object is executed."""
from __future__ import annotations

from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import subprocess


HERE = Path(__file__).resolve().parent
FLAT = (HERE / "ByteBlock.lean").is_file()
ROOT = HERE if FLAT else HERE.parents[1]
EXP = ROOT / "experiments"
TARGET = "aarch64-pc-windows-msvc"
_COMMON = ["appleSound", "appleSameTable", "winSound", "winSameTable"]
_ENTRY = bytes.fromhex("fd7bbfa9 fd030091 ff0740d1 ff0300f9")
_EXIT = bytes.fromhex("bf030091 fd7bc1a8 c0035fd6")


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
    return linux


c = _deps()
_SHARED = _pin((HERE if FLAT else EXP / "hia_u8_apple_proofs") / "AppleFrame.lean.inc",
               "e65633045e05040eb7d155250c256283a01eae1ca7db2d4414148b42f8ac767c").read_bytes()
_WIN = _pin(HERE / "WindowsFrame.lean.inc",
            "4e6c398cd1871a273f98766c2a835db30e18abe6bb973d3c4957ad3d304825b4").read_bytes()
_FRAME = _SHARED + b"\n" + _WIN


def _windows(label, linux, code, plan, values, left):
    size = left["textBytes"] + 8
    c._need(type(code) is bytes and len(code) == size, "windows_size")
    c._need(code == _ENTRY + linux[72:64 + left["textBytes"] - 12] + _EXIT, "windows_words")
    words = "[" + ",".join(f"0x{w:08x}" for w, in struct.iter_unpack("<I", code)) + "]"
    table = "[" + ",".join(map(str, values)) + "]"
    name = label + "Win"
    proof = f"""
theorem {name} : winBound
    {words}
    {plan}
    {table} := by
  constructor
  · exact winSound (by decide +kernel)
  · exact {label}.2
#print axioms {name}
"""
    receipt = dict(left, linuxSha256=left["sha256"], linuxText=left["text"],
                   textBytes=size, text=c._sha(code), sha256=c._sha(code), digestArea="text")
    return proof, words, name, receipt


def _module(body):
    return (c._BASE + b"\n" + _FRAME + b"\nnamespace HIA.ByteBlock\nset_option maxRecDepth 8192\n"
            b"set_option maxHeartbeats 3000000\n" + body.encode() +
            b"\nend HIA.ByteBlock\n#eval Lean.versionString\n")


def _build(source, linux, text, candidate, replacement_linux, replacement_text):
    c._need((candidate is None) == (replacement_linux is None) == (replacement_text is None),
            "incomplete_pair")
    body, _, plan, values, first = c._bind("original", source, linux)
    part, _, name, baseline = _windows("original", linux, text, plan, values, first)
    names = _COMMON + ["original", name]
    body += part
    info = {"target": TARGET, "baseline": baseline}
    if candidate is not None:
        second, _, new, other, right = c._bind("proposal", candidate, replacement_linux)
        addition, words, proposed, info["candidate"] = _windows(
            "proposal", replacement_linux, replacement_text, new, other, right)
        c._need(values == other, "different_outputs")
        body += second + addition + f"""
theorem replacement : winRealizes
    {words}
    (spec {plan}) :=
  winSameTable {name} {proposed}
#print axioms replacement
"""
        names.extend(["proposal", proposed, "replacement"])
    module = _module(body)
    info.update(theorems=names, proofSha256=c._sha(module), proofBytes=len(module))
    return module, info


def theorem_source(source, linux, text, candidate=None,
                   replacement_linux=None, replacement_text=None) -> bytes:
    """Generate Lean for review. A preview alone is not a receipt."""
    return _build(source, linux, text, candidate, replacement_linux, replacement_text)[0]


def certify_windows(source: str, linux: bytes, text: bytes,
                    candidate: str | None = None, replacement_linux: bytes | None = None,
                    replacement_text: bytes | None = None, *, lean: Path) -> dict:
    """Prove the supplied .text bytes. The caller must separately verify the COFF container."""
    module, info = _build(source, linux, text, candidate, replacement_linux, replacement_text)
    try:
        stamp = c._kernel(lean, module, info["theorems"])
    except (OSError, subprocess.SubprocessError, TypeError) as exc:
        raise ValueError("lean_unavailable") from exc
    return dict(info, kernelChecked=True, lean=c.VERSION, logSha256=stamp)
