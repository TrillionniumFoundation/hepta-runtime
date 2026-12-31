# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Optional Lean check for assembled u8 plans. Accepts ELF data, never runs it."""
from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
TARGET = "aarch64-unknown-linux-gnu"
VERSION = "4.19.0"
PINS = {
    "check.py": ("hia_u8_machine", "c579eb6c083ab71ddf9935f5753a9d4be0893479e460bec9a2d37d863e837abe"),
    "backend.py": ("hia_u8_agent", "22d24398fd5c8b630fc2718e1b2ebf5df66687e5511341f018e8ca9c8148f7df"),
    "ByteBlock.lean": ("hia_u8_proofs", "c02923fe79ef2ff8780eabaacdbec9ce49eeeba7ec39439f16a093a69bb09db6"),
}


def _need(test, reason):
    if not test:
        raise ValueError(reason)


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def _dep(name):
    directory, pin = PINS[name]
    path = HERE / name if (HERE / "ByteBlock.lean").is_file() else HERE.parent / directory / name
    _need(path.is_file() and not path.is_symlink() and _sha(path.read_bytes()) == pin, name)
    return path


def _components():
    # backend.py imports the machine module as 'check'. Reuse an already
    # loaded pinned copy in a kit. Keep imports outside user input paths.
    checker = _dep("check.py")
    backend = _dep("backend.py")
    if "check" in sys.modules:
        filename = getattr(sys.modules["check"], "__file__", None)
        _need(filename and _sha(Path(filename).read_bytes()) == PINS["check.py"][1],
              "incompatible check module")
    path = str(checker.parent)
    sys.path.insert(0, path)
    try:
        import check
        spec = importlib.util.spec_from_file_location("_u8_contract", backend)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(path)
    return module.contract, check.inspect_object


_contract, _inspect = _components()
_BASE = _dep("ByteBlock.lean").read_bytes()
_KIND = {"int.add.wrap": ".add", "int.sub.wrap": ".sub", "int.mul.wrap": ".mul"}


def _term(op):
    if op[0] == "const":
        return f".lit {op[1]}"
    return f".bin {_KIND[op[0]]} {op[1]} {op[2]}"


def _bind(label, text, elf):
    _need(type(text) is str and 1 <= len(text) <= 4096, "source_size")
    raw = text.encode()
    _need(len(raw) <= 4096, "source_size")
    _, ops, slot, expected = _contract(text)
    image = _inspect(elf)
    _need(image["decoded"] == ops and image["result_slot"] == slot, "instruction_relation")
    _need(image["values"] == expected and len(expected) == 256, "return_relation")
    section = struct.unpack_from("<Q", elf, 40)[0]
    start, size = struct.unpack_from("<QQ", elf, section + 64 + 24)
    code = elf[start:start + size]
    _need(len(code) == image["text_bytes"] and _sha(code) == image["text_sha256"], "text_relation")
    # Only fixed keywords and bounded integers enter Lean, including the
    # declaration names. No source lines, comments or identifiers are copied.
    words = "[" + ",".join(f"0x{w:08x}" for w, in struct.iter_unpack("<I", code)) + "]"
    plan = "[" + ",".join(_term(op) for op in ops) + "] " + str(slot)
    table = "[" + ",".join(map(str, expected)) + "]"
    proof = f"""
theorem {label} : bound
    {words}
    {plan}
    {table} := by
  constructor
  · exact sound (by decide +kernel)
  · rfl
#print axioms {label}
"""
    receipt = {"source": _sha(raw), "sha256": _sha(elf), "text": _sha(code),
               "textBytes": size, "operations": len(ops), "values": _sha(expected)}
    return proof, words, plan, expected, receipt


def _build(source, baseline, candidate, replacement):
    _need((candidate is None) == (replacement is None), "incomplete_pair")
    body, _, spec, table, left = _bind("original", source, baseline)
    names = ["original"]
    info = {"target": TARGET, "baseline": left}
    if candidate is not None:
        second, words, _, other, right = _bind("proposal", candidate, replacement)
        _need(table == other, "different_outputs")
        body += second + f"""
theorem replacement : realizes
    {words}
    (spec {spec}) :=
  sameTable original proposal
#print axioms replacement
"""
        info["candidate"] = right
        names.extend(["proposal", "replacement"])
    module = (_BASE + b"\nnamespace HIA.ByteBlock\nset_option maxRecDepth 8192\n"
              b"set_option maxHeartbeats 3000000\n" + body.encode() + b"\nend HIA.ByteBlock\n#eval Lean.versionString\n")
    info.update(theorems=names, proofSha256=_sha(module), proofBytes=len(module))
    return module, info


def theorem_source(source: str, baseline: bytes, candidate: str | None = None,
                   replacement: bytes | None = None) -> bytes:
    """Return reproducible theorem text only. This is not a positive receipt."""
    return _build(source, baseline, candidate, replacement)[0]


def _kernel(lean, module, names):
    # Lean is a trusted, externally configured installation, never supplied
    # by an Agent proposal. Use the bundled Std without a workspace search path.
    exe = Path(lean)
    _need(exe.is_absolute() and exe.is_file(), "lean_path")
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}
    with tempfile.TemporaryDirectory(prefix="hia-u8-lean-") as cwd:
        env.update(HOME=cwd, TMPDIR=cwd)
        command = [str(exe), "-j1", "--stdin"]
        run = subprocess.run(command, input=module, cwd=cwd, env=env, capture_output=True, timeout=90)
    _need(run.returncode == 0 and not run.stderr, "kernel_refusal")
    expected = [
        "'HIA.ByteBlock." + k + "' depends on axioms: [propext, Quot.sound]"
        for k in ("sound", "checkedTable", "codeGood", "fromObserved", "sameTable", *names)
    ]
    expected[2] = expected[2].replace("Quot.sound", "Classical.choice, Quot.sound")
    _need(run.stdout.decode().splitlines() == expected + ['"' + VERSION + '"'], "kernel_receipt")
    return _sha(run.stdout)


def certify(source: str, baseline: bytes, candidate: str | None = None,
            replacement: bytes | None = None, *, lean: Path) -> dict:
    """Check one build or a proposed replacement. On ValueError keep the original."""
    module, receipt = _build(source, baseline, candidate, replacement)
    try:
        stamp = _kernel(lean, module, receipt["theorems"])
    except (OSError, subprocess.SubprocessError, TypeError) as exc:
        raise ValueError("lean_unavailable") from exc
    return dict(receipt, kernelChecked=True, lean=VERSION, logSha256=stamp)
