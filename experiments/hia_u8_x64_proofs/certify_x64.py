# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Kernel-check an x86-64 leaf against a HIA source plan. No object is executed."""
from __future__ import annotations

from hashlib import sha256
import importlib.util
from pathlib import Path
import subprocess
import sys


HERE = Path(__file__).resolve().parent
FLAT = (HERE / "ByteBlock.lean").is_file()
ROOT = HERE if FLAT else HERE.parents[1]
EXP = ROOT / "experiments"
_COMMON = ["xSound", "xBridge"]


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
_LEAF = _pin(HERE / "X64Leaf.lean.inc",
             "256521a416d1ff07d39595ffbb5bea27fb6f47b8bd05445ca84fa1e90b0f4c0d").read_bytes()


def _checker():
    target = _pin(EXP / "hia_u8_x64_leaf/check.py",
                  "7a6c3f817588b34cd4e7a7fdc8d90d60dc6383b8b205554e2cff8c534e59ce83")
    spec = importlib.util.spec_from_file_location("_x64_check", target)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


x = _checker()


def _term(plan):
    # Only the exact enumerations and checked byte constants are emitted.
    m, b = plan["multiplier"], plan["offset"]
    if plan["shape"] == "square":
        return f"(.squared {b})"
    if m == 0:
        return f"(.constant {b})"
    if m == 1:
        return f"(.unit {b})"
    scale = {3: ".two", 5: ".four", 9: ".eight"}
    if m in scale:
        return f"(.scale {scale[m]} {b})"
    return f"(.product {m} {b})"


def _bind(label, target, obj, plan, source):
    c._need(type(source) is str and 1 <= len(source) <= 4096, "source_size")
    raw = source.encode()
    c._need(len(raw) <= 4096, "source_size")
    _, ops, result, values = c._contract(source)
    c._need(type(plan) is dict, "plan")
    plan = plan.copy()
    image = x.inspect_leaf(target, obj, plan)
    start, size = image["offset"], len(image["text"])
    data = obj[start:start+size]
    c._need(data == image["text"] and c._sha(data) == image["text_sha256"], "text")
    c._need(values == image["values"] and len(values) == 256, "different_outputs")
    flag = "true" if target == x.WINDOWS else "false"
    code = "[" + ",".join(f"0x{b:02x}" for b in data) + "]"
    ssa = "[" + ",".join(c._term(op) for op in ops) + "] " + str(result)
    table = "[" + ",".join(map(str, values)) + "]"
    body = f"""
theorem {label}Certificate : xCertificate {flag}
    {code}
    {_term(plan)}
    {ssa}
    {table} := by
  exact ⟨by decide +kernel,by decide +kernel,rfl,rfl⟩

theorem {label} : xReturns {flag}
    {code}
    (spec {ssa}) :=
  xBridge {label}Certificate
#print axioms {label}
"""
    info = dict(target=target, source=c._sha(raw), sha256=c._sha(obj), text=c._sha(data),
                textBytes=size, objectBytes=len(obj), plan=plan, operations=len(ops),
                values=c._sha(values), argument="CL" if target == x.WINDOWS else "DIL")
    return body, info


def _module(body):
    return (c._BASE + b"\n" + _LEAF + b"\nnamespace HIA.ByteBlock\nset_option maxRecDepth 8192\n"
            b"set_option maxHeartbeats 3000000\n" + body.encode() +
            b"\nend HIA.ByteBlock\n#eval Lean.versionString\n")


def theorem_source(target, obj, plan, source) -> bytes:
    """Reviewable UTF-8 only. This does not invoke Lean or certify a claim."""
    return _module(_bind("agreement", target, obj, plan, source)[0])


def certify_x64(target: str, obj: bytes, plan: dict, source: str, *, lean: Path) -> dict:
    """Check the complete inert object and prove the arithmetic return convention."""
    body, info = _bind("agreement", target, obj, plan, source)
    module = _module(body)
    names = _COMMON + ["agreement"]
    try:
        stamp = c._kernel(lean, module, names)
    except (OSError, subprocess.SubprocessError, TypeError) as exc:
        raise ValueError("lean_unavailable") from exc
    return dict(info, kernelChecked=True, lean=c.VERSION, theorems=names,
                proofBytes=len(module), proofSha256=c._sha(module), logSha256=stamp)
