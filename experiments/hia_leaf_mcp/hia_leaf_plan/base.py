"""Constants and typed diagnostics shared by the pure interface."""

import hashlib
import json

HEADER = "hia-leaf-plan.v1"
TARGET = "target x86_64-unknown-linux-gnu sysv-amd64"
ARGUMENTS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
REGISTERS = (*ARGUMENTS, "rax", "r10", "r11")
FLAGS = {
    "compare.eq": "e",
    "compare.ge": "ae",
    "compare.le": "be",
    "compare.gt": "a",
    "compare.lt": "b",
}
CONDITIONS = ("e", "ne", "a", "ae", "b", "be")
OPS = {
    "int.add.wrap",
    "int.sub.wrap",
    "int.mul.wrap",
    "const",
    "bit.and",
    "bit.or",
    "bit.xor",
    *FLAGS.keys(),
    "bool.and",
    "bool.or",
    "select",
}
ALU = ("add", "sub", "and", "or", "xor", "cmp")
SPELLINGS = (
    "mov",
    "mov32",
    "mov64",
    "imul",
    "shr",
    "shl",
    "ret",
    *(v + w for v in ALU for w in ("", ".i8", ".i32")),
    *(v + "." + w for v in ("cmov", "set") for w in CONDITIONS),
)
MAX_SOURCE = 32768
MAX_PLAN = 16384
MAX_OPS = 128
MAX_INS = 160
BLOCK = "/functions/0/blocks/0"
RET = BLOCK + "/term"


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def wire(value):
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    ).encode()


def digest(value):
    return sha(wire(value))


class Reject(ValueError):
    def __init__(self, code, phase="model", **info):
        self.details = {"code": code, "phase": phase, **info}
        super().__init__(code)


def need(condition, code, phase="model", **info):
    if not condition:
        raise Reject(code, phase, **info)
