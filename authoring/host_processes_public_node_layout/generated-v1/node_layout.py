"""Check declared request-node storage before composing an audit continuation.

The public HIA and service adapters add fields after the retained scheduler is
read.  Call this on their final combined assembly, before assembling or packing.
The widths below describe the actual scalar, descriptor and Scope copies; an
unreviewed field cannot silently borrow another owner's storage.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re


NODE_BYTES = 4096
AUDIT_OFFSETS = {
    "PN_A_CONTEXT": 3888,
    "PN_A_TOKEN": 3896,
    "PN_A_RETRY": 3904,
    "PN_A_CLOSED_DROP": 3912,
}

HOST_PROCESSES_FIELDS = {
    "PN_HP_ACTIVE": (3264, 8),
    "PN_HP_DESCRIPTORS": (3296, 128),
    "PN_HP_CONTINUATIONS": (3424, 128),
    "PN_HP_CONTEXT": (3552, 8),
    "PN_HP_WORKMAP": (3560, 8),
    "PN_HP_OUTMAP": (3568, 8),
}

SCALARS = """
PN_NEXT PN_SEND_NEXT PN_STATE PN_GENERATION PN_TAG PN_JOB PN_SEQUENCE
PN_INPUT PN_INPUT_LENGTH PN_INPUT_CAPACITY PN_OWNERSHIP PN_SENT PN_KIND
PN_EXTENT PN_LF PN_BOOTSTRAP PN_ENGINE PN_HOST_GENERATION PN_BEFORE_MODE
PN_TOKEN_CANCELLED PN_FUTURE_DROPPED PN_SEND_PHASE PN_WRITE_RESULT PN_WRITE_KIND
PN_X_ACTIVE PN_X_CONTEXT PN_X_INSTALLED PN_X_WORKMAP PN_X_OUTMAP
PN_P_ACTIVE PN_P_CONTEXT PN_P_WORKMAP PN_P_OUTMAP PN_P_TAG PN_P_JOB
PN_R_ACTIVE PN_R_CONTEXT PN_R_WORKMAP PN_R_OUTMAP
PN_H_ACTIVE PN_H_CONTEXT PN_H_WORKMAP PN_H_OUTMAP
PN_HIA_ACTIVE PN_HIA_CONTEXT PN_HIA_WORKMAP PN_HIA_OUTMAP
PN_SVC_ACTIVE PN_SVC_CONTEXT PN_SVC_WORKMAP PN_SVC_OUTMAP
PN_F_INSTALLED PN_F_OWNERSHIP PN_F_NATIVE PN_F_HUB PN_S_OWNERSHIP PN_S_VIEW
""".split()

WIDTHS = {name: 8 for name in SCALARS}
WIDTHS.update({name: 8 for name in AUDIT_OFFSETS})
WIDTHS.update({name: width for name, (_, width) in HOST_PROCESSES_FIELDS.items()})
WIDTHS.update({name: 64 for name in (
    "PN_DESCRIPTOR", "PN_CONTINUATION", "PN_F_DESCRIPTOR", "PN_F_CONTINUATION",
    "PN_S_DESCRIPTOR", "PN_S_CONTEXT",
)})
WIDTHS["PN_PUBLICATION"] = 128
for _prefix, _width in (("X", 320), ("P", 320), ("R", 128), ("H", 128),
                         ("HIA", 128), ("SVC", 128)):
    WIDTHS[f"PN_{_prefix}_DESCRIPTORS"] = _width
    WIDTHS[f"PN_{_prefix}_CONTINUATIONS"] = _width

OPTIONAL_GROUPS = {
    prefix: {f"PN_{prefix}_{suffix}" for suffix in (
        "ACTIVE", "DESCRIPTORS", "CONTINUATIONS", "CONTEXT", "WORKMAP", "OUTMAP",
    )}
    for prefix in ("HIA", "SVC")
}
REQUIRED = set(WIDTHS) - set().union(*OPTIONAL_GROUPS.values())
DECLARATION = re.compile(r"^\s*\.equ\s+(PN_[A-Za-z0-9_]+)\b(.*)$")
LITERAL = re.compile(r"\s*,\s*(0[xX][0-9a-fA-F]+|[0-9]+)\s*$")
OPAQUE = re.compile(r'"(?:[^"\\]|\\.)*"|/\*.*?\*/|#[^\n]*', re.S)
NAMED_DEFINITION = re.compile(
    r"\.(?:equ|equiv|eqv|set)\s+(PN_[A-Za-z0-9_]+)\b|\b(PN_[A-Za-z0-9_]+)\s*[:=]")


def visible_source(assembly):
    return OPAQUE.sub(lambda match: "".join("\n" if char == "\n" else " "
                                          for char in match[0]), assembly)


def validate(assembly):
    """Return the checked spans, or reject an incomplete/overlapping layout.

    This checks the declared node fields, not arbitrary pointer arithmetic or
    the rest of the program's memory safety.  PM_* fields belong to the separate
    session object and are deliberately outside this node's address space.
    """
    if not isinstance(assembly, str):
        raise TypeError("task assembly must be decoded text")
    # Do not mistake a diagnostic string for an assembler symbol definition.
    # Masking keeps every original line and character position intact.
    text = visible_source(assembly)
    fields = {}
    for line_number, line in enumerate(text.splitlines(), 1):
        match = DECLARATION.match(line)
        if not match:
            if NAMED_DEFINITION.search(line):
                raise ValueError(f"noncanonical task-node symbol definition:{line_number}")
            continue
        name, expression = match.groups()
        if name in fields:
            raise ValueError(f"duplicate task-node declaration: {name}:{line_number}")
        if name not in WIDTHS:
            raise ValueError(f"unreviewed task-node field width: {name}:{line_number}")
        literal = LITERAL.fullmatch(expression)
        if literal is None:
            raise ValueError(f"task-node offset must be one integer literal: {name}:{line_number}")
        token = literal[1]
        offset = int(token, 16 if token.lower().startswith("0x") else 10)
        width = WIDTHS[name]
        if offset % 8 or offset < 8 or offset + width > NODE_BYTES:
            raise ValueError(f"task-node field is unaligned or outside {NODE_BYTES} bytes: {name}")
        fields[name] = {"name": name, "offset": offset, "bytes": width}
    missing = REQUIRED - fields.keys()
    if missing:
        raise ValueError("task-node layout is incomplete: " + ", ".join(sorted(missing)))
    for prefix, group in OPTIONAL_GROUPS.items():
        if group & fields.keys() and not group <= fields.keys():
            raise ValueError(f"task-node {prefix} layout is incomplete")
    spans = sorted(fields.values(), key=lambda field: (field["offset"], field["name"]))
    for left, right in zip(spans, spans[1:]):
        if left["offset"] + left["bytes"] > right["offset"]:
            raise ValueError(f"task-node fields overlap: {left['name']} / {right['name']}")
    for name, offset in AUDIT_OFFSETS.items():
        if fields[name]["offset"] != offset:
            raise ValueError(f"audit field differs from the reviewed tail layout: {name}")
    for name, (offset, _) in HOST_PROCESSES_FIELDS.items():
        if fields[name]["offset"] != offset:
            raise ValueError(f"host-processes field differs from the reviewed layout: {name}")
    return {
        "schema": "hepta.runtime.public-task-node-layout.v1",
        "node_bytes": NODE_BYTES,
        "assembly_sha256": hashlib.sha256(assembly.encode()).hexdigest(),
        "validation_scope": "declared-task-node-field-spans",
        "audit_start": min(AUDIT_OFFSETS.values()),
        "audit_end": max(AUDIT_OFFSETS.values()) + 8,
        "fields": spans,
    }


def guarded(assembly):
    """Validate the final adapter and retain the checked offsets at assembly.

    The emitted directives have no runtime instructions.  They make the
    assembler check its actual symbols against the already reviewed intervals.
    """
    report = validate(assembly)
    lines = ["", "/* Exact request-node offsets checked after all public adapters. */"]
    for field in report["fields"]:
        name, offset = field["name"], field["offset"]
        lines.extend((f".if {name} != {offset}",
                      f'.error "checked task-node offset changed: {name}"', ".endif"))
    # GAS .equ is mutable: a temporary reassignment can encode a bad offset
    # and restore it before final assertions. .equiv freezes each checked name
    # when it is first declared, including assignments emitted by macros.
    visible = visible_source(assembly)
    replacements = [match.span() for match in re.finditer(
        r"(?m)^\s*\.equ(?=\s+PN_[A-Za-z0-9_]+\b)", visible)]
    frozen = assembly
    for start, end in reversed(replacements):
        frozen = frozen[:end] + "iv" + frozen[end:]
    return frozen + "\n".join(lines) + "\n", report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assembly", required=True, type=Path,
                        help="final combined assembly after every public adapter")
    parser.add_argument("--output", required=True, type=Path,
                        help="new guarded assembly; never replaces the input")
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    raw = args.assembly.read_bytes()
    source, report = guarded(raw.decode("utf-8"))
    if args.assembly.read_bytes() != raw:
        raise ValueError("combined task assembly changed during layout validation")
    # Both outputs are create-only so an old successful record cannot be reused.
    with args.output.open("x") as stream:
        stream.write(source)
    report["guarded_assembly_sha256"] = hashlib.sha256(source.encode()).hexdigest()
    with args.report.open("x") as stream:
        stream.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": "PASS", "node_bytes": report["node_bytes"],
                      "fields": len(report["fields"]),
                      "assembly_sha256": report["assembly_sha256"]}, sort_keys=True))


if __name__ == "__main__":
    main()
