"""Check original HIA, assemble only listed register forms, then prove all labelled values."""

from dataclasses import dataclass
import re
import struct
from hepta.hia_agent_assembly import (
    canonicalize_assembly,
    assemble_program,
    HIAAssemblyRejected,
)
from hepta.hia_machine_x64 import Code
from hepta.hia_machine_elf import write_elf_object
from hepta.hia_program_native import IMPORTS, _LOADER_HOOKS
from .base import (
    need,
    Reject,
    HEADER,
    TARGET,
    ARGUMENTS,
    REGISTERS,
    OPS,
    ALU,
    MAX_INS,
    BLOCK,
    RET,
    FLAGS,
    MAX_PLAN,
    MAX_SOURCE,
    MAX_OPS,
    SPELLINGS,
    digest,
    sha,
)
from . import model


@dataclass
class Source:
    source: bytes
    normalized: dict
    fn: dict
    header: list
    paths: dict
    operations: dict
    locations: dict
    constants: dict


def read_source(source):
    need(type(source) is str and 0 < len(source) <= MAX_SOURCE, "source_size", "source")
    raw = source.encode()
    need(len(raw) <= MAX_SOURCE, "source_size", "source")
    try:
        n = canonicalize_assembly(raw, include_provenance=True)
        p = assemble_program(raw)
        q = assemble_program(n["source"])
    except HIAAssemblyRejected as e:
        raise Reject(
            e.code,
            "source",
            message=str(e),
            source_span=e.source_span,
            source_line=e.line,
            column=e.column,
        ) from e
    need(
        p.canonical_bytes == q.canonical_bytes
        and p.sha256 == n["core_sha256"]
        and sha(raw) == n["source_sha256"],
        "normalization",
        "source",
    )
    doc = p.as_dict()
    need(
        p.structured_bytes is None
        and len(doc["functions"]) == 1
        and doc["schema"] in ("hepta.hia.program.v8", "hepta.hia.program.v9"),
        "one_primitive_v8_v9",
        "profile",
    )
    fn = doc["functions"][0]
    symbol = fn["name"]
    need(
        symbol not in IMPORTS | _LOADER_HOOKS and not symbol.startswith("__hia_"),
        "reserved_name",
        "profile",
    )
    need(
        1 <= len(fn["params"]) <= 6
        and all(v["type"] == "u64" for v in fn["params"])
        and fn["returns"] == ["u64"]
        and doc.get("exports", [symbol]) == [symbol],
        "scalar_abi",
        "profile",
    )
    need(not fn["effects"] and len(fn["blocks"]) == 1, "single_pure_block", "profile")
    b = fn["blocks"][0]
    need(
        b["params"] == fn["params"]
        and b["id"] == fn["entry"]
        and b["term"]["op"] == "ret"
        and len(b["ops"]) <= MAX_OPS,
        "block_shape",
        "profile",
    )
    paths = {a["name"]: f"/functions/0/params/{i}" for i, a in enumerate(fn["params"])}
    locations = {a["path"]: a for a in n["normalization_provenance"]["nodes"]}
    operations = {}
    constants = {}
    for i, row in enumerate(b["ops"]):
        path = BLOCK + f"/ops/{i}"
        need(
            row["op"] in OPS
            and len(row["out"]) == 1
            and row["out"][0]["type"] in ("u64", "bool"),
            "unsupported_operation",
            "profile",
            operation=row["op"],
            origin=locations[path],
        )
        name = row["out"][0]["name"]
        operations[name] = row["op"]
        paths[name] = path
        if row["op"] == "const":
            need(
                row["out"][0]["type"] == "u64",
                "constant_type",
                "profile",
                origin=locations[path],
            )
            constants[name] = row["attrs"]["value"]
    head = [HEADER, TARGET, "core " + p.sha256, "entry " + symbol]
    head += [f"bind {arg['name']} {reg}" for arg, reg in zip(fn["params"], ARGUMENTS)]
    return Source(raw, n, fn, head, paths, operations, locations, constants)


def syntax(src, plan):
    need(
        type(plan) is str
        and 0 < len(plan) <= MAX_PLAN
        and plan.endswith("\n")
        and re.fullmatch(r"[\x20-\x7e\n]+", plan),
        "ascii_lf_plan",
        "plan",
    )
    lines = plan.splitlines()
    n = len(src.header)
    need(n + 2 <= len(lines) <= n + 1 + MAX_INS, "plan_size", "plan")
    for i, line in enumerate(src.header):
        need(line == lines[i], "identity", "plan", plan_line=i + 1, expected=line)
    need(
        lines[n] in ("align 16", "align 32", "align 64"),
        "alignment",
        "plan",
        plan_line=n + 1,
    )
    need(lines[-1] == "ret", "terminal", "plan", plan_line=len(lines))
    return lines, int(lines[n][6:])


def emit_line(code, src, parts):
    op = parts[0]
    need(op in SPELLINGS and op != "ret", "unknown_instruction", "plan")
    need(len(parts) == (2 if op.startswith("set.") else 3), "arity", "plan")
    dst = parts[1]
    need(dst in REGISTERS, "destination_register", "plan", token=1)
    code.move_immediate = "movabs" if op == "mov64" else "mov32_if_exact"
    if op.startswith("set."):
        code.setcc(op[4:], dst)
        return None
    value = parts[2]
    k = None
    if value.startswith("@"):
        k = value[1:]
        need(k in src.constants, "unknown_literal", "plan", token=2)
        value = src.constants[k]
    elif re.fullmatch(r"-?(?:0|[1-9][0-9]{0,9})", value):
        value = int(value)
        need(-(2**31) <= value < 2**31, "literal_range", "plan", token=2)
    else:
        need(value in REGISTERS, "source_register", "plan", token=2)
    if op in ("mov32", "mov64"):
        need(
            type(value) is int and (op == "mov64" or 0 <= value < 2**32),
            "move_width",
            "plan",
            token=2,
        )
        code.mov_imm(dst, value)
    elif op.endswith((".i8", ".i32")):
        need(type(value) is int, "immediate_required", "plan", token=2)
        signed = value - 2**64 if value >= 2**63 else value
        bits = 8 if op.endswith(".i8") else 32
        need(
            -(2 ** (bits - 1)) <= signed < 2 ** (bits - 1),
            "immediate_width",
            "plan",
            token=2,
        )
        code.alu_immediate = "imm8_if_exact" if bits == 8 else "imm32"
        code.alu_imm(op.split(".")[0], dst, signed)
    elif op in {"shr", "shl"}:
        need(type(value) is int and 1 <= value < 64, "shift_count", "plan", token=2)
        code.shift_imm(op, dst, value)
    else:
        need(value in REGISTERS, "register_required", "plan", token=2)
        if op.startswith("cmov."):
            code.cmov(op[5:], dst, value)
        else:
            need(op in ALU or op in ("imul", "mov"), "operand_form", "plan")
            method = {"mov": "mov_rr", "and": "and_", "or": "or_"}.get(op, op)
            getattr(code, method)(dst, value)
    return k


def emit(src, plan):
    lines, align = syntax(src, plan)
    code = Code()
    spans = {}
    for number, line in enumerate(lines[len(src.header) + 1 : -1], len(src.header) + 2):
        try:
            lhs, marker, binding = line.partition(" => ")
            fields = lhs.split(" ")
            need(
                marker and all(fields) and (binding == "-" or binding in src.paths),
                "anchor",
                "plan",
            )
            start = code.offset
            literal = emit_line(code, src, fields)
            spans[start] = (number, code.offset, binding, literal)
        except Reject as e:
            e.details["plan_line"] = number
            if binding in src.paths:
                e.details["origin"] = src.locations[src.paths[binding]]
            raise
    spans[code.offset] = (len(lines), code.offset + 1, None, None)
    code.ret()
    text, relocs = code.finalize()
    need(not relocs and len(text) <= 2048, "object_limit")
    obj = write_elf_object(
        text,
        [{"name": src.fn["name"], "global": True, "offset": 0, "size": len(text)}],
        [],
        text_alignment=align,
    )
    return obj, text, align, spans


def check(src, plan):
    obj, text, align, spans = emit(src, plan)
    need(emit(src, plan) == (obj, text, align, spans), "nondeterministic")
    need(model.object_code(obj, src.fn["name"], align) == text, "object_text")
    section = struct.unpack_from("<Q", obj, 40)[0]
    base = struct.unpack_from("<Q", obj, section + 64 + 24)[0]
    z = model.z
    args = [z.BitVec(f"arg_{i}", 64) for i in range(len(src.fn["params"]))]
    expected, values = model.core(src.fn, args)
    events = []
    try:
        actual, _ = model.machine(text, args, events)
    except Reject as e:
        at = events[-1][1] if events else 0
        start = max(k for k in spans if k <= at)
        e.details.update(plan_line=spans[start][0], pc=at)
        raise
    rows = {}
    checks = []
    touched = set()
    start = 0
    lines = plan.splitlines()
    incoming_names = dict(zip(ARGUMENTS, (p["name"] for p in src.fn["params"])))
    for pc, end, op, deps, value, form, inputs in events:
        if pc in spans:
            start = pc
        num, fence, binding, literal = spans[start]
        need(start <= pc < end <= fence, "instruction_partition")
        declared = lines[num - 1].partition(" => ")[0].split()
        if end < fence:
            declared = ["mov32", declared[1], 0]
        elif len(declared) == 3 and declared[2] not in REGISTERS:
            val = src.constants[literal] if literal else int(declared[2])
            if declared[0] == "mov64":
                val %= 2**64
            elif declared[0].endswith((".i8", ".i32")) and val >= 2**63:
                val -= 2**64
            declared[2] = val
        need(tuple(declared) == form, "instruction_form", "plan", plan_line=num)
        direct = None
        if end < fence:
            need(
                op == "mov32" and pc == start and lines[num - 1].startswith("set."),
                "unexpected expansion",
            )
            role = "boolean_clear"
        elif op == "ret":
            direct = RET
            role = "terminator"
            checks.append((num, actual != expected))
            touched.add(start)
        elif binding == "-":
            role = "support"
        else:
            direct = src.paths[binding]
            target = values[binding]
            if op == "cmp":
                comparison = src.operations.get(binding)
                need(
                    comparison in FLAGS,
                    "compare_anchor",
                    "plan",
                    plan_line=num,
                    origin=src.locations[direct],
                )
                value = value[FLAGS[comparison]]
                role = "comparison_flags"
            else:
                role = "copy" if op == "mov" else "value"
                if z.is_bool(target):
                    target = z.If(target, model.bv(1), model.bv(0))
            checks.append((num, value != target))
            touched.add(start)
        rows[pc] = {
            "pc": pc,
            "end": end,
            "object_start": base + pc,
            "object_end": base + end,
            "hex": text[pc:end].hex(),
            "op": op,
            "decoded": [str(v) for v in form],
            "parameter_paths": sorted(
                src.paths[incoming_names[model.NAMES[r]]] for r in inputs
            ),
            "plan_line": num,
            "role": role,
            "direct": direct,
            "consumer_paths": [],
            "constant_path": src.paths[literal] if literal else None,
            "depends_on": sorted(deps),
        }
        if end == fence:
            touched.add(start)
    need(set(spans) == touched, "plan coverage")
    try:
        proof = model.query(checks, "value_and_return")
    except Reject as e:
        for number in e.details.get("lines", []):
            direct = next(
                (
                    r["direct"]
                    for r in rows.values()
                    if r["plan_line"] == number and r["direct"]
                ),
                None,
            )
            if direct:
                e.details.update(plan_line=number, origin=src.locations[direct])
                break
        raise
    # Attribute a support instruction only to the nearest proven consumer(s).
    # A consumer link denotes dependency and never a unique original operation.
    for pc, row in reversed(rows.items()):
        consumers = {row["direct"]} if row["direct"] else set(row["consumer_paths"])
        need(consumers, "unused_support", "plan", plan_line=row["plan_line"])
        for parent in row["depends_on"]:
            need(parent in rows and parent < pc, "dependency_order")
            rows[parent]["consumer_paths"] = sorted(
                set(rows[parent]["consumer_paths"]) | consumers
            )
    paths = set(src.paths.values()) | {RET}
    refs = {k: src.locations[k] for k in sorted(paths)}
    assigned = {r["direct"] for r in rows.values() if r["direct"]}
    receipt = {
        "core_sha256": src.normalized["core_sha256"],
        "source_sha256": sha(src.source),
        "canonical_sha256": sha(src.normalized["source"].encode()),
        "plan_sha256": sha(plan.encode()),
        "object_sha256": sha(obj),
        "object_bytes": len(obj),
        "text_sha256": sha(text),
        "text_offset": base,
        "text_bytes": len(text),
        "alignment": align,
        "proof": proof,
        "origin_table_sha256": digest(refs),
        "instructions_sha256": digest(list(rows.values())),
    }
    return {
        "receipt": receipt,
        "origins": refs,
        "instructions": list(rows.values()),
        "without_direct_anchor": sorted(paths - assigned),
    }, obj
