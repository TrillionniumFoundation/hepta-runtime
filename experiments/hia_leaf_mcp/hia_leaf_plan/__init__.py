"""Read-only request API. No target loading, filesystem arguments or service startup."""

import json
import os
import re
import threading

from .base import (
    ARGUMENTS,
    HEADER,
    TARGET,
    REGISTERS,
    ALU,
    SPELLINGS,
    CONDITIONS,
    OPS,
    MAX_SOURCE,
    MAX_PLAN,
    MAX_OPS,
    MAX_INS,
    RET,
    need,
    Reject,
    sha,
    wire,
)
from .compiler import check, read_source, syntax

__all__ = ["handle", "handle_json"]

REQ_LIMIT = 131072
LOCK = threading.Lock()
REQUIRED = {
    "catalog": (),
    "describe": ("source",),
    "check": ("source", "plan"),
    "choices": ("source", "plan", "line"),
    "apply": ("source", "plan", "patch"),
    "locate": ("source", "plan", "receipt", "object_offset"),
}


def _catalog():
    return {
        "protocol": HEADER,
        "required_in_addition_to_action": {k: list(v) for k, v in REQUIRED.items()},
        "optional": {"choices": ["alternatives"]},
        "target": TARGET.split()[1:],
        "format": "ELF64-ET_REL",
        "source_headers": ["hia-asm.v1", "hia-asm.v2"],
        "program_schemas": ["hepta.hia.program.v8", "hepta.hia.program.v9"],
        "arguments": list(ARGUMENTS),
        "registers": list(REGISTERS),
        "profile": "one pure block, 1..6 u64 inputs, one u64 result in rax",
        "core_operations": sorted(OPS),
        "alignments": [16, 32, 64],
        "forms": list(SPELLINGS),
        "set_expansion": ["mov32 dst 0", "setcc low_byte(dst)"],
        "constraints": {
            "max_source_bytes": MAX_SOURCE,
            "max_plan_bytes": MAX_PLAN,
            "max_core_ops": MAX_OPS,
            "max_instruction_lines": MAX_INS,
            "max_alternatives": 8,
            "max_request_bytes": REQ_LIMIT,
        },
        "optimization": "none",
        "selection": "caller",
    }


def _diagnostic(error, plan):
    d = dict(error.details)
    n = d.get("plan_line")
    if n and isinstance(plan, str):
        lines = plan.splitlines(keepends=True)
        line = lines[n - 1].removesuffix("\n")
        start = sum(map(len, lines[: n - 1]))
        found = list(re.finditer(r"\S+", line))
        token = d.get("token")
        a, b = (
            found[token].span()
            if type(token) is int and 0 <= token < len(found)
            else (0, len(line))
        )
        d["plan_span"] = {
            "line": n,
            "column": a + 1,
            "end_column": b + 1,
            "byte_start": start + a,
            "byte_end": start + b,
        }
    return d


def _propose(line):
    """Bounded single-token edit families. Never infer a plan or pick a winner."""
    op, _, args = line.partition(" ")
    family, _, form = op.partition(".")
    if family == "align":
        return ["align " + v for v in ("16", "32", "64") if v != args]
    if family in ("set", "cmov"):
        tokens = [family + "." + cc for cc in CONDITIONS]
    elif family in ALU and form in ("i8", "i32"):
        tokens = [family + ".i8", family + ".i32"]
    elif op in ("mov32", "mov64"):
        tokens = ["mov32", "mov64"]
    elif op in ("shr", "shl"):
        tokens = ["shr", "shl"]
    else:
        tokens = [*ALU, "mov", "imul"]
    return [token + " " + args for token in tokens if token != op]


def _patch(src, plan, n, old, new):
    return {
        "line": n,
        "old": old,
        "new": new,
        "source_sha256": sha(src.source),
        "core_sha256": src.normalized["core_sha256"],
        "before_plan_sha256": sha(plan.encode()),
    }


def _edit(src, request):
    plan = request["plan"]
    # Mismatched ABI/core headers are never repaired automatically.
    lines, _ = syntax(src, plan)
    applying = request["action"] == "apply"
    if applying:
        patch = request["patch"]
        need(type(patch) is dict, "patch", "request")
        n = patch.get("line")
    else:
        n = request["line"]
    need(type(n) is int and len(src.header) < n < len(lines), "edit_line", "request")
    old = lines[n - 1]
    if applying:
        options = [patch.get("new")]
        need(
            wire(patch) == wire(_patch(src, plan, n, old, options[0])),
            "stale_patch",
            "request",
        )
    else:
        options = request.get("alternatives", _propose(old))
    need(
        type(options) is list
        and 1 <= len(options) <= 8
        and all(
            type(s) is str and re.fullmatch(r"[\x20-\x7e]{1,1024}", s) and s != old
            for s in options
        )
        and len(options) == len(set(options)),
        "alternatives",
        "request",
    )
    accepted, rejected = [], []
    for candidate in options:
        edited = "\n".join(lines[: n - 1] + [candidate] + lines[n:]) + "\n"
        try:
            report, _ = check(src, edited)
        except Reject as e:
            diag = _diagnostic(e, edited)
            if applying:
                return {"ok": False, "diagnostic": diag}
            rejected.append({"new": candidate, "diagnostic": diag})
            continue
        if applying:
            return {"plan": edited, **report}
        accepted.append(
            {
                "patch": _patch(src, plan, n, old, candidate),
                "receipt": report["receipt"],
            }
        )
    return {"accepted": accepted, "rejected": rejected, "selected": None}


def _dispatch(q):
    need(
        type(q) is dict and type(q.get("action")) is str and q["action"] in REQUIRED,
        "action",
        "request",
    )
    op = q["action"]
    required = {"action", *REQUIRED[op]}
    allowed = required | ({"alternatives"} if op == "choices" else set())
    need(required <= set(q) <= allowed, "fields", "request", required=sorted(required))
    if op == "catalog":
        return _catalog()
    src = read_source(q["source"])
    if op == "describe":
        return {
            "core_sha256": src.normalized["core_sha256"],
            "source_sha256": sha(src.source),
            "canonical_v1": src.normalized["source"],
            "canonical_sha256": src.normalized["canonical_source_sha256"],
            "plan_prefix": "\n".join(src.header) + "\n",
            "values": {
                name: {
                    "op": src.operations.get(name, "parameter"),
                    "origin": src.locations[path],
                }
                for name, path in src.paths.items()
            },
            "return_origin": src.locations[RET],
        }
    if op in ("choices", "apply"):
        return _edit(src, q)
    report, _ = check(src, q["plan"])
    if op == "check":
        return report
    need(wire(q["receipt"]) == wire(report["receipt"]), "stale_receipt", "request")
    offset = q["object_offset"]
    need(type(offset) is int, "offset", "request")
    origins = report["origins"]
    for row in report["instructions"]:
        if row["object_start"] <= offset < row["object_end"]:
            return {
                "instruction": row,
                "byte_in_instruction": offset - row["object_start"],
                "direct_origin": origins.get(row["direct"]),
                "constant_origin": origins.get(row["constant_path"]),
                "argument_origins": [origins[p] for p in row["parameter_paths"]],
                "consumer_origins": [origins[p] for p in row["consumer_paths"]],
            }
    raise Reject("outside_text", "request")


def _unique(pairs):
    need(len(dict(pairs)) == len(pairs), "duplicate_key", "request")
    return dict(pairs)


def _bad_number(_):
    raise Reject("non_integer", "request")


def handle_json(raw: bytes) -> bytes:
    """One UTF-8 JSON request -> one canonical UTF-8 JSON response. No arbitrary object input."""
    out = {"ok": True, "executed": False}
    plan = None
    try:
        need(
            type(raw) is bytes and 0 < len(raw) <= REQ_LIMIT, "request_size", "request"
        )
        q = json.loads(
            raw.decode(),
            object_pairs_hook=_unique,
            parse_float=_bad_number,
            parse_constant=_bad_number,
        )
        wire(q)  # also exclude unpaired UTF-16 surrogates
        plan = q.get("plan") if type(q) is dict else None
        with LOCK:
            need(
                __debug__
                and not any(k.startswith(("HIA_", "HEPTA_")) for k in os.environ),
                "ambient_selector",
                "host",
            )
            out.update(_dispatch(q))
    except Reject as e:
        out.update(ok=False, diagnostic=_diagnostic(e, plan))
    except (ValueError, TypeError, RecursionError, OverflowError):
        out.update(ok=False, diagnostic={"code": "malformed", "phase": "request"})
    except Exception:
        out.update(ok=False, diagnostic={"code": "internal_failure", "phase": "host"})
    return wire(out)


def handle(request: dict) -> dict:
    """Convenience for a trusted read-only MCP adapter receiving JSON-compatible values."""
    try:
        raw = wire(request)
    except (ValueError, TypeError, RecursionError, OverflowError):
        return {
            "ok": False,
            "executed": False,
            "diagnostic": {"code": "malformed", "phase": "request"},
        }
    return json.loads(handle_json(raw))
