# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent evidence only. The static assembler reports no source positions."""
from hashlib import sha256
import json
import re


def position(source, start, end, kind):
    """Zero-based half-open UTF-8 offsets. Lines and Unicode columns are one-based."""
    raw = source.encode("utf-8")
    if not (type(start) is type(end) is int and 0 <= start <= end <= len(raw)):
        return None
    try:
        before, through = raw[:start].decode(), raw[:end].decode()
    except UnicodeError:
        return None
    span = dict(kind=kind, byte_start=start, byte_end=end, line=before.count("\n") + 1,
                end_line=through.count("\n") + 1)
    if kind != "source_line":
        span.update(column=len(before.rsplit("\n", 1)[-1]) + 1,
                    end_column=len(through.rsplit("\n", 1)[-1]) + 1)
    return span


def checked_span(source, span):
    if not isinstance(span, dict) or not isinstance(span.get("kind"), str):
        return None
    found = position(source, span.get("byte_start"), span.get("byte_end"), span["kind"])
    if not found or any(found[k] != span.get(k) for k in found):
        return None
    return found


def unique(items):
    result = {}
    for name, value in items:
        if name in result:
            raise ValueError("duplicate member")
        result[name] = value
    return result


def invalid_constant(_):
    raise ValueError("non-JSON number")


def explain(mode, source, hosted=None):
    raw = source.encode()
    evidence = dict(source_sha256=sha256(raw).hexdigest(), location=None, origin="none",
                    code="no_independent_location")
    if raw.startswith(b"HB"):
        return dict(evidence, origin="adapter", code="reserved_prefix",
                    location=position(source, 0, 2, "prefix"))
    if mode.startswith("core-"):
        try:
            json.loads(source, object_pairs_hook=unique, parse_constant=invalid_constant)
        except json.JSONDecodeError as exc:
            cursor = len(source[:exc.pos].encode())
            return dict(evidence, origin="json_syntax", code="invalid_json", detail=exc.msg,
                        location=position(source, cursor, cursor, "cursor"))
        except (ValueError, RecursionError):
            return dict(evidence, origin="json_syntax", code="json_not_decoded")
        return dict(evidence, origin="json_syntax", code="syntax_only_accepted")
    if hosted:
        try:
            result = hosted(source)
        except (ImportError, ValueError, OSError, RecursionError, OverflowError):
            return dict(evidence, code="host_diagnostic_unavailable")
        if (not isinstance(result, dict) or result.get("source_sha256") != evidence["source_sha256"]
                or result.get("source_bytes") != len(raw)):
            return dict(evidence, code="unbound_host_diagnostic")
        if result.get("accepted") is True:
            return dict(evidence, origin="hepta_host", code="host_accepted")
        diag = result.get("diagnostic")
        if (result.get("accepted") is not False or not isinstance(diag, dict)
                or diag.get("source_sha256") != evidence["source_sha256"]
                or diag.get("source_bytes") != len(raw)):
            return dict(evidence, code="unbound_host_diagnostic")
        return dict(evidence, origin="hepta_host", code=diag["code"], phase=diag["phase"],
                    detail=diag["message"][:400], location=checked_span(source, diag.get("span")))
    # A single unambiguous narrow spelling rule, never a standalone parser.
    # No token position is inferred from a native exit code.
    if raw.startswith(b"hia-asm.v2 "):
        pattern = rb"(?m)^[ \t]*[A-Za-z_][A-Za-z_0-9]*:u8[ \t]*=[ \t]*const[ \t]+(0[xX][0-9A-Fa-f]+)[ \t]*\r?$"
        match = re.search(pattern, raw)
        if match:
            return dict(evidence, origin="v2_literal_rule", code="expected_decimal",
                        location=position(source, *match.span(1), "literal"))
    return evidence
