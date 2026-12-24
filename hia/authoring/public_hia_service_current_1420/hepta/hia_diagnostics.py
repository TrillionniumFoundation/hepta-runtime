"""Preserve checked source positions without changing language admission.

Assembly exceptions carry parser/checker locations. CLI presentation and Agent
details artifacts share this serializer; none of these records is a proof or
an execution permission. Native CLI control and formatter wires are unchanged.
"""
from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
import json

from .hia_program import HIAProgramRejected
from .hia_source_map import _source_name, locate_diagnostic

_DIAGNOSTIC_SCHEMA = "hepta.hia.assembly-diagnostic.v1"
_PAGE_LIMIT = 256 * 1024
_INLINE_RELATED = 16


def _line_span(raw, line):
    """A known syntax line is a line span, never a guessed token location."""
    if type(raw) is not bytes or type(line) is not int or line < 1:
        return None
    # Physical rows in the assembly parser are separated by LF only.
    # Keep the empty final row, and remove just the CR in a real CRLF pair.
    # An invalid lone CR must not change the row number or byte offset.
    lines = raw.split(b"\n")
    if line > len(lines):
        return None
    body = lines[line - 1]
    if line < len(lines):
        body = body.removesuffix(b"\r")
    try:
        text = body.decode("utf-8")
    except UnicodeError:
        return None
    start = sum(len(value) + 1 for value in lines[:line - 1])
    return {"kind": "source_line", "line": line, "column": 1,
            "end_line": line, "end_column": len(text) + 1,
            "byte_start": start, "byte_end": start + len(body)}


def bind_assembly_diagnostic(error, raw, source_name, *, locations=None):
    """Attach the actual parse/Core refusal to its already captured source."""
    if not isinstance(error, HIAProgramRejected):
        raise TypeError("a Core or assembly refusal is required")
    source_name = _source_name(source_name)
    located = locate_diagnostic(error, locations or (), source_name)
    span = located.get("span", getattr(error, "source_span", None))
    line = located.get("line", getattr(error, "line", None))
    column = located.get("column", getattr(error, "column", None))
    if span is None:
        span = _line_span(raw, line)
        if span is not None:
            column = span["column"]
    error.source_name = source_name
    error.line, error.column = line, column
    error.source_span = deepcopy(span)
    error.related_locations = deepcopy(located.get(
        "related", getattr(error, "related_locations", [])))
    if type(raw) is bytes:
        error.source_sha256 = sha256(raw).hexdigest()
        error.source_bytes = len(raw)
    return error


def program_diagnostic(error, *, source_name=None):
    """Serialize a language refusal; ordinary driver errors keep their shape."""
    if not isinstance(error, HIAProgramRejected):
        return {"code": "E_DRIVER", "message": str(error), "phase": "driver"}
    name = getattr(error, "source_name", None) if source_name is None else _source_name(source_name)
    result = {"code": error.code, "message": str(error),
              "phase": getattr(error, "phase", "core_verification"),
              "source_name": name, "line": getattr(error, "line", None),
              "column": getattr(error, "column", None),
              "span": deepcopy(getattr(error, "source_span", None)),
              "related": deepcopy(getattr(error, "related_locations", [])),
              "core_location": deepcopy(getattr(error, "location", None))}
    for key in ("source_sha256", "source_bytes", "source_mapping"):
        if hasattr(error, key):
            result[key] = deepcopy(getattr(error, key))
    return result


def bind_core_diagnostic(error, raw, source_name):
    """Locate the actual checker context; a position failure never admits Core."""
    if not isinstance(error, HIAProgramRejected) or type(raw) is not bytes:
        raise TypeError("a Core refusal and its original bytes are required")
    error.source_name = _source_name(source_name)
    error.source_sha256, error.source_bytes = sha256(raw).hexdigest(), len(raw)
    # A fresh source binding cannot retain token coordinates from an earlier
    # wire when this invocation cannot obtain its selected position owner.
    error.line = error.column = error.source_span = None
    error.related_locations = []
    if hasattr(error, "source_mapping"):
        del error.source_mapping
    if not error.location or len(raw) > 8 * 1024 * 1024:
        return error
    from .hia_core_json_source_map import locate_core_diagnostic, CoreSourceExpansionUnsupported
    from .hia_json_source_positions import SourcePositionsUnavailable
    try:
        located = locate_core_diagnostic(error, raw, source_name)
    except (SourcePositionsUnavailable, CoreSourceExpansionUnsupported) as failure:
        error.source_mapping = {"status": "unavailable", "reason": str(failure)[:4096]}
    except (ValueError, KeyError, OverflowError, OSError, RuntimeError) as failure:
        error.source_mapping = {"status": "failed", "reason": str(failure)[:4096]}
    else:
        if located.get("span") is not None:
            error.line, error.column = located["line"], located["column"]
            error.source_span = located["span"]
            error.related_locations = located["related"]
            error.source_mapping = {"status": "located", "source_format": "core-json"}
        else:
            error.source_mapping = {"status": "unlocated", "source_format": "core-json"}
    return error


def assembly_rejection(error, *, source_artifact=None):
    """A diagnostic document for a refused source, with no admitted Core hash."""
    diagnostic = program_diagnostic(error)
    result = {"schema": _DIAGNOSTIC_SCHEMA, "accepted": False,
              "deployment_authority": False, "safety_certificate": False,
              "native_artifact_created": False, "diagnostic": diagnostic}
    for key in ("source_sha256", "source_bytes"):
        if key in diagnostic:
            result[key] = diagnostic[key]
    if source_artifact is not None:
        result["source_artifact"] = deepcopy(source_artifact)
    return result


def core_rejection(error, raw, *, source_artifact, source_format="core-json"):
    """Retain a Core refusal and map its structural IDs to original JSON spans."""
    if not isinstance(error, HIAProgramRejected) or type(raw) is not bytes:
        raise TypeError("a Core refusal and its immutable source bytes are required")
    bind_core_diagnostic(error, raw, source_artifact["uri"])
    return _core_rejection_document(error, raw, source_artifact=source_artifact,
                                    source_format=source_format)


def _core_rejection_document(error, raw, *, source_artifact, source_format):
    """Serialize an already bound source refusal with the shared display bounds."""
    if not isinstance(error, HIAProgramRejected) or type(raw) is not bytes:
        raise TypeError("a Core refusal and its immutable source bytes are required")
    result = assembly_rejection(error, source_artifact=source_artifact)
    result.update(schema="hepta.hia.core-diagnostic.v1", source_format=source_format,
                  source_sha256=sha256(raw).hexdigest(), source_bytes=len(raw))
    diagnostic = result["diagnostic"]
    diagnostic.update(source_name=_source_name(source_artifact["uri"]),
                      source_sha256=result["source_sha256"], source_bytes=len(raw))
    # A refused identifier need not satisfy the language's identifier bound.
    # Keep ordinary context exact; explicitly mark any bounded display prefix.
    location = diagnostic["core_location"]
    truncated = {}
    if location is not None:
        for key, value in location.items():
            if type(value) is str and len(value) > 4096:
                truncated[key] = len(value)
                location[key] = value[:4096]
    if truncated:
        diagnostic["core_location_truncated_fields"] = truncated
    values = list(error.related_values)
    diagnostic["core_related_values"] = [
        value[:4096] if type(value) is str else value for value in values]
    clipped = sum(type(value) is str and len(value) > 4096 for value in values)
    if clipped:
        diagnostic["core_related_values_truncated_count"] = clipped
    return result


def cli_source_name(namespace):
    """Produce a bounded display label without rejecting a valid filesystem path."""
    name = getattr(namespace, "input", None)
    if type(name) is not str or not name:
        return None
    if any(ord(char) < 32 for char in name):
        name = json.dumps(name, ensure_ascii=False)
    if len(name) > 4096:
        name = name[:4093] + "..."
    return _source_name(name)


def name_cli_diagnostic(result, namespace):
    """Keep the diagnostic checker callback's existing one-argument contract."""
    name = cli_source_name(namespace)
    if name is None or type(result) is not dict:
        return result
    diagnostic = result.get("diagnostic")
    if type(diagnostic) is not dict:
        return result
    result = deepcopy(result)
    result["diagnostic"]["source_name"] = name
    return result


def driver_error_document(error, namespace=None):
    name = None if namespace is None else cli_source_name(namespace)
    return {"ok": False, "status": "error",
            "diagnostics": [program_diagnostic(error, source_name=name)]}


def publish_assembly_rejection(store, document):
    """Publish source refusals through the existing bounded details-artifact slot."""
    index = deepcopy(document)
    diagnostic = index["diagnostic"]
    message = diagnostic["message"]
    if len(message) > 4096:
        diagnostic["message"] = message[:4096]
        diagnostic["message_truncated"] = True
        diagnostic["original_message_characters"] = len(message)
    related = diagnostic.get("related", [])
    diagnostic["related"] = related[:_INLINE_RELATED]
    pages, rows, size = [], [], 0

    def publish(values):
        return store.json({
            "schema": "hepta.hia.assembly-diagnostic-locations.v1",
            "source_sha256": index.get("source_sha256"),
            "related": values,
            "diagnostic_grants_admission": False,
        }, "assembly-diagnostic")

    for row in related[_INLINE_RELATED:]:
        width = len(json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode()) + 1
        if width > _PAGE_LIMIT - 1024:
            raise ValueError("diagnostic location exceeds its bounded artifact page")
        if rows and size + width > _PAGE_LIMIT - 1024:
            pages.append(publish(rows))
            rows, size = [], 0
        rows.append(row)
        size += width
    if rows:
        pages.append(publish(rows))
    index["related_locations"] = {
        "inline_count": len(diagnostic["related"]), "total_count": len(related),
        "pages": pages, "complete": True,
    }
    if "core_related_values" in diagnostic:
        values = diagnostic["core_related_values"]
        diagnostic["core_related_values"] = values[:_INLINE_RELATED]
        value_pages, rows, size = [], [], 0

        def publish_values(values):
            return store.json({
                "schema": "hepta.hia.core-diagnostic-values.v1",
                "source_sha256": index["source_sha256"],
                "core_related_values": values,
                "diagnostic_grants_admission": False,
            }, "assembly-diagnostic")

        for value in values[_INLINE_RELATED:]:
            width = len(json.dumps(value, ensure_ascii=False).encode()) + 1
            if width > _PAGE_LIMIT - 1024:
                raise ValueError("diagnostic value exceeds its bounded artifact page")
            if rows and size + width > _PAGE_LIMIT - 1024:
                value_pages.append(publish_values(rows))
                rows, size = [], 0
            rows.append(value)
            size += width
        if rows:
            value_pages.append(publish_values(rows))
        index["core_related_values"] = {
            "inline_count": len(diagnostic["core_related_values"]), "total_count": len(values),
            "pages": value_pages,
            "complete": diagnostic.get("core_related_values_truncated_count", 0) == 0,
        }
    encoded = json.dumps(index, ensure_ascii=False, separators=(",", ":")).encode()
    if len(encoded) > _PAGE_LIMIT:
        raise ValueError("diagnostic index exceeds its bounded artifact page")
    return store.json(index, "assembly-diagnostic")
