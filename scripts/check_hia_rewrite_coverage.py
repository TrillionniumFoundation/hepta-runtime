#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Audit HIA source registration against current production declarations.

Retained registries keep their original qualification inputs. This reader also
includes handlers added since that registry was authored. Source registration
does not qualify the installed service or removal of its existing owners.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SERVER = "src/mcp/server.rs"
REGISTRY = "hia/native/runtime_mcp_sources.json"
MIGRATION = "hia/native/migration.json"
CURRENT_DECLARATIONS = "current_production_declarations"
RAW_STRING = re.compile(r'(?:br|cr|r)(#*)"')
CHAR_LITERAL = re.compile(r"'(?:[^'\\\n]|\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|.))'")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate JSON field: " + key)
        value[key] = item
    return value


def invalid_constant(value):
    raise ValueError("invalid JSON constant: " + value)


def document(raw):
    value = json.loads(raw, object_pairs_hook=unique_object, parse_constant=invalid_constant)
    require(type(value) is dict, "expected a JSON object")
    return value


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def capture(root, name):
    relative = PurePosixPath(name)
    require(name == relative.as_posix() and not relative.is_absolute()
            and ".." not in relative.parts and "\\" not in name,
            "source path escapes the selected repository")
    path = root / name
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and path.resolve() == path,
            "source is not a regular physical file: " + name)
    raw = path.read_bytes()
    after = path.lstat()
    stable = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mode,
                        s.st_mtime_ns, s.st_ctime_ns)
    require(stable(before) == stable(after) and len(raw) == after.st_size,
            "source changed during read: " + name)
    return raw


def rust_code(source):
    """Mask comments and literal contents before reading tool attributes."""
    chars = list(source)
    position, size = 0, len(source)
    while position < size:
        start = position
        if source.startswith("//", position):
            end = source.find("\n", position)
            position = size if end < 0 else end
        elif source.startswith("/*", position):
            depth, position = 1, position + 2
            while position < size and depth:
                if source.startswith("/*", position):
                    depth, position = depth + 1, position + 2
                elif source.startswith("*/", position):
                    depth, position = depth - 1, position + 2
                else:
                    position += 1
            require(depth == 0, "unterminated Rust block comment")
        else:
            raw = RAW_STRING.match(source, position)
            if raw:
                end = source.find('"' + raw[1], raw.end())
                require(end >= 0, "unterminated Rust raw string")
                position = end + 1 + len(raw[1])
            elif source[position] == '"':
                position += 1
                while position < size and source[position] != '"':
                    position += 2 if source[position] == "\\" else 1
                require(position < size, "unterminated Rust string")
                position += 1
            elif source[position] == "'":
                char = CHAR_LITERAL.match(source, position)
                if char:
                    position = char.end()
                else:
                    position += 1
                    continue  # Rust lifetime, not a character literal.
            else:
                position += 1
                continue
        for index in range(start, min(position, size)):
            if chars[index] != "\n":
                chars[index] = " "
    return "".join(chars)


def declared_tools(raw):
    code = rust_code(raw.decode("utf-8"))
    names = []
    pairs = {")": "(", "]": "[", "}": "{"}
    for match in re.finditer(r"#\s*\[", code):
        start = code.index("[", match.start())
        stack, end = [], start
        while end < len(code):
            char = code[end]
            if char in "([{":
                stack.append(char)
            elif char in ")]}":
                require(stack and stack.pop() == pairs[char], "unbalanced tool attribute")
                if not stack:
                    break
            end += 1
        require(not stack and end < len(code), "unterminated tool attribute")
        attribute = code[start + 1:end]
        if re.search(r"\btool\b", attribute) is None:
            continue
        direct = re.match(r"\s*(?:rmcp\s*::\s*)?tool\s*\(", attribute)
        require(direct is not None,
                "unsupported conditional or nested production tool attribute")
        require(re.search(r"\bname\s*=", code[start:end]) is None,
                "tool name override requires explicit inventory support")
        function = re.match(r"\s*(?:pub(?:\s*\([^)]*\))?\s+)?async\s+fn\s+([A-Za-z_]\w*)",
                            code[end + 1:])
        require(function is not None, "tool attribute is not followed by a supported async handler")
        require(code[end + 1 + function.end():].lstrip().startswith("("),
                "unsupported production handler identifier or generic signature")
        names.append(function[1])
    require(names and len(set(names)) == len(names), "missing or duplicate production tool declaration")
    return names


def checked_names(value, label):
    require(type(value) is list and all(type(name) is str
            and re.fullmatch(r"[a-z][a-z0-9_]*", name) for name in value)
            and len(set(value)) == len(value), "invalid or duplicate " + label)
    return set(value)


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def production_declaration_projection(source, registration):
    """Describe current declarations without changing the retained build input."""
    current = declared_tools(source)
    production = set(current)
    registered = set(registration["registered_tools"])
    retained = registered | set(registration["unregistered_tools"])
    return {
        "schema": "hepta.runtime.current-production-declarations.v1",
        "source": {"path": SERVER, **identity(source)},
        "retained_registration": {"source": REGISTRY + "#source_registration",
                                  **identity(encoded(registration))},
        "declared_tools": current,
        "registered_tools": sorted(production & registered),
        "unregistered_tools": sorted(production - registered),
        "declaration_count": len(current),
        "source_registered_route_count": len(production & registered),
        "source_unregistered_route_count": len(production - registered),
        "retained_declaration_count": len(retained),
        "declarations_added_since_retained_input": sorted(production - retained),
        "declarations_absent_from_current_source": sorted(retained - production),
        "installed_service_observed": False,
        "production_replacement_qualified": False,
        "old_stack_removal_qualified": False,
    }


def production_declaration_binding(projection):
    return {"source": "native/runtime_mcp_sources.json#" + CURRENT_DECLARATIONS,
            "identity": identity(encoded(projection)),
            **{key: projection[key] for key in (
                "declaration_count", "source_registered_route_count",
                "source_unregistered_route_count", "installed_service_observed",
                "production_replacement_qualified", "old_stack_removal_qualified")}}


def audit(runtime_root, *, check_current_projection=True):
    root = Path(runtime_root).resolve(strict=True)
    captured = {name: capture(root, name) for name in (SERVER, REGISTRY, MIGRATION)}
    current = declared_tools(captured[SERVER])
    manifest, migration = document(captured[REGISTRY]), document(captured[MIGRATION])
    registration = manifest.get("source_registration")
    require(type(registration) is dict and registration.get("schema") ==
            "hepta.runtime.native-source-registration.v1", "unknown source registration")
    frontend = registration.get("frontend")
    require(type(frontend) is str, "native source registration has no explicit frontend")
    frontend_path = "hia/" + frontend
    captured[frontend_path] = capture(root, frontend_path)
    require(identity(captured[frontend_path]) == registration.get("frontend_identity"),
            "native frontend source identity differs")
    registered = checked_names(registration.get("registered_tools"), "registered tool")
    unregistered = checked_names(registration.get("unregistered_tools"), "unregistered tool")
    require(not registered & unregistered, "registered and unregistered tools overlap")
    for field, expected in (("declaration_count", len(registered | unregistered)),
                            ("source_registered_route_count", len(registered)),
                            ("source_unregistered_route_count", len(unregistered))):
        require(type(registration.get(field)) is int and registration[field] == expected,
                "inconsistent native registry count: " + field)
    binding = migration.get("current_source_registration")
    canonical = (json.dumps(registration, indent=2, sort_keys=True) + "\n").encode()
    require(type(binding) is dict and binding.get("identity") == identity(canonical),
            "migration annotation does not bind the complete source registration")
    for field in ("declaration_count", "source_registered_route_count", "source_unregistered_route_count"):
        require(binding.get(field) == registration[field], "migration and source registration counts differ")
    routes = registration.get("routes")
    require(type(routes) is list and all(type(row) is dict for row in routes), "missing native source routes")
    route_names = [row.get("name") for row in routes]
    require(checked_names(route_names, "route name") == registered, "native route set differs from registration")
    source_verified, packed = set(), set()
    for row in routes:
        name, owner = row["name"], row.get("owner_source")
        require(type(row.get("public_qualified")) is bool,
                "native route has no explicit public qualification flag")
        if row.get("packed_capability") is True:
            require(owner is None, "packed owner unexpectedly selects a direct source")
            packed.add(name)
            continue
        require(row.get("packed_capability") is False and type(owner) is str,
                "native route has no explicit source owner")
        path = "hia/" + owner
        if path not in captured:
            captured[path] = capture(root, path)
        require(identity(captured[path]) == row.get("owner_source_identity"),
                "native route source identity differs: " + name)
        source_verified.add(name)
    projection = production_declaration_projection(captured[SERVER], registration)
    if check_current_projection:
        require(encoded(manifest.get(CURRENT_DECLARATIONS)) == encoded(projection),
                "current production declaration projection is absent or stale")
        require(encoded(migration.get(CURRENT_DECLARATIONS)) ==
                encoded(production_declaration_binding(projection)),
                "migration does not bind the current production declarations")
    for name, raw in captured.items():
        require(capture(root, name) == raw, "source changed during complete coverage observation: " + name)
    production = set(current)
    missing = sorted(production - registered)
    removed = sorted((registered | unregistered) - production)
    return {
        "schema": "hepta.runtime.current-rewrite-coverage.v1",
        "scope": "current_production_declarations_and_retained_native_source_registration",
        "current_declaration_projection_checked": check_current_projection,
        "current_production_declarations": projection,
        "sources": {name: identity(raw) for name, raw in sorted(captured.items())},
        "current_declaration_count": len(current),
        "registry_declaration_count": len(registered | unregistered),
        "current_registered_route_count": len(production & registered),
        "current_unregistered_route_count": len(missing),
        "current_tools_missing_from_registry": sorted(production - registered - unregistered),
        "registry_tools_absent_from_current_source": removed,
        "current_unregistered_tools": missing,
        "direct_source_identity_verified_tools": sorted(source_verified),
        "packed_routes_requiring_composition_qualification": sorted(packed),
        "source_registration_complete": not missing and not removed,
        "public_qualification_flags": {row["name"]: row.get("public_qualified") for row in routes},
        "installed_service_observed": False,
        "production_replacement_qualified_by_this_check": False,
        "old_stack_removal_qualified_by_this_check": False,
    }


def write_current_declarations(runtime_root):
    """Refresh only current annotations after validating every retained owner."""
    root = Path(runtime_root).resolve(strict=True)
    result = audit(root, check_current_projection=False)
    documents = {}
    for name in (REGISTRY, MIGRATION):
        raw = capture(root, name)
        require(identity(raw) == result["sources"][name],
                "registry changed before declaration refresh: " + name)
        documents[name] = document(raw)
    projection = result["current_production_declarations"]
    documents[REGISTRY][CURRENT_DECLARATIONS] = projection
    documents[MIGRATION][CURRENT_DECLARATIONS] = production_declaration_binding(projection)
    for name, expected in result["sources"].items():
        require(identity(capture(root, name)) == expected,
                "source changed before declaration refresh: " + name)
    for name, value in documents.items():
        raw = encoded(value)
        destination = root / name
        if destination.read_bytes() == raw:
            continue
        descriptor, temporary = tempfile.mkstemp(prefix=".hia-declarations-", dir=destination.parent)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fchmod(stream.fileno(), 0o644)
                os.fsync(stream.fileno())
            os.replace(temporary, destination)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    return audit(root)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--write-current-declarations", action="store_true",
                        help="refresh current annotations; preserve all retained registrations and qualifications")
    parser.add_argument("--require-source-complete", action="store_true",
                        help="return 2 when current declarations lack source registration")
    args = parser.parse_args(argv)
    try:
        result = (write_current_declarations(args.runtime_root)
                  if args.write_current_declarations else audit(args.runtime_root))
        raw = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.write_text(raw)
        print(raw, end="")
        return 2 if args.require_source_complete and not result["source_registration_complete"] else 0
    except (OSError, ValueError, KeyError, TypeError, UnicodeError) as error:
        print(json.dumps({"source_coverage_valid": False, "error": str(error)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
