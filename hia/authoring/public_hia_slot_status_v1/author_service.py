#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive a separately named twelve-tool embedded-service source successor.

The complete retained 64-role author set is reproduced first. This additive
development profile then preserves old SDK, service, bridge and host-check
ordinals while adding slot status. It does not transfer retained cold,
same-source-compiler, installed-worker, or default-route qualification.
"""
from __future__ import annotations
import argparse
import ast
import contextlib
from copy import deepcopy
import hashlib
import importlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import types

sys.dont_write_bytecode = True
# This successor reproduces the original 64-role author domain. The current
# service builder has a different source profile; use the retained exact owner
# instead of silently repinning a different executable author.
EXTERNAL = "authoring/current_service_source_a205_v1/retained/scripts/public_hia_service_external.py"
MANIFEST = "native/public_hia_service_external_sources.json"
PINS = {
    EXTERNAL: {"bytes": 37414, "sha256": "b2eb4f96242570333eab0b9b44e4d4565aaef5501f993db85b8a1c61f34d7d46"},
    MANIFEST: {"bytes": 52671, "sha256": "e8b675a44e75db1fa2b4f57a9aa51da25fdb2576702bdbd07ff61df0865a46d5"},
}
CATALOG_PIN = {"bytes": 349477, "sha256": "96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"}
OLD_TOOLS = ("hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
             "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback")
ORIGINAL_TOOL_OBJECTS_SHA256 = "796219fce02084eb28fb42a255130d71f9148eea96db85674d70cb69fb571ce1"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode()


def replace_once(text, old, new):
    require(text.count(old) == 1 and old != new, "complete author anchor differs: " + old[:100])
    derived = text.replace(old, new, 1)
    require(derived.count(new) == 1 and derived.replace(new, old, 1) == text,
            "whole author inverse differs")
    return derived


def constant(raw, name, edits):
    text = raw.decode()
    nodes = [node for node in ast.parse(text).body if isinstance(node, ast.Assign)
             and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    require(len(nodes) == 1, "author constant is absent or duplicated: " + name)
    old = ast.get_source_segment(text, nodes[0].value)
    value = ast.literal_eval(nodes[0].value)
    require(isinstance(value, str), "author constant is not a string")
    for before, after in edits:
        value = replace_once(value, before, after)
    return replace_once(text, old, repr(value)).encode()


def literal(raw, old, new):
    return replace_once(raw.decode(), old, new).encode()


def loaded(name, raw, path):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__package__ = ""
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def stats(document):
    functions = document["functions"]
    result = {"functions": len(functions),
              "blocks": sum(len(fn["blocks"]) for fn in functions),
              "operations": sum(len(block["ops"]) for fn in functions for block in fn["blocks"])}
    require(result["functions"] <= 128 and result["blocks"] <= 1536
            and result["operations"] <= 8192, "current compiler module budget exceeded: " + str(result))
    return result


def derive(runtime, catalog_path, output, *, roles=None):
    runtime, catalog_path = Path(runtime).resolve(strict=True), Path(catalog_path).resolve(strict=True)
    output = Path(output).resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    captures = {}
    for name, expected in PINS.items():
        path = runtime/name
        require(path.is_file() and not path.is_symlink(), "bound author is not an ordinary file")
        raw = path.read_bytes()
        require(pin(raw) == expected, "complete author or manifest differs: " + name)
        captures[name] = raw
    external = loaded("_slot_retained_service_source", captures[EXTERNAL], runtime/EXTERNAL)
    catalog = external.read_regular(catalog_path)
    require(pin(catalog) == CATALOG_PIN, "complete twelve-tool catalog differs")
    contract = json.loads(catalog)
    tools = contract["tools"]
    require(contract["schema"] == "hepta.hia.agent-native-tool-catalog.v1"
            and tuple(row["name"] for row in tools) == (*OLD_TOOLS, "hia_slot_status"),
            "complete public tool order differs")
    old_tools = deepcopy(tools[:-1])
    verify_result = next(row for row in old_tools if row["name"] == "hia_verify")["outputSchema"]["properties"]["result"]
    method_paths = (
        verify_result["properties"]["checks"]["items"]["properties"]["checker"]["properties"]["method"]["enum"],
        verify_result["allOf"][0]["else"]["properties"]["checks"]["items"]["properties"]["checker"]["properties"]["method"]["enum"],
    )
    existing_method = "independent_scalar_call_supplied_elf_validation"
    for methods in method_paths:
        require(methods.count(existing_method) == 1, "existing scalar validator method differs")
        methods.remove(existing_method)
    require(hashlib.sha256(canonical(old_tools)).hexdigest() == ORIGINAL_TOOL_OBJECTS_SHA256,
            "original eleven tool object inverse differs beyond the two existing validator paths")
    manifest = json.loads(captures[MANIFEST])
    before = external.admit(runtime, manifest)
    log = io.StringIO()
    with contextlib.redirect_stdout(log):
        external.admit_authors(runtime, output/"predecessor")
    (output/"predecessor.stdout.json").write_text(log.getvalue())
    original = json.loads((output/"predecessor/authors.json").read_bytes())
    require(original["all_64_original_component_authors_exact"] is True,
            "complete predecessor authors were not reproduced")
    print("COMPLETE_RETAINED_AUTHORS_REPRODUCED", flush=True)
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    from tools import generate_hia_mcp_service as service
    from tools import generate_hia_mcp_job_bridge as bridge
    from tools.generate_hia_mcp_request import tool_names
    require(tuple(tool_names()) == OLD_TOOLS, "retained tool ordinal domain differs")
    upstream = runtime/external.UPSTREAM
    authors, raw_sources, policies, predecessors = {}, {}, {}, {}
    def changed(role, name, edits=(), text_edits=()):
        path = "tools/generate_hia_"+name+".py"
        old = before[path]
        raw = old
        for name, changes in edits:
            raw = constant(raw, name, changes)
        for old_text, new_text in text_edits:
            raw = literal(raw, old_text, new_text)
        require(raw != old, "successor author contains no change: " + role)
        authors[role] = {"path": path, "predecessor": pin(old), "source": pin(raw),
                         "whole_predecessor_source_inverse_exact": True}
        (output/(role+".author.py")).write_bytes(raw)
        return loaded("_slot_successor_"+role, raw, upstream/path)

    sdk = changed("sdk_request", "mcp_sdk_request", text_edits=(
        ("public_tools = (*tool_names(), 'request_history', 'request_archive', 'usage_stats')",
         "public_tools = (*tool_names(), 'request_history', 'request_archive', 'usage_stats', 'hia_slot_status')"),))
    raw_sources["sdk_request"] = sdk.render().encode()
    policies["sdk_request"] = sdk.standalone_program()
    predecessors["sdk_request"] = "examples/hia_bootstrap/mcp_sdk_request.hepta"

    dispatch = changed("dispatch", "mcp_service_dispatch", edits=(("SOURCE", (
        ("4294967296 + get(w, 264)", "4294967296 + choose(get(w, 264) == 16, 12, get(w, 264))"),
        ("get(w, 264) > 15", "get(w, 264) > 16"),
        ("        bind(w, S_RESPONSE, PURE_OUTPUT, result)\n"
         "        put(w, 280, choose(get(w, 264) == 12, 4, 2))\n"
         "        return enter(w, 5, 0)\n"
         "    return 0\n",
         "        bind(w, S_RESPONSE, PURE_OUTPUT, result)\n"
         "        put(w, 280, choose(get(w, 264) == 12, 4, 2))\n"
         "        if get(w, 264) == 16:\n"
         "            put(w, PURE_WORK, 12)\n"
         "            cp(w, S_CATALOG_PIN, PURE_WORK + 8)\n"
         "            return pure(o, w, 8, P_OUTPUT_SCHEMA, PURE_OUTPUT, result, PURE_INPUT, 1048576, PURE_WORK, 33554432)\n"
         "        return enter(w, 5, 0)\n"
         "    if phase == 8:\n"
         "        if get(w, 264) != 16 or result != 0:\n"
         "            return rpc_error(w, 3)\n"
         "        return enter(w, 5, 0)\n"
         "    return 0\n"),
    )),), text_edits=(
        ("(*tool_names(), 'hia_resource_read', 'request_history', 'request_archive', 'usage_stats')",
         "(*tool_names(), 'hia_resource_read', 'request_history', 'request_archive', 'usage_stats', 'hia_slot_status')"),))
    policies["dispatch"] = dispatch.source()
    raw_sources["dispatch"] = render_assembly(service.document(policies["dispatch"], "mcp_service_dispatch")).encode()
    predecessors["dispatch"] = "examples/hia_bootstrap/mcp_service_dispatch.hepta"

    response = changed("response", "mcp_service_response", edits=(("SOURCE", (
        ("choose(get(w, 264) == 12, 3, get(w, 264))",
         "choose(get(w, 264) == 12, 3, choose(get(w, 264) == 16, 12, get(w, 264)))"),
    )),))
    policies["response"] = response.source()
    raw_sources["response"] = render_assembly(service.document(policies["response"], "mcp_service_response")).encode()
    predecessors["response"] = "examples/hia_bootstrap/mcp_service_response.hepta"

    admission = changed("admission", "mcp_service_admission", edits=(("POLICY", (
        ("lookup(w, 64, K_TOOL), 0, 1, 12)", "lookup(w, 64, K_TOOL), 0, 1, 16)"),
        ("or role == 0 or role == NONE:", "or role == 0 or role == NONE or (role >= 13 and role <= 15):"),
    )),))
    policies["admission"] = admission.source_program()
    raw_sources["admission"] = admission.render().encode()
    predecessors["admission"] = "examples/hia_bootstrap/mcp_service_admission.hepta"

    catalog_author = changed("catalog", "mcp_catalog", text_edits=(
        ("    names = tool_names()\n", "    names = (*tool_names(), 'hia_slot_status')\n"),))
    raw_sources["catalog"] = catalog_author.render().encode()
    predecessors["catalog"] = "examples/hia_bootstrap/mcp_catalog_wire.hepta"

    diagnostic = changed("input_schema", "mcp_input_diagnostic", text_edits=(
        ("if len(self.roots)!=11:", "if len(self.roots)!=12:"),
        ("the original input diagnostic catalog requires eleven tools", "the slot successor input diagnostic catalog requires twelve tools"),
        ("or role > 11:", "or role > 12:"),
    ))
    policies["input_schema"] = diagnostic.source_program(catalog)
    raw_sources["input_schema"] = render_assembly(diagnostic.document(policies["input_schema"], "mcp_input_diagnostic")).encode()
    predecessors["input_schema"] = "examples/hia_bootstrap/mcp_input_diagnostic.hepta"

    # The retained generator predates null constants and full-u64 output fields.
    # Add exact typed cases without changing any retained small-integer helper.
    u64_helper = "\ndef integer_u64_between(s:readbuf, w:mutbuf, node:u64, low:u64, high:u64) -> u64:\n    kind = get(w, node)\n    start = get(w, node + 24)\n    size = get(w, node + 32)\n    value = 0\n    if kind == 3:\n        sign = byte(s, start) == 45\n        if sign:\n            start = start + 1\n            size = size - 1\n        index = 0\n        while index < size:\n            digit = byte(s, start + index) - 48\n            if digit > 9 or value > 1844674407370955161 or (value == 1844674407370955161 and digit > 5):\n                return 0\n            value = value * 10 + digit\n            index = index + 1\n        if sign and value != 0:\n            return 0\n    elif kind == 7:\n        if widen(decimal_convert(s, w, start, size)) != 8:\n            return 0\n        bits = get(w, length(w) - 8192 + 8000)\n        exponent = (bits >> 52) & 2047\n        fraction = bits & 4503599627370495\n        if exponent == 0:\n            return choose(fraction == 0 and low == 0, 1, 0)\n        if exponent < 1023 or exponent >= 1087 or (bits >> 63) != 0:\n            return 0\n        significand = 4503599627370496 | fraction\n        if exponent >= 1075:\n            value = significand << (exponent - 1075)\n        else:\n            shift = 1075 - exponent\n            value = significand >> shift\n            if (value << shift) != significand:\n                return 0\n    else:\n        return 0\n    return choose(value >= low and value <= high, 1, 0)\n"
    schema = changed("output_schema", "agent_schema", text_edits=(
        ("        elif not numeric_enum and ('const' in schema or 'enum' in schema):",
         "        elif 'const' in schema and schema['const'] is None:\n"
         "            reject('get(w, node) != 0')\n"
         "        elif type(schema.get('const')) is int and 0 <= schema['const'] <= (1 << 64) - 1:\n"
         "            reject(f'integer_u64_between(s, w, node, {schema[\"const\"]}, {schema[\"const\"]}) == 0')\n"
         "        elif not numeric_enum and ('const' in schema or 'enum' in schema):"),
        ("            else:\n                raise ValueError('unsupported numeric bounds')",
         "            elif type(low) is int and type(high) is int and 0 <= low <= high <= (1 << 64) - 1:\n"
         "                reject(f'integer_u64_between(s, w, node, {low}, {high}) == 0')\n"
         "            else:\n                raise ValueError('unsupported numeric bounds')"),
        ("numeric = any('integer_between(' in rule for rule in rules)",
         "numeric = any('integer_between(' in rule or 'integer_u64_between(' in rule for rule in rules)"),
        ("PAYLOAD_HELPERS = r'''", "HELPERS += " + repr(u64_helper) + "\n\nPAYLOAD_HELPERS = r'''"),
    ))
    policies["output_schema"] = schema.source_program(catalog, profile="response")
    raw_sources["output_schema"] = render_assembly(schema.document(catalog, profile="response")).encode()
    predecessors["output_schema"] = "examples/hia_bootstrap/agent_response_schema.hepta"
    authors["output_schema"]["explicit_catalog_argument"] = CATALOG_PIN

    http = changed("http_session", "mcp_service_session", text_edits=(
        ("'session_get(w, 56) <= 11 and '",
         "'(session_get(w, 56) <= 11 or session_get(w, 56) == 15) and '"),))
    raw_sources["http_session"] = http.render(allow_line_bom=False).encode()
    unchanged_session = http.render().encode()
    require(unchanged_session == before["examples/hia_bootstrap/mcp_service_session.hepta"],
            "stdio session mapping changed instead of preserving its existing offset rule")
    predecessors["http_session"] = "examples/hia_bootstrap/mcp_service_session.hepta"

    provider = changed("bridge_provider", "mcp_job_bridge_provider", edits=(("SOURCE", (
        ("        if get(w, 888) == 0:\n", "        if str_is(w, ARENA + 64, 20):\n            put(w, 888, 13)\n        if get(w, 888) == 0:\n"),
    )),), text_edits=(
        ("'_checks':TOOLS+('linux','operator','submit','observation','cancel','launcher','isolated','explicit-request-v1')",
         "'_checks':TOOLS+('linux','operator','submit','observation','cancel','launcher','isolated','explicit-request-v1','hia_slot_status')"),))
    require(tuple(provider.TOOLS) == (*OLD_TOOLS, "hia_resource_read"), "old bridge ordinal table moved")
    policies["bridge_provider"] = provider.source()
    raw_sources["bridge_provider"] = render_assembly(bridge.document(policies["bridge_provider"], "mcp_job_bridge_provider")).encode()
    predecessors["bridge_provider"] = "examples/hia_bootstrap/mcp_job_bridge_provider.hepta"

    bridge_result = changed("bridge_result", "mcp_job_bridge_result", edits=(("SOURCE", (
        ("choose(ordinal == 12, 3, ordinal)", "choose(ordinal == 12, 3, choose(ordinal == 13, 12, ordinal))"),
    )),))
    policies["bridge_result"] = bridge_result.source()
    raw_sources["bridge_result"] = render_assembly(bridge.document(policies["bridge_result"], "mcp_job_bridge_result")).encode()
    predecessors["bridge_result"] = "examples/hia_bootstrap/mcp_job_bridge_result.hepta"

    print("ALL_SUCCESSOR_ROLE_SOURCES_AUTHORED", flush=True)
    selected = tuple(raw_sources) if roles is None else tuple(roles)
    require(selected and len(set(selected)) == len(selected) and set(selected) <= set(raw_sources),
            "explicit source selection is empty, duplicated or unknown")
    complete = set(selected) == set(raw_sources)
    outputs = {}
    for role, raw in raw_sources.items():
        if role not in selected:
            continue
        document = assemble_program(raw).as_dict()
        module = "runtime_public_hia_slot_service_"+role+"_v1"
        previous_module = document["module"]
        document["module"] = module
        current = render_assembly(document).encode()
        document["module"] = previous_module
        require(render_assembly(document).encode() == raw, "complete source rename inverse differs")
        shape = stats(document)
        print("SUCCESSOR_ROLE", role, json.dumps(shape, sort_keys=True), flush=True)
        name = "public_hia_slot_service_"+role+"_v1"
        (output/(name+".hepta")).write_bytes(current)
        if role in policies:
            (output/(name+".pseudo")).write_text(policies[role])
        outputs[role] = {"path": name+".hepta", "source": pin(current), **shape,
                         "predecessor_path": predecessors[role],
                         "predecessor": pin(before[predecessors[role]]),
                         "author": authors[role], "source_rename_inverse_exact": True}
    require(external.admit(runtime, manifest) == before
            and external.read_regular(catalog_path) == catalog, "complete source inputs changed")
    for name, raw in captures.items():
        require((runtime/name).read_bytes() == raw, "original author or manifest changed")
    result = {
        "schema": "hepta.runtime.public-hia-slot-service-source.v1",
        "status": "SOURCE_SUCCESSOR_DERIVED" if complete else "EXPLICIT_SOURCE_SUBSET_DERIVED",
        "complete_successor_source_set_derived": complete,
        "selected_roles": list(selected),
        "excluded_roles": [role for role in raw_sources if role not in selected],
        "catalog": CATALOG_PIN,
        "source_author": pin(Path(__file__).read_bytes()), "predecessor_author_inputs": PINS,
        "all_64_predecessor_authors_reproduced": True,
        "original_tools_object_inverse_sha256": ORIGINAL_TOOL_OBJECTS_SHA256,
        "existing_scalar_validator_method": existing_method, "existing_scalar_validator_paths": 2,
        "stdio_session_source_unchanged": True,
        "new_ordinals": {"public_schema": 12, "sdk": 15, "service": 16, "bridge": 13, "provider_string_check": 20},
        "preserved_ordinals": {"sdk": list(range(1,15)), "service": list(range(1,16)),
                               "bridge": list(range(1,13)), "provider_string_checks": list(range(20))},
        "metadata_service_ordinals": [13,14,15], "resource_service_ordinal": 12,
        "outputs": outputs, "native_component_qualified": False,
        "same_compiler_source_relation_qualified": False, "cold_qualified": False,
        "embedded_service_owner_qualified": False, "public_route_qualified": False,
        "default_route_enabled": False, "old_stack_removed": False,
    }
    (output/"SERVICE_SOURCE.json").write_bytes(encoded(result))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "catalog", "output"):
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--roles", nargs="+", choices=(
        "sdk_request", "dispatch", "response", "admission", "catalog", "input_schema",
        "output_schema", "http_session", "bridge_provider", "bridge_result"),
        help="Explicit component-only source gate; omitted roles remain unqualified. "
             "Without this argument every successor must meet the unchanged module budget.")
    args = parser.parse_args()
    result = derive(args.runtime, args.catalog, args.output, roles=args.roles)
    print(json.dumps({"status": result["status"], "roles": len(result["outputs"]),
                      "new_ordinals": result["new_ordinals"],
                      "public_route_qualified": False}, sort_keys=True))

if __name__ == "__main__":
    main()
