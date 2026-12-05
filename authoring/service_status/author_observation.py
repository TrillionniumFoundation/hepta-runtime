#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the HIA service observation parser; this runs only during source build."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import sys

HERE = Path(__file__).resolve().parent
PROPERTIES = ("LoadState", "ActiveState", "SubState", "UnitFileState", "Result",
              "MainPID", "ExecMainStatus", "Description", "InvocationID")
STATES = ("stub", "loaded", "not-found", "bad-setting", "error", "merged", "masked")
LITERALS = {
    "EXIT_PREFIX": '{"exit_code":', "EXIT_FIELD": '"exit_code":',
    "NAME_FIELD": ',"name":', "OBSERVATIONS_FIELD": ',"observations":[',
    "PROPERTIES_FIELD": '],"properties":',
    "PROBE_PROPERTIES_FIELD": ',"properties":',
    "TRUNCATED_FIELD": ',"properties_truncated":',
    "RESOLUTION_FIELD": ',"resolution":',
    "RESOLUTION_COMPLETE_FIELD": ',"resolution_complete":',
    "SCOPE_FIELD": ',"scope":', "STDERR_FIELD": ',"stderr":',
    "STDERR_TRUNCATED_FIELD": ',"stderr_truncated":',
    "OBSERVATION_COMPLETE_FIELD": ',"observation_complete":',
    "ERROR_FIELD": '"error":', "TRUE": 'true', "FALSE": 'false',
    "NULL": 'null', "EMPTY_OBJECT": '{}', "EMPTY_STRING": '""',
    "NOT_FOUND_PROPERTIES": '{"LoadState":"not-found"}',
    "UNIQUE": '"unique"', "PRESENT_UNKNOWN": '"present_other_scope_unknown"',
    "AMBIGUOUS": '"ambiguous"', "NOT_FOUND": '"not_found"', "UNKNOWN": '"unknown"',
    "SYSTEM": '"system"', "USER": '"user"',
    "BUDGET_EXHAUSTED": '"budget_exhausted"',
    "QUERY_TIMEOUT": '"manager_query_timeout"',
    "MANAGER_UNAVAILABLE": '"manager_unavailable"',
    "QUERY_INCOMPLETE": '"manager_query_failed_or_incomplete"',
}


def generated():
    pseudo = "\ndef property_id(s:readbuf,at:u64,size:u64) -> u64:\n"
    for i, key in enumerate(PROPERTIES):
        conditions = [f"size=={len(key)}"]
        conditions += [f"byte(s,at+{j})=={b}" for j, b in enumerate(key.encode())]
        pseudo += "    if " + " and ".join(conditions) + f":\n        return {i}\n"
    pseudo += "    return 9\n\ndef load_state(s:readbuf,at:u64,size:u64) -> u64:\n"
    for i, key in enumerate(STATES, 1):
        conditions = [f"size=={len(key)}"]
        conditions += [f"byte(s,at+{j})=={b}" for j, b in enumerate(key.encode())]
        pseudo += "    if " + " and ".join(conditions) + f":\n        return {i}\n"
    pseudo += "    return 0\n\ndef sorted_property(index:u64) -> u64:\n"
    for i, name in enumerate(sorted(PROPERTIES)):
        pseudo += f"    if index=={i}:\n        return {PROPERTIES.index(name)}\n"
    pseudo += "    return 9\n\ndef property_name(o:mutbuf,w:mutbuf,index:u64) -> u64:\n"
    for i, name in enumerate(PROPERTIES):
        pseudo += f"    if index=={i}:\n"
        raw = json.dumps(name).encode()
        for start in range(0, len(raw), 8):
            part = raw[start:start + 8]
            pseudo += f"        packed(o,w,{int.from_bytes(part, 'little')},{len(part)})\n"
        pseudo += "        return 0\n"
    pseudo += "    return 0\n\ndef literal(o:mutbuf,w:mutbuf,index:u64) -> u64:\n"
    for i, value in enumerate(LITERALS.values()):
        pseudo += f"    if index=={i}:\n"
        raw = value.encode()
        for start in range(0, len(raw), 8):
            part = raw[start:start + 8]
            pseudo += f"        packed(o,w,{int.from_bytes(part, 'little')},{len(part)})\n"
        pseudo += "        return 0\n"
    pseudo += "    return 0\n\ndef packed(o:mutbuf,w:mutbuf,value:u64,count:u64) -> u64:\n"
    pseudo += "    i=0\n    while i<count:\n        emit(o,w,value&255)\n        value=value>>8\n        i=i+1\n    return 0\n"
    return pseudo


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("runtime", "hepta", "output"):
        parser.add_argument("--" + arg, type=Path, required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    spec = importlib.util.spec_from_file_location(
        "service_status_support", runtime / "authoring/public_publication_v1/source_support.py")
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta)
    constants = {name: index for index, name in enumerate(LITERALS)}
    constants.update(REQUEST=support.WORD("SVCOBS01"), INVALID=0xffffffff, SHORT=0xfffffffe)
    pseudo = (HERE / "observation.pseudo").read_text() + generated()
    raw, names, report = support.compile_new(
        api, (runtime / "native/jobs_audit_event.hepta").read_bytes(),
        {"utf8": "f3", "read64": "f11", "put": "f12"}, pseudo, constants,
        "runtime_service_status_observation")
    original = (runtime / "src/mcp/runtime/service_inspect.py").read_bytes()
    report.update(
        schema="hepta.runtime.service-status-observation.author.v1", names=names,
        constants=constants, author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo.encode()), original=support.identity(original),
        original_path="src/mcp/runtime/service_inspect.py",
        ownership="completed Linux system/user probe parsing and scope resolution",
        preserved_properties=list(PROPERTIES), preserved_load_states=list(STATES),
        limits={"input_bytes": "borrowed address domain; no application capture cap", "service_name_bytes": 128,
                "workspace_bytes": 1024, "stderr_prefix_bytes": 512,
                "description_prefix_bytes": 512, "other_property_prefix_bytes": 128},
        public_route_qualified=False, transport_qualified=False,
        darwin_observation_implemented=False, whole_runtime_replaced=False,
    )
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "service_status_observation.hepta").write_bytes(raw)
    (args.output / "service_status_observation_composition.json").write_bytes(support.ENCODE(report))
    print(json.dumps({key: report[key] for key in ("source", "functions", "blocks", "operations")}))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
