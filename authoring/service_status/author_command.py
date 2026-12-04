#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate HIA-only fixed systemctl argv and login-user environment selection."""
from pathlib import Path
import argparse
import importlib.util
import json
import sys

HERE = Path(__file__).resolve().parent
LITERALS = {
    "EXECUTABLE": b"systemctl", "USER_FLAG": b"--user", "SHOW": b"show",
    "NO_PAGER": b"--no-pager",
    "PROPERTIES": b"--property=LoadState,ActiveState,SubState,UnitFileState,Result,MainPID,ExecMainStatus,Description,InvocationID",
    "SEPARATOR": b"--", "RUNTIME_PREFIX": b"XDG_RUNTIME_DIR=",
    "BUS_PREFIX": b"DBUS_SESSION_BUS_ADDRESS=unix:path=", "BUS_SUFFIX": b"/bus",
    "ROOT_PREFIX": b"/run/user/",
}


def generated():
    pseudo = "\ndef copy_literal(o:mutbuf,at:u64,which:u64) -> u64:\n"
    for i, value in enumerate(LITERALS.values()):
        pseudo += f"    if which=={i}:\n"
        for at, byte in enumerate(value):
            pseudo += f"        store(o,at+{at},{byte})\n"
        pseudo += "        return 0\n"
    pseudo += "    return 0\n\ndef literal_size(which:u64) -> u64:\n"
    for i, value in enumerate(LITERALS.values()):
        pseudo += f"    if which=={i}:\n        return {len(value)}\n"
    pseudo += "    return 0\n\ndef key_is_reserved(s:readbuf,at:u64,size:u64) -> u64:\n"
    for name in (b"XDG_RUNTIME_DIR", b"DBUS_SESSION_BUS_ADDRESS"):
        condition = [f"size=={len(name)}"] + [f"byte(s,at+{i})=={v}" for i, v in enumerate(name)]
        pseudo += "    if " + " and ".join(condition) + ":\n        return 1\n"
    return pseudo + "    return 0\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    spec = importlib.util.spec_from_file_location("service_command_support",
        runtime / "authoring/public_publication_v1/source_support.py")
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    constants = {name: index for index, name in enumerate(LITERALS)}
    constants.update(REQUEST=support.WORD("SVCMD001"), RESPONSE=support.WORD("HRWRR001"),
                     COMMAND=support.WORD("HSDCMD01"), INVALID=0xffffffff, SHORT=0xfffffffe)
    pseudo = (HERE / "command.pseudo").read_text() + generated()
    raw, names, proof = support.compile_new(support.tools(args.hepta),
        (runtime / "native/ssh_capture_io.hepta").read_bytes(),
        {"read64": "f9", "put": "f11"}, pseudo, constants, "runtime_service_status_command")
    proof.update(schema="hepta.runtime.service-status-command.author.v1", names=names,
        constants=constants, author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo.encode()), literals={k: v.decode() for k, v in LITERALS.items()},
        original=support.identity((runtime / "src/mcp/runtime/service_inspect.py").read_bytes()),
        runtime_dependencies=[], public_route_qualified=False, actual_capture_qualified=False)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "service_status_command.hepta").write_bytes(raw)
    (args.output / "service_status_command_composition.json").write_bytes(support.ENCODE(proof))
    print(json.dumps({k: proof[k] for k in ("source", "functions", "blocks", "operations")}))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
