#!/usr/bin/env python3
"""Exercise real initial HIA gateway growth and retained request identity.

The native image must reach the first captured-configuration query after every
resize. This qualification does not synthesize a successful configuration reply,
execute a Worker request, or replace the complete public stdio qualification.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
TOOLS = ("hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
         "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback")
GROW, CALL, INVALID = 0xFFFFFFD0, 0xFFFFFFF0, 0xFFFFFFFF
WORD = lambda value: int.from_bytes(value, "little")
PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
ENCODE = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def require(value, message):
    if not value:
        raise AssertionError(message)


def wire(name, version, capabilities):
    arguments = b'{"unexpected_fixture_field":[]}'
    caps = b'{"experimental":{"growth_identity":{"marker":"retained"}}}' if capabilities else b""
    name = name.encode()
    return struct.pack("<6Q", WORD(b"HRLYRQ01"), version, len(arguments),
                       int(capabilities), len(caps), len(name)) + arguments + caps + name


def enlarge(module, session, output, workspace):
    require(len(output) >= 32, "Growth reply is shorter than its complete header.")
    magic, kind, required, reserved = struct.unpack("<4Q", output[:32])
    require(magic == WORD(b"HGRWS002") and kind in (1, 2) and required > 0 and reserved == 0,
            "The original bounded growth protocol differs.")
    wc, oc = session.workspace_capacity, session.output_capacity
    if kind == 1:
        require(required > wc, "Workspace growth did not request a larger buffer.")
        while wc < required:
            wc = max(4096, wc * 2)
    else:
        require(required > oc, "Output growth did not request a larger buffer.")
        while oc < required:
            oc = max(4096, oc * 2)
    result = module.session(output_capacity=oc, workspace_capacity=wc)
    ctypes.memmove(result._workspace, workspace, len(workspace))
    ctypes.memmove(result._output, output, len(output))
    require(ctypes.string_at(result._workspace, len(workspace)) == workspace
            and ctypes.string_at(result._output, len(output)) == output,
            "Growth failed to retain the complete previous buffers.")
    session.close()
    return result


def run_case(module, folder, name, version, capabilities, initial_workspace):
    request = wire(name, version, capabilities)
    (folder / "request.bin").write_bytes(request)
    session = module.session(output_capacity=64, workspace_capacity=initial_workspace)
    records = []
    try:
        for turn in range(16):
            code, output, workspace = session.invoke_raw(request)
            (folder / (str(turn) + ".output.bin")).write_bytes(output)
            (folder / (str(turn) + ".workspace.bin")).write_bytes(workspace)
            records.append({"return": code, "output": PIN(output), "workspace": PIN(workspace)})
            if code != GROW:
                break
            session = enlarge(module, session, output, workspace)
        require(code == CALL, "Actual gateway did not reach the first configuration child.")
        require(len(workspace) >= 368, "Complete continuation descriptor was not retained.")
        action = struct.unpack_from("<14Q", workspace, 256)
        require(action[:4] == (WORD(b"HRLYAC01"), 1, 0, 0)
                and action[5] == 24 and action[7] >= 80 and action[8:] == (0,) * 6,
                "The retained first-child action differs.")
        request_at, reply_at = action[4], action[6]
        require(request_at <= len(workspace) - 24
                and reply_at <= len(workspace) - action[7],
                "Child buffers escape the admitted complete workspace.")
        require(workspace[request_at:request_at + 24]
                == struct.pack("<3Q", WORD(b"HRCFGQ01"), 17, 0),
                "The first query is not the original captured-source query.")
        require(struct.unpack_from("<Q", workspace, 8)[0] == 1
                and struct.unpack_from("<Q", workspace, 1024)[0] == len(name.encode()),
                "The live continuation lost its original name-length identity.")
        if initial_workspace <= 4096:
            require(any(row["return"] == GROW for row in records),
                    "The small-buffer control never exercised a resize.")
        return {"name": name, "version": version, "capabilities": capabilities,
                "initial_workspace": initial_workspace, "request": PIN(request),
                "turns": records, "complete_action": list(action)}
    finally:
        session.close()


def changed_identity(module, folder, name, version):
    request = wire(name, version, True)
    session = module.session(output_capacity=64, workspace_capacity=4096)
    try:
        code, output, workspace = session.invoke_raw(request)
        require(code == GROW and struct.unpack_from("<Q", workspace, 8)[0] == 101,
                "Identity control did not stop at the original live growth boundary.")
        session = enlarge(module, session, output, workspace)
        changed = wire(name + "x", version, True)
        before_output = ctypes.string_at(session._output, session.output_capacity)
        before_workspace = ctypes.string_at(session._workspace, session.workspace_capacity)
        code, after_output, after_workspace = session.invoke_raw(changed)
        require(code == INVALID and after_output == before_output and after_workspace == before_workspace,
                "A changed request identity was accepted or mutated the original complete state.")
        for label, raw in (("original-request", request), ("changed-request", changed),
                           ("output", after_output), ("workspace", after_workspace)):
            (folder / (label + ".bin")).write_bytes(raw)
        # Rejection must not destroy the valid original continuation.
        code, output, workspace = session.invoke_raw(request)
        require(code == CALL and struct.unpack_from("<Q", workspace, 1024)[0] == len(name.encode()),
                "The unchanged original request did not resume after rejection.")
        return {"name": name, "version": version, "changed_return": INVALID,
                "recovery_return": code, "rejected_complete_output": PIN(after_output),
                "rejected_complete_workspace": PIN(after_workspace), "request": PIN(request),
                "changed_request": PIN(changed)}
    finally:
        session.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "manifest", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    runtime, manifest = args.runtime.resolve(strict=True), args.manifest.resolve(strict=True)
    args.output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(runtime / "scripts"))
    from hia_native_loader import NativeModule
    manifest_raw = manifest.read_bytes()
    module = NativeModule(manifest, manifest_sha256=PIN(manifest_raw)["sha256"])
    current = (runtime / "native/public_hia_owner_gateway.hepta").read_bytes()
    require(module.source_path.read_bytes() == current, "The actual image is not the current complete gateway.")
    inputs = {
        str(Path(__file__).resolve().relative_to(runtime)): PIN(Path(__file__).read_bytes()),
        "scripts/hia_native_loader.py": PIN((runtime / "scripts/hia_native_loader.py").read_bytes()),
        "native/public_hia_owner_gateway.hepta": PIN(current),
        "native/public_hia_owner_gateway_composition.json":
            PIN((runtime / "native/public_hia_owner_gateway_composition.json").read_bytes()),
    }
    report = {"schema": "hepta.runtime.public-hia-owner.gateway-initial-growth.v1",
              "manifest": str(manifest), "manifest_identity": PIN(manifest_raw),
              "source_inputs": inputs, "cases": [], "identity_controls": []}
    try:
        for name in TOOLS:
            for version in (2, 3):
                for capabilities in (False, True):
                    for capacity in (0, 4096, 8192):
                        folder = args.output / ("case-" + str(len(report["cases"])))
                        folder.mkdir()
                        report["cases"].append(run_case(module, folder, name, version, capabilities, capacity))
                folder = args.output / ("identity-" + str(len(report["identity_controls"])))
                folder.mkdir()
                report["identity_controls"].append(changed_identity(module, folder, name, version))
        require(len(report["cases"]) == 132 and len(report["identity_controls"]) == 22,
                "The complete declared growth and identity domains were not executed.")
        require(manifest.read_bytes() == manifest_raw and module.source_path.read_bytes() == current,
                "The admitted image/source changed during execution.")
        for name, expected in inputs.items():
            require(PIN((runtime / name).read_bytes()) == expected, "A bound qualifier input changed.")
        report.update(status="ACTUAL_NATIVE_INITIAL_GROWTH_PASS", native_cases=154,
                      first_query_opcode=17, original_guard_domain_preserved=True,
                      input_and_guard_checks="complete original NativeModule checks on every invocation",
                      all_complete_buffers_retained=True, actual_configuration_reply_qualified=False,
                      public_stdio_qualified=False, actual_worker_qualified=False)
        (args.output / "report.json").write_bytes(ENCODE(report))
        print(json.dumps({key: report[key] for key in ("status", "native_cases", "first_query_opcode")},
                         sort_keys=True), flush=True)
    except BaseException as error:
        report.update(status="FAILED", error=repr(error))
        (args.output / "failure.json").write_bytes(ENCODE(report))
        raise
    finally:
        module.close()


if __name__ == "__main__":
    main()
