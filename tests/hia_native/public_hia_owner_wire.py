#!/usr/bin/env python3
"""Qualify exact raw-line metadata and preserve the whole original relay domain.

The leaf is a deliberately bounded result fixture. This verifies native registry
admission, complete continuation buffers and exact forwarded bytes; public stdio
and actual Worker business have separate qualifications.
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
PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
ENCODE = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
WORD = lambda raw: int.from_bytes(raw, "little")
GROW, CALL, INVALID, CANCELLED = 0xFFFFFFD0, 0xFFFFFFF0, 0xFFFFFFFF, 0xFFFFFFF7
PRIOR_SOURCE = "940dd585a1fc200ab5dd93ec16c0ef88b73a4f038ec2954a4672a5a3b33811c7"
CATALOG_SOURCE = "d150e2a180b9faaccb8f10414cbc83c9b3278efa39802c2e65123d0056c125fd"
WIRE_ERROR = b'{"code":-32602,"message":"HIA native wire admission refused"}'
UNKNOWN = b'{"code":-32602,"message":"Unknown tool"}'


def require(value, message):
    if not value:
        raise AssertionError(message)


def packet(name, version, capabilities, raw_size=None):
    args = b'{"retained_argument":[0,true,"value"]}'
    caps = b'{"experimental":{"wire_identity":{"marker":"retained"}}}' if capabilities else b""
    name = name.encode()
    result = struct.pack("<6Q", WORD(b"HRLYRQ01"), version, len(args), int(capabilities),
                         len(caps), len(name)) + args + caps + name
    return result if raw_size is None else result + struct.pack("<Q", raw_size)


def frame(policy, payload, error=False):
    return struct.pack("<8Q", WORD(b"HRTCRS01"), int(error), 0, policy, 64,
                       len(payload), 0, 0) + payload


def enlarge(module, session, output, workspace):
    magic, kind, required, reserved = struct.unpack_from("<4Q", output)
    require(magic == WORD(b"HGRWS002") and kind in (1, 2) and required and reserved == 0,
            "Original complete growth header differs.")
    wc, oc = session.workspace_capacity, session.output_capacity
    if kind == 1:
        require(required > wc, "Workspace growth is not increasing.")
        while wc < required:
            wc = max(4096, wc * 2)
    else:
        require(required > oc, "Output growth is not increasing.")
        while oc < required:
            oc = max(4096, oc * 2)
    grown = module.session(output_capacity=oc, workspace_capacity=wc)
    ctypes.memmove(grown._workspace, workspace, len(workspace))
    ctypes.memmove(grown._output, output, len(output))
    require(ctypes.string_at(grown._workspace, len(workspace)) == workspace and
            ctypes.string_at(grown._output, len(output)) == output,
            "Growth failed to preserve complete mutable buffers.")
    session.close()
    return grown


def deliver(session, workspace, payload, raw_return=64):
    action = struct.unpack_from("<14Q", workspace, 256)
    require(action[0] == WORD(b"HRLYAC01") and action[3] == 0 and action[8:] == (0,) * 6,
            "Fresh original complete action frame differs.")
    require(action[4] + action[5] <= len(workspace) and action[6] + action[7] <= len(workspace),
            "An owned span leaves the complete workspace.")
    require(len(payload) <= action[7], "Fixture response needs an explicit child output resize.")
    if payload:
        ctypes.memmove(ctypes.addressof(session._workspace) + action[6], payload, len(payload))
    for offset, value in ((64, action[1]), (72, raw_return), (96, len(payload))):
        struct.pack_into("<Q", session._workspace, 256 + offset, value)
    return action


def complete(module, request, expected, owner, initial_workspace, expected_leaf=None,
             compare_module=None, cancel=False):
    sessions = [module.session(output_capacity=64, workspace_capacity=initial_workspace)]
    if compare_module:
        sessions.append(compare_module.session(output_capacity=64, workspace_capacity=initial_workspace))
    records, calls = [], 0
    try:
        for turn in range(24):
            snapshots = [session.invoke_raw(request) for session in sessions]
            if len(snapshots) == 2:
                require(snapshots[0] == snapshots[1],
                        "A complete original return/output/workspace buffer changed.")
            code, output, workspace = snapshots[0]
            records.append({"return": code, "output": PIN(output), "workspace": PIN(workspace)})
            if code == GROW:
                for i, session in enumerate(sessions):
                    sessions[i] = enlarge(module if i == 0 else compare_module, session,
                                          snapshots[i][1], snapshots[i][2])
                continue
            if code == CALL:
                calls += 1
                require(calls == 1 and owner is not None, "Unexpected leaf invocation.")
                action = struct.unpack_from("<14Q", workspace, 256)
                require(action[2] == owner and workspace[action[4]:action[4] + action[5]] == expected_leaf,
                        "Normalized leaf request differs in any complete byte.")
                # The fixture uses a valid 64-byte envelope and no payload, so it
                # fits the original child reserve. All actual result semantics
                # are exercised by the separate complete public stdio gates.
                for i, session in enumerate(sessions):
                    deliver(session, snapshots[i][2], b"" if cancel else expected,
                            CANCELLED if cancel else 64)
                continue
            require(code == (CANCELLED if cancel else 64), "Native relay did not terminate.")
            if cancel:
                require(calls == 1 and struct.unpack_from("<Q", workspace, 8)[0] == 0,
                        "Owned cancellation did not clear the live continuation.")
            else:
                require(output[:len(expected)] == expected, "The complete result frame differs.")
            require(calls == int(owner is not None), "The selected leaf invocation count differs.")
            return {"turns": records, "leaf_calls": calls, "complete_original_buffers_equal": bool(compare_module)}
        raise AssertionError("The native relay did not reach a terminal boundary.")
    finally:
        for session in sessions:
            session.close()


def malformed(module, request):
    session = module.session(output_capacity=256, workspace_capacity=8192)
    try:
        code, output, workspace = session.invoke_raw(request)
        require(code == INVALID, "Malformed successor metadata was admitted.")
        return {"request": PIN(request), "return": code, "output": PIN(output), "workspace": PIN(workspace)}
    finally:
        session.close()


def identity(module, name, version, raw_size):
    request = packet(name, version, True, raw_size)
    session = module.session(output_capacity=64, workspace_capacity=4096)
    try:
        code, output, workspace = session.invoke_raw(request)
        require(code == GROW and struct.unpack_from("<Q", workspace, 8)[0] == 101,
                "Metadata identity control did not stop at the live growth boundary.")
        session = enlarge(module, session, output, workspace)
        changed = request[:-8] + struct.pack("<Q", raw_size + 1)
        before = (ctypes.string_at(session._output, session.output_capacity),
                  ctypes.string_at(session._workspace, session.workspace_capacity))
        code, output, workspace = session.invoke_raw(changed)
        require(code == INVALID and (output, workspace) == before,
                "Changed raw-line metadata mutated or resumed a live original request.")
        code, output, workspace = session.invoke_raw(request)
        require(code == CALL, "Original metadata did not recover after exact rejection.")
        return {"name": name, "version": version, "raw_size": raw_size, "request": PIN(request),
                "changed_request": PIN(changed), "complete_unchanged_output": PIN(before[0]),
                "complete_unchanged_workspace": PIN(before[1]), "recovery_return": code}
    finally:
        session.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "prior-registry", "registry", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    args.output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_loader import NativeModule
    old_raw, new_raw = args.prior_registry.read_bytes(), args.registry.read_bytes()
    old = NativeModule(args.prior_registry, manifest_sha256=PIN(old_raw)["sha256"])
    new = NativeModule(args.registry, manifest_sha256=PIN(new_raw)["sha256"])
    require(PIN(old.source_path.read_bytes())["sha256"] == PRIOR_SOURCE,
            "The complete original relay source differs.")
    current = (root / "native/public_hia_owner_registry.hepta").read_bytes()
    require(new.source_path.read_bytes() == current, "The actual native source is not current.")
    catalog_raw = (root / "tests/hia_native/catalog_policy_ci/source/catalog-input.json").read_bytes()
    require(PIN(catalog_raw)["sha256"] == CATALOG_SOURCE, "The whole original 136-name catalog differs.")
    names = [row["name"] for row in json.loads(catalog_raw)]
    require(len(names) == len(set(names)) == 136, "Original tool domain differs.")
    registry = json.loads((root / "authoring/public_hia_owner/registry_owners.json").read_bytes())
    owners = {name: row["local"] for row in registry["slots"] for name in row["names"]}
    report = {"schema": "hepta.runtime.public-hia-owner.original-wire-native.v1",
              "prior_manifest": PIN(old_raw), "current_manifest": PIN(new_raw),
              "catalog": PIN(catalog_raw), "legacy_cases": [], "metadata_cases": [],
              "identity_controls": [], "malformed_controls": [], "cancellation_controls": []}
    try:
        unknown_names = ["unregistered_tool", "hia_describe_extra", "hia_describ", "HIA_DESCRIBE", "工具"]
        for name in names + unknown_names:
            for version in (2, 3):
                for caps in (False, True):
                    for workspace in (0, 4096, 8192):
                        request = packet(name, version, caps)
                        owner = owners.get(name)
                        expected = frame(version - 1, b"" if owner is not None else UNKNOWN, owner is None)
                        row = complete(new, request, expected, owner, workspace, request if owner is not None else None, old)
                        report["legacy_cases"].append(dict(name=name, version=version, capabilities=caps,
                                                          initial_workspace=workspace, request=PIN(request), **row))
        for name in names + unknown_names:
            for version in (4, 5):
                for raw_size in (8388607, 8388608, 8388609):
                    for caps in (False, True):
                        request = packet(name, version, caps, raw_size)
                        owner = owners.get(name)
                        refused = owner == 0 and raw_size > 8388608
                        payload = WIRE_ERROR if refused else UNKNOWN if owner is None else b""
                        expected = frame(version - 3, payload, refused or owner is None)
                        routed_owner = None if refused else owner
                        leaf = packet(name, version - 2, caps) if routed_owner is not None else None
                        row = complete(new, request, expected, routed_owner, 0, leaf)
                        report["metadata_cases"].append(dict(name=name, version=version, raw_size=raw_size,
                                                            capabilities=caps, request=PIN(request), **row))
        for name in ("hia_describe", "weight_continuation_certificate"):
            for version in (4, 5):
                owner = owners[name]
                request = packet(name, version, True, 134217696)
                refused = owner == 0
                expected = frame(version - 3, WIRE_ERROR if refused else b"", refused)
                row = complete(new, request, expected, None if refused else owner, 4096,
                               None if refused else packet(name, version - 2, True))
                report["metadata_cases"].append(dict(name=name, version=version, raw_size=134217696,
                                                    capabilities=True, request=PIN(request), **row))
                report["identity_controls"].append(identity(new, name, version, 8388608))
                request = packet(name, version, True, 8388608)
                row = complete(new, request, frame(version - 3, b""), owner, 0,
                               packet(name, version - 2, True), cancel=True)
                report["cancellation_controls"].append(dict(name=name, version=version, **row))
        valid = packet("hia_describe", 4, True, 8388608)
        malformed_requests = [valid[:n] for n in range(48)]
        for offset, values in ((8, (0, 1, 6, (1 << 64) - 1)), (16, ((1 << 64) - 1,)),
                               (24, (2,)), (32, ((1 << 64) - 1,)), (40, (0, 129, (1 << 64) - 1))):
            for value in values:
                changed = bytearray(valid);struct.pack_into("<Q", changed, offset, value)
                malformed_requests.append(bytes(changed))
        malformed_requests += [valid[:-1], valid[:-8], valid + b"x", valid[:-8] + bytes(8)]
        for request in malformed_requests:
            report["malformed_controls"].append(malformed(new, request))
        require(len(report["legacy_cases"]) == 1692 and len(report["metadata_cases"]) == 1696,
                "Complete declared old and new case domains did not execute.")
        require(args.prior_registry.read_bytes() == old_raw and args.registry.read_bytes() == new_raw
                and (root / "native/public_hia_owner_registry.hepta").read_bytes() == current,
                "An admitted native input changed during qualification.")
        report.update(status="ACTUAL_NATIVE_ORIGINAL_WIRE_AND_METADATA_PASS",
                      original_leaf_header_bytes=48, original_leaf_versions=[2, 3],
                      metadata_versions=[4, 5], original_hia_raw_limit=8388608,
                      complete_legacy_buffers_equal=True, business_fixture=True,
                      public_stdio_qualified=False, actual_worker_qualified=False)
        (args.output / "report.json").write_bytes(ENCODE(report))
        print(json.dumps({key: (len(value) if isinstance(value, list) else value)
                          for key, value in report.items() if key.endswith("_cases")
                          or key.endswith("_controls") or key == "status"}), flush=True)
    except BaseException as error:
        report.update(status="FAILED", error=repr(error))
        (args.output / "failure.json").write_bytes(ENCODE(report))
        raise
    finally:
        old.close();new.close()


if __name__ == "__main__":
    main()
