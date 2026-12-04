#!/usr/bin/env python3
"""Preserve the complete original private empty-modern-capabilities rejection.

The public normalized empty capability representation is covered by actual stdio
tests. These two real native calls retain the old raw-descriptor profile and
compare every return, input guard, output byte and all 192 MiB of state.
"""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import sys

PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
WORD = lambda raw: int.from_bytes(raw, "little")
PRIOR_SOURCE = "d88d943ad17ffca11148dc7dea8e9ca48e24c038b6a8828bacfb920158ed3891"


def require(value, message):
    if not value:
        raise AssertionError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "prior-policy", "policy", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    args.output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_loader import NativeModule
    old_raw, new_raw = args.prior_policy.read_bytes(), args.policy.read_bytes()
    old = NativeModule(args.prior_policy, manifest_sha256=PIN(old_raw)["sha256"])
    new = NativeModule(args.policy, manifest_sha256=PIN(new_raw)["sha256"])
    require(PIN(old.source_path.read_bytes())["sha256"] == PRIOR_SOURCE,
            "The whole original direct-descriptor policy source differs.")
    source = (root / "native/public_hia_owner_hub.hepta").read_bytes()
    require(new.source_path.read_bytes() == source, "The qualified current policy differs.")
    records = []
    try:
        for name in (b"hia_describe", b"hia_rollback"):
            public = struct.pack("<6Q", WORD(b"HRLYRQ01"), 3, 2, 0, 0, len(name)) + b"{}" + name
            config, path = b"{}", b"/private-original-rejection"
            request = struct.pack("<12Q", WORD(b"HRLYHQ01"), 1, len(public), len(config), len(path),
                                  3, 4, 1, 0, 0, 0, 0) + public + config + path
            (args.output / (name.decode() + ".request.bin")).write_bytes(request)
            original = None
            for module in (old, new):
                session = module.session(output_capacity=128, workspace_capacity=192 << 20)
                try:
                    ctypes.memset(session._output, 0xA5, session.output_capacity)
                    struct.pack_into("<Q", session._workspace, 32768, 1)
                    returned = session.invoke_raw(request)
                    require(returned[0] == 0xFFFFFFFF and returned[1] == b"\xa5" * 128,
                            "Original private empty-modern input was admitted or wrote output.")
                    if original is None:
                        original = returned
                    else:
                        require(returned == original, "The complete original private state changed.")
                finally:
                    session.close()
            records.append({"name": name.decode(), "request": PIN(request), "return": original[0],
                            "complete_output": PIN(original[1]), "complete_workspace": PIN(original[2])})
        require(args.prior_policy.read_bytes() == old_raw and args.policy.read_bytes() == new_raw and
                (root / "native/public_hia_owner_hub.hepta").read_bytes() == source,
                "A complete native qualification input changed.")
        report = {"schema": "hepta.runtime.public-hia-owner.original-empty-capabilities.v1", "status": "PASS",
                  "prior_manifest": PIN(old_raw), "current_manifest": PIN(new_raw), "cases": records,
                  "complete_original_return_and_buffers_equal": True,
                  "public_empty_capabilities_qualified_here": False, "actual_worker_qualified": False}
        (args.output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(json.dumps({"status": "PASS", "cases": len(records), "complete_state_bytes": 192 << 20}), flush=True)
    finally:
        old.close();new.close()


if __name__ == "__main__":
    main()
