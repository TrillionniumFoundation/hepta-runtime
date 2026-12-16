# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Install into a new qualified34 crate COPY only. Zero build/native/H/config calls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def need(ok, message):
    if not ok:
        raise ValueError(message)


def read(path, pin):
    need(path.is_file() and not path.is_symlink(), "real source")
    raw = path.read_bytes()
    need(len(raw) <= 2 * 1024 * 1024 and pin == {"bytes": len(raw), "sha256": sha(raw)}, "whole source pin")
    return raw


def write(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            n = os.write(fd, view)
            need(n > 0, "complete write")
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)
    d = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(d)
    finally:
        os.close(d)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--isolated-crate", required=True, type=Path)
    ap.add_argument("--source", required=True, type=Path)
    ap.add_argument("--spec-sha256", required=True)
    args = ap.parse_args()
    crate, source = args.isolated_crate, args.source
    need(crate.is_absolute() and crate.resolve() == crate and
         any(p.name.startswith("wsp_f64_native_chain_bridge_") for p in crate.parents), "new task copy only")
    raw = (source / "INSTALL_SPEC.json").read_bytes()
    need(sha(raw) == args.spec_sha256, "whole install contract")
    spec = json.loads(raw)
    head = subprocess.run(["git", "-C", str(crate), "rev-parse", "HEAD"], check=True,
                          capture_output=True, timeout=5).stdout.decode().strip()
    need(head == spec["working_base"], "fixed checkout")
    for item in spec["base_pins"]:
        read(crate / item["path"], item["pin"])
    module = (crate / "src/mcp/mod.rs").read_text()
    need("pub mod wsp_domain_owner;" in module.splitlines(), "existing isolated module exposure")
    contract = (crate / "src/mcp/wsp_domain_owner/owner_contract.rs").read_bytes()
    imported = b"use rmcp::schemars;\n"
    need(contract.count(imported) == 1, "qualified rmcp schema compatibility import")
    stripped = contract.replace(imported, b"")
    need({"bytes": len(stripped), "sha256": sha(stripped)} == spec["owner_contract_before_import"], "original owner contract unchanged")
    prepared = {}
    for item in spec["new_files"]:
        rel = Path(item["target"])
        need(not rel.is_absolute() and ".." not in rel.parts and not (crate / rel).exists(), "new targets absent")
        prepared[item["target"]] = read(source / item["source"], item["pin"])
    old_core = read(crate / spec["core_target"], spec["core_before"])
    new_core = read(source / spec["core_source"], spec["core_after"])
    old_mod = read(crate / spec["module_target"], spec["module_before"])
    need(b"f64_native_chain" not in old_mod, "namespace absent")
    new_mod = old_mod + b"\n// Isolated operator experiment; no MCP enable or production owner.\npub mod f64_native_chain;\n"
    # Every input/destination is checked before changing this independent COPY.
    claim = crate / ".wsp-f64-bridge-install-v1"
    claim.mkdir(mode=0o700, exist_ok=False)
    write(claim / "CORE.original.rs", old_core)
    write(claim / "MOD.original.rs", old_mod)
    for target, data in prepared.items():
        path = crate / target
        path.parent.mkdir(parents=True, exist_ok=True)
        need(path.parent.resolve() == path.parent, "real new parent")
        write(path, data)
    for target, before, after in ((spec["core_target"], old_core, new_core),
                                  (spec["module_target"], old_mod, new_mod)):
        path = crate / target
        need(path.read_bytes() == before, "isolated original unchanged")
        tmp = path.with_name(path.name + ".wsp-f64-new")
        write(tmp, after)
        os.replace(tmp, path)
        d = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(d)
        finally:
            os.close(d)
    records = []
    for target, expected in list(prepared.items()) + [(spec["core_target"], new_core), (spec["module_target"], new_mod)]:
        actual = (crate / target).read_bytes()
        need(actual == expected, "whole installed readback")
        records.append({"path": target, "bytes": len(actual), "sha256": sha(actual)})
    result = {"schema": "wsp-f64-isolated-source-install.v1", "status": "SOURCE_INSTALLED_NOT_COMPILED",
              "head": head, "files": records, "native_calls": 0, "model_calls": 0,
              "MCP_registration": False, "production_changes": False}
    out = json.dumps(result, sort_keys=True, indent=2).encode() + b"\n"
    write(claim / "RESULTS.json", out)
    print(json.dumps({"status": result["status"], "files": len(records), "result_sha256": sha(out)}))


if __name__ == "__main__":
    main()
