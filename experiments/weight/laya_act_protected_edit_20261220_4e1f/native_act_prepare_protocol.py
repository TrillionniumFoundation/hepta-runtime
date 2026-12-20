#!/usr/bin/env python3
"""Freeze real installation/file hashes for the bounded existing-owner driver.

Only creates the small protocol. Does not execute the owner or create its state.
Stage the unchanged original SOURCE_BINDINGS.json beside the private inputs.
"""
import argparse
import importlib.util
from pathlib import Path
import json
import os


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("driver", "root", "owner", "qualification", "profile", "kernel", "source", "candidate", "source-binding", "protocol", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    os.umask(0o077)
    spec = importlib.util.spec_from_file_location("native_act_driver", a.driver)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    def pin(path):
        path = path.absolute()
        return {"path": str(path), "sha256": module.sha(module.regular(path, 128 * 1024 * 1024))}
    source, candidate = module.regular(a.source.absolute(), 16384), module.regular(a.candidate.absolute(), 16384)
    _, factors = module.changes(source, candidate)
    protocol = {"schema": "hepta.laya-act.native-four-call-protocol.v1",
                "driver_sha256": pin(a.driver)["sha256"],
                "owner": pin(a.owner), "owner_qualification": pin(a.qualification),
                "profile": pin(a.profile), "kernel": pin(a.kernel),
                "source": pin(a.source), "candidate": pin(a.candidate),
                "original_source_binding": pin(a.source_binding),
                "allowed_output_parent": str(a.root.resolve(strict=True)),
                "output_directory": str(a.output.absolute()),
                "maximum_owner_calls": 4, "per_call_timeout_seconds": 20,
                "scope": "One already-validated actual ACT candidate; original Rust/HIA owner transport only",
                "quality_admission": False}
    module.need(protocol["original_source_binding"]["sha256"] == module.CODE_BINDING_SHA, "original source binding hash")
    q = module.decoded(module.regular(a.qualification.absolute(), 65536))
    module.need(q.get("ok") is True and q.get("owner_calls") == 12 and q.get("owner_sha256") == protocol["owner"]["sha256"], "completed twelve-call qualification")
    profile = module.decoded(module.regular(a.profile.absolute(), 65536))
    module.need(profile["kernel_sha256"] == protocol["kernel"]["sha256"], "profile kernel identity")
    module.need(a.output.absolute().parent == a.root.resolve(strict=True), "output must be one child of isolated root")
    module.need(not a.output.exists(), "output already exists")
    protocol["identity"] = module.identity(protocol, factors)
    report = module.write_new(a.protocol.absolute(), protocol)
    print(json.dumps({"protocol": str(a.protocol.absolute()), **report, "driver_sha256": protocol["driver_sha256"],
                      "owner_calls": 0, "quality_admission": False, "identity": protocol["identity"]}, sort_keys=True))


if __name__ == "__main__":
    main()
