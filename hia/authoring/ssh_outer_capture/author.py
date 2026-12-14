#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author whole-master reply projection for the unchanged HIA caller future."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
SUPPORT = "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
IMPORT = "1b4d6de0115336311904226c2ed77f8579aaa1bb5515fa904050d42988a8d912"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, out = args.runtime.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    support_raw = (root / "authoring/public_publication_v1/source_support.py").read_bytes()
    source = (root / "native/ssh_capture_future.hepta").read_bytes()
    assert PIN(support_raw)["sha256"] == SUPPORT and PIN(source)["sha256"] == IMPORT
    support = ModuleType("ssh_outer_capture_source_support")
    exec(compile(support_raw, "source_support.py", "exec"), support.__dict__)
    pseudo = Path(__file__).with_name("reply.pseudo").read_bytes()
    constants = {key: int.from_bytes(value.encode(), "little") for key, value in
        dict(REQUEST="HOCQ0001", PARENT="HSPMR001", MASTER="HSMOR001",
             PASS_RESULT="HSSRES01", CONTEXT="HOCXR001").items()}
    constants.update(SHORT=0xFFFFFFFE, INVALID=0xFFFFFFFF, MAXIMUM=0xFFFFFFFFFFFFFFFF)
    raw, aliases, proof = support.compile_new(support.tools(args.hepta), source,
        dict(read64="f4", put="f6"), pseudo.decode(), constants, "runtime_ssh_outer_capture_reply")
    proof.update(schema="hepta.runtime.ssh-outer-capture-reply.author.v1", aliases=aliases,
        author=PIN(Path(__file__).read_bytes()), pseudo=PIN(pseudo), source_support=PIN(support_raw),
        constants=constants, bound_inputs={name: PIN((root / name).read_bytes()) for name in
            ("native/ssh_mux_capture_owner.hepta", "native/ssh_master_owner.hepta",
             "native/ssh_request_admission.hepta", "native/ssh_capture_future.hepta",
             "authoring/ssh_mux_capture/owner.pseudo", "authoring/ssh_master_lifecycle/owner.pseudo",
             "src/mcp/runtime/ssh_direct.rs", "src/mcp/runtime/ssh_direct_master.rs")},
        projection_requires_whole_owner_terminal=True, raw_passenger_alone_is_not_owner_reply=True,
        primary_passenger_error_preserved=True, master_error_context_preserved=True,
        original_future_policy_changed=False, original_deadline_not_renewed=True,
        runtime_python_required=False, runtime_rust_required=False,
        actual_native_qualified=False, whole_master_outer_future_integrated=False,
        public_async_integrated=False, public_route_qualified=False, production_activated=False)
    (out / "ssh_outer_capture_reply.hepta").write_bytes(raw)
    (out / "ssh_outer_capture_reply_composition.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")}))


if __name__ == "__main__":
    main()
