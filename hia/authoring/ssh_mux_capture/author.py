#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the active master/original-passenger asynchronous custody parent."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
SUPPORT = "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
IMPORT = "1b4d6de0115336311904226c2ed77f8579aaa1bb5515fa904050d42988a8d912"
FIELDS = """MAGIC GEN CONTEXT OWNER ROOT UID DEADLINE_SEC DEADLINE_NS NOW_SEC NOW_NS
PHASE SEQ EFFECT FLAGS PASSENGER PASSENGER_GEN PASS_DONE CANCEL_SENT MASTER_MODE
MASTER_SIZE MASTER_SEQ MASTER_EFFECT MASTER_PID MASTER_CHILD ROOT_DEVICE ROOT_INODE
ROOT_SIZE SOCKET_SIZE""".split()
PHASES = "POLL CANCEL DELAY MASTER_CALL MASTER_EFFECT FREEZE RELEASE COMPLETE RELEASED".split()
MAGIC = dict(REQUEST="HSPMQ001", ACK="HSPMA001", EFFECT="HSPME001", RESULT="HSPMR001", STATE="HSPMW001",
    MASTER_REQUEST="HSMOQ001", MASTER_ACK="HSMOA001", MASTER_EFFECT="HSMOE001", MASTER_RESULT="HSMOR001",
    PASS_RESULT="HSSRES01")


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
    support = ModuleType("ssh_mux_capture_source_support")
    exec(compile(support_raw, "source_support.py", "exec"), support.__dict__)
    pseudo = Path(__file__).with_name("owner.pseudo").read_bytes()
    constants = {key: int.from_bytes(value.encode(), "little") for key, value in MAGIC.items()}
    constants.update({"W_" + key: index * 8 for index, key in enumerate(FIELDS)})
    constants.update({"P_" + key: index for index, key in enumerate(PHASES, 1)})
    constants.update(W_PASS_RESULT=512, W_MASTER=1024, W_READY=1536,
        SHORT=0xFFFFFFFE, INVALID=0xFFFFFFFF, WAIT=0xFFFFFFDF, MAXIMUM=0xFFFFFFFFFFFFFFFF)
    raw, aliases, proof = support.compile_new(support.tools(args.hepta), source,
        dict(read64="f4", get="f5", put="f6"), pseudo.decode(), constants, "runtime_ssh_mux_capture_owner")
    children = {name: PIN((root / name).read_bytes()) for name in
        ("native/ssh_master_owner.hepta", "native/ssh_passenger_child.hepta", "native/ssh_capture_future.hepta")}
    proof.update(schema="hepta.runtime.ssh-mux-capture.owner.author.v1", aliases=aliases,
        author=PIN(Path(__file__).read_bytes()), pseudo=PIN(pseudo), source_support=PIN(support_raw),
        constants=constants, children=children,
        original_sources={name: PIN((root / name).read_bytes()) for name in
            ("src/mcp/runtime/ssh_direct_master.rs", "src/mcp/runtime/ssh_direct.rs")},
        entry_requires_authenticated_master_and_original_passenger=True,
        original_passenger_raw_owner_result_required_before_master_retire=True,
        result_borrows_original_passenger_until_explicit_release=True,
        runtime_python_required=False, runtime_rust_required=False, actual_native_qualified=False,
        setup_and_passenger_submission_integrated=False, original_cancel_before_queue_bound=False,
        complete_master_passenger_composition=False, public_async_integrated=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    (out / "ssh_mux_capture_owner.hepta").write_bytes(raw)
    (out / "ssh_mux_capture_owner_composition.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")}))


if __name__ == "__main__":
    main()
