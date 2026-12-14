#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the native master parent; child effects remain explicit capabilities."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
SUPPORT = "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
IMPORT = "1b4d6de0115336311904226c2ed77f8579aaa1bb5515fa904050d42988a8d912"
MAGIC = dict(REQUEST="HSMOQ001", ACK="HSMOA001", EFFECT="HSMOE001", RESULT="HSMOR001",
    STATE="HSMO0001", ROOT_REQUEST="HSMRQ001", ROOT_RESULT="HSMRR001",
    WIRE_REQUEST="HSMXQ001", WIRE_RESULT="HSMXR001", COMMAND="HSDCMD01", SPAWN_RESULT="HSMPS001",
    CONTROL_REQUEST="HSMCQ001", CONTROL_ACK="HSMCA001", CONTROL_EFFECT="HSMCE001",
    CONTROL_RESULT="HSMCR001", CONTROL_ABANDON="HSMCD001", GROUP_REQUEST="HSGCQ001", GROUP_RESULT="HSGCR001")
FIELDS = """MAGIC GEN PHASE SEQ EFFECT CONTEXT OWNER ROOT_CAP UID DEADLINE_SEC DEADLINE_NS
NOW_SEC NOW_NS CANCEL STOP TEMP_LEN TARGET_LEN ENV_LEN ENV_COUNT PID CHILD STDERR PIDFD SPAWNED
REAPED RELEASED DIAG_BYTES DIAG_STATE DIAG_ERRNO PRIMARY PRIMARY_ERRNO CLEAN_FLAGS GROUP_REASON
GROUP_ERRNO RELEASE_ERRNO ROOT_REASON ROOT_ERRNO DRAIN_SEC DRAIN_NS CONTROL_KIND CONTROL_LEN
CONTROL_REASON CONTROL_ERRNO MODE ROOT_OWNERSHIP ROOT_LEN SOCKET_LEN ROOT_DEV ROOT_INO READY
CANCEL_PASSENGER DATA_SIZE WIRE_SIZE ABANDONING ISOLATED""".split()
PHASES = """ROOT_PREPARE WIRE SPAWN CONTROL CONTROL_SYSCALL DIAG CLOSE_DIAG GROUP RELEASE
WAIT_DRAIN ROOT_REMOVE CLOSE_PIDFD ACTIVE COMPLETE""".split()
ERRORS = "DEADLINE ROOT WIRE SPAWN CANCEL STOP DIAG_ENDED DIAG_FAILED CONTROL".split()
CHILDREN = dict(root="c971bb08ef8525e04fa1d93f6ab2fb2b55d8549d6cb61364947e43287e10b501",
    wire="9ed1fb5330a46cfa43c09c3eecbb599831b37042416103c3f6c2616ee2f966fa",
    control="f8cf967dbe2415c86632f059af0df63b20ed948d0979cb28ff14dc95466f4ea7",
    group="bccd50475b549c292b3df8b64933c0094a6d727cc3813937b3faa40c1f20809a")


def constants():
    result = dict(SHORT=0xFFFFFFFE, INVALID=0xFFFFFFFF, WAIT=0xFFFFFFDF, MAXIMUM=0xFFFFFFFFFFFFFFFF)
    result.update({key: int.from_bytes(value.encode(), "little") for key, value in MAGIC.items()})
    result.update({"W_" + key: index * 8 for index, key in enumerate(FIELDS)})
    result.update(W_ROOT_RESULT=512, W_CONTROL_PENDING=1024, W_CONTROL_INPUT=2048, W_DATA=32768)
    result.update({"P_" + key: index for index, key in enumerate(PHASES, 1)})
    result.update({"E_" + key: index for index, key in enumerate(ERRORS, 1)})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, out = args.runtime.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    support_raw = (root / "authoring/public_publication_v1/source_support.py").read_bytes()
    assert PIN(support_raw)["sha256"] == SUPPORT
    support = ModuleType("ssh_master_owner_source_support")
    exec(compile(support_raw, "source_support.py", "exec"), support.__dict__)
    source = (root / "native/ssh_capture_future.hepta").read_bytes()
    assert PIN(source)["sha256"] == IMPORT
    children = {}
    for name, expected in CHILDREN.items():
        path = "native/ssh_" + ("original_group" if name == "group" else "master_" + name) + ".hepta"
        children[path] = PIN((root / path).read_bytes())
        assert children[path]["sha256"] == expected, path
    pseudo = Path(__file__).with_name("owner.pseudo").read_bytes()
    const = constants()
    raw, aliases, proof = support.compile_new(support.tools(args.hepta), source,
        dict(read64="f4", get="f5", put="f6"), pseudo.decode(), const, "runtime_ssh_master_owner")
    proof.update(schema="hepta.runtime.ssh-master-owner.author.v1", aliases=aliases,
        author=PIN(Path(__file__).read_bytes()), pseudo=PIN(pseudo), source_support=PIN(support_raw),
        constants=const, children=children,
        original_sources={path: PIN((root / path).read_bytes()) for path in
            ("src/mcp/runtime/ssh_direct_master.rs", "src/mcp/runtime/ssh_direct.rs")},
        runtime_python_required=False, runtime_rust_required=False, actual_native_qualified=False,
        complete_master_passenger_composition=False, endpoint_singleflight_integrated=False,
        public_entry_integrated=False, current_unix_master_transport_qualified=False,
        public_route_qualified=False, production_activated=False)
    (out / "ssh_master_owner.hepta").write_bytes(raw)
    (out / "ssh_master_owner_composition.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")}))


if __name__ == "__main__":
    main()
