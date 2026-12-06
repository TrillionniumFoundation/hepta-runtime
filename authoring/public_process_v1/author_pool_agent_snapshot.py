#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author complete original SSH agent lookup authority and timer provenance."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE = Path(__file__).resolve().parent
PINS = {
    "authoring/public_publication_v1/source_support.py": "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/extract_body_adapter.hepta": "eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964",
    "native/extract_body_adapter_composition.json": "15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b",
    "src/mcp/runtime/ssh_observation_profile.rs": "5ed536fbbc748b4f76095fb17614a053d25070bdd6f32ea728e03cad851f7b82",
    "authoring/public_process_v1/pool_profile_policy.pseudo": "e06dfc93f19006e714ffc6dea67c9419889d4ed8863e32c26081d12d45e55826",
}
AUTHORITY_PINS = {
    "std/os/unix/net/addr.rs": "07465ce60fb1d6b646d638b9d2645907197914042140359d7532a3d2d9dd00c2",
    "std/io/error.rs": "2b819a8de1ded4b90133bb8d72e3187b849513fad324ed800e32d1eb831b3c82",
    "std/os/unix/net/stream.rs": "aaeb8a11bc9ad71cca92fe33717795198beb58b0ccd27544482605fb8b678dcd",
    "std/sys/net/connection/socket/unix.rs": "0a196515a392a124277b9d5f13e7585e8d3a79beb223f10192d901440c118fd0",
    "mio-1.2.3/src/sys/unix/net.rs": "1d085c2125333474fbf2f50f7391b1cf40a2a7593980cc2a3dc7ee10df8a269c",
    "mio-1.2.3/src/sys/unix/uds/stream.rs": "4b0ec759a550b65ce396bb19b9593fce4ea57576d5d91c3cab9f743ecc6defd8",
    "mio-1.2.3/src/net/uds/stream.rs": "c9b59ec4f45984311d3c77264e6d26a76578fef5515e7175de9c24fd3eff8cf5",
    "mio-1.2.3/src/io_source.rs": "4d719ec26a4d8cf59a59bf5a6a5477f0341527089aa5df433848424c6b4b3797",
    "tokio-1.53.3/src/net/unix/stream.rs": "a8c79acf19c29cceeacea03354c0d642d97ded1c7a7e5409a3e6084bc4130aeb",
    "tokio-1.53.3/src/io/poll_evented.rs": "334619a06d840de8d5d7037bee6d6f48accf5e8e1252460841637a512fa233f8",
    "tokio-1.53.3/src/io/util/read_exact.rs": "fce472d60df0d4e96ece7c02cfffe421f009acd4b77f4b4391a18f8b9376465a",
    "tokio-1.53.3/src/io/util/write_all.rs": "70dd0ce0777cbaf5570843e186fdfb01f3df347b36c17a1df34e085512e7a591",
    "tokio-1.53.3/src/runtime/io/registration.rs": "ea9eb6c671ddd5e82dc7b7126776d8a246f1dd25a961852d40f44c420a9d2a63",
    "tokio-1.53.3/src/runtime/io/scheduled_io.rs": "f7303b8a2164aa8fa24405f071043e2e8a0009419f4eb50b1f2abcfd57fc7389",
    "tokio-1.53.3/src/task/coop/mod.rs": "e6efc19435559c8621d30aab8e37e0ad652857f8eefc170f73bf8dac653729de",
    "tokio-1.53.3/src/time/timeout.rs": "5b1b20cb77de63fb5071b696ac644706a9749e0aeb6dbea57220834cba6dc953",
    "tokio-1.53.3/src/time/error.rs": "48dee729b01f8fe1eeea99b516ce99b76733c01e49e788b3764ab478acef1837",
}
ERRORS = (
    "path must be shorter than SUN_LEN",
    "observation Unix peer identity unavailable",
    "observation SSH agent peer is not account-owned",
    "write zero",
    "early eof",
    "observation SSH agent socket changed",
    "observation SSH agent frame bound",
    "observation SSH agent deadline: deadline has elapsed",
)
PHASES = (
    "P_PRE_UID", "P_PRE_STAMP", "P_SOCKET", "P_CONNECT", "P_READY_CONNECT",
    "P_CONNECT_ERROR", "P_PEER", "P_PEER_UID", "P_READY_WRITE", "P_WRITE",
    "P_READY_LENGTH", "P_READ_LENGTH", "P_READY_BODY", "P_READ_BODY",
    "P_IDENTITIES", "P_SHA_INIT", "P_SHA_UPDATE", "P_SHA_FINAL", "P_POST_UID",
    "P_POST_STAMP", "P_ERRNO", "P_CLOSE", "P_TIMER", "P_WAIT", "P_TERMINAL",
)

def error_functions():
    branches = ["def error_text(o:mutbuf,at:u64,code:u64) -> u64:"]
    functions = []
    for i, message in enumerate(ERRORS, 1):
        data = message.encode()
        body = [f"def literal_error_{i}(o:mutbuf,at:u64) -> u64:"]
        at = 0
        while at + 8 <= len(data):
            body.append(f"    put(o,at+{at},{int.from_bytes(data[at:at+8], 'little')})")
            at += 8
        body.extend(f"    store(o,at+{j},{data[j]})" for j in range(at, len(data)))
        body.append(f"    return {len(data)}")
        functions.append("\n".join(body))
        branches.extend((f"    if code=={i}:", f"        return literal_error_{i}(o,at)"))
    return "\n\n".join((*functions, "\n".join((*branches, "    return 0"))))

def derive(runtime, hepta, authorities):
    inputs = {name: (runtime / name).read_bytes() for name in PINS}
    assert all(hashlib.sha256(raw).hexdigest() == PINS[name] for name, raw in inputs.items())
    assert set(authorities) == set(AUTHORITY_PINS)
    assert all(hashlib.sha256(raw).hexdigest() == AUTHORITY_PINS[name] for name, raw in authorities.items())
    original = inputs["src/mcp/runtime/ssh_observation_profile.rs"]
    for i in (1, 2, 5, 6):
        assert ERRORS[i].encode() in original
    assert ERRORS[0].encode() in authorities["std/os/unix/net/addr.rs"]
    assert b'WriteZero => "write zero"' in authorities["std/io/error.rs"]
    assert b'"early eof"' in authorities["tokio-1.53.3/src/io/util/read_exact.rs"]
    assert b'"observation SSH agent deadline"' in original
    assert b'"deadline has elapsed"' in authorities["tokio-1.53.3/src/time/error.rs"]
    name = "authoring/public_publication_v1/source_support.py"
    support = ModuleType("pool_agent_snapshot_author_support")
    support.__file__ = str(runtime / name)
    exec(compile(inputs[name], support.__file__, "exec", dont_inherit=True), support.__dict__)
    baseline = inputs["native/extract_body_adapter.hepta"]
    composition = json.loads(inputs["native/extract_body_adapter_composition.json"])
    assert composition["source"] == support.identity(baseline)
    roots = {name: composition["aliases"][name] for name in ("load", "get", "put")}
    constants = dict(INVALID=0xffffffff, SHORT=0xfffffffe, CALL=0xfffffff0,
        GROW=0xffffffd0, WAIT=0xffffffdf, MAXIMUM=(1 << 64)-1,
        NEGATIVE_ERRNO=(1 << 64)-4095, INTERRUPTED=(1 << 64)-4,
        WOULD_BLOCK=(1 << 64)-11, IN_PROGRESS=(1 << 64)-115,
        WORK_BYTES=196608, ACTION=256, SHADOW=384, SOURCE=512,
        SUB_IN=8192, SUB_OUT=16384, STAMP=24576, PEER=24736, WAIT_DATA=24752,
        SHA_OUT=24768, LENGTH_DATA=24800, SEND=24808, BODY=32768, SHA_IN=98304,
        POLICY_IN=114696, POLICY_OUT=180304, ERROR=180560)
    for name, value in dict(REQUEST="HPOASQ01", RESPONSE="HPOASR01", STATE="HPOASS01",
        EFFECT="HPOASX01", ACK="HPOASA01", GROW_MAGIC="HGRWS002",
        DIRECTORY_REQUEST="HPODQ001", DIRECTORY_RESPONSE="HPODR001",
        POLICY_REQUEST="HPOPP001", POLICY_RESPONSE="HPOPR001",
        ERRNO_REQUEST="HMDERQ01", ERRNO_RESPONSE="HMDERR01").items():
        constants[name] = support.WORD(value)
    constants.update({name: i for i, name in enumerate(PHASES, 1)})
    path = HERE / "pool_agent_snapshot.pseudo"
    pseudo = path.read_bytes()
    raw, aliases, proof = support.compile_new(support.tools(hepta), baseline, roots,
        pseudo.decode() + "\n\n" + error_functions(), constants,
        "runtime_public_process_pool_agent_snapshot_v1")
    assert path.read_bytes() == pseudo
    assert all((runtime / name).read_bytes() == raw for name, raw in inputs.items())
    proof.update(schema="hepta.runtime.pool-agent-snapshot-author.v1", aliases=aliases,
        author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(pseudo),
        original_references=PINS, complete_dependency_authorities=AUTHORITY_PINS,
        action_offset=256, action_bytes=128, work_bytes=196608,
        pre_stamp_outside_timer=True, original_inner_before_timer=True,
        original_identity_policy_op=4, original_forwarded_socket_mode=2,
        ready_cooperative_budget=128, deadline_type_distinct=True,
        physical_agent_qualified=False, public_pool_qualified=False)
    return raw, support.ENCODE(proof)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "authorities", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    a = parser.parse_args()
    paths = json.loads(a.authorities.read_bytes())
    authorities = {name: Path(path).read_bytes() for name, path in paths.items()}
    raw, proof = derive(a.runtime.resolve(strict=True), a.hepta.resolve(strict=True), authorities)
    assert all(Path(paths[name]).read_bytes() == data for name, data in authorities.items())
    a.output.mkdir(parents=True, exist_ok=False)
    (a.output / "public_process_pool_agent_snapshot_v1.hepta").write_bytes(raw)
    (a.output / "public_process_pool_agent_snapshot_v1_composition.json").write_bytes(proof)

if __name__ == "__main__":
    main()
