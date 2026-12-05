#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the HIA descriptor walk and full streaming profile-file verifier."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
REFERENCES = {
    "authoring/public_publication_v1/source_support.py":
        "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/extract_body_adapter.hepta":
        "eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964",
    "native/extract_body_adapter_composition.json":
        "15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b",
    "src/mcp/runtime/ssh_observation_profile.rs":
        "5ed536fbbc748b4f76095fb17614a053d25070bdd6f32ea728e03cad851f7b82",
    "native/public_process_original_errno_v1.hepta":
        "47932421785118ce245079ae00572a8ef4fa393666774a0268cb31bf93462daa",
}
SHA_SOURCE = "examples/hia_bootstrap/cold_sha256_stream.hepta"
SHA_PIN = "d2edf6e888abc06ae9dae60ee36f84772d5f9b49b52a40d0dc510265acbf955f"
ERRORS = (
    "observation profile input changed",
    "observation profile changed",
    "observation profile changed after complete validation",
    "observation profile byte pin mismatch",
)

def error_writer():
    out = []
    lines = ["def error_text(o:mutbuf,at:u64,code:u64) -> u64:"]
    for code, message in enumerate(ERRORS, 1):
        label = f"file_error_{code}"
        raw = message.encode()
        body = [f"def {label}(o:mutbuf,at:u64) -> u64:"]
        cursor = 0
        while cursor + 8 <= len(raw):
            body.append(f"    put(o,at+{cursor},{int.from_bytes(raw[cursor:cursor+8], 'little')})")
            cursor += 8
        body.extend(f"    store(o,at+{i},{raw[i]})" for i in range(cursor, len(raw)))
        body.append(f"    return {len(raw)}")
        out.append("\n".join(body))
        lines += [f"    if code=={code}:", f"        return {label}(o,at)"]
    out.append("\n".join((*lines, "    return 0")))
    return "\n\n".join(out)

def derive(runtime, hepta):
    original = {name: (runtime / name).read_bytes() for name in REFERENCES}
    for name, raw in original.items():
        if hashlib.sha256(raw).hexdigest() != REFERENCES[name]:
            raise ValueError("Pool file authority differs: " + name)
    sha_raw = (hepta / SHA_SOURCE).read_bytes()
    if hashlib.sha256(sha_raw).hexdigest() != SHA_PIN:
        raise ValueError("Original streaming SHA differs")
    support_path = runtime / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("pool_file_support", support_path)
    support = importlib.util.module_from_spec(spec)
    exec(compile(original[support_path.relative_to(runtime).as_posix()], str(support_path), "exec"), support.__dict__)
    baseline = original["native/extract_body_adapter.hepta"]
    composition = json.loads(original["native/extract_body_adapter_composition.json"])
    support.require(composition["source"] == support.identity(baseline), "Pool file primitive composition differs")
    roots = {name: composition["aliases"][name] for name in ("load", "get", "put")}
    constants = dict(INVALID=0xffffffff, SHORT=0xfffffffe, CALL=0xfffffff0, GROW=0xffffffd0,
        MAXIMUM=(1<<64)-1, NO_FD=(1<<64)-1, NEGATIVE_ERRNO=(1<<64)-4095,
        INTERRUPTED=(1<<64)-4, NO_ATTRIBUTE=(1<<64)-61, MIN_WORK=65536,
        SOURCE=512, ACTION=256, SHADOW=384, STAMP=8192, STAT=8320,
        SHA_OUT=8448, CURRENT=8480, CHUNK=16384, POLICY_IN=40000,
        POLICY_OUT=45056, PATH=49152, ERRNO_OUT=55296, CAPTURE=65536,
        OPEN_FLAGS=657408, DIRECTORY_FLAG=65536)
    for name, value in {
        "REQUEST":"HPOFQ001", "RESPONSE":"HPOFR001", "STATE":"HPOFS001",
        "EFFECT":"HPOFX001", "ACK":"HPOFA001", "GROW_MAGIC":"HGRWS002",
        "POLICY_REQUEST":"HPOPP001", "POLICY_RESPONSE":"HPOPR001",
        "ERRNO_REQUEST":"HMDERQ01", "ERRNO_RESPONSE":"HMDERR01",
    }.items():
        constants[name] = support.WORD(value)
    phases = (
        "P_ROOT", "P_OPENAT", "P_PARENT_CLOSE", "P_INITIAL_STAT", "P_FILE_POLICY",
        "P_CAPS", "P_AFTER_CAP_POLICY", "P_CURRENT", "P_CURRENT_POLICY", "P_PATH_POLICY",
        "P_SHA_INIT", "P_READ", "P_SHA_UPDATE", "P_FINAL_STAT", "P_REOPEN_STAT",
        "P_REOPEN_CLOSE", "P_SHA_FINAL", "P_ERRNO", "P_CLEAN_CURRENT",
        "P_CLEAN_READ", "P_TERMINAL",
    )
    constants.update({name: index for index, name in enumerate(phases, 1)})
    advances = ("A_PATH", "A_OPEN", "A_AFTER_STAT", "A_READ_BEFORE", "A_READ",
                "A_READ_DONE", "A_VERIFY", "A_REOPEN", "A_SHA_FINAL", "A_DIGEST", "A_CLOSE")
    constants.update({name: index for index, name in enumerate(advances, 1)})
    path = HERE / "pool_profile_file.pseudo"
    pseudo = path.read_bytes()
    raw, aliases, proof = support.compile_new(
        support.tools(hepta), baseline, roots, pseudo.decode()+"\n\n"+error_writer(),
        constants, "runtime_public_process_pool_profile_file_v1")
    support.require(path.read_bytes() == pseudo and (hepta / SHA_SOURCE).read_bytes() == sha_raw
        and all((runtime/name).read_bytes() == blob for name,blob in original.items()),
        "Pool file authority changed during generation")
    proof.update(schema="hepta.runtime.public-process.pool-profile-file-author.v1",
        aliases=aliases, author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo), original_references=REFERENCES,
        sha256_child={SHA_SOURCE:SHA_PIN}, action_bytes=128, action_offset=256,
        verification_read_bytes=16384, verification_workspace_bytes=65536,
        original_file_maximum=16777216, deadline="absolute monotonic nanoseconds, u128 low/high",
        full_source_request_retained=True, descriptor_and_reopened_path_stamps_checked=True,
        public_route_qualified=False)
    return raw, support.ENCODE(proof)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    raw,receipt=derive(args.runtime.resolve(strict=True),args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True,exist_ok=False)
    stem=args.output/"public_process_pool_profile_file_v1"
    stem.with_suffix(".hepta").write_bytes(raw)
    stem.with_name(stem.name+"_composition.json").write_bytes(receipt)

if __name__=="__main__":
    main()
