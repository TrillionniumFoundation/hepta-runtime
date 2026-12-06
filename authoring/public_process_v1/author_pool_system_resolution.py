#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the exact fixed Shell/Refusal descriptor resolver in HIA."""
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
    "authoring/public_process_v1/staged/public_process_pool_profile_policy_v1.hepta":
        "cfddf19361e019878040f686f491fbf9c08ed5a4d61a898d1d74e021483031e5",
    "native/public_process_original_errno_v1.hepta":
        "47932421785118ce245079ae00572a8ef4fa393666774a0268cb31bf93462daa",
    "authoring/public_process_v1/staged/public_process_statx_metadata_v1.hepta":
        "8d4660f2b017f690baee18e1908efc54e6247460dbfad3d9e64edd6c2715b53f",
    "authoring/public_process_v1/staged/public_process_statx_metadata_v1_composition.json":
        "d00c6762a6e401a28fb9e6f83fcf246bede626d8c4e9f13d2c08869dfc6c35ec",
}
ERRORS = (
    "unsupported observation fixed system program directory",
    "observation fixed system program target missing",
    "observation fixed system program escapes root",
    "unsupported observation fixed system program alias",
    "unsupported observation fixed system program alias target",
    "observation fixed system program alias changed",
    "unsupported observation fixed system program resolution",
    "observation fixed system program resolution bound",
    "observation fixed system program resolution changed",
    "nul byte found in provided data at position: ",
)


def error_writer():
    functions = []
    selector = ["def error_text(o:mutbuf,at:u64,code:u64) -> u64:"]
    for index, text in enumerate(ERRORS, 1):
        label, raw = "resolution_error_" + str(index), text.encode()
        lines = ["def " + label + "(o:mutbuf,at:u64) -> u64:"]
        cursor = 0
        while cursor + 8 <= len(raw):
            lines.append(f"    put(o,at+{cursor},{int.from_bytes(raw[cursor:cursor+8], 'little')})")
            cursor += 8
        lines.extend(f"    store(o,at+{i},{raw[i]})" for i in range(cursor, len(raw)))
        lines.append("    return " + str(len(raw)))
        functions.append("\n".join(lines))
        selector.extend((f"    if code=={index}:", f"        return {label}(o,at)"))
    functions.append("\n".join((*selector, "    return 0")))
    return "\n\n".join(functions)


def derive(runtime, hepta):
    original = {name: (runtime / name).read_bytes() for name in REFERENCES}
    for name, raw in original.items():
        assert hashlib.sha256(raw).hexdigest() == REFERENCES[name], "Fixed system authority differs: " + name
    support_path = runtime / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("pool_system_resolution_support", support_path)
    support = importlib.util.module_from_spec(spec)
    exec(compile(original[support_path.relative_to(runtime).as_posix()], str(support_path), "exec"), support.__dict__)
    baseline = original["native/extract_body_adapter.hepta"]
    composition = json.loads(original["native/extract_body_adapter_composition.json"])
    support.require(composition["source"] == support.identity(baseline), "Resolver primitive source differs")
    roots = {name: composition["aliases"][name] for name in ("load", "get", "put")}
    constants = dict(INVALID=0xffffffff, SHORT=0xfffffffe, CALL=0xfffffff0, GROW=0xffffffd0,
        MAXIMUM=(1 << 64)-1, ALIGN_MASK=(1 << 64)-8, NEGATIVE_ERRNO=(1 << 64)-4095, NO_FD=(1 << 64)-1,
        MAX_TRACE=3*1024*1024, MAX_PATH=33792, FIXED_WORK=512+576000+3*1024*1024,
        SOURCE=512, ACTION=256, SHADOW=384, QUEUE_CAP=524800,
        POLICY_IN=524800, CURRENT=524864, LINK=558656, NAME=562760,
        STAT=566864, POLICY_OUT=567104, ERROR_OUT=567360, METADATA=571520, TRACE=576000,
        NODE_FLAGS=2752512, WALK_FLAGS=722944,
        SHELL_PARTS=int.from_bytes(b"bin/sh\0\0", "little"),
        REFUSAL_PARTS=int.from_bytes(b"usr/bin/", "little"),
        REFUSAL_TAIL=int.from_bytes(b"false\0\0\0", "little"))
    for name, value in {"REQUEST":"HPOSQ001", "RESPONSE":"HPOSR001", "STATE":"HPOSS001",
                        "EFFECT":"HPOSX001", "ACK":"HPOSA001", "GROW_MAGIC":"HGRWS002",
                        "POLICY_REQUEST":"HPOPP001", "POLICY_RESPONSE":"HPOPR001",
                        "ERRNO_REQUEST":"HMDERQ01", "ERRNO_RESPONSE":"HMDERR01",
                        "METADATA_RESPONSE":"PJRSMR01"}.items():
        constants[name] = support.WORD(value)
    phases = ("P_ROOT", "P_NODE_OPEN", "P_LINK_REOPEN", "P_ALIAS_ROOT", "P_WALK_ROOT", "P_WALK_OPEN",
              "P_DIR_STAT", "P_NODE_STAT", "P_LINK_OLD_STAT", "P_LINK_NEW_STAT", "P_LINK_READ",
              "P_CLOSE", "P_POLICY", "P_ERRNO", "P_TERMINAL")
    advances = ("A_CLEAN_NODE", "A_CLEAN_WALK", "A_CLEAN_DIR", "A_TERMINAL", "A_ALIAS_NODE",
                "A_ALIAS_CLOSE", "A_MOVE_ALIAS_ROOT", "A_MOVE_DIRECTORY", "A_MOVE_WALK", "A_NEXT_DIRECTORY")
    constants.update({name: index for index, name in enumerate(phases, 1)})
    constants.update({name: index for index, name in enumerate(advances, 1)})
    path = HERE / "pool_system_resolution.pseudo"
    pseudo = path.read_bytes()
    raw, aliases, proof = support.compile_new(support.tools(hepta), baseline, roots,
        pseudo.decode() + "\n\n" + error_writer(), constants, "runtime_public_process_pool_system_resolution_v1")
    support.require(path.read_bytes() == pseudo and all((runtime / n).read_bytes() == r for n, r in original.items()),
                    "Fixed system authority changed during authoring")
    proof.update(schema="hepta.runtime.public-process.pool-system-resolution-author.v1", aliases=aliases,
        author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(pseudo),
        original_references=REFERENCES, fixed_entries=["/bin/sh", "/usr/bin/false"],
        profile_supplied_entry_path=False, original_step_bound=64, original_alias_bound=8,
        original_alias_target_bytes=4096, symlink_original_and_reopened_full_stamps=True,
        directory_comparison=["dev", "ino", "uid", "mode"],
        link_comparison="Unix Path components equality and complete original inode stamp",
        queue_capacity_proof="8 * 2048 aliases components * 32 bytes + 3 initial nodes + null sentinel <= 524800",
        original_descriptor_drop_order_preserved=True, public_route_qualified=False)
    proof.update(metadata_owner="fixed Rust 1.95 GNU File::metadata HIA with one process-wide atomic capability",
        metadata_fallback_decisions_in_hia=True, stamp_conversion_in_hia=True)
    return raw, support.ENCODE(proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    raw, receipt = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    stem = args.output / "public_process_pool_system_resolution_v1"
    stem.with_suffix(".hepta").write_bytes(raw)
    stem.with_name(stem.name + "_composition.json").write_bytes(receipt)


if __name__ == "__main__":
    main()
