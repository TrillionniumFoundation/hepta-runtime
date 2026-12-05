#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind private observation directory preparation to the retained native mkdir."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

from author_observation_preflight import REFERENCES


HERE = Path(__file__).resolve().parent


def derive(runtime, hepta):
    name, adapter_name, composition_name = REFERENCES
    originals = {path: (runtime / path).read_bytes() for path in REFERENCES}
    for path, raw in originals.items():
        if hashlib.sha256(raw).hexdigest() != REFERENCES[path]:
            raise ValueError("Directory continuation reference differs: " + path)
    support_path = runtime / name
    spec = importlib.util.spec_from_file_location("observation_directory_author_support", support_path)
    support = importlib.util.module_from_spec(spec)
    exec(compile(originals[name], str(support_path), "exec"), support.__dict__)
    api = support.tools(hepta)
    baseline = json.loads(originals[composition_name])
    original = originals[adapter_name]
    support.require(support.identity(original) == baseline["source"], "Continuation composition differs")
    renamed, changes = support.renamed(api, original, {"HEXACA01": "PJODA001"},
                                         "runtime_observation_directory_adapter_import")
    inherited = ("load", "get", "put", "child", "region", "region_capacity", "reserve", "request_grow",
                 "pending_grow", "admit_growth")
    roots = {alias: baseline["aliases"][alias] for alias in inherited}
    constants = dict(INVALID=0xffffffff, SHORT=0xfffffffe, FIRST_ERROR=0xffff0000, ACTION=256)
    constants.update({key: support.WORD(value) for key, value in {
        "REQUEST": "PJODQ001", "STATE": "PJODS001", "ACK": "PJODA001", "MESSAGE": "HRCFGM01",
        "MKDIR_REQUEST": "HSHMKQ01", "MKDIR_RESPONSE": "HSHMKR01",
        "ERRNO_REQUEST": "HMDERQ01", "ERRNO_RESPONSE": "HMDERR01",
    }.items()})
    local = b"file name contained an unexpected NUL byte"
    constants["NUL_TEXT_LENGTH"] = len(local)
    emitter = ["def emit_nul(o:mutbuf) -> u64:"]
    for index, byte in enumerate(local, 32):
        emitter.append(f"    store(o,{index},{byte})")
    emitter.append("    return 0")
    pseudo = HERE / "observation_directory.pseudo"
    authoring = pseudo.read_bytes()
    raw, aliases, proof = support.compile_new(api, renamed, roots,
        authoring.decode() + "\n" + "\n".join(emitter) + "\n", constants,
        "runtime_public_process_observation_directory_v1")
    support.require(all((runtime / path).read_bytes() == blob for path, blob in originals.items()),
                    "Directory reference changed during generation")
    support.require(pseudo.read_bytes() == authoring, "Directory authoring source changed")
    children = {"0": "native/shell_capture_mkdir.hepta", "1": "native/public_process_original_errno_v1.hepta"}
    proof.update(schema="hepta.runtime.public-process.observation-directory-author.v1",
                 author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(authoring),
                 references=REFERENCES, aliases=aliases, action_magic_changes=changes,
                 child_sources={key: {path: support.identity((runtime / path).read_bytes())}
                                for key, path in children.items()},
                 trusts_installed_directory_path_only=True, supplied_statx_cache_is_serial=True,
                 public_route_qualified=False, installed_owner_qualified=False)
    return raw, support.ENCODE(proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("runtime", "hepta", "output"):
        parser.add_argument("--" + field, type=Path, required=True)
    args = parser.parse_args()
    raw, composition = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True)
    name = args.output / "public_process_observation_directory_v1"
    name.with_suffix(".hepta").write_bytes(raw)
    name.with_name(name.name + "_composition.json").write_bytes(composition)


if __name__ == "__main__":
    main()
