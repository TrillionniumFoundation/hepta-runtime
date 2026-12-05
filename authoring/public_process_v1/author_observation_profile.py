#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Import the retained native_jobs config arena validator for job observations."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


HERE = Path(__file__).resolve().parent
PINS = {
    "native/host_processes_config_native_jobs.hepta":
        "e6f2f6bbb8cc9a53b0033798430c95543fdbc97fd4fc04265db722dfb387c14f",
    "native/host_processes_config_native_jobs_composition.json":
        "28341febce0a59614064674385ff8a1fd7016dce0e98f2a438258677839ec2c1",
    "authoring/public_publication_v1/source_support.py":
        "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    files = {name: (args.runtime / name).read_bytes() for name in PINS}
    path = args.runtime / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("observation_profile_support", path)
    support = importlib.util.module_from_spec(spec)
    for name, expected in PINS.items():
        if hashlib.sha256(files[name]).hexdigest() != expected:
            raise ValueError("original config owner differs: " + name)
    exec(compile(files[path.relative_to(args.runtime).as_posix()], str(path), "exec"), support.__dict__)
    baseline = files["native/host_processes_config_native_jobs.hepta"]
    composition = json.loads(files["native/host_processes_config_native_jobs_composition.json"])
    if composition["source"] != support.identity(baseline) or composition["config_operation"] != 16:
        raise ValueError("original installed arena protocol differs")
    roots = {name: composition["names"][name] for name in (
        "admit_snapshot", "equal", "growth", "put", "schema_init", "valid_utf8")}
    roots["load"] = composition["names"]["read64"]
    constants = {"INVALID": 0xffffffff, "SHORT": 0xfffffffe, "MAX_OUTPUT": 4294901760}
    constants.update({name: support.WORD(magic) for name, magic in {
        "REQUEST": "HPCFQ001", "MESSAGE": "HRCFGM01", "IDENTITY": "HRCFGI01",
        "PROFILE": "PJBOP001", "NATIVE_REQUEST": "HPCNQ001",
        "NATIVE_PROFILE": "PJBNP001"}.items()})
    pseudo = (HERE / "observation_profile.pseudo").read_text()
    raw, aliases, proof = support.compile_new(support.tools(args.hepta), baseline, roots,
                                               pseudo, constants, "runtime_public_process_observation_profile_v1")
    for name, data in files.items():
        if (args.runtime / name).read_bytes() != data:
            raise ValueError("original config source changed: " + name)
    proof.update(schema="hepta.runtime.public-process.observation-profile-author.v1",
                 aliases=aliases, config_operation=16, stored_configured_name_only=True,
                 original_references={name: support.identity(data) for name, data in files.items()},
                 pseudo=support.identity(pseudo.encode()), author=support.identity(Path(__file__).read_bytes()))
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "public_process_observation_profile_v1.hepta").write_bytes(raw)
    (args.output / "public_process_observation_profile_v1_composition.json").write_bytes(support.ENCODE(proof))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
