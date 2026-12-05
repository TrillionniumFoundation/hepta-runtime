#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate the pure HIA reference and observation planning component."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


HERE = Path(__file__).resolve().parent
BASELINE = "2dcbe1498ba2eae36e35b8ee9ea6daf4fa6610b1"
REFERENCES = {
    "src/mcp/runtime/config.rs": "229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc",
    "src/mcp/runtime/jobs.rs": "821a8be6322d641021955f6bf12511c53f7c3a9bd2941012a9e3dd36a5a43204",
    "src/mcp/runtime/native_jobs.rs": "7694bc766af2bdc6f6827ea497e566eafa0c397a8638a4588f0fbd72c1794e56",
    "src/mcp/runtime/ssh.rs": "4967d444813acebf1b716713528df63a55e34907041662dfd13e7743b7cea063",
    "authoring/public_publication_v1/source_support.py":
        "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/multi_read_params.hepta": "02ed47eee61c4b899234ee084c54f8e6a2d8eb0dee74869821e099b0449d879c",
    "native/multi_read_params_composition.json":
        "e020b7629401215d98ada0a3265ec80c72da0700250476c52563d116fd4d510b",
}
LITERALS = {
    1: "invalid job id `",
    2: "unknown host `",
    3: "durable job host binding changed; remote operation requires independent reconciliation",
    4: "host binding changed; refusing to operate an old job",
    5: "job `",
    6: "native-only job profile does not admit legacy system jobctl reads; no fallback",
    7: "native-only job profile does not admit legacy system jobctl status; no fallback",
    8: "native-only job profile does not admit legacy system jobctl observations; no fallback",
    9: "legacy job has no full observation binding",
    10: "native-only job profile requires a complete request_digest binding; no legacy fallback",
    11: "native job binding contains an empty or NUL field",
    12: "native job binding exceeds control bound",
    13: "`; call host_list for configured names",
    14: "` belongs to host `",
    15: "`, not `",
    16: ".json",
    17: "observation_pool_payload_unsupported: original observation fields exceed64KiB; no fallback",
}


def literals():
    emit = ["def put_literal(o:mutbuf,at:u64,code:u64) -> u64:"]
    sizes = ["def literal_size(code:u64) -> u64:"]
    for code, text in LITERALS.items():
        raw = text.encode("ascii")
        emit.append(f"    if code=={code}:")
        for offset in range(0, len(raw), 8):
            chunk = raw[offset:offset + 8]
            if len(chunk) == 8:
                emit.append(f"        put(o,at+{offset},{int.from_bytes(chunk, 'little')})")
            else:
                for index, value in enumerate(chunk, offset):
                    emit.append(f"        store(o,at+{index},{value})")
        emit.append(f"        return at+{len(raw)}")
        sizes.extend((f"    if code=={code}:", f"        return {len(raw)}"))
    return "\n".join(emit + ["    return at", ""] + sizes + ["    return 0", ""])


def derive(runtime, hepta):
    retained = {}
    for name, sha in REFERENCES.items():
        path = runtime / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("non-ordinary reference: " + name)
        retained[name] = path.read_bytes()
        if hashlib.sha256(retained[name]).hexdigest() != sha:
            raise ValueError("exact observation reference differs: " + name)

    support_path = runtime / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("process_observation_author_support", support_path)
    support = importlib.util.module_from_spec(spec)
    relative = support_path.relative_to(runtime).as_posix()
    exec(compile(retained[relative], str(support_path), "exec"), support.__dict__)

    baseline = retained["native/multi_read_params.hepta"]
    composition = json.loads(retained["native/multi_read_params_composition.json"])
    support.require(composition["source"] == support.identity(baseline), "typed source differs")
    roots = {name: composition["aliases"][name] for name in ("load", "get", "put")}
    pseudo = (HERE / "observation_binding.pseudo").read_text() + "\n" + literals()
    constants = {"INVALID": 0xffffffff, "SHORT": 0xfffffffe}
    constants.update({name: support.WORD(magic) for name, magic in {
        "REQUEST": "PJBOQ001", "RESPONSE": "PJBOR001",
        "PARAMS": "PJPRR001", "OBSERVATION_PARAMS": "PJOPR001", "RECORD": "PJRCR001",
        "PROFILE": "PJBOP001", "JOBS": "/jobs/", "NATIVE": "HIAJOBQ1",
    }.items()})
    raw, aliases, proof = support.compile_new(support.tools(hepta), baseline, roots, pseudo,
                                               constants, "runtime_public_process_observation_binding_v1")
    for name, before in retained.items():
        support.require((runtime / name).read_bytes() == before, "reference changed: " + name)
    proof.update(schema="hepta.runtime.public-process.observation-binding-author.v1",
                 aliases=aliases, reference_commit=BASELINE,
                 references={name: support.identity(data) for name, data in retained.items()},
                 author=support.identity(Path(__file__).read_bytes()),
                 pseudo=support.identity(pseudo.encode()))
    return {"public_process_observation_binding_v1.hepta": raw,
            "public_process_observation_binding_v1_composition.json": support.ENCODE(proof)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    files = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, data in files.items():
        (args.output / name).write_bytes(data)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
