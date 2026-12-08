#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author original isolated-group retirement as HIA, with explicit syscall receipts."""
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
    assert PIN(support_raw)["sha256"] == SUPPORT
    support = ModuleType("ssh_original_group_source_support")
    exec(compile(support_raw, "source_support.py", "exec"), support.__dict__)
    source = (root / "native/ssh_capture_future.hepta").read_bytes()
    assert PIN(source)["sha256"] == IMPORT
    pseudo = Path(__file__).with_name("group.pseudo").read_bytes()
    constants = {name: int.from_bytes(magic.encode(), "little") for name, magic in
                 (("REQUEST", "HSGCQ001"), ("ACK", "HSGCA001"), ("EFFECT", "HSGCE001"),
                  ("RESULT", "HSGCR001"), ("STATE", "HSGS0001"))}
    constants.update(SHORT=0xFFFFFFFE, INVALID=0xFFFFFFFF, WAIT=0xFFFFFFDF, MAXIMUM=0xFFFFFFFFFFFFFFFF)
    raw, aliases, proof = support.compile_new(support.tools(args.hepta), source,
        dict(read64="f4", get="f5", put="f6"), pseudo.decode(), constants, "runtime_ssh_original_group")
    original = (root / "src/mcp/runtime/ssh_direct.rs").read_bytes()
    assert b"const REAP: Duration = Duration::from_secs(3);" in original
    proof.update(schema="hepta.runtime.ssh-original-group.author.v1", aliases=aliases,
        author=PIN(Path(__file__).read_bytes()), pseudo=PIN(pseudo), source_support=PIN(support_raw),
        original_sources={"src/mcp/runtime/ssh_direct.rs": PIN(original)},
        controls=["original unreaped process group before wait", "persistent three-second cleanup deadline",
                  "signal failure still waits original child", "actual wait receipt before deadline",
                  "uncertain wait retains custody", "repeat retirement cannot renew deadline"],
        controls_not_yet_covered=["master spawn and registry", "diagnostic drain", "private directory retirement",
                                 "master and passenger orchestration", "public integration"],
        runtime_python_required=False, runtime_rust_required=False, actual_native_qualified=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    (out / "ssh_original_group.hepta").write_bytes(raw)
    (out / "ssh_original_group_composition.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")}))


if __name__ == "__main__":
    main()
