#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive isolated-group cleanup while retaining every original child function."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
SUPPORT = "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
IMPORT = "ab3049a0f71b5838cf0ffdaaf5f57366c49c3ad4a5ce62af25b41e38c6b0dbff"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, out = args.runtime.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    support_raw = (root / "authoring/public_publication_v1/source_support.py").read_bytes()
    original = (root / "native/ssh_original_child.hepta").read_bytes()
    assert PIN(support_raw)["sha256"] == SUPPORT and PIN(original)["sha256"] == IMPORT
    support = ModuleType("ssh_passenger_child_source_support")
    exec(compile(support_raw, "source_support.py", "exec"), support.__dict__)
    pseudo = Path(__file__).with_name("child.pseudo").read_bytes()
    constants = dict(REQUEST=int.from_bytes(b"HSDCCQ01", "little"), INVALID=0xFFFFFFFF,
                     SHORT=0xFFFFFFFE, MAXIMUM=0xFFFFFFFFFFFFFFFF)
    imports = dict(original="f0", before="f4", clock_valid="f5", save_clock="f6",
                   can_issue="f7", issue="f8", reply="f9", valid="f10",
                   read64="f11", get="f12", put="f13")
    raw, aliases, proof = support.compile_new(support.tools(args.hepta), original,
        imports, pseudo.decode(), constants, "runtime_ssh_passenger_original_group")
    assert len(proof["imports_inverse_ast_exact"]) == 14
    proof.update(schema="hepta.runtime.ssh-passenger-child.author.v1", aliases=aliases,
        author=PIN(Path(__file__).read_bytes()), pseudo=PIN(pseudo), constants=constants,
        source_support=PIN(support_raw), original_source=PIN((root / "src/mcp/runtime/ssh_direct.rs").read_bytes()),
        replaced_operation=5, cleanup_start_clock_is_original_monotonic_ns=True,
        first_effect_is_original_group_sigkill=True, cleanup_deadline_ns=3000000000,
        cleanup_deadline_preserved_across_final_drain=True,
        unchanged_original_operations=[0, 1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14],
        old_try_wait_effect_unreachable_from_initial_state=True,
        runtime_python_required=False, runtime_rust_required=False,
        actual_native_qualified=False, complete_master_passenger_composition=False,
        public_async_integrated=False, current_unix_master_transport_qualified=False,
        public_route_qualified=False, production_activated=False)
    (out / "ssh_passenger_child.hepta").write_bytes(raw)
    (out / "ssh_passenger_child_composition.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")}))


if __name__ == "__main__":
    main()
