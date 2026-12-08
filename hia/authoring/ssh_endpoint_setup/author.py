#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the exact-target, original-ticket SSH setup registry as HIA."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
SUPPORT = "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
IMPORT = "1b4d6de0115336311904226c2ed77f8579aaa1bb5515fa904050d42988a8d912"
MESSAGES = (
    "SSH cancelled before endpoint setup; no command submitted",
    "SSH stopped before endpoint setup; no command submitted",
    "original SSH deadline before endpoint setup; no command submitted",
    "SSH cancelled or expired before endpoint setup; no command submitted",
)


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
    support = ModuleType("ssh_endpoint_setup_source_support")
    exec(compile(support_raw, "source_support.py", "exec"), support.__dict__)
    pseudo_raw = Path(__file__).with_name("registry.pseudo").read_bytes()
    pseudo = pseudo_raw.decode()
    for index, message in enumerate(MESSAGES, 1):
        pseudo += f"\ndef message_{index}(o:mutbuf) -> u64:\n"
        for at, value in enumerate(message.encode(), 128):
            pseudo += f"    store(o,{at},{value})\n"
        pseudo += f"    return {128 + len(message.encode())}\n"
    constants = {name: int.from_bytes(magic.encode(), "little") for name, magic in
                 (("REQUEST", "HSEQ0001"), ("RESULT", "HSER0001"), ("STATE", "HSEW0001"))}
    constants.update(SHORT=0xFFFFFFFE, INVALID=0xFFFFFFFF, GROW=0xFFFFFFDD,
                     MAXIMUM=0xFFFFFFFFFFFFFFFF, LIMIT=0xFFFFFF00)
    raw, aliases, proof = support.compile_new(support.tools(args.hepta), source,
        dict(read64="f4", get="f5", put="f6"), pseudo, constants, "runtime_ssh_endpoint_setup")
    proof.update(schema="hepta.runtime.ssh-endpoint-setup.author.v1", aliases=aliases,
        author=PIN(Path(__file__).read_bytes()), pseudo=PIN(pseudo_raw), expanded_pseudo=PIN(pseudo.encode()),
        source_support=PIN(support_raw), constants=constants, original_diagnostics=list(MESSAGES),
        original_sources={path: PIN((root / path).read_bytes()) for path in
            ("src/mcp/runtime/ssh_handshake.rs", "src/mcp/runtime/ssh_direct_master.rs", "Cargo.lock")},
        exact_target_utf8_bytes=True, original_deadline_immutable=True,
        unbounded_live_entries_subject_to_allocation=True, runtime_python_required=False,
        runtime_rust_required=False, actual_native_qualified=False,
        production_endpoint_registry_integrated=False, complete_master_passenger_composition=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    (out / "ssh_endpoint_setup.hepta").write_bytes(raw)
    (out / "ssh_endpoint_setup_composition.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")}))


if __name__ == "__main__":
    main()
