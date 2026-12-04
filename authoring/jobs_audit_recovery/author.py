#!/usr/bin/env python3
"""Emit a sealed-input recovery program through the existing HIA source author."""
import argparse
import ast
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    support_path = ROOT / "authoring/public_publication_v1/source_support.py"
    audit = ROOT / "authoring/jobs_audit_event"
    seed = ROOT / "native/directory_errno.hepta"
    author_path = audit / "author_append.py"
    event_path = audit / "event.pseudo"
    recovery_path = HERE / "recovery.pseudo"
    support = load("recovery_support", support_path)
    author = load("recovery_literals", author_path)
    event = event_path.read_text()
    nodes = {node.name: ast.get_source_segment(event, node) for node in ast.parse(event).body}
    pseudo = "\n\n".join((
        recovery_path.read_text(),
        nodes["read64"].replace("def read64", "def get"),
        nodes["read64"].replace("def read64", "def read_input"),
        nodes["put"],
        author.literal("name_audit", b"audit\0"),
        author.literal("name_sink", b"events.jsonl\0"),
        author.literal("name_snapshot", b".events-recovery-v1-"),
        author.literal("name_active", b".hia-intent.active\0"),
    ))
    api = support.tools(args.hepta)
    program, names, proof = support.compile_new(api, seed.read_bytes(), {}, pseudo, {
        "REQUEST": support.WORD("HIARRQ01"), "RESPONSE": support.WORD("HIARRW01"),
        "CLEAN": 0, "RECOVERED": 1, "REFUSE": 2, "PREPARED": 3, "UNKNOWN": 4,
        "EFFECT": 16, "AGAIN": 17, "SIGN": 1 << 63,
        "NEG2": (1 << 64) - 2, "NEG4": (1 << 64) - 4,
    }, "runtime_jobs_audit_recovery")
    provenance = {
        "schema": "hepta.runtime.jobs-audit-recovery-author.v1", "names": names, **proof,
        "source_inputs": {str(path.relative_to(ROOT)): support.identity(path.read_bytes()) for path in
                          (support_path, author_path, event_path, seed, recovery_path, Path(__file__),
                           HERE / "kernel.S")},
        "production_activated": False,
    }
    args.output.mkdir(mode=0o700)
    (args.output / "jobs_audit_recovery.hepta").write_bytes(program)
    (args.output / "AUTHOR.json").write_bytes(support.ENCODE(provenance))
    print(json.dumps(proof, sort_keys=True))

if __name__ == "__main__":
    main()
