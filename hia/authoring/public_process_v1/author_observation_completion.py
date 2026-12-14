#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate the private process read/status completion HIA owner."""
import argparse
import json
from pathlib import Path
from types import ModuleType


HERE = Path(__file__).resolve().parent
PINS = {
    "native/jobs_audit_event.hepta":
        "3a2f3a78a8a587d525b9df586cb8460a157b7f3b99312e67d56978ea8a8e1cf6",
    "native/jobs_audit_event_composition.json":
        "5b3c270b6f0a9e79c3fd104efef6001f30fe085a7b82c1d1da1271d5b6943c55",
    "authoring/public_publication_v1/source_support.py":
        "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
}
LITERALS = {
    "read_action": b'{"action":"process_read","at_unix_ms":',
    "status_action": b'{"action":"process_status","at_unix_ms":',
    "event_host": b',"host":"',
    "event_subject": b'","outcome":{"ok":true,"phase":"observation"},"subject":"',
    "event_end": b'"}\n',
    "fallback_recorded": b'{"audit_recorded":',
    "fallback_host": b',"automatic_retry":false,"host":"',
    "fallback_job": b'","job_id":"',
    "fallback_warning": b'","outcome":"unknown","reconcile_warning":'
                        b'"Existing job observation was not a trusted object. No new job was launched.",'
                        b'"result":"invalid_remote_observation"}',
    "recorded_key": b'"audit_recorded":',
    "unavailable_field": b'"audit_warning":'
                         b'"Existing job observation retained; audit unavailable. No new job was launched."',
    "true_value": b"true",
    "false_value": b"false",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    original = {name: (args.runtime / name).read_bytes() for name in PINS}
    path = "authoring/public_publication_v1/source_support.py"
    support = ModuleType("process_observation_completion_support")
    exec(compile(original[path], str(args.runtime / path), "exec"), support.__dict__)
    for name, raw in original.items():
        support.require(support.SHA(raw) == PINS[name], "original source differs: " + name)
    source = original["native/jobs_audit_event.hepta"]
    composition = json.loads(original["native/jobs_audit_event_composition.json"])
    support.require(composition["source"] == support.identity(source), "original HIA identity differs")
    roots = {name: composition["names"][name] for name in (
        "utf8", "escape_size", "escaped", "digits", "decimal", "put")}
    roots["load"] = composition["names"]["read64"]
    constants = {name.upper() + "_BYTES": len(value) for name, value in LITERALS.items()}
    constants.update(REQUEST=support.WORD("PJOCP001"), MESSAGE=support.WORD("HRCFGM01"),
                     INVALID=0xffffffff, SHORT=0xfffffffe, MAX_OUTPUT=0xffff0000,
                     EVENT_SUFFIX_BYTES=sum(len(LITERALS[name]) for name in (
                         "event_host", "event_subject", "event_end")),
                     FALLBACK_BYTES=sum(len(value) for name, value in LITERALS.items()
                                        if name.startswith("fallback_")))
    for name, key in (("RECORDED", "audit_recorded"), ("WARNING", "audit_warning")):
        constants[name + "_HEAD"] = support.WORD(key[:8])
        constants[name + "_TAIL"] = support.WORD(key[8:])
    pseudo = (HERE / "observation_completion.pseudo").read_bytes()
    generated = []
    for name, literal in LITERALS.items():
        lines = [f"def {name}(o:mutbuf,at:u64) -> u64:"]
        lines.extend(f"    store(o,at+{i},{byte})" for i, byte in enumerate(literal))
        lines.append(f"    return at+{len(literal)}")
        generated.append("\n".join(lines))
    raw, names, proof = support.compile_new(
        support.tools(args.hepta), source, roots,
        pseudo.decode() + "\n\n" + "\n\n".join(generated), constants,
        "runtime_public_process_observation_completion_v1")
    support.require(all((args.runtime / name).read_bytes() == value
                        for name, value in original.items()), "original sources changed")
    proof.update(schema="hepta.runtime.public-process.observation-completion-author.v1",
                 aliases=names, author=support.identity(Path(__file__).read_bytes()),
                 pseudo=support.identity(pseudo),
                 original_references={name: support.identity(value) for name, value in original.items()},
                 payload_provenance="trusted canonical remote Value and settled durable append verdict")
    args.output.mkdir(parents=True, exist_ok=False)
    prefix = args.output / "public_process_observation_completion_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name + "_composition.json").write_bytes(support.ENCODE(proof))


if __name__ == "__main__":
    main()
