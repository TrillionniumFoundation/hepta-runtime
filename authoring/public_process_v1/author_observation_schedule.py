#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate the private HIA status planning and poll continuation."""

import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType


HERE = Path(__file__).resolve().parent
PINS = {
    "authoring/public_publication_v1/source_support.py":
        "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "authoring/public_process_v1/staged/public_process_observation_terminal_v1.hepta":
        "c8a88888aa69cb798197bcdfbde3677aa1843c511a701c21726562f477f5be93",
    "authoring/public_process_v1/staged/public_process_observation_terminal_v1_composition.json":
        "6ac23cd59fcc66e4cbd251cdd4f951a35719b463e3c4f3ae870cc674031841c0",
}
STATES = (("RUNNING", "running"), ("ACTIVATING", "activating"),
          ("FINALIZING", "finalizing"), ("COMPLETED", "completed_unknown"))
LOST_FIELDS = (
    ("reason", '"reason":"no exit record appeared before the wait deadline"'),
    ("state", '"state":"lost"'),
)


def literal_source(constants, word):
    write = ["def state_byte(name:u64,i:u64) -> u64:"]
    for index, (key, state) in enumerate(STATES, 1):
        constants[key] = index
        write.append(f"    if name=={index}:")
        for start in range(0, len(state), 8):
            value = word(state[start:start+8])
            write.extend((f"        if i<{start+8}:", f"            return ({value}>>((i&7)*8))&255"))
        write.append("        return 0")
    output = ["\n".join((*write, "    return 0"))]
    for name, value in LOST_FIELDS:
        raw = value.encode()
        constants[name.upper() + "_SIZE"] = len(raw)
        output.append("\n".join((f"def write_{name}(o:mutbuf,at:u64) -> u64:",
                                *(f"    store(o,at+{i},{byte})" for i, byte in enumerate(raw)),
                                f"    return at+{len(raw)}")))
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    originals = {path: (args.runtime / path).read_bytes() for path in PINS}
    for path, raw in originals.items():
        if hashlib.sha256(raw).hexdigest() != PINS[path]:
            raise ValueError("Original HIA source differs: " + path)
    support_path = next(iter(PINS))
    support = ModuleType("observation_schedule_source_support")
    exec(compile(originals[support_path], str(args.runtime / support_path), "exec"), support.__dict__)
    original = next(raw for path, raw in originals.items() if path.endswith(".hepta"))
    record = json.loads(next(raw for path, raw in originals.items() if path.endswith(".json")))
    support.require(record["source"] == support.identity(original), "Terminal source/receipt disagree")
    imports = {name: record["aliases"][name] for name in (
        "load", "put", "lookup", "literal_bool", "quoted_end", "value_end",
        "decoded_byte", "encoded_size", "key_word")}
    imports["get"] = imports["load"]
    constants = dict(INVALID=0xffffffff, SHORT=0xfffffffe, BAD=(1 << 64)-1,
                     PLAN=0, CHILD=1, WINDOW=2, VALUE=3, SLEEP=4, ERROR=5, READY=6,
                     CAP_TERMINAL=1, CAP_LIFECYCLE=2, CAP_WITNESS=4, CAP_POLL=8,
                     CAP_RAW=16, CAP_OWNER=32, NATIVE_POLL=1, CONTROLLER=2,
                     TERMINAL=4, LIFECYCLE=8, WITNESS=16, RAW=32, OWNER=64,
                     STATE_KEY=3, PUBLICATION_KEY=4)
    constants.update({key: support.WORD(value) for key, value in {
        "REQUEST": "PJSOQ001", "RESPONSE": "PJSOR001", "POLL_REQUEST": "HIAJPL01",
        "POLL_REPLY": "HIAJPO01", "KEY_HEAD": "hia-agen", "STATE_WORD": "state",
        "REASON_WORD": "reason",
    }.items()})
    pseudo = (HERE / "observation_schedule.pseudo").read_bytes()
    functions = [pseudo.decode(), *literal_source(constants, support.WORD)]
    raw, aliases, composition = support.compile_new(
        support.tools(args.hepta), original, imports, "\n\n".join(functions), constants,
        "runtime_public_process_schedule_v1")
    support.require(all((args.runtime / path).read_bytes() == value for path, value in originals.items()),
                    "Original HIA inputs changed")
    composition.update(schema="hepta.runtime.public-process.observation-schedule-author.v1",
                       aliases=aliases, author=support.identity(Path(__file__).read_bytes()),
                       pseudo=support.identity(pseudo), original_references={
                           path: support.identity(value) for path, value in originals.items()},
                       public_route_qualified=False)
    args.output.mkdir(parents=True)
    prefix = args.output / "public_process_observation_schedule_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name + "_composition.json").write_bytes(support.ENCODE(composition))


if __name__ == "__main__":
    main()
