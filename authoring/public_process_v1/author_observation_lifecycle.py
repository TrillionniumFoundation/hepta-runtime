#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate the private HIA systemd lifecycle continuation."""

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
KEYS = (
    ("lifecycle", "_hia_lifecycle"), ("job_id", "job_id"),
    ("systemd", "systemd"), ("observations", "observations"),
    ("facts", "facts"), ("exit_code", "exit_code"),
    ("request_witness", "request_witness"),
    ("starter_uid", "starter_uid"), ("effective_uid", "effective_uid"),
    ("starter_pid", "starter_pid"), ("observed_uid", "observed_uid"),
    ("request_job", "request_job"), ("starter_job", "starter_job"),
    ("request_nonce", "request_nonce"), ("starter_nonce", "starter_nonce"),
    ("expected_kind", "expected_kind"), ("starter_kind", "starter_kind"),
    ("starter_identity", "starter_identity"), ("observed_kind", "observed_kind"),
    ("observed_identity", "observed_identity"), ("starter_invocation", "starter_invocation"),
    ("invocation", "InvocationID"), ("description", "Description"),
    ("load", "LoadState"), ("active", "ActiveState"), ("sub", "SubState"),
    ("exec_main_code", "ExecMainCode"), ("exec_main_status", "ExecMainStatus"),
)
LITERALS = {
    "head": '{"automatic_retry":false,"job_id":"',
    "owner_middle": '","reason":"',
    "owner_tail": '","state":"owner_unknown","status_authoritative":false}',
    "pending_middle": '","outcome":"unknown","reason":"',
    "pending_tail": '","state":"finalizing","status_authoritative":false,"terminal_publication_confirmed":false}',
    "result_head": '{"backend":"systemd"',
    "result_exit": ',"exit_code":',
    "result_job": ',"job_id":"',
    "result_state": '","state":',
    "result_prop": ',"systemd":',
}
REASONS = {
    1: "frozen supervisor binding unavailable",
    2: "unit incarnation differs from frozen supervisor",
    3: "frozen supervisor PID/start/UID unavailable or changed",
    5: "supervisor exited without a confirmed terminal receipt",
    10: "supervisor disappeared without a confirmed terminal receipt",
    12: "supervisor has no confirmed terminal receipt",
}
STATES = {4: "running", 6: "failed", 7: "succeeded", 8: "failed",
          9: "completed_unknown", 11: "finalizing", 13: "unknown"}


def key_source(constants, word):
    pick = ["def key_is(s:readbuf,at:u64,size:u64,key:u64) -> bool:"]
    groups = []
    for start in range(0, len(KEYS), 7):
        label = f"keys_{start}"
        stop = min(start + 7, len(KEYS))
        pick.extend((f"    if key<={stop}:", f"        return {label}(s,at,size,key)"))
        functions = [f"def {label}(s:readbuf,at:u64,size:u64,key:u64) -> bool:"]
        for key, (name, value) in enumerate(KEYS[start:stop], start + 1):
            constants["KEY_" + name.upper()] = key
            comparison = " and ".join(
                f"key_word(s,at+{i},{len(value[i:i+8])})=={word(value[i:i+8])}"
                for i in range(0, len(value), 8))
            functions.extend((f"    if key=={key}:", f"        return size=={len(value)} and {comparison}"))
        groups.append("\n".join((*functions, "    return False")))
    return ["\n".join((*pick, "    return False")), *groups]


def literal_source(constants):
    def writer(name, value):
        raw = value.encode()
        return "\n".join((f"def {name}(o:mutbuf,at:u64) -> u64:",
                          *(f"    store(o,at+{i},{byte})" for i, byte in enumerate(raw)),
                          f"    return at+{len(raw)}"))

    output = []
    for name, value in LITERALS.items():
        constants[name.upper() + "_BYTES"] = len(value.encode())
        output.append(writer(name, value))
    for name, size, values in (("reason", "reason_size", REASONS),
                               ("state_text", "state_size", {k: json.dumps(v) for k, v in STATES.items()})):
        write = [f"def {name}(o:mutbuf,at:u64,state:u64) -> u64:"]
        length = [f"def {size}(state:u64) -> u64:"]
        for kind, value in values.items():
            label = f"{name}_{kind}"
            output.append(writer(label, value))
            write.extend((f"    if state=={kind}:", f"        return {label}(o,at)"))
            length.extend((f"    if state=={kind}:", f"        return {len(value.encode())}"))
        output.extend(("\n".join((*write, "    return at")), "\n".join((*length, "    return 0"))))
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    pinned = {path: (args.runtime / path).read_bytes() for path in PINS}
    for path, raw in pinned.items():
        if hashlib.sha256(raw).hexdigest() != PINS[path]:
            raise ValueError("Original HIA source differs: " + path)
    support_path = next(iter(PINS))
    support = ModuleType("observation_lifecycle_source_support")
    exec(compile(pinned[support_path], str(args.runtime / support_path), "exec"), support.__dict__)
    original = next(raw for path, raw in pinned.items() if path.endswith(".hepta"))
    record = json.loads(next(raw for path, raw in pinned.items() if path.endswith(".json")))
    support.require(record["source"] == support.identity(original), "Terminal source/receipt disagree")
    imports = {name: record["aliases"][name] for name in (
        "load", "put", "utf8", "quoted_end", "object_count", "job_matches", "literal_bool",
        "number_extent", "above_u64", "encoded_size", "decoded_byte", "string_copy",
        "key_word", "value_end", "escape_size", "escaped")}
    imports["get"] = imports["load"]
    constants = dict(INVALID=0xffffffff, SHORT=0xfffffffe, BAD=(1 << 64)-1,
                     VALUE=0, OWNER=1, STATUS=2, ERROR=3)
    constants.update({key: support.WORD(value) for key, value in {
        "REQUEST": "PJLOQ001", "RESPONSE": "PJLOR001", "OWNER_REQUEST": "HIAJOQ01",
        "OWNER_REPLY": "HIAJOR01", "STATUS_REQUEST": "HIAJSS01", "STATUS_REPLY": "HIAJSV01",
    }.items()})
    pseudo = (HERE / "observation_lifecycle.pseudo").read_bytes()
    functions = [pseudo.decode(), *key_source(constants, support.WORD), *literal_source(constants)]
    raw, aliases, composition = support.compile_new(
        support.tools(args.hepta), original, imports, "\n\n".join(functions), constants,
        "runtime_public_process_lifecycle_v1")
    support.require(all((args.runtime / path).read_bytes() == value for path, value in pinned.items()),
                    "Original HIA inputs changed")
    composition.update(schema="hepta.runtime.public-process.observation-lifecycle-author.v1",
                       aliases=aliases, author=support.identity(Path(__file__).read_bytes()),
                       pseudo=support.identity(pseudo), original_references={
                           path: support.identity(value) for path, value in pinned.items()},
                       public_route_qualified=False)
    args.output.mkdir(parents=True)
    prefix = args.output / "public_process_observation_lifecycle_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name + "_composition.json").write_bytes(support.ENCODE(composition))


if __name__ == "__main__":
    main()
