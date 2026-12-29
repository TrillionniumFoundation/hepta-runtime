# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise first and last pages, a rename and an inverse on two large modules."""
import argparse
import asyncio
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import server
from trial import SERVER, connect, need, wire, digest, NAMES, RENAME

TRIAL = "32c40b38e61e5c320f1f081c2885144d89470309973dfadf52ebe219dc7514c2"
FILES = {
    "examples/hia_bootstrap/agent_response_schema.hepta":
        "70e70308df2dd9951549c5528ba97a800f0961288f37f97048b318961d7d0795",
    "experiments/hia_a64_status/status.hepta":
        "9643db0fcc43864e05828031958a70c715c9be46dfa344e377b97e17db4344c6",
}


async def run_session(opts, inputs, mode):
    transcript = []
    records = []
    async with connect(opts, mode) as (send, info):
        async def ask(tool, args, status):
            body = await send(tool, args)
            need(body["identity"]["server_sha256"] == SERVER and body["authority"] == server.AUTHORITY
                 and body["ok"] and body["status"] == status, (tool, body["result"].get("reason")))
            payload = wire(body)
            transcript.append([tool, digest(wire(args)), digest(payload), len(payload)])
            return body["result"]

        for path, pin in FILES.items():
            raw = (inputs / path).read_bytes()
            need(digest(raw) == pin, "fixture identity")
            source = raw.decode()
            args = dict(source=source, source_sha256=pin)
            first = await ask(NAMES, args, "bindings")
            need(first["total"] > 64 and len(first["items"]) == 64 and
                 first["next"]["offset"] == 64, "first page")
            tail = await ask(NAMES, dict(**args, offset=first["total"] - 2), "bindings")
            need(len(tail["items"]) == 2 and tail["next"] is None and
                 tail["listing_sha256"] == first["listing_sha256"], "last page")
            selected = first["items"][0]
            need(selected["function"] == "f0" and selected["name"] == "v0" and
                 selected["type"] == "readbuf", "expected source argument")
            request = dict(source=source, new="inputBytes", **selected["selection"])
            change = await ask(RENAME, request, "preview")
            expected = bytearray(raw)
            for row in reversed(change["edits"]):
                start, end = row["start"], row["end"]
                need(expected[start:end] == b"v0" and row["after"] == "inputBytes", "value range")
                expected[start:end] = b"inputBytes"
            need(bytes(expected) == change["source"].encode() and
                 digest(expected) == change["source_sha256"] and change["alpha_checked"], "changed bytes")
            inverse = dict(source=change["source"], **change["inverse"])
            restore = await ask(RENAME, inverse, "preview")
            need(restore["source"] == source and restore["core_sha256"] == first["core_sha256"],
                 "exact restoration")
            records.append(dict(path=path, source_sha256=pin, candidate_sha256=digest(expected),
                                source_bytes=len(raw), candidate_bytes=len(expected),
                                original_core=first["core_sha256"], revised_core=change["core_sha256"],
                                logical=first["logical_bindings"], visible=first["visible_declarations"],
                                changed_spans=len(change["edits"]), exact_inverse=True))
            print(mode, path, "checked", file=sys.stderr, flush=True)
    return dict(requests=len(transcript), transcript=digest(wire(transcript)),
                largest_tool_payload=max(row[3] for row in transcript), modules=records), info


async def main():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--inputs", type=Path)
    files, remaining = parser.parse_known_args()
    sys.argv[1:] = remaining
    opts = server.options(trial=True)
    inputs = files.inputs or opts.hepta
    server.verify(HERE / "server.py", SERVER)
    server.verify(HERE / "trial.py", TRIAL)
    modes = ["json", "mcp"] if opts.transport == "both" else [opts.transport]
    transports = {}
    baseline = None
    for mode in modes:
        result, transports[mode] = await run_session(opts, inputs, mode)
        if baseline is None:
            baseline = result
        need(result == baseline, "different transcript")
    return dict(schema="hepta.runtime.hia-names-large.v1", reference_revision=server.HEPTA,
                server_sha256=SERVER, trial_sha256=TRIAL, large_sha256=digest(Path(__file__).read_bytes()),
                transports=transports, per_session=baseline,
                requests=len(transports)*baseline["requests"], submitted_programs_executed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main()), sort_keys=True, indent=2))
