# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Distinguish adapter admission from capacity of each native stage."""
from build import checked, digest, require


def exercise(session, replay, rows, root, examples):
    from tools.hia_agent_native_transport import QualificationFailure
    checks = {}

    def boundary(label, args, frame, expected, capacity):
        size = 262144 if args["mode"].startswith("core-") else 1048576 - frame
        raw = args["source"].encode().ljust(size, b" ")
        require(len(raw) == size, "source does not fit")
        at = dict(args, source=raw.decode())
        record = dict(source_bytes=size, source_sha256=digest(raw), frame_bytes=frame)
        if capacity:
            result = session.call(replay.ASSEMBLE, at, reject=True)
            require(result == {"status": "rejected", "reason": "assembler_capacity_exceeded"}, label)
            record["at_limit"] = result["reason"]
        else:
            meta, _ = session.fetch(at, expected["bytes"], expected["sha256"])
            record.update(at_limit="assembled", bytes=meta["bytes"], sha256=meta["sha256"])
        # A single extra ASCII byte must fail before the child is launched.
        try:
            session.c.rpc("tools/call", {"name": replay.ASSEMBLE,
                                         "arguments": dict(at, source=at["source"] + " ")})
        except QualificationFailure:
            response = session.c.protocol_records[-1]["response"]
            session.c.protocol_records.clear()
            require(response["error"]["code"] == -32602 and "result" not in response, label)
            record["one_byte_over"] = -32602
        else:
            raise ValueError(label + " limit not enforced")
        checks[label] = record

    for mode in ("elf", "flat", "bounded-flat", "exec-wide", "exports", "v6-elf"):
        row = min((r for r in rows if r["command"][0] == mode), key=lambda r: r["bytes"])
        args = replay.inputs(row, checked(root / row["path"], row["v1_sha256"]))
        frame = 4 if mode in ("bounded-flat", "v6-elf") else 0
        if mode == "exports":
            frame = 8 + len("exports()\n") + len(",".join(args["exports"]))
        boundary("v1/" + mode, args, frame, row, mode == "v6-elf")

    for args in session.desc["examples"]:
        mode = args["mode"]
        core = mode.startswith("core-")
        frame = 4 if core or mode in ("bounded-flat", "v6-elf") else 0
        if mode in ("exports", "core-exports"):
            frame += 8 + len("exports()\n") + len(",".join(args["exports"]))
        expected = examples[mode] if core else None
        boundary(("core/" if core else "v2/") + mode, args, frame, expected, not core)
    require(len(checks) == 14, "boundary coverage")
    return checks
