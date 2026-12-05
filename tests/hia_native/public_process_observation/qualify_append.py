#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the frozen HIA event through the real retained audit syscall pump."""

import argparse
import ctypes
import fcntl
import json
import os
from pathlib import Path
import types

from qualify_binding import pack, sha, word
from qualify_completion import frame, reply


WAIT = 0xffffffdf
INVALID = 0xffffffff
RESOURCE = 0xfffffffc
TIME = 1796390045123
READ = b'{"stderr_next_offset":31,"stdout_next_offset":17}'
PROFILE_PUMP = "76af8e3cfa0a74b60ce2ffbb83f3a768086ba951e657df79c2b5ec255a395ef4"
ORDER = ("append", "canonical", "sha", "namespace", "errno")


def load_images(native, carrier):
    build = json.loads((native / "CONSTRUCTION.json").read_bytes())
    assert build["status"] == "PASS" and not build["public_route_qualified"]
    images = {}
    for name, row in build["components"].items():
        images[name] = carrier.CurrentImage(
            native / row["manifest"], manifest_sha256=row["manifest_identity"]["sha256"],
            admission=native / "COMPILER_ADMISSION.json",
            admission_sha256=build["compiler_admission"]["sha256"])
    return images


class Pump:
    def __init__(self, library, images):
        library = library.resolve(strict=True)
        build = json.loads((library.parent / "BUILD.json").read_bytes())
        assert not build["test_only_effect_probes"]
        assert build["sources"]["asm/jobs_audit_pump.S"]["sha256"] == PROFILE_PUMP
        assert sha(library.read_bytes()) == build["library_pin"]["sha256"]
        lib = ctypes.CDLL(str(library))
        pointer, number = ctypes.c_void_p, ctypes.c_uint64
        signatures = {
            "create": ([pointer] * 5 + [number], ctypes.c_int64),
            "invoke": ([pointer, pointer, number], number),
            "pending_token": ([pointer], number),
            "resume": ([pointer, number, number], number),
            "output": ([pointer], pointer),
            "release": ([pointer], ctypes.c_int64),
            "destroy": ([pointer], ctypes.c_int64),
        }
        for name, (args, returned) in signatures.items():
            function = getattr(lib, "jobs_audit_" + name)
            function.argtypes = args
            function.restype = returned
            setattr(self, name, function)
        aux = ctypes.CDLL(None).getauxval
        aux.argtypes, aux.restype = [ctypes.c_ulong], ctypes.c_ulong
        self.owner = self.create(*(images[name]._address for name in ORDER), aux(23))
        assert self.owner > 0, self.owner
        self.library_identity = build["library_pin"]

    def drive(self, wire):
        source = ctypes.create_string_buffer(wire)
        status = self.invoke(self.owner, source, len(wire))
        first = status
        token = 0
        waits = 0
        while status == WAIT:
            new_token = self.pending_token(self.owner)
            assert new_token > token and waits < 8
            token = new_token
            waits += 1
            assert self.resume(self.owner, token + 1, 2) == INVALID
            assert self.pending_token(self.owner) == token
            status = self.resume(self.owner, token, 2)
        assert source.raw == wire + b"\0"
        pointer = self.output(self.owner)
        if status in (INVALID, RESOURCE):
            assert not pointer
            return None, first, waits
        assert pointer and 32 <= status < 0xffff0000, (hex(status), first, waits)
        body = ctypes.string_at(pointer, status)
        assert self.release(self.owner) == 0
        assert body[:8] == b"HRCFGM01" and word(body, 16) == 0 and word(body, 24) == status-32
        verdict = word(body, 8)
        assert verdict in (0, 1)
        assert verdict != 0 or status == 32
        return verdict == 0, first, waits

    def __enter__(self):
        return self

    def __exit__(self, *_):
        assert self.destroy(self.owner) == 0


def append_frame(root, line):
    root = os.fsencode(root)
    return b"HPOAQ001" + pack(1, len(root), len(line), 0, 0, 0, 0) + root + line


def create_sink(root, content):
    path = root / "audit/events.jsonl"
    path.parent.mkdir(parents=True)
    path.write_bytes(content)
    return path


def physical(args, carrier, completion, images):
    out = carrier.Guarded(2048)
    scratch = carrier.Guarded(0)

    def run(wire):
        extent = completion.call(wire, out, scratch)
        assert 32 <= extent <= out.size
        return reply(ctypes.string_at(out.address, extent))

    line = run(frame(1, "requested", "job-01", 1, TIME))
    assert json.loads(line)["at_unix_ms"] == TIME
    other = run(frame(1, "requested", "job-01", 2, TIME+1))
    rows = []

    def check(label, pump, root, payload, expected):
        recorded, first, waits = pump.drive(append_frame(root, payload))
        assert recorded is expected, (label, recorded, first, waits)
        projected = run(frame(2, "stored", "job-01", recorded, len(READ), READ))
        result = json.loads(projected)
        assert result["audit_recorded"] is expected
        assert result["stdout_next_offset"] == 17 and result["stderr_next_offset"] == 31
        if expected:
            assert "audit_warning" not in result
            assert first == WAIT and waits == 2, (label, first, waits)
        else:
            assert result["audit_warning"] == (
                "Existing job observation retained; audit unavailable. No new job was launched.")
        rows.append({"case": label, "audit_recorded": recorded, "waits": waits,
                     "first_code": first, "line_sha256": sha(payload), "result_sha256": sha(projected)})

    initial_fds = len(os.listdir("/proc/self/fd"))
    with Pump(args.library, images) as pump:
        root = args.output / "new-state"
        file = root / "audit/events.jsonl"
        if args.sync_failure:
            check("fdatasync-eio", pump, root, line, False)
            assert file.read_bytes() == line
        else:
            check("cold-append", pump, root, line, True)
            check("same-inode-append", pump, root, other, True)
            assert file.read_bytes() == line + other
            assert file.stat().st_mode & 0o777 == 0o600
            torn = create_sink(args.output / "torn", b'{"incomplete":')
            check("torn-tail", pump, args.output / "torn", line, False)
            assert torn.read_bytes() == b'{"incomplete":'
            linked = create_sink(args.output / "hardlink", b"original\n")
            os.link(linked, linked.with_suffix(".alias"))
            check("hardlinked-sink", pump, args.output / "hardlink", line, False)
            assert linked.read_bytes() == b"original\n"
            fifo = args.output / "fifo/audit/events.jsonl"
            fifo.parent.mkdir(parents=True)
            os.mkfifo(fifo, 0o600)
            check("fifo-sink", pump, args.output / "fifo", line, False)
            symlink_root = args.output / "symlink"
            target = create_sink(args.output / "symlink-target", b"")
            link = symlink_root / "audit/events.jsonl"
            link.parent.mkdir(parents=True)
            link.symlink_to(target)
            check("final-symlink-refused", pump, symlink_root, line, False)
            assert link.is_symlink() and target.read_bytes() == b""
            state_alias = args.output / "state-alias"
            state_alias.symlink_to(target.parent.parent, target_is_directory=True)
            check("configured-parent-symlink-allowed", pump, state_alias, line, True)
            assert state_alias.is_symlink() and target.read_bytes() == line
            active = target.parent / ".hia-intent.active"
            active.symlink_to(target.parent / "missing")
            check("dangling-active-intent-blocks-append", pump, state_alias, other, False)
            assert active.is_symlink() and target.read_bytes() == line
            locked = create_sink(args.output / "locked", b"")
            locked.chmod(0o644)
            with locked.open("r+b") as blocker:
                fcntl.flock(blocker, fcntl.LOCK_EX | fcntl.LOCK_NB)
                check("lock-contention-fails-without-mutation", pump, args.output / "locked", line, False)
                assert rows[-1]["waits"] == 0 and locked.read_bytes() == b""
                assert locked.stat().st_mode & 0o777 == 0o644
            check("separate-observation-after-release", pump, args.output / "locked", other, True)
            assert locked.read_bytes() == other and locked.stat().st_mode & 0o777 == 0o600
            old = args.output / "legacy"
            root_bytes = os.fsencode(old)
            operations = ("write", "upload_chunk", "upload_commit", "upload_abort", "inode_patch")
            for kind in operations:
                operation = kind.encode()
                legacy = (b"HBAUQ001" + pack(1, len(root_bytes), 4, 3, len(operation), 0, 0)
                          + root_bytes + b"hostjob" + operation)
                assert pump.drive(legacy)[0]
            old_lines = (old / "audit/events.jsonl").read_bytes().splitlines()
            for kind, raw in zip(operations, old_lines, strict=True):
                old_line = json.loads(raw)
                assert old_line["action"] == "native_binary_write" and old_line["outcome"] == {"op": kind}
                rows.append({"case": "legacy-" + kind + "-still-admitted"})
    assert len(os.listdir("/proc/self/fd")) == initial_fds

    if not args.sync_failure:
        for label, refused in (
            ("line-with-two-events", append_frame(root, line + other)),
            ("line-without-newline", append_frame(root, line[:-1])),
            ("root-not-absolute", append_frame("relative", line)),
        ):
            with Pump(args.library, images) as invalid:
                assert invalid.drive(refused) == (None, INVALID, 0), label
                assert invalid.drive(append_frame(root, line)) == (None, RESOURCE, 0), label
            rows.append({"case": label, "returned": INVALID, "owner_poisoned": True})
        assert file.read_bytes() == line + other
        with Pump(args.library, images) as restarted:
            check("fresh-context-retains-prior-records", restarted, root, line, True)
        assert file.read_bytes() == line + other + line
        assert len(os.listdir("/proc/self/fd")) == initial_fds
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("append", "completion", "carrier", "library", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--sync-failure", action="store_true",
                        help="expect the first fdatasync to be intercepted by strace")
    args = parser.parse_args()
    args.output = args.output.absolute()
    args.output.mkdir()
    raw = args.carrier.read_bytes()
    assert sha(raw) == "5db613471326925e6936e766acb14b39efb10dde623c6012562b61947379798d"
    carrier = types.ModuleType("observation_append_qualification_carrier")
    exec(compile(raw, str(args.carrier), "exec"), carrier.__dict__)
    images = load_images(args.append, carrier)
    neighbors = load_images(args.completion, carrier)
    try:
        rows = physical(args, carrier, neighbors["completion"], images)
    finally:
        for image in (*images.values(), *neighbors.values()):
            image.close()
    report = {"status": "PASS", "cases": rows, "native_pump_sha256": sha(args.library.read_bytes()),
              "syscall_injection_expected": args.sync_failure,
              "public_route_qualified": False, "caller_cancellation_qualified": False,
              "production_restart_qualified": False}
    (args.output / "RESULT.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"PASS: {len(rows)} physical frozen audit controls")


if __name__ == "__main__":
    main()
