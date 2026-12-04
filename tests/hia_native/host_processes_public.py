#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute compiled process-call HIA with explicit simulated child boundaries.

These controls qualify orchestration, request retention, growth and delivery.
The child fixtures do not qualify configuration, SSH, or JSON/pretty policies.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct

CALL = 0xFFFFFFF0
GROW = 0xFFFFFFD0
DELIVERY = 0xFFFFFFCD
DROPPED = 0xFFFFFFF7
INVALID = 0xFFFFFFFF
RESOURCE = 0xFFFFFFFC
U64 = (1 << 64) - 1


def word(value):
    return int.from_bytes(value.encode(), "little")


def words(*values):
    return struct.pack("<" + "Q" * len(values), *values)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def message(status, body):
    return words(word("HRCFGM01"), status, 0, len(body)) + body


def change(raw, offset, value):
    result = bytearray(raw)
    struct.pack_into("<Q", result, offset, value)
    return bytes(result)


class Native:
    def __init__(self, image, digest):
        self.raw = image.read_bytes()
        assert sha(self.raw) == digest
        self.lib = ctypes.CDLL(None, use_errno=True)
        self.lib.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                                 ctypes.c_int, ctypes.c_int, ctypes.c_long]
        self.lib.mmap.restype = ctypes.c_void_p
        self.lib.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        fd = os.open(image, os.O_RDONLY)
        try:
            self.address = self.lib.mmap(None, len(self.raw), 5, 2, fd, 0)
        finally:
            os.close(fd)
        assert self.address not in (None, ctypes.c_void_p(-1).value)
        self.entry = ctypes.CFUNCTYPE(ctypes.c_uint64,
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64,
            ctypes.c_void_p, ctypes.c_uint64)(self.address)

    def close(self):
        assert self.lib.munmap(self.address, len(self.raw)) == 0


class Session:
    def __init__(self, native, request, out_size=32, work_size=0):
        self.native, self.request = native, request
        self.source = ctypes.create_string_buffer(request)
        self.out_size, self.work_size = out_size, work_size
        self.out = self.buffer(out_size, 0xA5)
        self.work = self.buffer(work_size, 0x5A)
        self.growth = []
        self.effects = []
        self.redeliveries = 0
        self.completed = {}

    @staticmethod
    def buffer(size, marker):
        result = ctypes.create_string_buffer(size + 32)
        ctypes.memset(ctypes.addressof(result) + size, marker, 32)
        return result

    def put(self, offset, value):
        assert offset + 8 <= self.work_size
        ctypes.memmove(ctypes.addressof(self.work) + offset, words(value), 8)

    def get(self, offset):
        assert offset + 8 <= self.work_size
        return struct.unpack("<Q", ctypes.string_at(ctypes.addressof(self.work) + offset, 8))[0]

    def call(self):
        result = self.native.entry(self.source, len(self.request), self.out, self.out_size,
                                   self.work, self.work_size)
        assert self.source.raw == self.request + b"\0"
        assert ctypes.string_at(ctypes.addressof(self.out) + self.out_size, 32) == b"\xA5" * 32
        assert ctypes.string_at(ctypes.addressof(self.work) + self.work_size, 32) == b"\x5A" * 32
        return result

    def run(self, leaves, ack_fault=None):
        for _ in range(500):
            result = self.call()
            if result == GROW:
                magic, kind, needed, reserved = struct.unpack("<4Q", self.out.raw[:32])
                assert magic == word("HGRWS002") and reserved == 0 and kind in (1, 2)
                assert needed <= 16 * 1024 * 1024
                if kind == 1:
                    assert needed > self.work_size
                    target = self.buffer(needed, 0x5A)
                    ctypes.memmove(target, self.work, self.work_size)
                    self.work, self.work_size = target, needed
                else:
                    assert needed > self.out_size
                    target = self.buffer(needed, 0xA5)
                    ctypes.memmove(target, self.out, self.out_size)
                    self.out, self.out_size = target, needed
                self.growth.append((kind, needed))
                continue
            if result == CALL:
                desc = struct.unpack("<14Q", self.work.raw[256:368])
                magic, sequence, child, again, request_at, count, response_at, capacity = desc[:8]
                assert magic == word("HPCGA001") and child in range(5) and again in (0, 1)
                assert request_at + count <= self.work_size and response_at + capacity <= self.work_size
                request = ctypes.string_at(ctypes.addressof(self.work) + request_at, count)
                if again:
                    self.redeliveries += 1
                    expected_request, code, response = self.completed[sequence]
                    assert request == expected_request
                else:
                    assert sequence not in self.completed
                    code, response = leaves(child, request)
                    self.completed[sequence] = (request, code, response)
                    self.effects.append(dict(child=child, sequence=sequence,
                        request_sha256=sha(request), request_bytes=count,
                        child_return=code, response_bytes=len(response)))
                if len(response) > capacity:
                    ack_code = DELIVERY
                else:
                    ack_code = code
                    ctypes.memmove(ctypes.addressof(self.work) + response_at, response, len(response))
                self.put(320, sequence)
                self.put(328, ack_code)
                self.put(352, len(response))
                if ack_fault is not None and ack_fault[0] == child:
                    self.put(256 + ack_fault[1], ack_fault[2])
                continue
            if result == 32:
                magic, status, reserved, size = struct.unpack("<4Q", self.out.raw[:32])
                assert magic == word("HRCFGM01") and reserved == 0 and size <= self.out_size - 32
                return result, status, ctypes.string_at(ctypes.addressof(self.out) + 32, size)
            assert result in (DROPPED, INVALID, RESOURCE, 0xFFFFFFFE), result
            return result, None, b""
        raise AssertionError("orchestration did not settle")


class Leaves:
    def __init__(self, *, host="rog", after=0, limit=64, platform=0,
                 target=b"configured-target", owner_padding=0, stdout=b'{"fixture":true}',
                 stderr=b"", kind=0, reason=0, errno=0, wait_status=0,
                 pretty=b'{\n  "fixture": true\n}', params_error=None,
                 config_error=None, result_error=None, dropped=False, mutate=None):
        self.host = host.encode()
        self.after, self.limit = after, limit
        self.platform, self.target = platform, target
        self.params_error, self.config_error, self.result_error = params_error, config_error, result_error
        self.pretty, self.dropped, self.mutate = pretty, dropped, mutate
        self.canonical = json.dumps(dict(after_pid=after, host=host, limit=limit),
            ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        # Explicitly an opaque owner fixture, not an admitted configuration arena.
        self.snapshot = message(0, b"opaque-installed-owner-fixture" + b"x" * owner_padding)
        self.capture = words(word("HPCPR001"), kind, reason, errno, wait_status,
                             len(stdout), len(stderr), 0) + stdout + stderr
        self.seen = []

    def request(self, *, third=False, context=b""):
        return words(word("HPCGQ003" if third else "HPCGQ002"), 1, len(self.canonical),
                     int(bool(context)), len(context), 0) + self.canonical + context

    def __call__(self, child, request):
        assert child not in self.seen, (child, self.seen)
        self.seen.append(child)
        if child == 0:
            assert request == words(word("HPPRQ001"), len(self.canonical), 1) + self.canonical
            response = bytearray(256)
            struct.pack_into("<3Q", response, 0, word("HPPRR001"), int(self.params_error is not None), 1)
            if self.params_error is not None:
                struct.pack_into("<Q", response, 72, len(self.params_error))
                response += self.params_error
            else:
                struct.pack_into("<2Q", response, 24, self.after, self.limit)
                struct.pack_into("<Q", response, 56, len(self.host))
                response += self.host
            code, response = 256, bytes(response)
        elif child == 1:
            assert request == words(word("HRCFGQ01"), 16, 0)
            code, response = len(self.snapshot), self.snapshot
        elif child == 2:
            assert request == words(word("HPCFQ001"), len(self.host), len(self.snapshot), 0) + self.host + self.snapshot
            if self.config_error is not None:
                response = message(1, self.config_error)
            else:
                response = message(0, words(word("HPCFI001"), self.platform, len(self.target)) + self.target)
            code = len(response)
        elif child == 3:
            expected = words(word("HPCPQ001"), self.platform, len(self.target), 32,
                20_000_000_000, 0, 0, 0) + self.target + words(word("HPNQ0001"), self.after, self.limit, 0)
            assert request == expected, (len(request), len(expected))
            code, response = (DROPPED, b"") if self.dropped else (64, self.capture)
        elif child == 4:
            expected = change(change(self.capture, 0, word("HPRRQ001")), 56, len(self.target)) + self.target
            assert request == expected
            response = message(int(self.result_error is not None),
                self.result_error if self.result_error is not None else self.pretty)
            code = len(response)
        else:
            raise AssertionError(child)
        if self.mutate is not None and child == self.mutate[0]:
            code, response = self.mutate[1](code, response)
        return code, response


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    build = json.loads(args.build.read_bytes())
    image = Path(build["image"])
    native = Native(image, build["image_sha256"])
    records = []

    def run(label, leaves, expected=None, *, ack_fault=None, request=None):
        session = Session(native, leaves.request() if request is None else request)
        actual = session.run(leaves, ack_fault)
        if expected is None:
            expected = (32, 0, leaves.pretty)
        assert actual == expected, (label, actual, expected)
        records.append(dict(name=label, return_code=actual[0], status=actual[1],
            body_sha256=sha(actual[2]), child_sequence=leaves.seen,
            growth=session.growth, redeliveries=session.redeliveries,
            effects=session.effects, guards_intact=True))
        return session

    try:
        for after, limit in [(0, 1), (0, 64), (4294967295, 128)]:
            leaves = Leaves(after=after, limit=limit, host="主机🙂")
            run("integers-" + str(after) + "-" + str(limit), leaves)
            assert leaves.seen == [0, 1, 2, 3, 4]
        leaves = Leaves(platform=1)
        run("platform-passed-without-policy-substitution", leaves)
        leaves = Leaves()
        run("v3-context-retained", leaves, request=leaves.request(third=True, context=b"opaque-context"))
        error = b"invalid value: integer `4294967296`, expected u32"
        leaves = Leaves(params_error=error)
        run("typed-error-before-config", leaves, (32, 2, error))
        assert leaves.seen == [0]
        for error in [b"unknown host; call host_list for configured names",
                      b"host requires operator execution mode",
                      b"operator process inspection is disabled"]:
            leaves = Leaves(config_error=error)
            run("config-refusal-" + str(len(records)), leaves, (32, 1, error))
            assert leaves.seen == [0, 1, 2]
        leaves = Leaves(kind=1, reason=403, result_error=b"<exact-result-leaf-timeout>")
        run("transport-failure-fields-retained", leaves, (32, 1, leaves.result_error))
        leaves = Leaves(wait_status=1792, stdout=b"invalid-json", stderr=b"stderr\xff\x00",
                        result_error=b"<exact-result-leaf-process-error>")
        run("nonzero-status-raw-stderr-retained", leaves, (32, 1, leaves.result_error))
        leaves = Leaves(stdout=b"bad-json\xff", result_error=b"<exact-result-leaf-json-error>")
        run("success-status-json-error-forwarded", leaves, (32, 1, leaves.result_error))
        leaves = Leaves(dropped=True)
        run("capture-drop-no-result-child", leaves, (DROPPED, None, b""))
        assert leaves.seen == [0, 1, 2, 3]
        leaves = Leaves(host="h" * 20_000, after=4294967295, limit=128,
            owner_padding=60_000, target=b"t" * 30_000, stdout=b"s" * 1_048_576,
            stderr=b"e" * 700, pretty=b"p" * 1_100_000)
        session = run("large-borrow-growth-redelivery", leaves)
        assert leaves.seen == [0, 1, 2, 3, 4] and session.redeliveries >= 4
        assert sum(kind == 1 for kind, _ in session.growth) >= 4
        assert any(kind == 2 for kind, _ in session.growth)
        mutations = [
            ("params-magic", 0, lambda c, r: (c, change(r, 0, 0))),
            ("params-after-overflow", 0, lambda c, r: (c, change(r, 24, 4294967296))),
            ("params-limit-zero", 0, lambda c, r: (c, change(r, 32, 0))),
            ("params-limit-overflow", 0, lambda c, r: (c, change(r, 32, 129))),
            ("params-reserved", 0, lambda c, r: (c, change(r, 40, 1))),
            ("params-host-extent", 0, lambda c, r: (c, change(r, 56, 0))),
            ("params-return", 0, lambda c, r: (255, r)),
            ("snapshot-reserved", 1, lambda c, r: (c, change(r, 16, 1))),
            ("snapshot-extent", 1, lambda c, r: (c, change(r, 24, 0))),
            ("config-magic", 2, lambda c, r: (c, change(r, 32, 0))),
            ("config-platform", 2, lambda c, r: (c, change(r, 40, 2))),
            ("config-target-extent", 2, lambda c, r: (c, change(r, 48, 0))),
            ("capture-kind", 3, lambda c, r: (c, change(r, 8, 2))),
            ("capture-success-reason", 3, lambda c, r: (c, change(r, 16, 403))),
            ("capture-reserved", 3, lambda c, r: (c, change(r, 56, 1))),
            ("capture-extent", 3, lambda c, r: (c, change(r, 40, U64))),
            ("capture-return", 3, lambda c, r: (63, r)),
            ("result-status", 4, lambda c, r: (c, change(r, 8, 2))),
            ("result-reserved", 4, lambda c, r: (c, change(r, 16, 1))),
            ("result-extent", 4, lambda c, r: (c, change(r, 24, 0))),
        ]
        for label, child, mutate in mutations:
            leaves = Leaves(mutate=(child, mutate))
            run(label, leaves, (INVALID, None, b""))
            assert leaves.seen[-1] == child
        for offset, value in [(0, 0), (8, 999), (16, 999), (32, 0),
                              (48, 0), (64, 999), (80, 1), (88, 1), (104, 1)]:
            run("ack-field-" + str(offset), Leaves(), (INVALID, None, b""),
                ack_fault=(0, offset, value))
        leaves = Leaves()
        run("request-reserved", leaves, (INVALID, None, b""),
            request=change(leaves.request(), 40, 1))
        assert not leaves.seen
        assert sha(image.read_bytes()) == build["image_sha256"]
    finally:
        native.close()
    report = dict(schema="hepta.runtime.host-processes-call.native-controls.v1",
        status="PASS", image_sha256=build["image_sha256"], source_sha256=build["source_sha256"],
        build_sha256=sha(args.build.read_bytes()), test_sha256=sha(Path(__file__).read_bytes()),
        cases=len(records), records=records, child_boundaries_simulated=True,
        actual_hia_executed=True, public_registered=False, transport_qualified=False,
        config_projection_qualified=False, result_projection_qualified=False)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "qualification.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "cases", "image_sha256", "source_sha256")}, sort_keys=True))


if __name__ == "__main__":
    main()
