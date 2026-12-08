#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute the HIA registry image with explicit synthetic clocks and tokens."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import sys

Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
U = lambda raw, at=0: struct.unpack_from("<Q", raw, at)[0]
PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
INVALID, SHORT, GROW, MAX = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFDD, (1 << 64) - 1
MESSAGES = {
    1: b"SSH cancelled before endpoint setup; no command submitted",
    2: b"SSH stopped before endpoint setup; no command submitted",
    3: b"original SSH deadline before endpoint setup; no command submitted",
    4: b"SSH cancelled or expired before endpoint setup; no command submitted",
}


def replace(raw, at, value):
    return raw[:at] + Q(value) + raw[at + 8:]


class Registry:
    def __init__(self, module, capacity=32768):
        self.module = module
        self.session = module.session(output_capacity=256, workspace_capacity=capacity)
        self.capacity = capacity
        self.clock = (100, 0)
        self.output = bytes(256)
        self.work = bytes(capacity)
        self.tickets = {}
        self.log = []

    def request(self, owner, op=0, target=b"target", flags=0, deadline=(200, 0)):
        ticket, sequence = (0, 0) if op == 0 else self.tickets[owner]
        return b"HSEQ0001" + Q(op, 7, owner, ticket, sequence, *self.clock,
            *(deadline if op == 0 else (0, 0)), flags, len(target) if op == 0 else 0,
            0, 0, 0, 0) + (target if op == 0 else b"")

    def call(self, wire, status=None, reason=0, code=None):
        previous_work = self.work
        value, output, work = self.session.invoke_raw(wire)
        if code is not None:
            assert value == code, (hex(value), hex(code))
            if code == INVALID:
                assert work == self.work and output == self.output
            if code == GROW:
                assert work == previous_work and U(output, 8) == 6
            self.output, self.work = output, work
            self.log.append(dict(operation=U(wire, 8), owner=U(wire, 24), return_code=value))
            return output
        assert 128 <= value <= 256 and output[:8] == b"HSER0001", (value, output[:128].hex())
        raw = output[:value]
        assert U(raw, 8) == status and U(raw, 16) == reason, (U(raw, 8), U(raw, 16), status, reason)
        assert U(raw, 24) == 7 and U(raw, 32) == U(wire, 24)
        assert (U(raw, 80), U(raw, 88)) == self.clock and U(raw, 120) == 0
        assert raw[128:] == MESSAGES.get(reason, b"")
        owner = U(raw, 32)
        if status in (1, 2, 3):
            self.tickets[owner] = (U(raw, 40), U(raw, 48))
        else:
            self.tickets.pop(owner, None)
        self.output, self.work = output, work
        self.log.append(dict(operation=U(wire, 8), owner=owner, status=status, reason=reason,
                             ticket=U(raw, 40), sequence=U(raw, 48), live_count=U(raw, 96)))
        return raw

    def perform(self, owner, op=0, status=None, reason=0, **kwargs):
        return self.call(self.request(owner, op, **kwargs), status=status, reason=reason)

    def held(self, owner, target=b"target", deadline=(200, 0)):
        self.perform(owner, target=target, deadline=deadline, status=2)
        return self.perform(owner, 2, status=3)

    def grow(self, capacity):
        old = self.session
        self.session = self.module.session(output_capacity=256, workspace_capacity=capacity)
        ctypes.memmove(self.session._workspace, self.work, len(self.work))
        ctypes.memmove(self.session._output, self.output, len(self.output))
        self.work += bytes(capacity - len(self.work))
        self.capacity = capacity
        old.close()

    def close(self):
        self.session.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, build, out = args.runtime.resolve(strict=True), args.build.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    report = json.loads((build / "BUILD.json").read_bytes())
    assert all(PIN(root / name) == identity for name, identity in report["inputs"].items())
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_loader import NativeModule
    manifest = Path(report["manifest_path"])
    module = NativeModule(manifest, manifest_sha256=PIN(manifest)["sha256"])
    cases = []

    def record(name, registry):
        cases.append(dict(name=name, status="PASS", operations=registry.log,
                          terminal_live_count=U(registry.work, 32)))
        registry.close()

    r = Registry(module)
    r.held(1)
    r.perform(2, status=1)
    r.perform(3, status=1)
    r.perform(3, 1, status=1)
    r.perform(1, 3, status=4)
    r.perform(3, 1, status=1)
    r.perform(2, 1, status=2)
    r.perform(3, 1, status=1)
    r.perform(2, 2, status=3)
    r.perform(2, 3, status=4)
    r.perform(3, 1, status=2)
    r.perform(3, 2, status=3)
    r.perform(3, 3, status=4)
    assert U(r.work, 24) == 64 and U(r.work, 16) == 4 and not any(r.work[64:])
    record("exact-target FIFO; reserved permit blocks; all idle keys reclaimed", r)

    r = Registry(module)
    targets = [b"", b"target", b"Target", b"target\x00", b"target\x00suffix",
               "é".encode(), "e\u0301".encode(), "目标".encode(), "🚀".encode()]
    for owner, target in enumerate(targets, 1):
        r.held(owner, target)
    assert U(r.work, 32) == len(targets)
    for owner in reversed(range(1, len(targets) + 1)):
        r.perform(owner, 3, status=4)
    record("exact UTF8 bytes; no alias folding, normalization or global count gate", r)

    for flags, reason in ((1, 1), (2, 2), (3, 1)):
        r = Registry(module)
        r.perform(1, flags=flags, deadline=(99, 0), status=5, reason=reason)
        assert U(r.work, 16) == 1 and U(r.work, 32) == 0
        record("biased admission flags " + str(flags), r)
        r = Registry(module)
        r.held(1)
        r.perform(2, status=1)
        r.clock = (201, 0)
        r.perform(2, 1, flags=flags, status=5, reason=reason)
        r.perform(1, 3, status=4)
        record("biased queued flags " + str(flags), r)

    r = Registry(module)
    r.perform(1, deadline=(100, 0), status=2)
    r.perform(1, 2, status=5, reason=4)
    r.held(2)
    r.perform(3, deadline=(100, 0), status=5, reason=3)
    r.perform(4, status=1)
    r.clock = (200, 0)
    r.perform(4, 1, status=5, reason=3)
    r.perform(2, 3, status=4)
    record("Tokio future-first timeout: free lock postcheck versus queued deadline", r)

    for flags in (1, 2, 3):
        r = Registry(module)
        r.perform(1, status=2)
        r.perform(1, 2, flags=flags, status=5, reason=4)
        r.held(2)
        r.perform(2, 3, status=4)
        record("fresh post-acquire cancellation check " + str(flags), r)

    r = Registry(module)
    r.held(1)
    r.perform(2, status=1)
    r.perform(3, status=1)
    r.perform(2, 4, status=4, reason=5)
    r.perform(1, 3, status=4)
    r.clock = (201, 0)
    r.perform(3, 1, status=2)
    r.perform(3, 2, status=5, reason=4)
    record("abandoned original queue item removed; expired free successor rechecks after acquire", r)

    r = Registry(module)
    r.perform(1, status=2)
    confirm = r.request(1, 2)
    mutations = [(16, 8), (24, 9), (32, 9), (40, 9), (48, 99), (56, 1000000000),
                 (64, 201), (72, 1), (80, 4), (88, 1), (96, 1), (104, 1), (112, 1), (120, 1)]
    for offset, value in mutations:
        r.call(replace(confirm, offset, value), code=INVALID)
    r.call(confirm + b"\0", code=INVALID)
    r.call(confirm[:120], code=SHORT)
    r.perform(1, 2, status=3)
    r.call(confirm, code=INVALID)
    release = r.request(1, 3)
    r.perform(1, 3, status=4)
    r.call(release, code=INVALID)
    r.held(2)
    r.call(replace(release, 24, 2), code=INVALID)
    r.perform(2, 3, status=4)
    record("foreign/stale tickets, generation, sequence, deadline rewrite and reserved words refused", r)

    r = Registry(module)
    invalid_utf8 = [b"\x80", b"\xc0\x80", b"\xc1\xbf", b"\xc2", b"\xe0\x9f\xbf",
                    b"\xed\xa0\x80", b"\xf0\x8f\xbf\xbf", b"\xf4\x90\x80\x80", b"\xf5\x80\x80\x80"]
    for target in invalid_utf8:
        r.call(r.request(1, target=target), code=INVALID)
    r.held(1)
    r.call(r.request(1), code=INVALID)
    r.call(r.request(1, 1), code=INVALID)
    r.perform(1, 3, status=4)
    record("invalid UTF8, duplicate owner and wrong phase cannot change registry", r)

    r = Registry(module, 64)
    first = r.request(1)
    outgrow = r.call(first, code=GROW)
    assert U(outgrow, 104) == 200 and not any(r.work)
    r.grow(208)
    r.call(first, status=2)
    r.perform(1, 2, status=3)
    waiting = r.request(2)
    r.call(waiting, code=GROW)
    assert U(r.work, 16) == 2 and U(r.work, 32) == 1
    r.grow(4096)
    r.clock = (201, 0)
    r.perform(2, status=5, reason=3)
    r.perform(1, 3, status=4)
    r.clock = (202, 0)
    r.held(3, deadline=(300, 0))
    r.perform(3, 3, status=4)
    record("native capacity retry preserves bytes, original deadline, ticket identity and moved state", r)

    r = Registry(module, 262144)
    for owner in range(1, 257):
        r.perform(owner, status=2 if owner == 1 else 1)
    r.perform(1, 2, status=3)
    for owner in range(1, 257):
        if owner > 1:
            r.perform(owner, 1, status=2)
            r.perform(owner, 2, status=3)
        r.perform(owner, 3, status=4)
    assert U(r.work, 16) == 257 and U(r.work, 32) == 0
    record("256 original same-target tickets, no fixed semaphore/count gate, complete FIFO retirement", r)

    for field, value in ((16, MAX), (24, 63), (32, 1), (48, 1000000000), (56, MAX)):
        r = Registry(module)
        r.held(1)
        r.perform(1, 3, status=4)
        raw = replace(r.work, field, value)
        ctypes.memmove(r.session._workspace, raw, len(raw))
        r.work = raw
        r.call(r.request(2), code=INVALID)
        record("synthetic owned-state corruption/overflow refusal field " + str(field), r)

    r = Registry(module)
    r.clock = (100, 999999999)
    r.perform(1, deadline=(101, 0), status=2)
    r.clock = (101, 0)
    r.perform(1, 2, status=5, reason=4)
    r.call(replace(r.request(2), 48, 100), code=INVALID)
    record("nanosecond boundary and registry monotonic clock", r)

    result = dict(schema="hepta.runtime.ssh-endpoint-setup.native-controls.v1", status="PASS",
        qualifier=PIN(Path(__file__)), construction=PIN(build / "BUILD.json"), manifest=PIN(manifest),
        image=report["image"], case_count=len(cases), cases=cases,
        actual_native_image_executed=True, clocks_and_tokens="explicit synthetic qualification inputs",
        actual_master_spawned_here=False, production_endpoint_registry_integrated=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    (out / "RESULT.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    assert all(PIN(root / name) == identity for name, identity in report["inputs"].items())
    print(json.dumps(dict(status="PASS", cases=len(cases), result=PIN(out / "RESULT.json"))))


if __name__ == "__main__":
    main()
