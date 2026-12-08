#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute native passenger custody with declared synthetic kernel receipts."""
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
INVALID, SHORT, MAX = 0xFFFFFFFF, 0xFFFFFFFE, (1 << 64) - 1


def replace(raw, at, value):
    return raw[:at] + Q(value) + raw[at + 8:]


class Custody:
    def __init__(self, module, stream, output=576, workspace=512):
        self.session = module.session(output_capacity=output, workspace_capacity=workspace)
        self.output, self.work = bytes(output), bytes(workspace)
        self.stream = stream
        self.calls = []

    def request(self, op, seq=0, a=0, b=0, clock=0):
        return b"HSDCCQ01" + Q(op, 17, 19, 23, seq, a, b, clock & MAX, clock >> 64, 0, 0, 0, 0, 0, 0)

    def call(self, request, status=0, effect=0, reason=0, errno=0, code=576):
        before = self.work
        old_output = self.output
        value, output, work = self.session.invoke_raw(request)
        raw = Q(len(request), len(old_output), len(before), value) + request + old_output + before + output + work
        self.stream.write(Q(len(raw)) + raw)
        self.calls.append(dict(operation=U(request, 8) if len(request) >= 16 else None,
            return_code=value, status=U(output, 24) if value == 576 else None,
            effect=U(output, 32) if value == 576 else None,
            reason=U(output, 48) if value == 576 else None))
        assert value == code, (self.calls[-1], code)
        if code in (INVALID, SHORT):
            assert output == old_output and work == before, "refusal changed owned state or output"
        else:
            assert output[:8] == b"HSDCCR01" and U(output, 8) == 576
            assert U(output, 16) == U(request, 8)
            assert (U(output, 24), U(output, 32), U(output, 48), U(output, 56)) == (status, effect, reason, errno), self.calls[-1]
            assert output[64:576] == work[:512]
        self.output, self.work = output, work
        return output

    def do(self, op, *, seq=0, a=0, b=0, clock=0, **expect):
        return self.call(self.request(op, seq, a, b, clock), **expect)

    def init(self, guard=1):
        self.do(0, a=guard)

    def kill(self, now=100):
        self.do(5, clock=now, status=1, effect=3)
        assert U(self.work, 32) == 3 and U(self.work, 192) == 1
        assert U(self.work, 200) == 1 and U(self.work, 216) + 1 == U(self.work, 40)

    def signal(self, errno=0):
        self.do(7, seq=U(self.work, 40), a=errno, status=1, effect=4)

    def released(self):
        self.do(10, status=1, effect=5)
        self.do(11, seq=U(self.work, 40), status=1, effect=6)
        self.do(13, seq=U(self.work, 40))
        assert U(self.work, 32) == 7 and U(self.work, 88) == U(self.work, 96) == 0

    def owned(self, at, value):
        raw = replace(self.work, at, value)
        ctypes.memmove(self.session._workspace, raw, len(raw))
        self.work = raw

    def close(self):
        self.session.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, build, out = args.runtime.resolve(strict=True), args.build.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    receipt = json.loads((build / "BUILD.json").read_bytes())
    assert all(PIN(root / name) == identity for name, identity in receipt["inputs"].items())
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_loader import NativeModule
    manifest, old_manifest = Path(receipt["manifest_path"]), Path(receipt["original_manifest_path"])
    assert PIN(manifest) == receipt["manifest"] and PIN(old_manifest) == receipt["original_manifest"]
    module = NativeModule(manifest, manifest_sha256=receipt["manifest"]["sha256"])
    old = NativeModule(old_manifest, manifest_sha256=receipt["original_manifest"]["sha256"])
    cases = []
    with (out / "native-calls.bin").open("xb") as stream:
        def session(output=576, workspace=512):
            return Custody(module, stream, output, workspace)

        def record(name, child):
            cases.append(dict(name=name, status="PASS", calls=child.calls))
            child.close()

        c = session(); c.init(); c.do(1); c.do(3, status=1, effect=1)
        c.do(5, clock=100, code=INVALID)
        c.do(4, seq=U(c.work, 40)); c.do(5, clock=100, code=INVALID)
        c.do(2); c.kill()
        c.do(6, seq=U(c.work, 40), clock=100, code=INVALID)
        c.do(5, clock=100, code=INVALID)
        c.signal(); c.do(8, seq=U(c.work, 40), b=9)
        assert U(c.work, 48) == U(c.work, 176) == 1
        c.released(); c.do(12); c.do(14)
        assert not any(c.work)
        record("end actual pipe/wait borrows before kill; original wait, registry and guard order", c)

        for errno in (0, 1, 3, 4, 5, 4095):
            c = session(); c.init(); c.kill(); c.signal(errno)
            assert U(c.work, 128) == errno
            c.do(8, seq=U(c.work, 40), b=0xFF00)
            c.released()
            record("signal errno still requires original wait confirmation " + str(errno), c)

        c = session(); c.init(); c.kill(); c.signal(3)
        sequence = U(c.work, 40)
        c.do(8, seq=sequence, a=1, b=10, status=3, reason=5, errno=10)
        c.do(5, clock=1000, status=3, reason=2)
        c.do(10, status=3, reason=7)
        assert U(c.work, 56) == U(c.work, 88) == U(c.work, 96) == 1 and U(c.work, 192) == 1
        record("uncertain original wait retains registry and guard and forbids another signal", c)

        c = session(); c.init(); c.kill(100); c.signal(1)
        deadline = U(c.work, 72) + (U(c.work, 80) << 64)
        assert deadline == 3000000100
        c.do(8, seq=U(c.work, 40), a=2, clock=deadline - 1, code=INVALID)
        c.do(8, seq=U(c.work, 40), a=2, clock=deadline, status=3, reason=6, errno=1)
        c.do(5, clock=deadline - 1, code=INVALID)
        c.do(5, clock=deadline, status=3, reason=3)
        c.do(5, clock=deadline + 1000000000000, status=3, reason=3)
        assert U(c.work, 72) + (U(c.work, 80) << 64) == deadline
        assert U(c.work, 192) == U(c.work, 200) == 1 and U(c.work, 96) == 1
        record("final drain keeps first 3-second deadline; no late retry, fabricated reap or fresh budget", c)

        for now in ((7 << 64) + MAX - 10, ((1 << 128) - 1) - 3000000000):
            c = session(); c.init(); c.kill(now)
            assert U(c.work, 72) + (U(c.work, 80) << 64) == now + 3000000000
            c.signal(); c.do(8, seq=U(c.work, 40), b=9); c.released()
            record("128-bit original deadline exact carry " + str(now), c)
        c = session(); c.init()
        c.do(5, clock=((1 << 128) - 1) - 3000000000 + 1, code=INVALID)
        c.do(5, clock=(1 << 128) - 1, code=INVALID)
        record("deadline overflow refuses without mutation", c)

        c = session(); c.init(); c.do(3, status=1, effect=1)
        c.do(9, seq=U(c.work, 40), b=0); c.do(5, clock=12345)
        assert U(c.work, 64) == U(c.work, 192) == 0
        c.released(); record("already confirmed original wait emits no group signal", c)
        c = session(); c.init(); c.do(3, status=1, effect=1)
        c.do(9, seq=U(c.work, 40), a=1, b=10, status=3, reason=4, errno=10)
        c.do(5, clock=12345, status=3, reason=2)
        assert U(c.work, 64) == U(c.work, 192) == 0
        record("failed normal wait forbids uncertain cleanup signal", c)

        c = session(); c.init()
        request = c.request(5, clock=100)
        for at, value in ((0, 1), (16, 0), (16, 18), (24, 20), (32, 24), (40, 1),
                          (48, 1), (56, 1), (80, 1), (88, 1), (96, 1), (104, 1), (112, 1), (120, 1)):
            c.call(replace(request, at, value), code=INVALID)
        c.call(request[:120], code=INVALID); c.call(request + b"x", code=INVALID)
        c.kill(); stale = c.request(7, seq=U(c.work, 40), a=0)
        for at, value in ((24, 20), (32, 24), (40, 0), (40, U(c.work, 40) + 1), (48, 4096), (56, 1), (64, 1)):
            c.call(replace(stale, at, value), code=INVALID)
        c.signal(); c.call(stale, code=INVALID)
        record("foreign identities, stale effects, reserved bytes and signal errno refused", c)

        for at, value in ((0, 0), (48, 2), (104, 1), (96, 0), (232, 1),
                          (192, MAX), (200, MAX), (40, MAX)):
            c = session(); c.init(); c.owned(at, value)
            if at == 40:
                c.owned(216, MAX)
            c.do(5, clock=100, code=INVALID)
            record("synthetically corrupted/exhausted original state cannot signal " + str(at), c)

        for output, workspace in ((575, 512), (576, 511)):
            c = session(output, workspace); c.do(5, clock=100, code=SHORT)
            record("short bounded native buffers do not mutate ownership", c)

        # The old policy has no signal effect in this trace. Every output and owned
        # byte must match the new native image through ordinary completion.
        a, b = session(), Custody(old, stream)
        steps = [(0, 0, 1, 0), (1, 0, 0, 0), (3, 0, 0, 0), (4, 1, 0, 0),
                 (2, 0, 0, 0), (3, 0, 0, 0), (9, 2, 0, 0x700),
                 (10, 0, 0, 0), (11, 3, 0, 0), (13, 4, 0, 0), (12, 0, 0, 0), (14, 0, 0, 0)]
        for op, sequence, first, second in steps:
            status, effect = (1, {3: 1, 10: 5, 11: 6}[op]) if op in (3, 10, 11) else (0, 0)
            request = a.request(op, seq=sequence, a=first, b=second)
            a.call(request, status=status, effect=effect)
            b.call(request, status=status, effect=effect)
            assert a.work == b.work and a.output == b.output
        b.close(); record("all native ordinary completion bytes equal the frozen qualified original", a)

    report = dict(schema="hepta.runtime.ssh-passenger-child.native-controls.v1", status="PASS",
        build=PIN(build / "BUILD.json"), qualifier=PIN(Path(__file__)), manifest=PIN(manifest),
        image=receipt["image"], original_image=receipt["original_image"], cases=cases,
        groups=len(cases), native_calls=sum(len(case["calls"]) for case in cases) + len(steps),
        complete_native_bytes=PIN(out / "native-calls.bin"), synthetic_kernel_receipts=True,
        actual_process_groups_qualified=False, complete_master_passenger_composition=False,
        public_async_integrated=False, current_unix_master_transport_qualified=False,
        public_route_qualified=False, production_activated=False)
    (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "groups", "native_calls", "image")}))


if __name__ == "__main__":
    main()
