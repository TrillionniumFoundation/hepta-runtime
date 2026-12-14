#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute the custody parent with explicitly synthetic child-owner receipts."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys

Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
U = lambda raw, at=0: struct.unpack_from("<Q", raw, at)[0]
PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
WAIT, INVALID, SHORT, MAX = 0xFFFFFFDF, 0xFFFFFFFF, 0xFFFFFFFE, (1 << 64) - 1
ROOT = b"/tmp/hs-0123456789abcdef"
SOCKET = ROOT + b"/c"


def replace(raw, at, value):
    return raw[:at] + Q(value) + raw[at + 8:]


def master_result(stage=0, sequence=20, diagnostic=0, failed=False):
    terminal = stage == 2
    return b"HSMOR001" + Q(stage, int(failed), 7, 11, 13, 17, 19, 12345,
        int(terminal and not failed), int(terminal and not failed), 3 if terminal and not failed else 2,
        0, 0, int(failed), 3 if failed else 0, 10 if failed else 0, 0,
        diagnostic, 5 if diagnostic == 2 else 0, 20, 0, 0, int(diagnostic >= 2),
        55, 66, len(ROOT), len(SOCKET), MAX if terminal else 30, MAX if terminal else 31,
        sequence, 0) + ROOT + SOCKET


def passenger_result(error=False):
    return b"HSSRES01" + Q(96, int(error), 403 if error else 0, 0, 9 if error else 0,
        0x10000, 3, 0x20000, 4, 31, 0)


class Parent:
    def __init__(self, module, capture, output=16384, workspace=2048):
        self.session = module.session(output_capacity=output, workspace_capacity=workspace)
        self.output, self.work = bytes(output), bytes(workspace)
        self.capture = capture
        self.clock = 100000000000
        self.pending = None
        self.calls = []

    def initial(self, flags=0):
        ready = master_result()
        return b"HSPMQ001" + Q(0, 7, 11, 13, 17, 1000, 200, 0, self.clock // 10**9,
            self.clock % 10**9, 29, 31, len(ready), flags, 0) + ready

    def call(self, wire, expected=WAIT):
        before, old_output = self.work, self.output
        code, output, work = self.session.invoke_raw(wire)
        raw = Q(len(wire), len(before), len(old_output), code) + wire + before + old_output + work + output
        self.capture.write(Q(len(raw)) + raw)
        assert code == expected, (hex(code), hex(expected), wire[:128].hex(), output[:128].hex())
        if expected in (INVALID, SHORT):
            assert output == old_output and work == before
        elif code == WAIT:
            assert output[:8] == b"HSPME001" and U(output, 48) == 7 and U(output, 56) == 0
            self.pending = output[:64 + U(output, 24)]
        else:
            assert output[:8] == b"HSPMR001" and code == 224 + U(output, 80)
            self.pending = None
        self.output, self.work = output, work
        self.calls.append(dict(input_magic=wire[:8].decode(), return_code=code,
            effect=U(output, 8) if code == WAIT else None))
        return output[:code] if code != WAIT and code < 16384 else self.pending

    def start(self, flags=0):
        self.call(self.initial(flags))

    def ack(self, value=0, payload=b"", flags=0, expected=WAIT):
        wire = self.acknowledgement(value, payload, flags)
        return self.call(wire, expected)

    def acknowledgement(self, value=0, payload=b"", flags=0):
        assert self.pending is not None
        self.clock += 1
        return b"HSPMA001" + Q(7, U(self.pending, 16), U(self.pending, 8), value & MAX, len(payload),
            self.clock // 10**9, self.clock % 10**9, flags, 0, 0, 0, 0, 0, 0, 0) + payload

    def selected(self, kind):
        assert self.pending is not None and U(self.pending, 8) == kind, self.pending
        return self.pending

    def release_wire(self):
        self.clock += 1
        return b"HSPMQ001" + Q(1, 7, 11, 13, 17, 1000, 0, 0,
            self.clock // 10**9, self.clock % 10**9, 29, 31, 0, 0, 0)

    def release(self):
        self.call(self.release_wire())
        pending = self.selected(6)
        assert (U(pending, 32), U(pending, 40)) == (29, 31)
        result = self.ack(expected=224 + len(master_result()))
        assert U(result, 8) == 1 and U(result, 48) == 0 and not any(result[168:208])
        self.call(self.release_wire(), INVALID)

    def physical(self, kind, sequence, value=0, payload=b"", flags=0):
        self.selected(2)
        effect = b"HSMOE001" + Q(kind, sequence, 0, 30, 8192, 7, 0)
        self.ack(WAIT, effect, flags)
        pending = self.selected(3)
        assert pending[64:] == effect and (U(pending, 32), U(pending, 40)) == (19, 12345)
        self.clock += 1
        acknowledgement = b"HSMOA001" + Q(7, sequence, kind, value & MAX, len(payload),
            self.clock // 10**9, self.clock % 10**9, flags, 0, 0, 0, 0, 0, 0, 0) + payload
        self.ack(0, acknowledgement, flags)
        assert self.selected(2)[64:] == acknowledgement

    def retired(self, failed=False, diagnostic=0, sequence=30):
        pending = self.selected(2)
        assert pending[64:72] == b"HSMOQ001" and U(pending, 72) == 1
        terminal = master_result(2, sequence, diagnostic, failed)
        result = self.ack(len(terminal), terminal, expected=WAIT if failed else 224 + len(terminal))
        if failed:
            self.selected(7)
            result = self.ack(expected=224 + len(terminal))
        return result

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
    manifest = Path(receipt["manifest_path"])
    assert PIN(manifest) == receipt["manifest"]
    module = NativeModule(manifest, manifest_sha256=receipt["manifest"]["sha256"])
    cases = []
    with (out / "native-calls.bin").open("xb") as capture:
        def new(**kwargs):
            return Parent(module, capture, **kwargs)

        def record(name, owner):
            cases.append(dict(name=name, status="PASS", calls=owner.calls))
            owner.close()

        p = new(); p.start(); p.selected(1)
        result = passenger_result()
        p.ack(0, result); p.selected(2)
        final = p.retired()
        assert U(final, 16) == 0 and final[128:224] == result and U(final, 48) == 29
        p.release(); record("original passenger terminal before master retire; borrowed output retained until original release", p)

        p = new(); p.start(); p.ack(1); p.selected(2)
        p.physical(5, 21, -11)
        tick = master_result(1, 21)
        p.ack(len(tick), tick); p.selected(5); p.ack(); p.selected(1)
        p.ack(0, passenger_result()); p.retired(); p.release()
        record("diagnostic EAGAIN and bounded scheduler yield preserve the same passenger", p)

        for diagnostic in (1, 2, 3):
            p = new(); p.start(); p.ack(1)
            tick = master_result(1, 21, diagnostic)
            p.ack(len(tick), tick)
            if diagnostic == 1:
                p.selected(5); p.ack()
            else:
                pending = p.selected(4)
                assert (U(pending, 32), U(pending, 40)) == (29, 31)
                p.ack(); p.selected(1)
                p.ack(1); p.selected(2); p.ack(len(tick), tick)
                p.selected(5); p.ack()
            p.selected(1)
            p.call(p.release_wire(), INVALID)
            p.ack(0, passenger_result(error=diagnostic != 1))
            final = p.retired(diagnostic=diagnostic)
            assert U(final, 72) == int(diagnostic != 1)
            if diagnostic != 1:
                assert U(final, 16) == 1 and not any(final[168:208])
            p.release()
            record("master diagnostic state " + str(diagnostic) + " never drops a pending original capture", p)

        for flags in (1, 2, 3):
            p = new(); p.start(flags); p.selected(4); p.ack(flags=flags)
            p.ack(1, flags=flags)
            tick = master_result(1, 21)
            p.ack(len(tick), tick, flags); p.selected(5); p.ack(flags=flags)
            p.ack(0, passenger_result(True), flags)
            p.retired(); p.release()
            assert sum(row["effect"] == 4 for row in p.calls) == 1
            record("original cancellation/stop flag " + str(flags) + " targets one original handle once", p)

        p = new(); p.start(); p.ack(0, passenger_result())
        failed = master_result(2, 30, 1, True)
        p.ack(len(failed), failed); p.selected(7)
        p.call(p.release_wire(), INVALID)
        final = p.ack(expected=224 + len(failed))
        assert U(final, 16) == U(final, 64) == 1 and not any(final[168:208])
        assert final[224:] == failed
        p.release(); record("master cleanup failure freezes the shared owner and preserves every cleanup field", p)

        p = new(); p.start(); p.clock = 201000000000
        p.ack(1); p.selected(2)
        tick = master_result(1, 21)
        p.ack(len(tick), tick); p.selected(5); p.ack()
        p.ack(0, passenger_result(True)); final = p.retired()
        assert (U(final, 104), U(final, 112)) == (200, 0)
        p.release(); record("original outer deadline does not become permission to retire pending custody", p)

        p = new()
        initial = p.initial()
        for at, value in ((16, 8), (24, 12), (32, 14), (40, 18), (64, 1000000000),
            (80, 1000000000), (88, 0), (96, 0), (104, 255), (112, 4), (120, 1),
            (136, 1), (144, 1), (184, 0), (192, 0), (200, 1), (208, 1), (216, 3),
            (224, 1), (232, 1), (240, 1), (248, 1), (256, 1), (264, 1), (272, 1),
            (280, 1), (296, 1), (304, 1), (312, 1), (336, 0), (344, 90), (368, 0), (376, 1)):
            p.call(replace(initial, at, value), INVALID)
        p.call(initial + b"x", INVALID)
        p.call(initial[:384] + b"\0" + initial[385:], INVALID)
        p.start(); record("foreign or non-READY master, malformed original root/socket and initial identities refused", p)

        p = new(); p.start()
        ack = p.acknowledgement(1)
        for at, value in ((8, 8), (16, 2), (24, 2), (32, 2), (40, 1), (48, 99),
                          (56, 1000000000), (64, 4), (72, 1), (80, 1), (120, 1)):
            p.call(replace(ack, at, value), INVALID)
        p.ack(1)
        effect = b"HSMOE001" + Q(5, 21, 0, 30, 8192, 7, 0)
        p.ack(WAIT, effect); p.selected(3)
        p.clock += 1
        inner = b"HSMOA001" + Q(7, 21, 5, MAX - 10, 0, 100, p.clock % 10**9, 0, 0, 0, 0, 0, 0, 0, 0)
        good = p.acknowledgement(0, inner)
        for at, value in ((128, 0), (136, 8), (144, 20), (152, 11), (168, 1), (176, 101),
                          (184, 1000000000), (192, 1), (200, 1), (248, 1)):
            p.call(replace(good, at, value), INVALID)
        p.call(good); p.selected(2)
        record("stale outer and original master continuations refuse without mutating custody", p)

        p = new(); p.start()
        result = passenger_result()
        for at, value in ((0, 0), (8, 95), (16, 2), (40, 1 << 32), (48, 0), (56, 8388609),
                          (64, 0), (72, 8388609), (80, 32), (88, 1)):
            p.ack(0, replace(result, at, value), expected=INVALID)
        p.ack(0, result)
        terminal = master_result(2, 30)
        for at, value in ((8, 1), (16, 1), (24, 8), (32, 12), (40, 14), (48, 18), (56, 20),
                          (64, 12346), (72, 0), (80, 0), (88, 2), (112, 1), (192, 56),
                          (200, 67), (208, 25), (216, 27), (240, 19), (248, 1)):
            p.ack(len(terminal), replace(terminal, at, value), expected=INVALID)
        final = p.retired(); p.release()
        record("foreign passenger generation, output bounds and premature master-release receipts refused", p)

        for output, workspace in ((16383, 2048), (16384, 2047)):
            p = new(output=output, workspace=workspace)
            p.call(p.initial(), SHORT)
            record("short native buffers retain all original ownership bytes", p)
    raw = (out / "native-calls.bin").read_bytes()
    (out / "native-calls.bin.gz").write_bytes(gzip.compress(raw, compresslevel=9, mtime=0))
    report = dict(schema="hepta.runtime.ssh-mux-capture.native-controls.v1", status="PASS",
        build=PIN(build / "BUILD.json"), qualifier=PIN(Path(__file__)), image=receipt["image"],
        cases=cases, groups=len(cases), native_calls=sum(len(case["calls"]) for case in cases),
        native_bytes=PIN(out / "native-calls.bin"), compressed_native_bytes=PIN(out / "native-calls.bin.gz"),
        synthetic_child_receipts=True, physical_effects_executed=0,
        setup_and_passenger_submission_integrated=False, original_cancel_before_queue_bound=False,
        complete_master_passenger_composition=False, public_async_integrated=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "groups", "native_calls", "image")}))


if __name__ == "__main__":
    main()
