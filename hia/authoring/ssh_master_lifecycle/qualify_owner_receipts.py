#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run the actual native parent image against explicitly synthetic child receipts."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
Q = lambda *v: struct.pack("<" + "Q" * len(v), *v)
U = lambda raw, at=0: struct.unpack_from("<Q", raw, at)[0]
WAIT, INVALID, SHORT, MAX = 0xFFFFFFDF, 0xFFFFFFFF, 0xFFFFFFFE, (1 << 64) - 1
ROOT = b"/tmp/hs-0123456789abcdef"
SOCKET = ROOT + b"/c"


def replace(raw, at, value):
    return raw[:at] + Q(value) + raw[at + 8:]


def initial(target=b"target", deadline=200):
    return b"HSMOQ001" + Q(0, 7, 11, 12, 13, 1000, deadline, 0, 100, 0, 4, len(target), 0, 0, 0) + b"/tmp" + target


def root_result(removed=False, failed=False):
    return b"HSMRR001" + Q(int(failed), 7, 11, 13, 1000, 0, 0, 3 if removed else 2,
        3, 55, len(ROOT), len(SOCKET), 5 if failed else 0, 39 if failed else 0, 0) + ROOT + SOCKET


def control_effect(kind=1, sequence=1):
    return (b"HSMCE001" + Q(kind, sequence, 32 if kind == 8 else MAX - 99, 256, 0, 0, 0)).ljust(256, b"\0")


def control_result(reason=0):
    return b"HSMCR001" + Q(int(reason != 0), 7, 11, 17, 123456, reason, 0, 3, 55, 3, 56,
                           4 if reason == 0 else 0, 1 if reason == 0 else 0, 20, 0)


def group_result(reason=0):
    return b"HSGCR001" + Q(int(reason != 0), 7, 11, 17, 123456, reason, 0, 10 if reason == 3 else 0,
        int(reason == 0), int(reason == 3), 103, 0, 9 if reason == 0 else 0, 2, 1, 100, 0, 0, 0)


def stat_bytes(socket=False):
    raw = bytearray(144)
    raw[:24] = Q(3, 56 if socket else 55, 1 if socket else 2)
    struct.pack_into("<II", raw, 24, 0o140600 if socket else 0o40700, 1000)
    return bytes(raw)


class Harness:
    def __init__(self, module, wire_module, target=b"target", deadline=200):
        self.session = module.session(output_capacity=32768, workspace_capacity=131072)
        self.wire_module = wire_module
        self.seconds, self.nano = 100, 0
        self.pending = None
        self.last_output = bytes(32768)
        self.last_workspace = bytes(131072)
        self.input = initial(target, deadline)

    def call(self, wire, expected=WAIT):
        code, output, work = self.session.invoke_raw(wire)
        assert code == expected, (hex(code), hex(expected), output[:256].hex())
        self.last_output, self.last_workspace = output, work
        if code == WAIT:
            assert output[:8] == b"HSMOE001"
            self.pending = output[:64 + U(output, 24)]
            return self.pending
        self.pending = None
        return output[:code]

    def refuse(self, wire, expected=INVALID):
        code, output, work = self.session.invoke_raw(wire)
        assert code == expected and work == self.last_workspace and output == self.last_output

    def acknowledgement(self, value=0, payload=b"", flags=0):
        self.nano += 1
        assert self.pending is not None
        return b"HSMOA001" + Q(7, U(self.pending, 16), U(self.pending, 8), value & MAX, len(payload),
            self.seconds, self.nano, flags, 0, 0, 0, 0, 0, 0, 0) + payload

    def ack(self, value=0, payload=b"", flags=0, expected=WAIT):
        return self.call(self.acknowledgement(value, payload, flags), expected)

    def selected(self, kind):
        assert self.pending is not None and U(self.pending, 8) == kind, self.pending
        return self.pending

    def start(self):
        self.call(self.input)
        self.selected(1)

    def before_spawn(self):
        self.start()
        raw = root_result()
        self.ack(len(raw), raw)
        wire = self.selected(2)[64:]
        result = self.wire_module.invoke(wire, output_capacity=32768, workspace_capacity=8)
        self.ack(len(result), result)
        self.selected(3)

    def before_control(self, uncertain=False, isolated=True):
        self.before_spawn()
        spawned = b"HSMPS001" + Q(2 if uncertain else 0, 123456, 17, 30, 31,
                                  5 if uncertain else 0, 123456 if isolated else 0)
        self.ack(0, spawned)
        if not uncertain:
            self.selected(4)

    def pending_diagnostic(self, ready=False):
        self.before_control()
        result = control_result() if ready else control_effect()
        self.ack(len(result) if ready else WAIT, result)
        self.selected(5)

    def control_ack(self, value=0, payload=b""):
        effect = self.selected(6)[64:]
        return b"HSMCA001" + Q(7, U(effect, 16), U(effect, 8), value & MAX, len(payload),
            self.seconds, self.nano + 1, 0, 0, 0, 0, 0, 0, 0, 0) + payload

    def abandon_to_group(self):
        pending = self.selected(4)
        assert pending[64:72] == b"HSMCD001"
        self.ack(128, control_result(16))
        self.selected(7)

    def finish_cleanup(self, release_error=0, root_error=False, diagnostic_error=0):
        self.selected(7)
        self.ack(160, group_result())
        self.selected(9)
        self.ack(-release_error)
        if U(self.pending, 8) == 5:
            self.ack(-diagnostic_error)
            self.selected(11)
            self.ack()
        root = self.selected(1)[64:]
        assert root[:8] == b"HSMRQ001" and U(root, 8) == 1
        result = root_result(removed=not root_error, failed=root_error)
        self.ack(len(result), result)
        self.selected(11)
        return self.ack(expected=256 + len(ROOT) + len(SOCKET))

    def advance(self, kind, flags=0):
        self.nano += 1
        wire = b"HSMOQ001" + Q(kind, 7, 11, 12, 13, 1000, 0, 0, self.seconds, self.nano, 0, 0, 0, 0, flags)
        return self.call(wire)

    def close(self):
        self.session.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, build, out = args.runtime.resolve(strict=True), args.build.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    metadata = json.loads((build / "BUILD.json").read_bytes())
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_loader import NativeModule
    cases = []

    def passed(name):
        cases.append(dict(name=name, passed=True, synthetic_receipts=True, physical_effects_executed=False))

    owner, wire, control = (metadata["members"][name] for name in ("owner", "wire", "control"))
    with NativeModule(owner["manifest_path"], manifest_sha256=owner["manifest"]["sha256"]) as module, \
         NativeModule(wire["manifest_path"], manifest_sha256=wire["manifest"]["sha256"]) as wire_module, \
         NativeModule(control["manifest_path"], manifest_sha256=control["manifest"]["sha256"]) as control_module:
        h = Harness(module, wire_module)
        for at, value, name in ((16, 0, "zero-generation"), (24, 0, "zero-context"), (32, 0, "zero-owner"),
            (40, 0, "zero-root-capability"), (48, 1 << 32, "uid-width"), (64, 10**9, "deadline-nanoseconds"),
            (80, 10**9, "clock-nanoseconds"), (120, 1, "reserved")):
            h.refuse(replace(h.input, at, value))
            passed("initial-refusal-" + name)
        h.refuse(h.input[:129] + b"\0" + h.input[130:])
        passed("embedded-nul-tempdir-refused-before-root-effect")
        h.close()
        h = Harness(module, wire_module, deadline=100)
        result = h.call(h.input, 256)
        assert U(result, 8) == 2 and U(result, 96) == 1 and U(result, 64) == 0
        passed("expired-original-deadline-creates-no-root-or-master")
        h.close()
        h = Harness(module, wire_module)
        h.start()
        payload = root_result()
        acknowledgement = h.acknowledgement(len(payload), payload)
        for at, value, name in ((8, 8, "generation"), (16, 99, "sequence"), (24, 3, "effect"),
            (48, 99, "clock-backwards"), (56, 10**9, "clock-nanoseconds"), (64, 4, "flags"),
            (72, 1, "reserved"), (144, 8, "root-generation"), (160, 14, "root-capability"),
            (192, 3, "root-success-ownership"), (248, 1, "root-reserved")):
            h.refuse(replace(acknowledgement, at, value))
            passed("pending-receipt-refusal-" + name)
        h.close()
        h = Harness(module, wire_module, target=b"tar\0get")
        h.start()
        h.ack(len(payload), payload)
        code, _, _ = wire_module.invoke_raw(h.selected(2)[64:], output_capacity=32768, workspace_capacity=8)
        assert code == INVALID
        h.ack(code)
        h.selected(1)
        payload = root_result(removed=True)
        result = h.ack(len(payload), payload, expected=256 + len(ROOT) + len(SOCKET))
        assert U(result, 96) == 3 and U(result, 64) == 0 and U(result, 88) == 3
        passed("actual-native-wire-refusal-cleans-root-before-any-spawn")
        h.close()
        h = Harness(module, wire_module)
        h.before_spawn()
        payload = b"HSMPS001" + Q(0, 123456, 17, 30, 31, 0, 123456)
        acknowledgement = h.acknowledgement(0, payload)
        for at, value, name in ((144, 0, "pid"), (152, 0, "child-capability"), (168, MAX, "pidfd"),
            (176, 5, "success-with-errno"), (184, 123457, "foreign-group")):
            h.refuse(replace(acknowledgement, at, value))
            passed("spawn-receipt-refusal-" + name)
        h.close()
        h = Harness(module, wire_module)
        h.before_control(uncertain=True, isolated=False)
        assert U(h.selected(11), 32) == 30
        result = h.ack(expected=256 + len(ROOT) + len(SOCKET))
        assert U(result, 96) == 4 and U(result, 112) == 1 and U(result, 120) == 5
        assert U(result, 72) == U(result, 80) == 0 and U(result, 88) == 2 and U(result, 232) == 31
        passed("uncertain-unconfirmed-group-retains-master-and-root-without-signal-or-release")
        h.close()
        h = Harness(module, wire_module)
        h.before_control()
        child = control_module.session(output_capacity=256, workspace_capacity=1024)

        def dispatch_child():
            selected = h.selected(4)[64:]
            code, raw, work = child.invoke_raw(selected)
            assert code in (WAIT, 128)
            h.ack(code, raw if code == WAIT else raw[:128])
            return code, raw, work

        dispatch_child()
        for is_socket in (False, True):
            h.selected(5)
            h.ack(-11)
            assert U(h.selected(6), 72) == 1
            payload = h.control_ack(0, stat_bytes(is_socket))
            h.ack(0, payload)
            dispatch_child()
        h.selected(5)
        h.ack(-11)
        assert U(h.selected(6), 72) == 2
        payload = h.control_ack(32)
        acknowledgement = h.acknowledgement(0, payload, flags=1)
        for at, value, name in ((136, 8, "generation"), (144, 99, "sequence"), (152, 8, "operation"),
            (168, 1, "payload-length"), (184, 10**9, "clock"), (216, 1, "reserved")):
            h.refuse(replace(acknowledgement, at, value))
            passed("physical-child-receipt-refusal-" + name)
        h.call(acknowledgement)
        assert h.selected(4)[64:] == payload
        code, child_output, child_workspace = dispatch_child()
        assert code == WAIT and U(child_output, 8) == 3 and U(child_workspace, 120) == 32
        passed("performed-child-effect-is-adopted-before-cancellation-selection")
        h.selected(5)
        h.ack(-11, flags=0)
        pending = h.selected(4)
        assert pending[64:72] == b"HSMCD001" and U(pending, 80) == U(child_output, 16)
        passed("cancellation-is-sticky-and-abandons-only-new-unperformed-effect")
        code, child_output, child_workspace = dispatch_child()
        assert code == WAIT and U(child_output, 8) == 8 and U(child_output, 24) == 32
        h.selected(6)
        h.ack(0, h.control_ack())
        code, child_output, child_workspace = dispatch_child()
        assert code == 128 and U(child_output, 48) == 16 and U(child_workspace, 120) == MAX
        h.selected(7)
        passed("actual-native-control-child-closes-the-adopted-original-socket-before-group-retirement")
        result = h.finish_cleanup()
        assert U(result, 96) == 5 and U(result, 72) == U(result, 80) == 1 and U(result, 88) == 3
        passed("cancelled-parent-completes-original-reap-release-diagnostic-and-root-chain")
        child.close()
        h.close()
        h = Harness(module, wire_module)
        h.pending_diagnostic()
        h.seconds = 201
        h.ack()
        h.selected(11)
        h.ack()
        h.abandon_to_group()
        result = h.finish_cleanup(root_error=True)
        assert U(result, 96) == 7 and U(result, 112) == 8 and U(result, 168) == 5 and U(result, 176) == 39
        passed("diagnostic-completion-wins-deadline-tie-and-preserves-independent-root-error")
        h.close()
        h = Harness(module, wire_module)
        h.pending_diagnostic()
        h.ack()
        h.ack()
        h.abandon_to_group()
        result = h.ack(160, group_result(3), expected=256 + len(ROOT) + len(SOCKET))
        assert U(result, 112) == 1 and U(result, 128) == 10 and U(result, 88) == 2
        assert U(result, 72) == U(result, 80) == 0 and U(result, 232) == 31
        passed("failed-original-wait-prevents-registry-release-root-removal-and-pidfd-close")
        h.close()
        h = Harness(module, wire_module)
        h.pending_diagnostic(ready=True)
        result = h.ack(-11, expected=256 + len(ROOT) + len(SOCKET))
        assert U(result, 8) == 0 and U(result, 72) == 0
        h.advance(2, flags=1)
        result = h.ack(-11, expected=256 + len(ROOT) + len(SOCKET))
        assert U(result, 8) == 1 and U(result, 184) == 1 and U(result, 72) == 0
        assert U(h.last_workspace, 72) == 200
        passed("active-cancel-only-notifies-passenger-without-dropping-owner-or-renewing-deadline")
        h.advance(1)
        result = h.finish_cleanup(release_error=5, diagnostic_error=9)
        assert U(result, 112) == 6 and U(result, 136) == 5 and U(result, 152) == 9
        assert U(result, 72) == 1 and U(result, 80) == 0 and U(result, 88) == 3
        passed("release-and-diagnostic-errors-both-survive-while-confirmed-root-is-removed")
        h.refuse(initial())
        passed("terminal-owner-cannot-reinitialize-original-custody")
        h.close()
        h = Harness(module, wire_module)
        h.pending_diagnostic()
        for _ in range(1024):
            h.ack(8192, bytes(8192))
            h.selected(5)
        assert U(h.last_workspace, 208) == 8388608
        h.ack(1, b"x")
        assert U(h.selected(11), 32) == 30
        h.ack()
        h.abandon_to_group()
        result = h.finish_cleanup()
        assert U(result, 96) == 8 and U(result, 144) == 3 and U(result, 160) == 8388609
        passed("diagnostic-cap-admits-exactly-eight-mib-and-refuses-the-next-byte")
        h.close()
    report = dict(schema="hepta.runtime.ssh-master-owner.synthetic-receipts.v1", status="NATIVE_OWNER_RECEIPTS_PASS",
        build=metadata, qualifier=PIN(Path(__file__)), cases=cases, physical_effects_executed=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status=report["status"], native_synthetic_controls=len(cases), report=PIN(out / "report.json"))))


if __name__ == "__main__":
    main()
