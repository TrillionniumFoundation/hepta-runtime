#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the actual HIA ELF against the frozen original fd-pass policy."""
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import random
import runpy
import socket
import struct
import subprocess
import unittest

REQUEST = b"HSPPRQ01"
REPLY = b"HSPPRP01"
HEADER = 32
ROW = 136
ORIGINAL = "62806672b699d794e2fe9c738a281727fa1fd6595266440a747f8a4145d449e9"
TIERS = ("usb4", "ethernet", "wifi", "tailscale")


def words(*values):
    return struct.pack("<" + "Q" * len(values), *values)


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def address(value):
    return ipaddress.ip_address(value).packed.ljust(16, b"\0") if value else bytes(16)


def endpoint(row, expected=False):
    family = 4 if row["family"] == socket.AF_INET else 6
    flags = (int(row["source"] is not None) | (int(row["interface_policy"] == "required") << 1)
             | (int(row["check_ssh_banner"]) << 2))
    if expected:
        flags |= int(row["scope_required"]) << 3 | int(row["source_scope_required"]) << 4
    return (words(TIERS.index(row["transport"]), bits(row["timeout"]), family, row["port"], flags)
            + address(row["address"]) + address(row["source"])
            + (row["interface"] or "").encode("ascii").ljust(64, b"\0"))


def plan_frame(original, inventory, peer):
    ordered, total = original["load_peer"](inventory, peer)
    supplied = sorted(ordered, key=lambda row: row["original_order"])
    data = REQUEST + words(0, bits(total), len(ordered))
    return data + b"".join(endpoint(row) for row in supplied), ordered, total


class PeekSocket:
    """Inject only the bytes/EOF that the original recv(MSG_PEEK) would expose."""
    def __init__(self, payload):
        self.payload = payload

    def settimeout(self, remaining):
        if remaining <= 0:
            raise AssertionError("original tried to receive after deadline")

    def recv(self, limit, flags):
        if (limit, flags) != (8192, socket.MSG_PEEK):
            raise AssertionError("original banner read consumed bytes or changed its limit")
        return self.payload


class PartialPeek(Exception):
    pass


class Clock:
    def monotonic(self):
        return 0.0

    def sleep(self, duration):
        if duration != 0.01:
            raise AssertionError("unexpected original waiting interval")
        raise PartialPeek()


class PolicyTests(unittest.TestCase):
    def run_policy(self, frame, output=None):
        # Full native stdin and stdout are retained per case, not just totals.
        name = f"{len(self.calls):04d}"
        observed = subprocess.run([str(self.elf)], input=frame, capture_output=True, timeout=5)
        (self.evidence / f"{name}.input").write_bytes(frame)
        (self.evidence / f"{name}.output").write_bytes(observed.stdout)
        (self.evidence / f"{name}.stderr").write_bytes(observed.stderr)
        self.calls.append({"id": name, "case": self.id(), "returncode": observed.returncode})
        self.assertEqual(observed.stderr, b"")
        if output is None:
            self.assertNotEqual(observed.returncode, 0)
            self.assertEqual(observed.stdout, b"")
        else:
            self.assertEqual(observed.returncode, 0)
            self.assertEqual(observed.stdout, output)
        return observed.stdout

    def expect_plan(self, inventory, peer):
        frame, ordered, total = plan_frame(self.original, inventory, peer)
        output = REPLY + words(0, len(ordered), bits(total))
        output += b"".join(endpoint(row, expected=True) for row in ordered)
        return self.run_policy(frame, output)

    def test_original_inventory(self):
        self.expect_plan(self.inventory, self.peer)

    def test_stable_sort_and_scope(self):
        rng = random.Random(141)
        for count in (1, 2, 4, 16):
            rows = []
            for index in range(count):
                row = {"transport": rng.choice(TIERS), "address": f"fe80::{index + 1:x}",
                       "port": 22 + index, "source": "fe80::33", "interface": "fixture0",
                       "interface_policy": "required", "timeout": (0.05, 0.85, 60)[index % 3],
                       "check_ssh_banner": bool(index % 2)}
                if index % 3:
                    row.update(address=f"192.0.2.{index + 1}", interface=None)
                    del row["source"]
                rows.append(row)
            inventory = self.evidence / f"inventory-{count}.json"
            inventory.write_text(json.dumps({"version": 1, "peers": {"peer": {"endpoints": rows}}}))
            self.expect_plan(inventory, "peer")

    def test_typed_refusals(self):
        frame, ordered, _ = plan_frame(self.original, self.inventory, self.peer)
        self.assertGreaterEqual(len(ordered), 1)
        multicast = 224 if struct.unpack_from("<Q", frame, HEADER + 16)[0] == 4 else 255
        for offset, replacement in [
            (16, bits(0.0)), (16, bits(float("nan"))), (24, 0), (24, 17),
            (HEADER, 4), (HEADER + 8, bits(60.00001)), (HEADER + 16, 5),
            (HEADER + 24, 65536), (HEADER + 32, 64),
            (HEADER + 40, multicast), (HEADER + 72, 0xff),
        ]:
            with self.subTest(offset=offset, value=replacement):
                self.run_policy(frame[:offset] + words(replacement) + frame[offset + 8:])
        for malformed in (b"", frame[:23], frame[:-1], frame + b"\0",
                          REQUEST + words(1, bits(1.0), bits(float("inf"))),
                          REQUEST + words(3, bits(-1.0), bits(4.0)),
                          REQUEST + words(4) + (b"x" * 8193),
                          REQUEST + words(5)):
            self.run_policy(malformed)

    def test_clock_binary64(self):
        rng = random.Random(41)
        starts = [0.0, 1.1, 685833.83, 2147483647.123456, 9223372036.854774]
        starts.extend(rng.random() * 1e7 for _ in range(12))
        for start in starts:
            initial = start + 12.0
            self.run_policy(REQUEST + words(1, bits(start), bits(12.0)),
                            REPLY + words(0, bits(initial), bits(initial - start)))
            for now, duration in ((start, 0.85), (initial - 0.01, 0.05),
                                  (initial, 60.0), (initial + 0.5, 3.0)):
                capped = min(now + duration, initial)
                remaining = capped - now
                self.run_policy(REQUEST + words(2, bits(now), bits(initial), bits(duration)),
                                REPLY + words(int(remaining <= 0), bits(capped), bits(max(remaining, 0))))
                self.run_policy(REQUEST + words(3, bits(now), bits(capped)),
                                REPLY + words(int(remaining <= 0), bits(capped), bits(max(remaining, 0))))

    def test_banner_against_unchanged_original(self):
        reference = self.original["_peek_ssh_banner"]
        previous = reference.__globals__["time"]
        reference.__globals__["time"] = Clock()
        try:
            for raw in (
                b"SSH-2.0-OpenSSH_10.2\r\n", b"first\nSSH-1.99-real\r\r\nbytes",
                b"\nhello\nSSH-2.0-\xff\r\n", b"SSH-2.0-\n",
                b"SSH-2.0-" + b"x" * 245 + b"\r\n",
                b"SSH-2.0-" + b"x" * 246 + b"\n",
                b"SSH-1.5-bad\nSSH-2.0-otherwise-valid\n", b"SSH-\n",
                b"garbage\nSSH-1.99", b"SSH-2.0-", b"", b"x" * 8192,
                b"\n" * (8192 - 9) + b"SSH-2.0-\n",
            ):
                with self.subTest(raw=raw[:40], size=len(raw)):
                    try:
                        selected = reference(PeekSocket(raw), 1.0)
                    except PartialPeek:
                        expected = words(2, 0, 0)
                    except OSError as error:
                        status = {"endpoint closed before SSH banner": 3,
                                  "invalid or unsupported SSH identification": 4,
                                  "no SSH identification within 8192 bytes": 5}[error.strerror]
                        expected = words(status, 0, 0)
                    else:
                        pos = 0
                        for line in raw.split(b"\n")[:-1]:
                            if line.startswith(b"SSH-"):
                                match = line.rstrip(b"\r")
                                self.assertEqual(match.decode("ascii", "backslashreplace"), selected)
                                expected = words(0, pos, len(match))
                                break
                            pos += len(line) + 1
                        else:
                            self.fail("original returned a banner not identifiable in the witness")
                    self.run_policy(REQUEST + words(4) + raw, REPLY + expected)
        finally:
            reference.__globals__["time"] = previous


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("elf", "original", "inventory", "evidence"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--peer", required=True)
    args = parser.parse_args()
    original = args.original.resolve(strict=True)
    if hashlib.sha256(original.read_bytes()).hexdigest() != ORIGINAL:
        parser.error("the exact installed original selector source is required")
    PolicyTests.original = runpy.run_path(str(original))
    PolicyTests.elf = args.elf.resolve(strict=True)
    PolicyTests.inventory = args.inventory.resolve(strict=True)
    PolicyTests.peer = args.peer
    PolicyTests.evidence = args.evidence.absolute()
    PolicyTests.evidence.mkdir(mode=0o700)
    PolicyTests.calls = []
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(PolicyTests))
    report = {"status": "PASS" if result.wasSuccessful() else "FAIL",
              "cases": result.testsRun, "native_elf_calls": len(PolicyTests.calls),
              "elf_sha256": hashlib.sha256(PolicyTests.elf.read_bytes()).hexdigest(),
              "original_sha256": ORIGINAL,
              "inventory_sha256": hashlib.sha256(PolicyTests.inventory.read_bytes()).hexdigest(),
              "runtime_ssh_attempts": 0, "calls": PolicyTests.calls}
    (PolicyTests.evidence / "RESULT.json").write_text(json.dumps(report, indent=2) + "\n")
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
