#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare native pool profile decisions with the complete original Rust source."""
import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import random
import socket
import struct
import subprocess

from qualify_controller_startup import Guarded, load_images, native_call

Q = lambda *words: struct.pack("<" + "Q" * len(words), *words)
MAX = (1 << 64) - 1
PROFILE_PIN = "5ed536fbbc748b4f76095fb17614a053d25070bdd6f32ea728e03cad851f7b82"
CONFIG_PIN = "229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc"
INVALID = 0xFFFFFFFF
SHORT = 0xFFFFFFFE


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def frame(op, body=b"", args=(0, 0, 0, 0)):
    return b"HPOPP001" + Q(op, *args, len(body), 0) + body


def stamp(path):
    value = os.stat(path, follow_symlinks=False)
    return [
        value.st_dev, value.st_ino, value.st_uid, value.st_mode, value.st_nlink,
        value.st_size & MAX, value.st_mtime_ns // 1000000000 & MAX,
        value.st_mtime_ns % 1000000000, value.st_ctime_ns // 1000000000 & MAX,
        value.st_ctime_ns % 1000000000,
    ]


def corpus(folder):
    cases = []
    held = []
    def add(value, wire):
        cases.append({"original": value, "request": wire.hex()})
    paths = [
        b"", b"/", b"a", b"/a", b"/a//b/", b"//", b"/a/./b", b"/a/../b",
        b"/.", b"/..", b"/...", b"/a...", b"/a/" + b"x" * 4093,
        b"/" + b"x" * 4095, b"/" + b"x" * 4096,
        "/中文/🙂".encode(), "/é/a".encode(),
    ]
    for code in list(range(33)) + list(range(127, 160)) + [
        160, 5760, 8192, 8193, 8194, 8195, 8196, 8197, 8198, 8199, 8200,
        8201, 8202, 8232, 8233, 8239, 8287, 12288, 65279,
    ]:
        paths.append(("/a" + chr(code) + "b").encode())
    for char in b"%~$`'\\":
        paths.append(b"/a" + bytes([char]) + b"b")
    paths.append(b'/a"b')
    for raw in [b"\x80", b"\xc0\x80", b"\xc2", b"\xe0\x9f\x80",
                b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xf0\x90"]:
        paths.append(b"/" + raw)
    for path in paths:
        add({"kind": "absolute", "path": path.hex()}, frame(0, path))
    for text in ["0" * 64, "0123456789abcdef" * 4, "f" * 64, "", "0" * 63,
                 "0" * 65, "A" * 64, "g" + "0" * 63, "é" * 32, "0" * 63 + "\n"]:
        add({"kind": "hex", "text": text}, frame(1, text.encode()))
    names = ["", "a", ".", "..", "@", "a@b", "x-y_z.0", "x" * 128,
             "x" * 129, "a b", "a/b", "é", "a*", "!a", "a\n"]
    names += [chr(code) for code in range(128)]
    for name in names:
        add({"kind": "name", "text": name}, frame(3, name.encode()))
    known = b"/private/known"
    configs = [
        b"", b"# only comment", b"Host *\n  Hostname example.org\n  User test\n",
        b"UserKnownHostsFile /private/known\nGlobalKnownHostsFile /dev/null\n",
        b"BatchMode yes\nStrictHostKeyChecking yes\nForwardAgent no\n",
        b"Host a b * @ - _\n", b"Host *.example\n", b"Host !a\n", b"Host\n",
        b"Host=\n", b"User one two\n", b"Hostname a\tb\n", b"User'abc yes",
        b"Include /x", b"ProxyCommand /usr/bin/false", b"Host * # 'ignored quote",
        b"User \"x\"", b"User $x", b"Hostname %h", b"Host `x`",
        b"Host a\\b", b"User = = a", b"User===a", b"=value",
        " \u00a0User a\u2003\n".encode(), "User a\u2003b".encode(),
        "\ufeffHost *".encode(), "Host *\u2028User a".encode(),
        b"UserKnownHostsFile /other", b"GlobalKnownHostsFile /etc/ssh/known_hosts",
        b"BatchMode YES", b"StrictHostKeyChecking ask", b"ForwardAgent yes",
    ]
    for key, good in [
        ("BatchMode", "yes"), ("ConnectTimeout", "8"), ("ControlMaster", "auto"),
        ("ForwardAgent", "no"), ("GlobalKnownHostsFile", "/dev/null"),
        ("Host", "*"), ("HostKeyAlias", "alias"), ("HostName", "localhost"),
        ("Port", "22"), ("StrictHostKeyChecking", "yes"), ("User", "x"),
        ("UserKnownHostsFile", known.decode()),
    ]:
        for spelling in [key, key.lower(), key.upper()]:
            for delimiter in [" ", "=", " \t= = "]:
                configs.append((spelling + delimiter + good + " # comment\r\n").encode())
    for key in ["Port", "ConnectTimeout"]:
        for value in ["0", "1", "60", "61", "65535", "65536", "+22", "-1",
                      "+0", "+", "00000000000000000000022", "999999999999999",
                      "1 2", "1\t2", "22x", "٢٢"]:
            configs.append((key + " " + value).encode())
    for value in ["no", "yes", "auto", "NO", "autoask", ""]:
        configs.append(("ControlMaster " + value).encode())
    bad_utf8 = [b"\xff", b"\x80", b"\xc0", b"\xc2", b"\xc2A", b"\xe0",
                b"\xe0\xa0", b"\xe0\xa0A", b"\xed\xa0\x80", b"\xf0",
                b"\xf0\x90", b"\xf0\x90\x80", b"\xf0\x90\x80A",
                b"\xf4\x90\x80\x80"]
    for bad in bad_utf8:
        configs.extend([bad, b"# prefix " + bad, b"Host *\n# " + bad])
    for config in configs:
        add({"kind": "config", "bytes": config.hex(), "known": known.hex()},
            frame(2, known + config, (len(known), 0, 0, 0)))
    def identities(keys):
        return bytes([12]) + struct.pack(">I", len(keys)) + b"".join(
            struct.pack(">I", len(part)) + part for row in keys for part in row)
    frames = [b"", b"\x0c", b"\x0b" + bytes(4), b"\x0c" + bytes(4),
              b"\x0c" + struct.pack(">I", 65), b"\x0c" + struct.pack(">I", 1),
              b"\x0c" + struct.pack(">I", 1) + b"\0\0",
              b"\x0c" + struct.pack(">II", 1, 99) + b"a",
              identities([(b"key", b"comment")]),
              identities([(b"", b"")]), identities([(b"\xff\0", b"\x80")]),
              identities([(bytes([i]), b"x") for i in range(64)]),
              identities([(b"a" * 16387, b"c" * 29)]),
              identities([(b"a" * 65537, b"b")])]
    frames.extend([frames[8][:-1], frames[8] + b"x", frames[8][:8]])
    for body in frames:
        add({"kind": "agent", "bytes": body.hex()}, frame(4, body))
    folder.mkdir(mode=0o700)
    data = b"complete file bytes\0\xff\n"
    files = []
    for mode in [0o400, 0o600, 0o640, 0o644, 0o700]:
        p = folder / ("file-" + oct(mode)[2:])
        p.write_bytes(data)
        p.chmod(mode)
        files.append(p)
    hard = folder / "hardlink"
    hard.hardlink_to(files[1])
    files.extend([Path("/usr/bin/ssh"), Path("/usr/bin/false").resolve(strict=True), folder])
    for path in files:
        info = stamp(path)
        for private, executable, fixed in [
            (True, False, False), (False, False, False), (False, True, False),
            (False, True, True), (True, True, True),
        ]:
            for maximum in [0, max(0, info[5] - 1), info[5], 1 << 24]:
                try:
                    os.getxattr(path, "security.capability")
                    caps = 2
                except OSError as error:
                    caps = 1 if error.errno == errno.ENODATA else 2
                value = {"kind": "file", "path": os.fsencode(path).hex(),
                         "maximum": maximum, "private": private,
                         "executable": executable, "fixed_refusal": fixed}
                args = (maximum, os.geteuid(), int(private) + 2 * int(executable) + 4 * int(fixed), caps)
                add(value, frame(5, Q(*info), args))
    original = stamp(files[0])
    for directory in [False, True]:
        add({"kind": "same", "left": original, "right": original, "directory": directory},
            frame(6, Q(*original, *original), (int(directory), 0, 0, 0)))
        for index in range(10):
            changed = original.copy()
            changed[index] ^= 1
            add({"kind": "same", "left": original, "right": changed, "directory": directory},
                frame(6, Q(*original, *changed), (int(directory), 0, 0, 0)))
    for mode in [0o700, 0o750, 0o755]:
        p = folder / ("directory-" + oct(mode)[2:])
        p.mkdir(mode=mode)
        p.chmod(mode)
        add({"kind": "directory", "path": os.fsencode(p).hex()},
            frame(8, Q(*stamp(p)), (os.geteuid(), 0, 0, 0)))
    for mode in [0o600, 0o700, 0o755, 0o4600]:
        p = folder / ("socket-" + oct(mode)[2:])
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(str(p))
        p.chmod(mode)
        held.append(sock)
        for strict in [False, True]:
            add({"kind": "socket", "path": os.fsencode(p).hex(), "strict": strict},
                frame(7, Q(*stamp(p)), (os.geteuid(), int(strict), 0, 0)))
    return cases, held


def full_u64_entry(image):
    function = ctypes.CFUNCTYPE(
        ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p,
        ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64)(image._address)
    image._entry = function


def streamed_sha(image, body):
    calls = 0
    with Guarded(32) as out, Guarded(1184) as work:
        assert native_call(image, b"\0", out, work) == 0
        calls += 1
        for start in range(0, len(body), 16384):
            assert native_call(image, b"\x01" + body[start:start + 16384], out, work) == 0
            calls += 1
        assert native_call(image, b"\x02", out, work) == 32
        calls += 1
        return out.read(32), calls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "oracle", "oracle-receipt", "report"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    original = (runtime / "src/mcp/runtime/ssh_observation_profile.rs").read_bytes()
    assert hashlib.sha256(original).hexdigest() == PROFILE_PIN
    assert hashlib.sha256((runtime / "src/mcp/runtime/config.rs").read_bytes()).hexdigest() == CONFIG_PIN
    oracle_receipt = json.loads(args.oracle_receipt.read_bytes())
    assert oracle_receipt["exit_code"] == 0 and oracle_receipt["complete_original_prefix_retained"]
    assert pin(args.oracle.read_bytes()) == {k: oracle_receipt["executable"][k] for k in ("bytes", "sha256")}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    assert not args.report.exists()
    area = args.report.with_suffix("")
    area.mkdir(mode=0o700)
    cases, held = corpus(area / "fixtures")
    try:
        source = b"".join((json.dumps(row["original"], sort_keys=True) + "\n").encode() for row in cases)
        authority = subprocess.run([str(args.oracle)], input=source, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=30, check=True)
        (area / "original-input.jsonl").write_bytes(source)
        (area / "original-output.jsonl").write_bytes(authority.stdout)
        (area / "original.stderr").write_bytes(authority.stderr)
        expected = [json.loads(line) for line in authority.stdout.splitlines()]
        assert len(expected) == len(cases)
        images = load_images(runtime, args.build)
        for image in images.values():
            full_u64_entry(image)
        observations, raw_calls, sha_calls = [], 0, 0
        image = images["pool_profile_policy"]
        for index, (case, original_value) in enumerate(zip(cases, expected, strict=True)):
            wire = bytes.fromhex(case["request"])
            with Guarded(256) as out, Guarded(8) as work:
                ctypes.memset(out.address, 0xA5, out.size)
                count = native_call(image, wire, out, work)
                raw_calls += 1
                assert 64 <= count <= 256, (index, case, original_value, hex(count))
                result = out.read(count)
                assert out.read(out.size - count, count) == bytes([0xA5]) * (out.size - count)
                words = struct.unpack("<8Q", result[:64])
                assert result[:8] == b"HPOPR001" and words[1] == struct.unpack_from("<Q", wire, 8)[0]
                assert words[6:] == (0, 0) and words[5] == count - 64
                assert (words[2] == 0) == original_value["ok"], (index, case, original_value, result)
                if not original_value["ok"]:
                    assert result[64:].decode() == original_value["error"], (index, case, original_value, result)
                elif case["original"]["kind"] == "hex":
                    assert result[64:].hex() == original_value["value"]["digest"]
                elif case["original"]["kind"] == "name":
                    assert words[3] == int(original_value["value"]["valid"])
                elif case["original"]["kind"] == "same":
                    assert words[3] == int(original_value["value"]["equal"])
                elif case["original"]["kind"] == "agent":
                    assert words[3] == original_value["value"]["count"]
                    digest, calls = streamed_sha(images["pool_profile_sha_stream"], bytes.fromhex(case["original"]["bytes"]))
                    sha_calls += calls
                    assert digest.hex() == original_value["value"]["digest"]
                observations.append({"index": index, "kind": case["original"]["kind"],
                                     "request": pin(wire), "response": pin(result), "original": original_value})
                if index < 24 or index % 17 == 0:
                    for size in [0, 1, 63, count - 1]:
                        with Guarded(size) as short:
                            ctypes.memset(short.address, 0xC7, size)
                            assert native_call(image, wire, short, work) == SHORT
                            raw_calls += 1
                            assert short.read(size) == bytes([0xC7]) * size
        malformed = [b"", b"HPOPP001", frame(10), b"X" + frame(0)[1:]]
        base = frame(0, b"/a")
        for offset, value in [(48, 1), (48, MAX), (56, 1), (16, 1 << 32), (8, 1 << 32)]:
            raw = bytearray(base)
            struct.pack_into("<Q", raw, offset, value)
            malformed.append(bytes(raw))
        malformed.extend([frame(5, bytes(80), (0, 1 << 32, 0, 0)),
                          frame(5, bytes(80), (0, 0, 8, 0)),
                          frame(6, bytes(159)), frame(7, bytes(80), (0, 2, 0, 0)),
                          frame(8, bytes(79)), frame(9, Q(2))])
        with Guarded(256) as out, Guarded(8) as work:
            for wire in malformed:
                ctypes.memset(out.address, 0xA5, out.size)
                assert native_call(image, wire, out, work) == INVALID, wire.hex()
                raw_calls += 1
                assert out.read(out.size) == bytes([0xA5]) * out.size
        deadlines = []
        values = [0, 1, (1 << 32) - 1, 1 << 32, (1 << 64) - 1, 1 << 64,
                  (1 << 64) + 1, (1 << 127), (1 << 128) - 1]
        with Guarded(256) as out, Guarded(8) as work:
            for now in values:
                for deadline in values:
                    for stop in [0, 1]:
                        wire = frame(9, Q(stop), (now & MAX, now >> 64, deadline & MAX, deadline >> 64))
                        count = native_call(image, wire, out, work)
                        raw_calls += 1
                        result = out.read(count)
                        accepted = struct.unpack_from("<Q", result, 16)[0] == 0
                        assert accepted == (stop == 0 and now < deadline)
                        deadlines.append({"now": str(now), "deadline": str(deadline), "stop": stop, "accepted": accepted})
        (area / "native-observations.json").write_text(json.dumps(observations, sort_keys=True, indent=2) + "\n")
        (area / "deadline-u128-controls.json").write_text(json.dumps(deadlines, sort_keys=True, indent=2) + "\n")
        report = {
            "schema": "hepta.runtime.pool-profile-policy-qualification.v1", "status": "PASS",
            "original_rust_cases": len(cases), "native_policy_calls": raw_calls,
            "native_sha_stream_calls": sha_calls, "deadline_u128_controls": len(deadlines),
            "malformed_frame_controls": len(malformed), "all_returns_observed_as_u64": True,
            "short_and_invalid_outputs_unchanged": True,
            "original_rust_profile_source": pin(original),
            "original_rust_oracle": pin(args.oracle.read_bytes()),
            "compiler_admission": pin((args.build / "COMPILER_ADMISSION.json").read_bytes()),
            "authority_input": pin(source), "authority_output": pin(authority.stdout),
            "scope": "profile decision functions and actual HIA streaming SHA; no pool startup, file-validation lifecycle or public-route claim",
            "public_route_qualified": False,
        }
        args.report.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        print(json.dumps(report, sort_keys=True))
    finally:
        for sock in held:
            sock.close()


if __name__ == "__main__":
    main()
