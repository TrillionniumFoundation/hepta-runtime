#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare raw CLI/inventory admission with the frozen selector; never dial."""
import argparse
import json
import os
from pathlib import Path
import runpy
import sys

support = runpy.run_path(str(Path(__file__).with_name("qualify_ssh_proxy_fdpass.py")))
demand, run, sha = support["demand"], support["run"], support["sha"]
TRACE = support["TRACE"]


def cases(work):
    endpoint = {"transport": "wifi", "address": "192.0.2.53"}
    base = {"version": 1, "peers": {"fixture": {"endpoints": [endpoint]}}}

    def fixture(name, value):
        path = work / name
        path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
        return path

    def document(name, **fields):
        return fixture(name + ".json", {**base, **fields})

    def one_endpoint(name, fields):
        return document(name, peers={"fixture": {"endpoints": [{**endpoint, **fields}]}})

    valid = document("valid")
    absent = work / "not-present.json"
    quoted = work / os.fsdecode(b"path 'with' \"quotes\" back\\slash\n\t\xff-\xc3\xa9.json")
    dangling = work / "symlink.json"
    dangling.symlink_to(valid)
    writable = document("writable")
    writable.chmod(0o622)
    data = valid.read_bytes()
    bound = fixture("max-size.json", data.ljust(262144, b" "))
    large = fixture("oversize.json", data.ljust(262145, b" "))
    fifo = work / "fifo.json"
    os.mkfifo(fifo, 0o600)
    yield "show", valid, "fixture", [], 0
    yield "joined-options", valid, "fixture", None, 0
    yield "size-boundary", bound, "fixture", [], 0
    for name, token, rc in (
        ("ascii-plus", "+022", 0), ("ascii-underscore", "1_024", 0),
        ("unicode-arabic", "١٠٢٤", 0), ("unicode-mixed", " \u2003+٤_५\u00a0", 0),
        ("unicode-plane1", "\U0001d7f7\U0001d7f8", 0), ("unicode-fullwidth", "６５５３５", 0),
        ("max-digits", "0" * 4299 + "1", 0), ("too-many-digits", "0" * 4300 + "1", 2),
        ("out-of-range", "65536", 2), ("zero", "000", 2), ("negative", "-1", 2),
        ("very-large", "9" * 128, 2), ("exponent", "1e3", 2), ("trailing-underscore", "12_", 2),
        ("double-underscore", "1__2", 2), ("superscript", "²", 2), ("bad-sign", "−1", 2),
        ("quotes", "'a' \"b\" Ð𐐂\u2028\x08", 2), ("empty", "", 2),
        ("arg-invalid-utf8", os.fsdecode(b"22\xff"), 2), ("non-space-ascii", "\x1c22", 2),
    ):
        yield "port-" + name, valid, "fixture", ["--port=" + token], rc
    yield "repeat-port", valid, "fixture", ["--port=2", "--port", "3"], 0
    yield "first-invalid-port", valid, "fixture", ["--port=bad", "--port", "3"], 2
    for name, path, peer, flags in (
        ("peer-not-found", valid, "missing", []), ("peer-too-long", valid, "x" * 70, []),
        ("peer-too-long-utf8", valid, "a😀" * 30, []),
        ("peer-invalid", valid, "x/y", []), ("peer-empty", valid, "", []),
        ("peer-invalid-utf8", valid, os.fsdecode(b"fixture\xff"), []),
        ("peer-before-path", absent, "x/y", ["--port=65536"]),
        ("port-before-path", absent, "fixture", ["--port=-1"]),
        ("missing-file", absent, "fixture", []), ("unusual-path", quoted, "fixture", []),
        ("symlink", dangling, "fixture", []), ("writable", writable, "fixture", []),
        ("oversize", large, "fixture", []), ("fifo", fifo, "fixture", []),
    ):
        yield name, path, peer, flags, 2
    for name, value in (
        ("wrong-version", {**base, "version": 2}),
        ("wrong-version-type", {**base, "version": 1.0}),
        ("unknown-root-key", {**base, "unrecognized": True}),
        ("unknown-multiple-root-keys", {**base, "😺": 0, "é": 2, "z": 1, "": 2, "\ud800": True, "A": 2}),
        ("duplicate", b'{"version":1,"version":1}'), ("duplicate-empty", b'{"":1,"":2}'),
        ("unknown-default", {**base, "timeouts": {"usb4": False, "what": 5, "else": 1}}),
        ("bad-default-object", {**base, "timeouts": []}),
        ("bad-default-type", {**base, "timeouts": {"ethernet": True}}),
        ("bad-default-range", {**base, "timeouts": {"wifi": 0}}),
        ("bad-total", {**base, "total_timeout": True}), ("bad-default-banner", {**base, "check_ssh_banner": 1}),
        ("bad-peer-object", {**base, "peers": {"fixture": []}}),
        ("unknown-peer-keys", {**base, "peers": {"fixture": {"y": 1, "x": {}, "endpoints": []}}}),
        ("no-endpoints", {**base, "peers": {"fixture": {}}}),
        ("empty-endpoints", {**base, "peers": {"fixture": {"endpoints": []}}}),
        ("endpoint-not-object", {**base, "peers": {"fixture": {"endpoints": [None]}}}),
        ("extra-json", b'{"version":1},'),
        ("extra-json-multiline", '{\n"κ😺": 1\n} .'.encode()),
        ("unterminated-string", b'{"key'),
        ("bad-string-escape", rb'{"a":"\q"}'),
        ("bad-unicode-escape", rb'{"a":"\u0q00"}'),
        ("invalid-control", b'{"a":"\t"}'),
        ("property-delimiter", b'{false}'), ("colon-delimiter", b'{"a" 0}'),
        ("comma-delimiter", b'{"a":1 "b":2}'), ("missing-value", b'{"a":}'),
        ("unterminated-object", b'{'), ("unterminated-array", b'[0'),
        ("trailing-comma-object", b'{"a":1,   }'), ("trailing-comma-array", b'[1,  ]'),
        ("incomplete-exponent", b'[-1e-]'), ("leading-zero", b'[01]'),
        ("unexpected-bom", b'\xef\xbb\xbf{}'),
        ("invalid-leading-byte", b'{"emoticon":"\xff"}'),
        ("invalid-utf8-after-duplicate", b'{"a":1,"a":2}\xff'),
        ("invalid-continuation", b'["\xe2\x82a"]'),
        ("invalid-surrogate", b'["\xed\xa0\x80"]'),
        ("short-utf8", b'["\xf0\x90\x80'),
    ):
        yield name, fixture(name + ".json", value), "fixture", [], 2
    for name, fields in (
        ("required-scope", {"address": "fe80::1"}), ("ip-type", {"address": 14}),
        ("bad-transport", {"transport": None}), ("ip-scoped", {"address": "fe80::1%lo"}),
        ("hostname", {"address": "localhost"}), ("multicast", {"address": "224.0.0.1"}),
        ("bad-source", {"source": None}), ("families", {"source": "::1"}),
        ("bad-interface", {"interface": "not an interface"}), ("bad-policy", {"interface_policy": None}),
        ("bad-endpoint-port", {"port": 0}), ("bad-endpoint-banner", {"check_ssh_banner": None}),
        ("bad-endpoint-timeout", {"timeout": "2"}), ("bad-endpoint-timeout-range", {"timeout": 65}),
        ("unknown-endpoint-keys", {"zzz": 2, "aaa": 1}),
    ):
        yield name, one_endpoint(name, fields), "fixture", [], 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for param in ("capsule", "original", "evidence"):
        parser.add_argument("--" + param, type=Path, required=True)
    args = parser.parse_args()
    work = args.evidence.resolve()
    work.mkdir(mode=0o700)
    original = args.original.resolve(strict=True)
    capsule = args.capsule.resolve(strict=True)
    demand(sha(original) == support["fixture"]["ORIGINAL"], "frozen original does not match")
    results, mismatches = {}, []
    for name, path, peer, flags, expected in cases(work):
        options = ([f"--inventory={path}", f"--peer={peer}", "--show"] if flags is None
                   else ["--inventory", str(path), "--peer", peer, "--show", *flags])
        observations = []
        for arm, program in (("original", [sys.executable, "-I", "-S", "-B", str(original)]),
                             ("native", [str(capsule)])):
            stem = work / f"{name}-{arm}"
            rc, stdout = run([TRACE, "-ff", "-s", "4096", "-e", "trace=connect,sendmsg,recvmsg,openat",
                              "-o", str(stem) + ".trace", *program, *options], stem)
            observations.append((rc, stdout, stem.with_suffix(".stderr").read_bytes()))
            traces = sorted(work.glob(stem.name + ".trace.*"))
            demand(traces and not any("SCM_RIGHTS" in line or
                                      (line.startswith("connect(") and "sa_family=AF_INET" in line)
                                      for trace in traces for line in trace.read_text().splitlines()),
                   f"{stem.name}: observation reached a network connection or fd handoff")
            if name in ("peer-before-path", "port-before-path", "first-invalid-port"):
                quoted_path = json.dumps(str(path))
                demand(not any(f"openat(AT_FDCWD, {quoted_path}," in trace.read_text() for trace in traces),
                       f"{stem.name}: admission attempted to open the inventory")
        a, b = observations
        exact = a == b and a[0] == expected
        if not exact:
            mismatches.append(name)
        results[name] = {"original_exit": a[0], "native_exit": b[0], "expected_exit": expected,
                         "same_stdout": a[1] == b[1], "same_stderr": a[2] == b[2], "exact": exact}
    (work / "RESULT.json").write_text(json.dumps(
        {"status": "FAIL" if mismatches else "PASS", "capsule_sha256": sha(capsule),
         "original_sha256": sha(original), "mismatches": mismatches, "cases": results}, indent=2) + "\n")
    demand(not mismatches, f"admission wire differed: {', '.join(mismatches)}")
    print(f"PASS: {len(results)} exact admission cases, zero TCP and descriptor transfers")


if __name__ == "__main__":
    main()
