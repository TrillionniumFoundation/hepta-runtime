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
        ("unicode-escape-ends-at-eof", rb'{"a":"\u0041'),
        ("unicode-surrogate-escape-ends-at-eof", rb'{"a":"\ud83d\ude00'),
        ("unicode-escape-before-unterminated-tail", rb'{"a":"\u0041a'),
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


def cli_cases(work):
    path = work / "cli-fixture.json"
    path.write_text(json.dumps({
        "version": 1,
        "peers": {"fixture": {"endpoints": [{"transport": "wifi", "address": "127.0.0.1", "port": 1}]}},
    }))
    required = ["--inventory", str(path), "--peer", "fixture"]
    for name, flags in (
        ("help", ["--help"]), ("short-help", ["-h"]), ("abbrev-help", ["--he"]),
        ("cluster-help", ["-hhh"]), ("cluster-unknown-after-help", ["-hhhx"]),
        ("unknown-before-help", ["--wat", "--help"]), ("extra-before-help", ["pos", "-h"]),
        ("help-before-error", ["--help", "--port=bad", "--p"]),
        ("help-before-single-prefix-ambiguity", ["--help", "-=late"]),
        ("end-mark-after-help", ["-h", "--"]),
    ):
        yield "cli-" + name, path, flags, 0, False
    for name, flags in (
        ("no-args", []), ("only-positional", [str(path)]), ("only-empty", [""]),
        ("required-before-extra", ["--wat", "other"]),
        ("only-inventory", required[:2]), ("only-peer", required[2:]),
        ("unknown-in-value", ["--inventory", "--unknown", "--help"]),
        ("missing-value-before-help", ["--peer", "-h"]),
        ("bad-integer-before-help", ["--port=bad", "-h"]),
        ("missing-port-value", [*required, "--port"]),
        ("port-before-flag", [*required, "--port", "--show"]),
        ("port-before-end-options", [*required, "--port", "--", "22"]),
        ("dash-not-port", [*required, "--port", "-", "--show"]),
        ("negative-prefix-not-int", [*required, "--port", "-22x", "--show"]),
        ("negative-fraction-not-int", [*required, "--port", "-.1", "--show"]),
        ("unknown-dash-not-port", [*required, "--port", "-x", "--show"]),
        ("both-modes", [*required, "--show", "--probe"]),
        ("both-modes-reversed", [*required, "--probe", "--show"]),
        ("explicit-error-before-conflict", [*required, "--show", "--probe="]),
        ("positional", [*required, "--show", "extra"]),
        ("empty-positional", [*required, "--show", ""]),
        ("unknown-long", [*required, "--show", "--wat"]),
        ("unknown-short", [*required, "--show", "-vx"]),
        ("unknown-plus-positional", ["--a", *required, "b", "--show", "-x", "c"]),
        ("end-options", [*required, "--show", "--", "--help", "extra"]),
        ("ambiguous", [*required, "--p", "--help"]),
        ("ambiguous-joined", [*required, "--p=hello", "--show"]),
        ("all-long-ambiguous", ["--=😀", "--help"]),
        ("all-short-prefix-ambiguous", ["-=", "--help"]),
        ("all-short-prefix-with-space", [*required, "--show", "-=deferred help"]),
        ("single-prefix-not-a-value", [*required, "--port", "-=22", "--show"]),
        ("single-prefix-after-end-options", [*required, "--show", "--", "-=late"]),
        ("help-explicit-empty", ["--help="]), ("short-help-explicit", ["-h=值"]),
        ("cluster-equals", ["-hh="]), ("cluster-dash", ["-hh-flag"]),
        ("cluster-dash-equals", ["-h-=x"]),
        ("explicit-empty-show", [*required, "--show="]),
        ("explicit-escaped-show", [*required, "--show='\"\t😀\u2028"]),
        ("bad-utf8-repr", [*required, "--show=" + os.fsdecode(b"\xff\xc3")]),
        ("bad-utf8-extra", [*required, "--show", os.fsdecode(b"\xff\xc3-\xf0\x9f\x98\x80")]),
        ("long-positional", [*required, "--show", os.fsdecode(b"\xff" * 130000)]),
        ("multiple-long-extras", [*required, "--show", "z" * 65536, "m" * 65536]),
        ("large-empty-argv", [*required, "--show", *([""] * 1024)]),
        ("unrecognized-option-with-newline", [*required, "--show", "--x\nq"]),
        ("name-takes-option", [*required[:2], "--peer", "--bad mode", "--show"]),
        ("negative-unicode-port-range", [*required, "--port", "-٣", "--show"]),
    ):
        yield "cli-" + name, path, flags, 2, False
    for name, flags in (
        ("abbreviations", ["--inv", str(path), "--pee", "fixture", "--sh"]),
        ("joined-prefixes", [f"--i={path}", "--pe=fixture", "--por=123", "--s", "--v"]),
        ("repeat-flags", [*required, "--show", "--show", "--verbose", "--verbose"]),
        ("replace-required", ["--inventory=earlier", "--peer", "earlier", *required, "--show"]),
        ("replace-range", [*required, "--port", "-22", "--port", "22", "--show"]),
    ):
        yield "cli-" + name, path, flags, 0, True


def all_cases(work):
    for name, path, peer, flags, expected in cases(work):
        options = ([f"--inventory={path}", f"--peer={peer}", "--show"] if flags is None
                   else ["--inventory", str(path), "--peer", peer, "--show", *flags])
        before_open = ("peer-before-path", "port-before-path", "first-invalid-port")
        yield name, path, options, expected, False if name in before_open else None
    yield from cli_cases(work)


def trace_admission(stem, program, options, injection=None):
    command = [TRACE, "--kill-on-exit", "-ff", "-s", "4096", "-e",
               "trace=connect,sendmsg,recvmsg,openat", "-o", str(stem) + ".trace"]
    if injection:
        command.extend(("-e", "inject=openat:" + injection))
    rc, stdout = run([*command, *program, *options], stem)
    traces = sorted(stem.parent.glob(stem.name + ".trace.*"))
    lines = [line for trace in traces for line in trace.read_text().splitlines()]
    demand(traces and not any("SCM_RIGHTS" in line or
                              (line.startswith("connect(") and "sa_family=AF_INET" in line)
                              for line in lines),
           f"{stem.name}: observation reached a network connection or fd handoff")
    return (rc, stdout, stem.with_suffix(".stderr").read_bytes()), lines


def inventory_opens(lines, path):
    return [line for line in lines if line.startswith(f"openat(AT_FDCWD, {json.dumps(str(path))},")]


def interrupted_open_cases(work, programs):
    cases = (
        ("open-interrupted", "valid.json", "EINTR", 0, None),
        ("open-io-error", "valid.json", "EIO", 2, None),
        ("open-interrupted-symlink", "symlink.json", "EINTR", 2, "ELOOP"),
    )
    for name, filename, fault, expected, retry_error in cases:
        path = work / filename
        options = ["--inventory", str(path), "--peer", "fixture", "--show"]
        observations = []
        for arm, program in programs:
            baseline = work / f"{name}-{arm}-normal"
            _, lines = trace_admission(baseline, program, options)
            target, = inventory_opens(lines, path)
            ordinal = [line for line in lines if line.startswith("openat(")].index(target) + 1
            stem = work / f"{name}-{arm}"
            observation, lines = trace_admission(stem, program, options, f"error={fault}:when={ordinal}")
            opens = inventory_opens(lines, path)
            secured = all(all(flag in line for flag in ("O_RDONLY", "O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC"))
                          for line in opens)
            first_fault = bool(opens) and f"= -1 {fault} " in opens[0] and "(INJECTED)" in opens[0]
            if fault == "EIO":
                completed = len(opens) == 1
            else:
                completed = len(opens) == 2 and (
                    f"= -1 {retry_error} " in opens[1] if retry_error else "= -1 " not in opens[1])
            observations.append((observation, secured and first_fault and completed))
        yield name, expected, observations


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
    programs = (("original", [sys.executable, "-I", "-S", "-B", str(original)]),
                ("native", [str(capsule)]))
    results, mismatches = {}, []
    for name, path, options, expected, opens_inventory in all_cases(work):
        observations = []
        for arm, program in programs:
            stem = work / f"{name}-{arm}"
            observation, lines = trace_admission(stem, program, options)
            observations.append(observation)
            if opens_inventory is not None:
                opens = len(inventory_opens(lines, path))
                demand(opens == int(opens_inventory),
                       f"{stem.name}: expected inventory opens {int(opens_inventory)}, got {opens}")
        a, b = observations
        exact = a == b and a[0] == expected
        if not exact:
            mismatches.append(name)
        results[name] = {"original_exit": a[0], "native_exit": b[0], "expected_exit": expected,
                         "same_stdout": a[1] == b[1], "same_stderr": a[2] == b[2], "exact": exact}
    for name, expected, ((a, original_open), (b, native_open)) in interrupted_open_cases(work, programs):
        exact = a == b and a[0] == expected and original_open and native_open
        if not exact:
            mismatches.append(name)
        results[name] = {"original_exit": a[0], "native_exit": b[0], "expected_exit": expected,
                         "same_stdout": a[1] == b[1], "same_stderr": a[2] == b[2],
                         "original_open_sequence": original_open, "native_open_sequence": native_open,
                         "exact": exact}
    (work / "RESULT.json").write_text(json.dumps(
        {"status": "FAIL" if mismatches else "PASS", "capsule_sha256": sha(capsule),
         "original_sha256": sha(original), "mismatches": mismatches, "cases": results}, indent=2) + "\n")
    demand(not mismatches, f"admission wire differed: {', '.join(mismatches)}")
    print(f"PASS: {len(results)} exact admission cases, zero TCP and descriptor transfers")


if __name__ == "__main__":
    main()
