#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare integer resource failures and their precedence with the frozen proxy."""
import argparse
import json
from pathlib import Path
import runpy
import sys

support = runpy.run_path(str(Path(__file__).with_name("qualify_ssh_proxy_fdpass.py")))
demand, run, sha = support["demand"], support["run"], support["sha"]

OVERFLOW = b"OverflowError: int too large to convert to float"
DIGIT_SUFFIX = b"; use sys.set_int_max_str_digits() to increase the limit"


def digit_error(n):
    return (f"ValueError: Exceeds the limit (4300 digits) for integer string conversion: "
            f"value has {n} digits").encode()


def document(*, other=b"0", total=b"10", defaults=b"{}", endpoint=b"", extra=b""):
    row = b'{"transport":"wifi","address":"127.0.0.1"' + endpoint + b"}"
    return (b'{"version":1,"peers":{"fixture":{"endpoints":[' + row + b']},"other":' + other +
            b'},"total_timeout":' + total + b',"timeouts":' + defaults + extra + b"}")


def cases():
    boundary = (1 << 1024) - (1 << 970)
    last_finite = str(boundary - 1).encode()
    overflow = str(boundary).encode()
    above = str(boundary + 1).encode()
    max_dec = b"9" * 4300
    over_dec = max_dec + b"9"
    huge = b"9" * 12000

    for name, raw in (
        ("unselected-4300", document(other=max_dec)),
        ("unselected-negative-4300", document(other=b"-" + max_dec)),
        ("unselected-timeout-not-projected", document(other=b'{"timeout":' + max_dec + b'}')),
        ("selected-long-float", document(total=b"6" + b"0" * 4301 + b"e-4300")),
        ("selected-tiny-fraction", document(total=b"0.05" + b"0" * 12000)),
    ):
        yield name, raw, (), 0, b""
    for name, raw, diagnostic in (
        ("unselected-4301", document(other=over_dec), digit_error(4301)),
        ("unselected-negative-4301", document(other=b"-" + over_dec), digit_error(4301)),
        ("unselected-large-integer", document(other=huge), digit_error(12000)),
        ("selected-4301", document(total=over_dec), digit_error(4301)),
        ("first-long-integer", document(other=over_dec, total=huge), digit_error(4301)),
        ("decimal-incomplete-exponent", document(other=over_dec + b"e+"), digit_error(4301)),
        ("unfinished-enclosing-duplicate", document(extra=b',"version":' + over_dec), digit_error(4301)),
        ("total-at-float-boundary", document(total=overflow), OVERFLOW),
        ("total-above-float-boundary", document(total=above), OVERFLOW),
        ("total-negative-boundary", document(total=b"-" + overflow), OVERFLOW),
        ("total-4300-integer-projection", document(total=max_dec), OVERFLOW),
        ("default-overflow", document(defaults=b'{"wifi":' + overflow + b"}"), OVERFLOW),
        ("endpoint-overflow", document(endpoint=b',"timeout":' + overflow), OVERFLOW),
    ):
        yield name, raw, (), 1, diagnostic
    for name, raw, diagnostic in (
        ("total-before-float-boundary", document(total=last_finite), b"total_timeout must be between"),
        ("total-negative-before-boundary", document(total=b"-" + last_finite), b"total_timeout must be between"),
        ("float-overflow-is-range", document(total=b"1.7976931348623159e308"), b"total_timeout must be between"),
        ("utf8-before-number", document(other=over_dec) + b"\xff", b"invalid start byte"),
        ("closed-duplicate-before-number", document(other=b'{"x":0,"x":1}', total=over_dec), b"duplicate JSON key: x"),
        ("malformed-first-token-before-number", document(other=b"[0,]", total=over_dec), b"Illegal trailing comma"),
        ("unknown-key-before-projection", document(total=overflow, extra=b',"unrecognized":0'), b"unknown keys"),
        ("endpoint-port-before-timeout", document(endpoint=b',"timeout":' + overflow + b',"port":0'), b"port must be"),
        ("earlier-default-range", document(defaults=b'{"usb4":0,"wifi":' + overflow + b"}"), b"timeouts.usb4 must be"),
    ):
        yield name, raw, (), 2, diagnostic
    yield "bad-argv-before-file", document(other=over_dec), ("--port=0",), 2, b"port must be"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("capsule", "original", "evidence"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    capsule, original = args.capsule.resolve(strict=True), args.original.resolve(strict=True)
    work = args.evidence.resolve()
    work.mkdir(mode=0o700)
    demand(sha(original) == support["fixture"]["ORIGINAL"], "the frozen original is required")
    results, failures = {}, []
    for name, raw, extra, expected, diagnostic in cases():
        path = work / (name + ".json")
        path.write_bytes(raw)
        arms = []
        for arm, program in (("original", [sys.executable, "-I", "-S", "-B", str(original)]),
                             ("native", [str(capsule)])):
            stem = work / f"{name}-{arm}"
            trace = [support["TRACE"], "-ff", "-s", "4096", "-e", "trace=connect,sendmsg,recvmsg,openat",
                     "-o", str(stem) + ".trace"]
            rc, stdout = run([*trace, *program, "--inventory", str(path), "--peer", "fixture", "--show", *extra],
                             stem)
            stderr = stem.with_suffix(".stderr").read_bytes()
            traces = sorted(work.glob(stem.name + ".trace.*"))
            rows = [line for trace_path in traces for line in trace_path.read_text().splitlines()]
            demand(traces and not any("SCM_RIGHTS" in line or
                                      (line.startswith("connect(") and "sa_family=AF_INET" in line)
                                      for line in rows), f"{stem}: unexpected connection/descriptor transfer")
            opens = sum(f"openat(AT_FDCWD, {json.dumps(str(path))}," in line for line in rows)
            demand(opens == int(name != "bad-argv-before-file"), f"{stem}: inventory admission order changed")
            arms.append((rc, stdout, stderr))
        old, new = arms
        if expected == 1:
            # The original emits a Python stack plus VM-specific advice for
            # its digit limit. Compare the exact exception, not a fake stack.
            suffix = DIGIT_SUFFIX if diagnostic.startswith(b"ValueError:") else b""
            reference_valid = (not old[1] and old[2].startswith(b"Traceback (most recent call last):\n")
                               and old[2].splitlines()[-1] == diagnostic + suffix)
            same_scope = reference_valid and not new[1] and new[2] == diagnostic + b"\n"
        else:
            same_scope = old == new and diagnostic in old[2]
        passed = old[0] == new[0] == expected and same_scope
        results[name] = {"original_exit": old[0], "native_exit": new[0], "expected_exit": expected,
                         "exact_outer_wire": old == new, "same_resource_exception_or_exact_wire": same_scope,
                         "passed": passed}
        if not passed:
            failures.append(name)
    (work / "RESULT.json").write_text(json.dumps(
        {"status": "FAIL" if failures else "PASS", "capsule_sha256": sha(capsule),
         "original_sha256": sha(original), "failures": failures, "cases": results}, indent=2) + "\n")
    demand(not failures, "integer resource semantics differ: " + ", ".join(failures))
    print(f"PASS: {len(results)} actual integer resource controls; no TCP or SCM_RIGHTS")


if __name__ == "__main__":
    main()
