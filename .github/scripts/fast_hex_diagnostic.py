"""Bounded finite equivalence and cost measurement for one exact hex predicate.

No native or Rust process, original qualification or production activation occurs.
"""
import argparse
import hashlib
import itertools
import json
import math
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time
import types

ORIGINAL = {"bytes": 63637, "sha256": "cbf0848f546425a0b825ac7dbe9741e891e7c78b7c932a5b6e7ce602443e3c4d"}
BEFORE = "type(value) is str and re.fullmatch(r'(?:[0-9a-f]{2})*', value) is not None"
AFTER = "type(value) is str and len(value) % 2 == 0 and re.fullmatch(r'[0-9a-f]*', value) is not None"
SECONDS = 120

def need(ok, message):
    if not ok:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False,
                       separators=(",", ":")) + "\n").encode()

def identity(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_nlink,
            value.st_size, value.st_mtime_ns, value.st_ctime_ns)

def read(path):
    path = Path(path).absolute()
    for parent in path.parents:
        need(not parent.is_symlink(), "source ancestor alias")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "ordinary source needed")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        old = os.fstat(descriptor)
        need(identity(old) == identity(before), "source changed before read")
        chunks = []
        total = 0
        while True:
            chunk = os.read(descriptor, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            need(total <= 1 << 20, "source size bound")
            chunks.append(chunk)
        need(identity(os.fstat(descriptor)) == identity(old) and identity(path.lstat()) == identity(old), "source changed")
        return b"".join(chunks)
    finally:
        os.close(descriptor)

def module(raw, path):
    value = types.ModuleType("_hex_predicate_diagnostic")
    value.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), value.__dict__)
    return value

def outcome(function, value):
    try:
        return ("return", function(value, "fixed finite diagnostic"))
    except BaseException as error:
        return ("error", type(error).__module__, type(error).__name__, str(error))

def compare(left, right, value):
    a, b = outcome(left, value), outcome(right, value)
    need(a == b, "complete return bytes or original exception differs")
    return a[0] == "return"

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--self-sha256", required=True)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
         "isolated unoptimized Python without bytecode required")
    start = time.monotonic()
    def expired(signum, frame):
        raise TimeoutError("same 120-second finite diagnostic budget exhausted")
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, SECONDS)
    self_raw = read(__file__)
    need(pin(self_raw)["sha256"] == args.self_sha256, "observer whole source differs")
    source_path = Path(__file__).absolute().parent / "original_strict_reference.py"
    original = read(source_path)
    need(pin(original) == ORIGINAL, "full original frozen reader differs")
    text = original.decode("utf-8")
    need(text.count(BEFORE) == 1 and text.count(AFTER) == 0, "unique predicate anchor")
    derived = text.replace(BEFORE, AFTER).encode()
    need(derived.decode().replace(AFTER, BEFORE).encode() == original, "full exact inverse")
    denied = []
    def audit(event, event_args):
        if event in ("subprocess.Popen", "os.system", "os.fork", "os.forkpty", "os.posix_spawn") or event.startswith(("os.exec", "os.spawn")):
            denied.append(event)
            raise RuntimeError("no external process in this source-only diagnostic")
    sys.addaudithook(audit)
    old = module(original, source_path)
    new = module(derived, source_path.with_name("explicit_derived_strict_reference.py"))
    counters = {"values": 0, "accepted": 0, "refused": 0}
    def one(value):
        accepted = compare(old.hex_bytes, new.hex_bytes, value)
        counters["values"] += 1
        counters["accepted" if accepted else "refused"] += 1

    # Exhaust every pair of Latin-1 characters, including whitespace and NUL.
    for left in range(256):
        for right in range(256):
            one(chr(left) + chr(right))
    # Every string through length 5 over mixed valid/invalid structural classes.
    alphabet = "0af9Ag \n"
    for size in range(6):
        for value in itertools.product(alphabet, repeat=size):
            one("".join(value))
    class StringSubclass(str):
        pass
    for value in (None, False, True, 0, 1, -1, 1.0, float("nan"), b"00", [], {}, (), StringSubclass("00"),
                  "\ud800", "\uff10\uff10", "\u0660\u0660", "00\r\n", "00\t", "aa_0"):
        one(value)
    for size in (0, 1, 2, 3, 4, 15, 16, 127, 128, 4095, 4096, 65536):
        value = ("0123456789abcdef" * ((size + 15) // 16))[:size]
        one(value)
        for position in sorted({0, size // 2, max(0, size - 1)}):
            for char in ("A", "g", " ", "\n", "\0", "\uff10"):
                one(value[:position] + char + value[position + 1:])
    finite_elapsed = time.monotonic() - start
    samples = []
    task_inputs = []
    # Identical complete strings and decoded bytes; fixed A/B/B/A order is recorded.
    for hex_chars in (8192, 131072, 2097152):
        text = ("0123456789abcdef" * ((hex_chars + 15) // 16))[:hex_chars]
        expected = bytes.fromhex(text)
        task_inputs.append({"hex_chars": hex_chars, "input": pin(text.encode()),
                            "expected_output": pin(expected)})
        for round_number in range(4):
            for arm, function in (("A", old.hex_bytes), ("B", new.hex_bytes),
                                  ("B", new.hex_bytes), ("A", old.hex_bytes)):
                began = time.perf_counter_ns()
                actual = function(text, "fixed finite diagnostic")
                elapsed = time.perf_counter_ns() - began
                need(actual == expected, "whole benchmark output differs")
                samples.append({"hex_chars": hex_chars, "round": round_number, "arm": arm,
                                "elapsed_ns": elapsed, "whole_output_equal": True})
        # Whole large invalid inputs at start/middle/end must retain refusal.
        for position in (0, hex_chars // 2, hex_chars - 1):
            one(text[:position] + "g" + text[position + 1:])
        one(text + "0")
    need(read(source_path) == original and read(__file__) == self_raw, "source changed after diagnostic")
    need(not denied, "unexpected external execution attempted")
    grouped = []
    for size in (8192, 131072, 2097152):
        sums = {arm: sum(row["elapsed_ns"] for row in samples if row["hex_chars"] == size and row["arm"] == arm)
                for arm in ("A", "B")}
        grouped.append({"hex_chars": size, "samples_per_arm": 8,
                        "original_total_ns": sums["A"], "derived_total_ns": sums["B"],
                        "derived_over_original": sums["B"] / sums["A"]})
    elapsed = time.monotonic() - start
    need(elapsed < SECONDS, "finite diagnostic returned late")
    report = {"schema": "hia.filesystem.fast-hex-finite-diagnostic.v1", "status": "PASS",
              "python": sys.version, "observer": pin(self_raw), "original_reader": pin(original),
              "derived_reader": pin(derived), "edits": [{"before": BEFORE, "after": AFTER}],
              "full_exact_inverse": True, "finite_controls": counters,
              "finite_elapsed_seconds": finite_elapsed, "samples": samples, "input_pins": task_inputs,
              "grouped_costs": grouped, "elapsed_seconds": elapsed, "budget_seconds": SECONDS,
              "scope": "one equivalent lexical predicate; finite full-byte checks and bounded microbenchmark",
              "original_tests_changed": False, "native_or_rust_executed": False,
              "original_cold_or_installation_qualified": False, "original_42_controls_rerun": False,
              "whole_filesystem_budget_qualified": False, "production_activated": False,
              "peak_rss_comparison_claimed": False, "macro_benefit_claimed": False}
    args.output.mkdir(mode=0o700)
    raw = canonical(report)
    path = args.output / "report.json"
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    need(path.read_bytes() == raw and time.monotonic() - start < SECONDS, "durable report late or differs")
    print(json.dumps({"status": "PASS", "report": pin(raw), "finite_controls": counters,
                      "grouped_costs": grouped, "elapsed_seconds": time.monotonic() - start,
                      "whole_filesystem_budget_qualified": False}, sort_keys=True), flush=True)
    need(time.monotonic() - start < SECONDS, "final stdout returned late")
    signal.setitimer(signal.ITIMER_REAL, 0)

if __name__ == "__main__":
    main()
