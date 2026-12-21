"""Bounded append-only original evidence for one real9093 native attempt.

Import creates no files and executes no decoder, reference or native target.
Every successful append is fsynced. Partial writes poison that stream forever.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import struct
import time

FRAME_COUNTS = (2048, 2048, 2048, 2048, 901)
FRAME_BYTES = 1648
OUTPUT_CAPS = {
    **{"FRAMES%02d.bin" % i: 64 + n * FRAME_BYTES for i, n in enumerate(FRAME_COUNTS)},
    "CATALOG.bin": 872992, "EVENTS.bin": 1048576,
    "FULL_FAILURE.bin": 12352, "FULL_FAILURE.json": 65536,
    "PREFLIGHT.json": 524288, "BINDING.json": 262144,
    "DECODE_COUNTS.json": 131072, "RESULT.json": 262144,
    "EVIDENCE_MANIFEST.json": 262144, "IMPORTED_SOURCE_CLOSURE.json": 131072,
    "PROFILE.json": 65536, "FINAL_INPUT_READBACK.json": 262144,
}
TERMINAL_NAMES = frozenset(("RESULT.json", "EVIDENCE_MANIFEST.json"))

def need(ok, why):
    if not ok:
        raise ValueError(why)

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False,
                       allow_nan=False) + "\n").encode("utf-8")

class Stream:
    def __init__(self, owner, name, terminal):
        self.owner, self.name, self.terminal = owner, name, terminal
        self.bytes_written = 0
        self.complete_appends = 0
        self.hash = hashlib.sha256()
        self.fd = None
        self.sealed = False
        self.pin = None
        self.fd = os.open(owner.root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                          os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)

    def poison(self, exc):
        self.owner.poisoned[self.name] = {
            "type": type(exc).__name__, "message": str(exc)[:2000],
            "actual_bytes_written": self.bytes_written,
            "complete_appends": self.complete_appends,
        }

    def append(self, raw):
        need(type(raw) is bytes and self.name not in self.owner.poisoned and
             self.fd is not None and not self.sealed, "open unpoisoned immutable-byte stream")
        ceiling = self.owner.total_cap if self.terminal else self.owner.total_cap - self.owner.reserve
        need(self.bytes_written + len(raw) <= self.owner.limits[self.name] and
             self.owner.actual_written + len(raw) <= ceiling, "all raw and terminal byte budgets")
        done = 0
        try:
            while done < len(raw):
                count = os.write(self.fd, raw[done:])
                need(count > 0, "positive write progress")
                self.hash.update(raw[done:done + count])
                done += count
                self.bytes_written += count
                self.owner.actual_written += count
            os.fsync(self.fd)
            self.complete_appends += 1
        except BaseException as exc:
            self.poison(exc)
            raise

    def seal(self):
        if self.sealed:
            return self.pin
        try:
            if self.fd is not None:
                fd, self.fd = self.fd, None
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            raw = self.owner.read_file(self.owner.root / self.name,
                                       self.owner.limits[self.name], private=True)
            need(len(raw) == self.bytes_written and
                 hashlib.sha256(raw).hexdigest() == self.hash.hexdigest(),
                 "full readback of the actual complete or partial prefix")
            self.pin = {"bytes": len(raw), "sha256": self.hash.hexdigest(),
                        "complete_appends": self.complete_appends}
            self.sealed = True
            return self.pin
        except BaseException as exc:
            self.poison(exc)
            raise

class Evidence:
    def __init__(self, root, limits, total_cap, read_file):
        need(limits == OUTPUT_CAPS and total_cap == 24 * 1024 * 1024,
             "fixed source-declared raw-output budget")
        self.root = Path(root)
        self.root.mkdir(mode=0o700)
        self.limits, self.total_cap, self.reserve = dict(limits), total_cap, 1 << 20
        self.read_file = read_file
        self.streams = {}
        self.poisoned = {}
        self.open_failures = {}
        self.close_errors = []
        self.actual_written = 0
        self.frame_count = 0
        self.event_count = 0
        self.full_failure_intents = 0
        self.full_failure_written = False
        self.protocol_sha = None

    def open(self, name, terminal=False):
        need(name in self.limits and name not in self.streams and
             name not in self.open_failures and "/" not in name and
             terminal == (name in TERMINAL_NAMES), "single exact evidence name")
        try:
            stream = Stream(self, name, terminal)
        except BaseException as exc:
            self.open_failures[name] = {"type": type(exc).__name__, "message": str(exc)[:2000]}
            raise
        self.streams[name] = stream
        return stream

    def put(self, name, raw, terminal=False):
        s = self.open(name, terminal)
        s.append(raw)
        return s.seal()

    def json(self, name, value, terminal=False):
        return self.put(name, encoded(value), terminal)

    def start_events(self, protocol_sha):
        need(type(protocol_sha) is str and len(protocol_sha) == 64 and
             all(c in "0123456789abcdef" for c in protocol_sha), "frozen protocol digest")
        self.protocol_sha = protocol_sha
        self.open("EVENTS.bin").append(struct.pack("<8sIIQQ", b"H26EVR01", 1, 32, 0, 0))

    def event(self, tag, ordinal=0xFFFFFFFF, state=0xFFFFFFFF, coordinate=0xFFFFFFFF):
        need(tag in (1, 2, 3, 4, 5) and self.event_count < 18189,
             "finite source-declared event count")
        raw = struct.pack("<HHIIIQQ", tag, 0, ordinal, state, coordinate,
                          time.monotonic_ns(), time.process_time_ns())
        self.streams["EVENTS.bin"].append(raw)
        self.event_count += 1

    def catalog(self, requests, upstream_sha):
        need(len(requests) == 9093, "complete fixed catalog before first native call")
        raw = bytearray(struct.pack("<8sIIII32s8x", b"H26CAT01", 1, 96, 9093, 319,
                                    bytes.fromhex(upstream_sha)))
        for request in requests:
            lower, upper = ((0xFFFFFFFF,) * 2 if request.expected_interval is None
                            else request.expected_interval)
            raw += struct.pack("<HHHBBIIHHI32s32s8x",
                request.state, request.coordinate, request.family_index,
                request.kind, request.control, lower, upper,
                request.numerator_bits, request.denominator_bits, 0,
                bytes.fromhex(request.source_family_sha256),
                hashlib.sha256(request.wire).digest())
        need(len(raw) == 872992, "full catalog serialization")
        return self.put("CATALOG.bin", bytes(raw))

    def frame(self, ordinal, raw):
        need(ordinal == self.frame_count and 0 <= ordinal < 9093 and
             type(raw) is bytes and len(raw) == FRAME_BYTES, "one complete actual frame in fixed order")
        part, within = divmod(ordinal, 2048)
        name = "FRAMES%02d.bin" % part
        if within == 0:
            header = struct.pack("<8sIIII32s8x", b"H26PRT01", 1, FRAME_BYTES,
                                 part * 2048, FRAME_COUNTS[part],
                                 bytes.fromhex(self.protocol_sha))
            self.open(name).append(header)
        self.streams[name].append(raw)
        self.frame_count += 1

    def full_failure(self, ordinal, request, returned, pages, exc):
        need(self.full_failure_intents == 0 and len(pages) == 3 and
             all(type(p) is bytes and len(p) == 4096 for p in pages),
             "one full same-call failure image without retry")
        self.full_failure_intents += 1
        raw = struct.pack("<8s7Q", b"H26FAIL1", ordinal, request.state,
                          request.coordinate, returned, 4096, 32, 0) + b"".join(pages)
        need(len(raw) == 12352, "whole failure pages")
        self.put("FULL_FAILURE.bin", raw)
        self.full_failure_written = True
        self.json("FULL_FAILURE.json", {
            "ordinal": ordinal, "state": request.state, "coordinate": request.coordinate,
            "returned_u64": returned, "failure": {"type": type(exc).__name__, "message": str(exc)[:4000]},
            "all_actual_pages_retained": True, "semantic_success": False, "automatic_retry": False,
        })

    def close_prefixes(self):
        for name, stream in list(self.streams.items()):
            if stream.sealed:
                continue
            try:
                stream.seal()
            except BaseException as exc:
                self.close_errors.append({"name": name, "type": type(exc).__name__,
                                          "message": str(exc)[:2000]})
        return self.manifest()

    def manifest(self):
        return {
            "objects": {name: dict(s.pin) for name, s in self.streams.items() if s.pin is not None},
            "actual_written_bytes": self.actual_written,
            "unsealed_actual_prefixes": {name: {"bytes": s.bytes_written,
                                               "complete_appends": s.complete_appends}
                                        for name, s in self.streams.items() if not s.sealed},
            "poisoned_streams": dict(self.poisoned), "open_failures": dict(self.open_failures),
            "close_errors": list(self.close_errors), "complete_frames": self.frame_count,
            "event_rows": self.event_count, "full_failure_intents": self.full_failure_intents,
            "full_failure_written": self.full_failure_written,
            "prefix_readback_does_not_mean_complete_scientific_execution": True,
        }

