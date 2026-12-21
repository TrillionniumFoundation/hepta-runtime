"""SOURCE_ONLY bounded lossless storage for18,117 actual inverse-add calls.

No ELF, compiler or numerical oracle is imported. The future supervised worker
owns the target invocation. A durable batch declares at most32 possible calls;
after interruption an uncommitted batch is UNKNOWN, never inferred as returned.
"""
import hashlib
import os
from pathlib import Path
import struct
from compact_page_codec import (
    COMPACT_BYTES, FRAME_BYTES, FrameNotCanonical, encode, decode, functional_receipt)

TOTAL = 18117
PART_COUNT = 5
RECORDS_PER_PART = 4095
PART_CAP = 4 * 1024 * 1024
EVENT_CAP = 131072
FALLBACK_CAP = 32768
BATCH = 32


def need(value, message):
    if not value:
        raise ValueError(message)


def part_header(part):
    first = part * RECORDS_PER_PART
    count = min(RECORDS_PER_PART, TOTAL - first)
    return struct.pack("<8s5Q16x", b"I64PART1", 1, part, first, count, COMPACT_BYTES)


class Evidence:
    def __init__(self, root, calls):
        need(type(calls) is tuple and len(calls) == TOTAL and
             all(c.ordinal == i for i, c in enumerate(calls)), "exact frozen ordered calls")
        self.root, self.calls = Path(root), calls
        self.parts = []
        self.event_fd = self.fallback_fd = None
        self.event_written = self.fallback_written = 0
        self.records = self.durable_records = 0
        self.event_records = 0
        self.pending = None
        self.dirty = set()
        self.poison = None
        self.close_errors = []
        self.closed = False
        self.last_functional = None
        self.fallback_attempted = False
        self.source_metadata_roundtrips = 0
        try:
            for part in range(PART_COUNT):
                path = self.root / ("CALLS_%02d.bin" % part)
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                entry = {"fd": fd, "path": path, "written": 0, "complete_records": 0}
                self.parts.append(entry)
                self._write(fd, part_header(part), entry, PART_CAP)
                os.fsync(fd)
            self.event_fd = os.open(self.root / "EVENTS.bin",
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            self._event_bytes(struct.pack("<8s3Q32x", b"I64EVT01", 1, 64, BATCH))
            os.fsync(self.event_fd)
            self.fallback_fd = os.open(self.root / "FALLBACK.bin",
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            os.fsync(self.fallback_fd)
        except BaseException as error:
            self.poison = "constructor:" + type(error).__name__
            self.close()
            raise

    def _write(self, fd, raw, account, cap):
        need(type(raw) is bytes and account["written"] + len(raw) <= cap, "fixed physical file cap")
        offset = 0
        try:
            while offset < len(raw):
                n = os.write(fd, raw[offset:])
                need(n > 0, "positive partial write")
                offset += n
                account["written"] += n
        except BaseException:
            self.poison = "raw-partial-write"
            raise

    def _event_bytes(self, raw):
        need(self.poison is None, "poison prohibits further event appends")
        acc = {"written": self.event_written}
        try:
            self._write(self.event_fd, raw, acc, EVENT_CAP)
        finally:
            self.event_written = acc["written"]

    def _event(self, tag, first, count):
        raw = struct.pack("<8Q", self.event_records, tag, first, count,
                          self.records, self.durable_records, 0, 0)
        self._event_bytes(raw)
        try:
            os.fsync(self.event_fd)
        except BaseException:
            self.poison = "event-fsync"
            raise
        self.event_records += 1

    def begin_batch(self, first, count):
        need(not self.closed and self.poison is None and self.pending is None and
             first == self.records and type(count) is int and 1 <= count <= BATCH and
             first + count <= TOTAL, "bounded next batch only")
        # This is a declared upper bound on possible calls, not count calls.
        self._event(1, first, count)
        self.pending = (first, count)

    def _flush_parts(self):
        try:
            for part in sorted(self.dirty):
                os.fsync(self.parts[part]["fd"])
        except BaseException:
            self.poison = "part-fsync"
            raise
        self.dirty.clear()
        self.durable_records = self.records

    def _fallback(self, call, returned, before, after):
        need(not self.fallback_attempted, "at most one actual original failure pair")
        self.fallback_attempted = True
        need(type(returned) is int and 0 <= returned < 1 << 64 and
             type(before) is bytes and type(after) is bytes and
             len(before) <= FRAME_BYTES and len(after) <= FRAME_BYTES,
             "bounded actually observed failure prefixes")
        # Actual lengths are retained. A short frame is never filled in.
        head = struct.pack("<8s7Q32s32s", b"I64FAIL1", 1, call.ordinal, returned,
                           len(before), len(after), 1, 0,
                           hashlib.sha256(before).digest(), hashlib.sha256(after).digest())
        acc = {"written": self.fallback_written}
        try:
            self._write(self.fallback_fd, head + before + after, acc, FALLBACK_CAP)
            try:
                os.fsync(self.fallback_fd)
            except BaseException:
                self.poison = "fallback-fsync"
                raise
        finally:
            self.fallback_written = acc["written"]
        self._flush_parts()
        self._event(3, call.ordinal, 1)
        self.poison = "noncanonical-frame-retained-stop"

    def append(self, call, returned, before, after):
        need(not self.closed and self.poison is None and self.pending is not None and self.records < TOTAL and
             call == self.calls[self.records] and
             self.pending[0] <= self.records < sum(self.pending),
             "only the actual next call in the declared batch")
        try:
            record = encode(call, returned, before, after)
        except FrameNotCanonical:
            self._fallback(call, returned, before, after)
            raise
        part, within = divmod(self.records, RECORDS_PER_PART)
        entry = self.parts[part]
        need(entry["written"] == 64 + within * COMPACT_BYTES, "no gap or overwrite in compact part")
        self._write(entry["fd"], record, entry, PART_CAP)
        entry["complete_records"] += 1
        self.records += 1
        self.dirty.add(part)
        # Functional checking is after the actual original bytes were written.
        self.last_functional = functional_receipt(record, call)
        self.source_metadata_roundtrips += 1
        if not self.last_functional["passed"]:
            self._flush_parts()
            self._event(4, call.ordinal, 1)
            self.poison = "functional-refusal-retained-stop"
            raise ValueError("native result refused; original bytes retained, no next call")
        if self.records == sum(self.pending):
            first, count = self.pending
            self._flush_parts()
            self._event(2, first, count)
            self.pending = None
        return self.last_functional

    def close(self):
        if self.closed:
            return
        self.closed = True
        descriptors = [(str(x["path"]), x["fd"]) for x in self.parts]
        if self.event_fd is not None:
            descriptors.append(("EVENTS.bin", self.event_fd))
        if self.fallback_fd is not None:
            descriptors.append(("FALLBACK.bin", self.fallback_fd))
        for name, fd in descriptors:
            try:
                os.close(fd)
            except OSError as error:
                self.close_errors.append({"file": name, "type": type(error).__name__,
                                          "errno": error.errno})

    def finish_readback(self):
        """Return raw evidence receipt; later JSON/outer terminal must also pass."""
        self.close()
        rows, records_read, short_tails = [], 0, []
        for part, entry in enumerate(self.parts):
            raw = entry["path"].read_bytes()
            need(len(raw) == entry["written"], "actual physical write accounting")
            need(raw[:64] == part_header(part), "whole retained part header")
            n = entry["complete_records"]
            for within in range(n):
                ordinal = part * RECORDS_PER_PART + within
                start = 64 + within * COMPACT_BYTES
                decode(raw[start:start + COMPACT_BYTES], self.calls[ordinal])
                records_read += 1
            tail_start = 64 + n * COMPACT_BYTES
            if len(raw) != tail_start:
                short_tails.append({"part": part, "offset": tail_start,
                                    "bytes": len(raw) - tail_start})
            rows.append({"file": entry["path"].name, "bytes": len(raw),
                         "sha256": hashlib.sha256(raw).hexdigest(),
                         "complete_records": n})
        for name, count, cap in (("EVENTS.bin", self.event_written, EVENT_CAP),
                                 ("FALLBACK.bin", self.fallback_written, FALLBACK_CAP)):
            raw = (self.root / name).read_bytes()
            need(len(raw) == count <= cap, "event/fallback actual byte accounting")
            rows.append({"file": name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
        all_raw = (len(self.parts) == PART_COUNT and self.records == self.durable_records ==
                   records_read == TOTAL and self.pending is None and self.poison is None and
                   not self.close_errors and not short_tails and not self.fallback_attempted)
        return {"all_raw_objects_complete": all_raw, "records_written": self.records,
                "records_fsynced": self.durable_records, "records_readback": records_read,
                "future_or_pending_batch_is_unknown": self.pending,
                "unindexed_partial_tails": short_tails, "poison": self.poison,
                "close_errors": self.close_errors, "files": rows,
                "observed_bytes": sum(r["bytes"] for r in rows),
                "new_inverse_reference_native_calls_by_readback": 0,
                "metadata_and_outer_completion_still_required": True}

