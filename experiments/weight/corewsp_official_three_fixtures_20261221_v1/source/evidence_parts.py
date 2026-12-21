"""Bounded byte retention for one fixed CoreWSP reproduction. No target imports."""
import hashlib
import json
import os
import struct
from pathlib import Path

PART_COUNT = 6
PART_BYTES = 4 * 1024 * 1024
HEADER_BYTES = 32
PAYLOAD_BYTES = PART_BYTES - HEADER_BYTES
RAW_CAP = 20840448
EVENT_CAP = 262144
INDEX_CAP = 524288
RESULT_CAP = 262144
MAGIC = b"CWSPP01\x00"


def need(value, message):
    if not value:
        raise ValueError(message)


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False) + "\n").encode()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class Parts:
    """Complete objects indexed only after their exact writes succeed."""
    def __init__(self, root, object_limits):
        self.root = Path(root)
        need(self.root.is_absolute() and self.root.resolve() == self.root,
             "absolute nonsymlink scientific output root")
        self.root.mkdir(mode=0o700, exist_ok=False)
        self.limits = dict(object_limits)
        need(sum(self.limits.values()) <= RAW_CAP, "declared raw upper bound")
        self.offset = 0
        self.part_written = [HEADER_BYTES] * PART_COUNT
        self.fds = []
        self.records = []
        self.names = set()
        self.incomplete = None
        self.raw_poisoned = None
        self.event_poisoned = None
        self.event_bytes = 0
        self.finished = False
        self.event_fd = None
        for number in range(PART_COUNT):
            path = self.root / ("PART_%02d.bin" % number)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            header = struct.pack("<8sIIQQ", MAGIC, number, PART_COUNT, PAYLOAD_BYTES, 0)
            self.fds.append(fd)
            self._exact(fd, header, None)
            os.fsync(fd)
        self.event_fd = os.open(self.root / "EVENTS.jsonl",
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        self.event({"stage": "evidence_opened", "raw_cap": RAW_CAP,
                    "part_count": PART_COUNT, "part_file_cap": PART_BYTES})

    def _exact(self, fd, raw, kind):
        at = 0
        while at < len(raw):
            n = os.write(fd, raw[at:])
            need(n > 0, "positive evidence write")
            at += n
            if type(kind) is int:
                self.part_written[kind] += n
                self.offset += n
            elif kind == "event":
                self.event_bytes += n

    def event(self, value):
        need(not self.finished and self.event_poisoned is None, "live event stream")
        raw = encode(value)
        need(len(raw) <= 16384 and self.event_bytes + len(raw) <= EVENT_CAP,
             "bounded durable event stream")
        try:
            self._exact(self.event_fd, raw, "event")
            os.fsync(self.event_fd)
        except BaseException as exc:
            self.event_poisoned = type(exc).__name__ + ": " + str(exc)[:1024]
            raise

    def put(self, name, raw):
        need(not self.finished and self.raw_poisoned is None, "raw stream writable")
        need(name in self.limits and name not in self.names, "one fixed logical object")
        need(type(raw) is bytes and 0 < len(raw) <= self.limits[name], "object byte cap")
        need(self.offset + len(raw) <= RAW_CAP, "aggregate raw object cap")
        self.names.add(name)
        record = {"name": name, "offset": self.offset, **pin(raw)}
        self.incomplete = dict(record, complete=False, actual_written_bytes=0)
        begin = self.offset
        try:
            at = 0
            touched = set()
            while at < len(raw):
                number, within = divmod(self.offset, PAYLOAD_BYTES)
                need(number < PART_COUNT, "fixed part namespace")
                n = min(len(raw) - at, PAYLOAD_BYTES - within)
                self._exact(self.fds[number], raw[at:at + n], number)
                at += n
                touched.add(number)
                self.incomplete["actual_written_bytes"] = self.offset - begin
            for number in touched:
                os.fsync(self.fds[number])
        except BaseException as exc:
            self.incomplete["actual_written_bytes"] = self.offset - begin
            self.raw_poisoned = type(exc).__name__ + ": " + str(exc)[:1024]
            raise
        self.records.append(dict(record, complete=True))
        self.incomplete = None
        return record

    def json(self, name, value):
        return self.put(name, encode(value))

    def finish(self):
        need(not self.finished, "one evidence finalization")
        self.finished = True
        errors = []
        for fd in self.fds + ([self.event_fd] if self.event_fd is not None else []):
            try:
                os.fsync(fd)
            except BaseException as exc:
                errors.append(type(exc).__name__ + ": " + str(exc)[:512])
            finally:
                try:
                    os.close(fd)
                except OSError as exc:
                    errors.append(type(exc).__name__ + ": " + str(exc)[:512])
        parts, bodies = [], []
        for number in range(PART_COUNT):
            path = self.root / ("PART_%02d.bin" % number)
            raw = path.read_bytes()
            header = struct.pack("<8sIIQQ", MAGIC, number, PART_COUNT, PAYLOAD_BYTES, 0)
            need(len(raw) == self.part_written[number] and raw[:HEADER_BYTES] == header,
                 "actual part header and byte count")
            need(len(raw) <= PART_BYTES, "physical artifact cap")
            parts.append({"path": path.name, **pin(raw)})
            bodies.append(raw[HEADER_BYTES:])
        body = b"".join(bodies)
        need(len(body) == self.offset, "aggregate actual payload bytes")
        for item in self.records:
            actual = body[item["offset"]:item["offset"] + item["bytes"]]
            need(pin(actual) == {"bytes": item["bytes"], "sha256": item["sha256"]},
                 "complete logical original bytes readback")
        event_raw = (self.root / "EVENTS.jsonl").read_bytes()
        need(len(event_raw) == self.event_bytes and len(event_raw) <= EVENT_CAP,
             "actual event byte accounting")
        return {"schema": "hepta.corewsp.fixed-evidence-parts.v1",
                "parts": parts, "events": pin(event_raw), "objects": self.records,
                "raw_actual_bytes": self.offset, "raw_cap": RAW_CAP,
                "incomplete_object": self.incomplete, "raw_poisoned": self.raw_poisoned,
                "event_poisoned": self.event_poisoned, "close_errors": errors,
                "missing_complete_objects": sorted(set(self.limits) -
                                                  {x["name"] for x in self.records}),
                "complete_logical_objects_readback_passed": True,
                "index_does_not_establish_target_completion": True,
                "headers_are_not_logical_object_bytes": True}

    def terminal_json(self, name, value):
        need(self.finished and name in ("INDEX.json", "RESULT.json"),
             "separate final metadata after raw stream closure")
        raw = encode(value)
        cap = INDEX_CAP if name == "INDEX.json" else RESULT_CAP
        need(len(raw) <= cap, "bounded terminal metadata")
        fd = os.open(self.root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            self._exact(fd, raw, None)
            os.fsync(fd)
        finally:
            os.close(fd)
        need((self.root / name).read_bytes() == raw, "terminal full readback")
        return pin(raw)
