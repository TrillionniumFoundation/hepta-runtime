"""Bounded lossless records for 189 new calls, cumulative eight Q147 sweeps.
The worker separately creates the isolated output directory. No numeric work
occurs here. Seven predeclared <=4 MiB parts preserve every complete object.
"""
import hashlib
import os
import stat
from pathlib import Path

PART_LIMIT = 4 << 20
PART_COUNT = 7
NORMAL_BYTES = 18810440
FAILURE_RESERVE = 892560
RAW_LIMIT = NORMAL_BYTES + FAILURE_RESERVE
FIRST_ORDINAL, END_ORDINAL = 27, 216
COLLECT_LIMIT = 32 << 20
ATTESTATION_RESERVE = 2 * 65536
META_CAPS = {
    "PACK_MANIFEST.json": 131072,
    "EVENTS.jsonl": 4194304,
    "CALL_RESULTS.json": 1048576,
    "DATA_BINDING.json": 262144,
    "HOST_PROFILE.json": 131072,
    "POSTCHECK.json": 524288,
    "SOURCE_MANIFEST.json": 262144,
    "RESULT.json": 131072,
}
EXPECTED = tuple(item for i in range(FIRST_ORDINAL, END_ORDINAL) for item in (
    ("compact/native_inputs/%03d.wire.rec" % i, 64 + 384),
    ("compact/native_outputs/%03d.bin.rec" % i,
     64 + 384 + 16 * 147 + 136 * min(512, 13459 - 512 * (i % 27))),
)) + (("exact/all_slacks.signed3200le", 13459 * 400),)

PART_NAMES = tuple("DATA_%02d.bin" % i for i in range(PART_COUNT))

def need(ok, message):
    if not ok:
        raise ValueError(message)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def write_all(fd, raw):
    view = memoryview(raw)
    while view:
        n = os.write(fd, view)
        need(n > 0, "complete regular-file write")
        view = view[n:]

def directory_sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def original_output_dir(root):
    root = Path(root)
    st = root.lstat()
    need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode),
         "real isolated output directory")
    return root

class Evidence:
    def __init__(self, root):
        self.root = original_output_dir(root)
        need(sum(n for _, n in EXPECTED) == NORMAL_BYTES, "closed uncompressed extent")
        need(RAW_LIMIT + sum(META_CAPS.values()) + ATTESTATION_RESERVE <= COLLECT_LIMIT,
             "all declared artifacts fit 32MiB without compression")
        self.fds = []
        self.parts_written = [0] * PART_COUNT
        self.actual_raw_bytes = 0
        self.logical_raw_reserved = 0
        self.objects = []
        self.normal_count = 0
        self.full_failure_ordinal = None
        self.full_failure_input_written = False
        self.full_failure_output_written = False
        self.failed_write = False
        self.closed = False
        self.meta_written = {}
        self.meta_actual_bytes = 0
        self.metadata_failures = {}
        for name in PART_NAMES:
            fd = os.open(self.root / name,
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            self.fds.append(fd)
            st = os.fstat(fd)
            need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size == 0,
                 "new empty single-link evidence part")
            os.fsync(fd)
        directory_sync(self.root)

    def put(self, name, raw):
        need(not self.closed and not self.failed_write, "open original evidence stream")
        need(type(raw) is bytes, "original immutable bytes")
        mode = "normal"
        if name.startswith("fallback/"):
            need(self.normal_count < 2 * 189, "failure before final postcheck")
            ordinal = FIRST_ORDINAL + self.normal_count // 2
            n = min(512, 13459 - 512 * (ordinal % 27))
            if self.full_failure_ordinal is None:
                need(name == "fallback/%03d.input.wire" % ordinal
                     and len(raw) == 384 + 8 * (294 + 13459 + n * 148),
                     "one complete original failing input")
                self.full_failure_ordinal = ordinal
                mode = "failure_input"
            else:
                need(self.full_failure_ordinal == ordinal
                     and self.full_failure_input_written
                     and not self.full_failure_output_written
                     and self.normal_count % 2 == 1
                     and name == "fallback/%03d.output.bin" % ordinal
                     and len(raw) == 384 + 8 * (294 + 13459) + 128 * n,
                     "one actual return after the failing input")
                mode = "failure_output"
        else:
            need(self.full_failure_ordinal is None
                 and self.normal_count < len(EXPECTED)
                 and EXPECTED[self.normal_count] == (name, len(raw)),
                 "complete fixed-order normal object; no continuation after failure")
        need(self.logical_raw_reserved + len(raw) <= RAW_LIMIT, "raw evidence total bound")
        self.logical_raw_reserved += len(raw)
        left = memoryview(raw)
        segments = []
        try:
            while left:
                part = self.actual_raw_bytes // PART_LIMIT
                need(part < PART_COUNT, "seven fixed data parts")
                offset = self.parts_written[part]
                take = min(len(left), PART_LIMIT - offset)
                need(take > 0, "bounded nonempty part segment")
                fd = self.fds[part]
                st = os.fstat(fd)
                need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size == offset,
                     "exclusive append position and single-link part")
                view = left[:take]
                done = 0
                while view:
                    n = os.write(fd, view)
                    need(n > 0, "complete original-object segment")
                    done += n
                    self.parts_written[part] += n
                    self.actual_raw_bytes += n
                    view = view[n:]
                os.fsync(fd)
                segments.append({"artifact": PART_NAMES[part], "offset": offset,
                                 "bytes": done})
                left = left[take:]
            pin = {"path": name, "bytes": len(raw), "sha256": digest(raw),
                   "segments": segments}
            self.objects.append(pin)
            if mode == "normal":
                self.normal_count += 1
            elif mode == "failure_input":
                self.full_failure_input_written = True
            else:
                self.full_failure_output_written = True
            return pin
        except BaseException:
            self.failed_write = True
            raise

    def _metadata(self, name, raw, append):
        need(name in META_CAPS and type(raw) is bytes, "declared metadata bytes")
        need(name not in self.metadata_failures, "failed metadata stream cannot be resumed")
        before = self.meta_written.get(name, 0)
        if append:
            need(name == "EVENTS.jsonl" and raw.endswith(b"\n"), "only newline event append")
        else:
            need(name not in self.meta_written, "create-only final metadata")
        need(before + len(raw) <= META_CAPS[name], "per-metadata fixed cap")
        flags = os.O_WRONLY | os.O_NOFOLLOW
        if name not in self.meta_written:
            flags |= os.O_CREAT | os.O_EXCL
        elif append:
            flags |= os.O_APPEND
        fd = os.open(self.root / name, flags, 0o600)
        self.meta_written.setdefault(name, 0)
        try:
            st = os.fstat(fd)
            need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size == before,
                 "single-link metadata at tracked byte length")
            left = memoryview(raw)
            while left:
                n = os.write(fd, left)
                need(n > 0, "complete metadata append")
                self.meta_written[name] += n
                self.meta_actual_bytes += n
                left = left[n:]
            os.fsync(fd)
            directory_sync(self.root)
        except BaseException as error:
            self.metadata_failures[name] = {
                "exception_type": type(error).__name__,
                "accounted_written_bytes": self.meta_written.get(name, before),
                "attempt_started_at": before,
                "tail_or_durability_may_be_incomplete": True,
            }
            raise
        finally:
            try:
                os.close(fd)
            except BaseException as error:
                self.metadata_failures.setdefault(name, {
                    "exception_type": type(error).__name__,
                    "accounted_written_bytes": self.meta_written.get(name, before),
                    "attempt_started_at": before,
                    "tail_or_durability_may_be_incomplete": True,
                })
                raise
        return {"path": name, "bytes": len(raw), "sha256": digest(raw),
                "appended_at": before}

    def metadata(self, name, raw):
        return self._metadata(name, raw, False)

    def event(self, raw):
        return self._metadata("EVENTS.jsonl", raw, True)

    def finish_raw(self):
        need(not self.closed, "one raw-evidence finalization")
        parts = []
        try:
            for index, fd in enumerate(self.fds):
                os.fsync(fd)
                original = os.fstat(fd)
                read_fd = os.open(self.root / PART_NAMES[index], os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    actual = os.fstat(read_fd)
                    need(stat.S_ISREG(actual.st_mode) and actual.st_nlink == 1
                         and (actual.st_dev, actual.st_ino) == (original.st_dev, original.st_ino)
                         and actual.st_size == self.parts_written[index] <= PART_LIMIT,
                         "same original part and full bounded extent")
                    h = hashlib.sha256()
                    remaining = actual.st_size
                    while remaining:
                        raw = os.read(read_fd, min(1 << 20, remaining))
                        need(raw, "complete original part readback")
                        h.update(raw)
                        remaining -= len(raw)
                    need(os.read(read_fd, 1) == b"", "no trailing part bytes")
                    after = os.fstat(read_fd)
                    need((actual.st_dev, actual.st_ino, actual.st_size, actual.st_mtime_ns)
                         == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns),
                         "part unchanged across complete readback")
                    parts.append({"path": PART_NAMES[index], "bytes": actual.st_size,
                                  "sha256": h.hexdigest()})
                finally:
                    os.close(read_fd)

            need(sum(p["bytes"] for p in parts) == self.actual_raw_bytes,
                 "actual part-byte accounting")
            complete = (not self.failed_write and self.full_failure_ordinal is None
                        and self.normal_count == len(self.objects) == len(EXPECTED)
                        and self.actual_raw_bytes == self.logical_raw_reserved == NORMAL_BYTES)
            return {
                "schema": "hepta.q147-native-continuation.lossless-evidence.v1",
                "compression": "structural byte records; no entropy compression",
                "all_objects_complete": complete,
                "completed_objects": len(self.objects), "expected_objects": len(EXPECTED),
                "completed_normal_objects": self.normal_count,
                "complete_normal_encoding_bytes": NORMAL_BYTES,
                "full_failure_reserve_bytes": FAILURE_RESERVE,
                "full_failure_ordinal": self.full_failure_ordinal,
                "full_failure_input_written": self.full_failure_input_written,
                "full_failure_output_written": self.full_failure_output_written,
                "first_global_ordinal": FIRST_ORDINAL,
                "last_global_ordinal": END_ORDINAL - 1,
                "objects": list(self.objects), "parts": parts,
                "actual_raw_bytes": self.actual_raw_bytes,
                "logical_raw_bytes_reserved": self.logical_raw_reserved,
                "raw_limit_bytes": RAW_LIMIT, "file_limit_bytes": PART_LIMIT,
                "collected_artifact_total_limit_bytes": COLLECT_LIMIT,
                "metadata_caps": dict(META_CAPS),
                "metadata_written_bytes": dict(self.meta_written),
                "metadata_failures": dict(self.metadata_failures),
                "event_tail_may_be_partial": "EVENTS.jsonl" in self.metadata_failures,
                "external_two_attestation_reserve_bytes": ATTESTATION_RESERVE,
                "fixed_declared_artifact_count_including_attestations": 17,
                "partial_final_object_may_exist_after_IO_failure": self.failed_write,
                "failed_or_unknown_work_must_not_be_repeated": True,
                "lossless_reconstruction": (
                    "Concatenate each record's exact part slices and verify its SHA. "
                    "Decode HQ147C01 using the fixed v/matrix and previous actual state, "
                    "beginning from the retained original first-round 26.bin. "
                    "Verify the original full-object SHA contained in each record. "
                    "The codec preserves actual scratch, all trace bytes and signed zero. "
                    "Fallback objects and final slack objects are already complete raw bytes. "
                    "A partial unindexed tail is evidence, never a completed object."),
            }
        finally:
            self.closed = True
            for fd in self.fds:
                os.close(fd)

