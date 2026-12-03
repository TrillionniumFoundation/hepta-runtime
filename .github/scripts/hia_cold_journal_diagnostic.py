"""Strict diagnostic reader for the original D9d cold journals.

This does not execute a plan, certify an owner, or turn an incomplete/failed
original journal into a successful cold build. Physical bytes and the exact
plan are fully hashed. Every available logical record is matched to its real
plan, including all argument and payload bytes. Complete RUNs expose actual
receipt/request words and current image/stdin pins.

All original wire u64 values are emitted as canonical decimal strings.
HIASBR elapsed is the child's reported observation, never CPU or whole phase
time. HIASUB deadlines may be clamped: no start is inferred from a deadline.
HIACOW/HIACOR absolute times remain their original words.

The decode function below is copied byte-for-byte from the separately pinned
a4d1cdfa031abef8909e4f83486cb0722c072c47 original reader. The AZ03 checks retain
that reader's exact boundary/size/distance predicates; seeking additionally
rechecks the complete referenced physical frame's SHA256.
"""
from __future__ import annotations

import argparse
from collections import Counter, deque
from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import sys
import time

if sys.flags.optimize:
    raise RuntimeError("the original decoder's assertions must remain enabled")

SCHEMA = "hepta.cold.original-journal-diagnostic.v1"
ORIGINAL_READER_GIT = "a4d1cdfa031abef8909e4f83486cb0722c072c47"
ORIGINAL_READER_SHA256 = "2139eb1886f5fb7b6c2ac1f78e51463a5e22f635574d6678a523baaaffe74178"
DRIVER_GIT = "eda61b122aff1cfc5423c4971a4e6340ebc5f55f"
SUBPROCESS_GIT = "0a62c83f75cd09333f9bb6ff453811253786df85"
COLD_OWNER_GIT = "37283df71cac4ed842bd8545f56c7ee159452094"
U64 = (1 << 64) - 1
MIB = 1 << 20
ENVIRONMENT = (b"PATH=", b"LANG=C.UTF-8", b"LC_ALL=C.UTF-8", b"TZ=UTC")
OP_NAMES = {
    1: "import", 2: "literal", 3: "slice", 4: "concat", 5: "run",
    6: "compare", 7: "assert_word", 8: "shared", 9: "fd_number",
    10: "size", 11: "drop", 12: "publish", 13: "sha256",
    14: "result_part", 15: "number_step", 16: "shared_word",
    17: "shared_frame",
}


class InvalidJournal(ValueError):
    """A structurally invalid input; report may contain the full physical hash."""
    def __init__(self, message, report=None):
        super().__init__(message)
        self.report = report


def require(value, message):
    if not value:
        raise InvalidJournal(message)


def decimal(value):
    require(type(value) is int and 0 <= value <= U64, "invalid u64 value")
    return str(value)


def input_u64(value, label):
    if type(value) is str:
        require(value == "0" or (value and value[0] in "123456789"
                                and all(c in "0123456789" for c in value)),
                label + " must be canonical unsigned decimal")
        value = int(value)
    require(type(value) is int and 0 <= value <= U64, label + " is not a u64")
    return value


def words(values):
    return [decimal(v) for v in values]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(raw):
    return {"bytes": str(len(raw)), "sha256": sha(raw)}


def encoded(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")


def duration(ns):
    require(0 <= ns <= U64, "invalid measured duration")
    return {"ns": str(ns), "seconds_decimal": str(ns // 1_000_000_000)
            + "." + str(ns % 1_000_000_000).rjust(9, "0")}


def signed_word(value):
    return str(value if value < (1 << 63) else value - (1 << 64))


def deadline_check(deadline):
    if deadline is not None:
        require(time.monotonic() < deadline, "diagnostic observation deadline elapsed")


def decode(frame):
    magic, raw_size, payload_size, mode = struct.unpack_from('<8s3Q', frame)
    assert magic in (b'HIAQAZ01', b'HIAQAZ02')
    assert 0 < raw_size <= 65504 and payload_size == len(frame) - 32
    assert mode <= (1 if magic == b'HIAQAZ01' else 2)
    if mode == 0:
        assert raw_size == payload_size
        return frame[32:]
    out = bytearray()
    pos = 32
    while pos < len(frame):
        if mode == 1:
            assert len(frame) - pos >= 8
            token, = struct.unpack_from('<Q', frame, pos)
            pos += 8
            amount = token >> 1
            assert amount > 0
            if token & 1:
                assert len(frame) - pos >= 8 and amount * 8 <= raw_size - len(out)
                out.extend(frame[pos:pos + 8] * amount)
                pos += 8
            else:
                assert amount <= min(len(frame) - pos, raw_size - len(out))
                out.extend(frame[pos:pos + amount])
                pos += amount
        else:
            assert len(frame) - pos >= 3
            token, amount = struct.unpack_from('<BH', frame, pos)
            pos += 3
            assert 0 < amount <= raw_size - len(out)
            if token == 0:
                assert amount <= len(frame) - pos
                out.extend(frame[pos:pos + amount])
                pos += amount
            else:
                assert token == 1 and amount >= 8 and (len(frame) - pos >= 2)
                distance, = struct.unpack_from('<H', frame, pos)
                pos += 2
                assert 0 < distance <= len(out)
                pattern = out[-distance:]
                out.extend(pattern * (amount // distance) + pattern[:amount % distance])
    assert pos == len(frame) and len(out) == raw_size
    return bytes(out)


class Plan:
    def __init__(self, raw, expected_sha256, expected_nodes):
        require(type(raw) is bytes and 32 <= len(raw) <= 64 * MIB,
                "original plan extent differs")
        require(type(expected_sha256) is str and len(expected_sha256) == 64
                and all(c in "0123456789abcdef" for c in expected_sha256)
                and sha(raw) == expected_sha256, "complete original plan SHA256 differs")
        header = struct.unpack_from("<4Q", raw)
        nodes = input_u64(expected_nodes, "expected plan node count")
        require(raw[:8] == b"HIAQPL01" and 0 < header[1] <= 65536
                and header[1] == nodes and header[2:] == (0, 0),
                "original plan header or catalogue node count differs")
        self.raw, self.header, self.nodes = raw, header, []
        at = 32
        for index in range(nodes):
            require(at + 32 <= len(raw), "truncated original plan record")
            op, ident, nargs, payload = struct.unpack_from("<4Q", raw, at)
            require(1 <= op <= 17 and nargs <= 128 and payload <= MIB,
                    "original plan node exceeds original driver bounds")
            require((ident == 0 if op in (6, 7, 11, 12) else 1 <= ident <= 4096),
                    "original plan handle id differs")
            end = at + 32 + nargs * 8 + payload
            require(end <= len(raw), "original plan node extent exceeds complete source")
            args = struct.unpack_from("<" + str(nargs) + "Q", raw, at + 32)
            prefix = raw[at + 32:end]
            self.nodes.append({"index": index, "offset": at, "end": end,
                               "op": op, "id": ident, "nargs": nargs, "payload_size": payload,
                               "args": args, "payload": prefix[nargs * 8:], "prefix": prefix})
            at = end
        require(at == len(raw), "original plan has undeclared trailing bytes")
        self.identity = {**pin(raw), "header_u64": words(header),
                         "node_count": len(self.nodes)}


def plan_argv(payload):
    require(len(payload) >= 8, "RUN plan argument body is short")
    count, = struct.unpack_from("<Q", payload)
    require(0 < count <= 64, "RUN plan argc exceeds original bounds")
    at, argv = 8, []
    for _ in range(count):
        require(at + 8 <= len(payload), "RUN plan argument length is truncated")
        size, = struct.unpack_from("<Q", payload, at)
        at += 8
        require(size <= 4095 and at + size <= len(payload),
                "RUN plan argument extent differs")
        value = payload[at:at + size]
        require(b"\0" not in value, "RUN plan argument contains a zero byte")
        argv.append(value)
        at += size
    require(at == len(payload), "RUN plan argv has trailing bytes")
    return tuple(argv)


def request_details(raw, node, driver_pid, outer_deadline):
    require(128 <= len(raw) <= 65536, "RUN request extent differs")
    q = struct.unpack_from("<16Q", raw)
    args, mode = node["args"], node["args"][4]
    require(q[1] == driver_pid, "RUN request belongs to a different driver")
    expected_argv = plan_argv(node["payload"])
    passed_count = len(args) - 5 + int(args[3] != 0)
    require(passed_count <= 16, "RUN has too many passed handles")
    if mode == 0:
        require(raw[:8] == b"HIASUB01" and 0 < q[2] <= outer_deadline
                and q[9] == len(expected_argv) and q[10] == 4
                and q[11:] == (16 * MIB, 16 * MIB, 3_000_000_000, 0, 0),
                "original HIASUB request binding differs")
        argc, envc = q[9:11]
        image_fd, stdin_fd, cwd_fd = q[3], q[4], q[7]
        main_fds = q[3:9]
    else:
        require(mode == 1 and raw[:8] == b"HIACOW01"
                and q[2] < outer_deadline and q[2] <= U64 - args[2] * 1_000_000_000
                and q[3] == q[2] + args[2] * 1_000_000_000 and q[4] == args[2]
                and q[11] == len(expected_argv) and q[12] == 4
                and q[13] == passed_count and q[14:] == (0, 0),
                "original HIACOW request binding differs")
        argc, envc = q[11:13]
        image_fd, stdin_fd, cwd_fd = q[5], q[6], q[10]
        main_fds = q[5:11]
    require(all(3 <= fd <= 2147483647 for fd in main_fds)
            and len(set(main_fds)) == len(main_fds),
            "RUN request descriptor identities differ")
    values, at = [], 128
    for _ in range(argc + envc):
        require(at + 8 <= len(raw), "RUN request string length is truncated")
        size, = struct.unpack_from("<Q", raw, at)
        at += 8
        require(size <= 8192 and at + size < len(raw)
                and raw[at + size] == 0, "RUN request string extent differs")
        value = raw[at:at + size]
        require(b"\0" not in value, "RUN request string contains a zero byte")
        values.append(value)
        at += size + 1
    require(tuple(values[:argc]) == expected_argv and tuple(values[argc:]) == ENVIRONMENT,
            "RUN request argv/environment differs from the complete plan")
    if mode == 0 and passed_count:
        require(at + 16 <= len(raw) and raw[at:at + 8] == b"HIAPFD01"
                and struct.unpack_from("<Q", raw, at + 8)[0] == passed_count,
                "RUN passed-descriptor header differs")
        at += 16
    require(at + passed_count * 8 == len(raw), "RUN request passed-descriptor extent differs")
    passed = struct.unpack_from("<" + str(passed_count) + "Q", raw, at)
    forbidden = set(main_fds)
    if mode == 0:
        forbidden.remove(cwd_fd)  # Original fast owner explicitly allows the cwd fd.
    require(all(3 <= fd <= 2147483647 and fd not in forbidden for fd in passed)
            and len(set(passed)) == len(passed), "RUN passed descriptor identities differ")
    return {
        "pin": pin(raw), "header_u64": words(q),
        "argv": [{"bytes": str(len(value)), "hex": value.hex(), "sha256": sha(value)}
                 for value in expected_argv],
        "environment_hex": [value.hex() for value in ENVIRONMENT],
        "passed_fds_u64": words(passed),
        "image_fd_u64": str(image_fd), "stdin_fd_u64": str(stdin_fd),
        "absolute_request_start_ns": str(q[2]) if mode == 1 else None,
        "absolute_deadline_ns": str(q[3] if mode == 1 else q[2]),
        "start_inferred_from_deadline": False,
    }, q, passed


def receipt_details(raw, result_header, node, request):
    mode, q = node["args"][4], request
    issues = []
    if mode == 0:
        require(len(raw) == 128 and raw[:8] == b"HIASBR01",
                "original HIASBR receipt extent or magic differs")
        r = struct.unpack("<16Q", raw)
        names = (
            "magic", "exit_code_encoded", "stop_reason", "wait_status",
            "child_pid", "stdout_observed_bytes", "stdout_captured_bytes",
            "stderr_observed_bytes", "stderr_captured_bytes",
            "stdout_overflow", "stderr_overflow", "cleanup_failure",
            "capture_complete", "process_group_absent", "elapsed_ns", "echild",
        )
        if not (r[2] == 0 and 2 <= r[4] <= 2147483647
                and r[5] == r[6] == result_header[1]
                and r[7] == r[8] == result_header[2]
                and r[9:12] == (0, 0, 0)
                and r[12:14] == (1, 1) and r[15] == 1):
            issues.append("original fast-owner custody predicate is false")
        return {
            "schema": "HIASBR01", "pin": pin(raw), "header_u64": words(r),
            "fields_u64": {name: str(value) for name, value in zip(names, r)},
            "exit_code_signed": signed_word(r[1]),
            "reported_child_elapsed": duration(r[14]),
            "absolute_request_start_ns": None,
            "start_inferred_from_deadline": False,
            "cpu_time_claimed": False, "whole_phase_time_claimed": False,
            "original_driver_custody_fields_valid": not issues, "custody_issues": issues,
        }
    require(len(raw) >= 256 and raw[:8] == b"HIACOR01",
            "original HIACOR receipt extent or magic differs")
    r = struct.unpack_from("<32Q", raw)
    require(r[16] <= 16384 and r[18] <= 16384
            and len(raw) == 256 + r[18] * 48 + r[16] * 40,
            "HIACOR identity/event tails differ")
    require(r[3] == q[1] and r[4:7] == q[2:5] and r[7] == 3_000_000_000
            and 2 <= r[2] <= 2147483647
            and r[25:29] == (4096, 16384, 65536, 1) and r[29:] == (0, 0, 0),
            "HIACOR original request/limits/header binding differs")
    if not (r[1] <= 1 and r[10] == 0 and r[11:14] == (1, 1, 1)
            and r[14:16] == (0, 0) and r[17] == 0 and r[21] == 0
            and r[22] == 1 and r[24] == 0):
        issues.append("original cold-owner custody predicate is false")
    names = (
        "magic", "status", "owner_pid", "driver_pid", "request_start_ns",
        "work_deadline_ns", "work_budget_seconds", "cleanup_budget_ns",
        "leader_pid", "leader_exit_code_encoded", "timed_out", "leader_observed",
        "no_children_final", "echild", "system_error_phase", "signal",
        "event_count", "event_overflow", "identity_count", "cleanup_start_ns",
        "cleanup_deadline_ns", "cleanup_timed_out", "leader_reaped", "finished_ns",
        "final_children", "child_limit", "identity_limit", "stat_bytes_limit",
        "version", "reserved_29", "reserved_30", "reserved_31",
    )
    identities, events, at = [], [], 256
    for _ in range(r[18]):
        identities.append(words(struct.unpack_from("<6Q", raw, at)))
        at += 48
    for _ in range(r[16]):
        events.append(words(struct.unpack_from("<5Q", raw, at)))
        at += 40
    work = duration(r[19] - r[4]) if r[19] >= r[4] else None
    cleanup = duration(r[23] - r[19]) if r[23] >= r[19] else None
    return {
        "schema": "HIACOR01", "pin": pin(raw), "header_u64": words(r),
        "fields_u64": {name: str(value) for name, value in zip(names, r)},
        "leader_exit_code_signed": signed_word(r[9]),
        "identity_rows_u64": identities, "event_rows_u64": events,
        "observed_request_to_cleanup": work, "observed_cleanup_to_report": cleanup,
        "absolute_request_start_ns": str(r[4]),
        "start_inferred_from_deadline": False,
        "cpu_time_claimed": False, "whole_phase_time_claimed": False,
        "original_driver_custody_fields_valid": not issues, "custody_issues": issues,
        "owner_wait_status_independently_observed": False,
    }

class ResultCapture:
    """Hash every result byte; retain only bounded RUN receipt/request metadata."""
    def __init__(self, node, result_size):
        self.node, self.size, self.seen = node, result_size, 0
        self.digest, self.first = hashlib.sha256(), bytearray()
        self.run_header = bytearray()
        self.header = None
        self.parts = []
        self.error = None

    def feed(self, raw):
        require(len(raw) <= self.size - self.seen, "result exceeds its journal extent")
        self.digest.update(raw)
        self.first.extend(raw[:max(0, 256 - len(self.first))])
        self.seen += len(raw)
        if self.node["op"] != 5 or self.error is not None:
            return
        at = 0
        if self.header is None:
            amount = min(64 - len(self.run_header), len(raw))
            self.run_header.extend(raw[:amount])
            at += amount
            if len(self.run_header) != 64:
                return
            h = struct.unpack("<8Q", self.run_header)
            if not (self.run_header[:8] == b"HIAQRR01" and h[7] == 0
                    and h[1] <= 16 * MIB and h[2] <= 16 * MIB
                    and h[3] <= 4 * MIB and h[4] <= MIB and h[6] <= 65536
                    and h[5] == self.node["args"][4]
                    and self.size == 64 + h[1] + h[2] + h[3] + h[4] + h[6]):
                self.error = "RUN result header/partition extent differs"
                return
            self.header = h
            for name, size in (("receipt", h[3]), ("stdout", h[1]), ("stderr", h[2]),
                               ("shared", h[4]), ("request", h[6])):
                self.parts.append({"name": name, "size": size, "seen": 0,
                                   "digest": hashlib.sha256(),
                                   "raw": bytearray() if name in ("receipt", "request") else None})
        for part in self.parts:
            amount = min(part["size"] - part["seen"], len(raw) - at)
            if amount:
                chunk = raw[at:at + amount]
                part["digest"].update(chunk)
                if part["raw"] is not None:
                    part["raw"].extend(chunk)
                part["seen"] += amount
                at += amount
            if at == len(raw):
                break
        require(at == len(raw), "RUN partition contains undeclared bytes")

    def identity(self):
        return {"bytes": str(self.seen), "sha256": self.digest.hexdigest()}

    def part_pins(self):
        return {part["name"]: {"bytes": str(part["seen"]),
                              "sha256": part["digest"].hexdigest(),
                              "expected_bytes": str(part["size"]),
                              "complete": part["seen"] == part["size"]}
                for part in self.parts}

    def run(self, driver_pid, outer_deadline):
        require(self.seen == self.size, "cannot parse an incomplete RUN result")
        require(self.error is None, self.error or "invalid RUN result")
        require(self.header is not None, "RUN result header is incomplete")
        require(all(part["size"] == part["seen"] for part in self.parts),
                "RUN result is missing a complete partition")
        by_name = {part["name"]: part for part in self.parts}
        request, q, passed = request_details(bytes(by_name["request"]["raw"]), self.node,
                                            driver_pid, outer_deadline)
        receipt = receipt_details(bytes(by_name["receipt"]["raw"]), self.header, self.node, q)
        return {"result_header_u64": words(self.header),
                "parts": self.part_pins(), "request": request,
                "receipt": receipt}, q, passed


class DiagnosticJournal:
    def __init__(self, plan, driver_pid, deadline_ns):
        self.plan = plan
        self.self_reported_context = driver_pid is None
        self.context_record = None
        self.driver_pid = None if driver_pid is None else input_u64(driver_pid, "driver pid")
        self.deadline_ns = input_u64(deadline_ns, "original outer deadline")
        require((self.driver_pid is None or 2 <= self.driver_pid <= 2147483647)
                and self.deadline_ns > 0, "original driver context is missing")
        self.header, self.current = bytearray(), None
        self.logical = 0
        self.digest = hashlib.sha256()
        self.completed = self.started = 0
        self.handles = {}
        self.records, self.runs, self.failures = [], [], []
        self.counts, self.result_bytes = Counter(), Counter()
        self.last = deque(maxlen=12)

    def handle(self, ident):
        require(1 <= ident <= 4096 and ident in self.handles,
                "plan references a handle which is not live at this record")
        return self.handles[ident]

    def binding(self, ident):
        value = self.handle(ident)
        result = {"handle_u64": str(ident), "kind_u64": str(value["kind"]),
                  "producing_record": value["record"],
                  "bytes": str(value["size"]), "current_sha256": value["current_sha256"],
                  "complete_bytes_last_observed": value["observation"],
                  "mutable": value["kind"] in (1, 3, 4)}
        if value.get("fd") is not None:
            result["observed_fd_u64"] = str(value["fd"])
        if value["current_sha256"] is None:
            result["unobserved_mutation_reason"] = value["unknown_reason"]
        return result

    def shape(self, node):
        op, args, payload = node["op"], node["args"], node["payload"]
        if node["id"]:
            require(node["id"] not in self.handles, "plan reuses a still-live handle")
        if op == 1:
            require(not args and 1 <= len(payload) <= 127
                    and all(33 <= c <= 126 for c in payload), "invalid import node shape")
            return []
        if op == 2:
            require(not args, "invalid literal node shape")
            return []
        if op == 3:
            require(len(args) == 3 and not payload, "invalid slice node shape")
            h = self.handle(args[0])
            require(args[1] <= h["size"] and
                    (args[2] == U64 or args[2] <= h["size"] - args[1]),
                    "slice exceeds the actual live source extent")
            return [args[0]]
        if op == 4:
            require(args and not payload, "invalid concatenate node shape")
            for ident in args:
                self.handle(ident)
            return list(args)
        if op == 5:
            require(5 <= len(args) <= 21 and args[2] in (15, 20, 180)
                    and args[4] in (0, 1) and len(payload) >= 8,
                    "RUN original mode/budget/argument shape differs")
            require(self.handle(args[0])["size"] >= 176, "RUN image extent is too short")
            self.handle(args[1])
            if args[3]:
                shared = self.handle(args[3])
                require(shared["kind"] == 1 and shared["size"] <= MIB,
                        "RUN shared operand differs from the original mutable domain")
            passed = ([args[3]] if args[3] else []) + list(args[5:])
            require(len(passed) <= 16, "RUN passed handle count exceeds original bound")
            for ident in passed:
                self.handle(ident)
            plan_argv(payload)
            return [args[0], args[1], *passed]
        if op == 6:
            require(len(args) == 3 and not payload and args[2] <= 1,
                    "invalid compare node shape")
            self.handle(args[0]); self.handle(args[1])
            return list(args[:2])
        if op == 7:
            require(len(args) == 5 and not payload and 1 <= args[2] <= 8,
                    "invalid assert-word node shape")
            h = self.handle(args[0])
            require(args[1] <= h["size"] and args[2] <= h["size"] - args[1],
                    "assert-word exceeds actual live extent")
            return [args[0]]
        if op in (8, 16, 17):
            require(len(args) == 1 and not payload, "invalid shared node shape")
            h = self.handle(args[0])
            require((op == 8 and h["size"] <= MIB)
                    or (op == 16 and 8 <= h["size"] <= MIB + 8)
                    or (op == 17 and h["size"] == MIB + 136),
                    "shared node exceeds original extent")
            return [args[0]]
        if op in (9, 10, 13):
            require(len(args) == 1 and not payload, "invalid scalar node shape")
            self.handle(args[0])
            return [args[0]]
        if op == 11:
            require(args and not payload and len(set(args)) == len(args),
                    "invalid drop node shape")
            for ident in args:
                self.handle(ident)
            return list(args)
        if op == 12:
            require(len(args) == 1 and 1 <= len(payload) <= 127
                    and payload[:1] != b"." and all(
                        c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._"
                        for c in payload), "invalid publish node shape")
            self.handle(args[0])
            return [args[0]]
        if op == 14:
            require(len(args) == 2 and not payload and args[1] <= 4,
                    "invalid result-part node shape")
            require(self.handle(args[0])["kind"] == 2, "result-part source is not a RUN result")
            return [args[0]]
        require(op == 15 and len(args) == 6 and not payload
                and 1 <= args[2] <= 8 and args[3] <= 1, "invalid number-step node shape")
        h = self.handle(args[0])
        require(args[1] <= h["size"] and args[2] <= h["size"] - args[1],
                "number-step exceeds actual live extent")
        return [args[0]]

    def begin(self):
        require(self.completed < len(self.plan.nodes) and not self.failures,
                "journal contains records after plan completion or original failure")
        h = struct.unpack("<8Q", self.header)
        node = self.plan.nodes[self.completed]
        require(self.header[:8] == b"HIAQJL01" and h[1] == self.completed
                and h[2:6] == (node["op"], node["id"], node["nargs"], node["payload_size"]),
                "journal header does not match the actual original plan record")
        references = self.shape(node)
        self.current = {"node": node, "header": h, "prefix_at": 0,
                        "result": ResultCapture(node, h[6]),
                        "bindings": [self.binding(ident) for ident in references]}
        self.header.clear()
        self.started += 1
        if not node["prefix"] and h[6] == 0:
            self.finish_record()

    def consume(self, raw):
        self.digest.update(raw)
        self.logical += len(raw)
        at = 0
        while at < len(raw):
            if self.current is None:
                amount = min(64 - len(self.header), len(raw) - at)
                self.header.extend(raw[at:at + amount])
                at += amount
                if len(self.header) == 64:
                    self.begin()
                continue
            cur = self.current
            prefix = cur["node"]["prefix"]
            if cur["prefix_at"] < len(prefix):
                amount = min(len(prefix) - cur["prefix_at"], len(raw) - at)
                require(raw[at:at + amount] == prefix[cur["prefix_at"]:cur["prefix_at"] + amount],
                        "journal arguments/payload differ from the complete original plan bytes")
                cur["prefix_at"] += amount
                at += amount
            capture = cur["result"]
            if cur["prefix_at"] == len(prefix) and capture.seen < capture.size:
                amount = min(capture.size - capture.seen, len(raw) - at)
                if amount:
                    capture.feed(raw[at:at + amount])
                    at += amount
            if cur["prefix_at"] == len(prefix) and capture.seen == capture.size:
                self.finish_record()

    def finish_record(self):
        cur = self.current
        node, h, capture = cur["node"], cur["header"], cur["result"]
        op, args = node["op"], node["args"]
        context_candidate = None
        record = {"record": self.completed, "header_u64": words(h),
                  "operation": OP_NAMES[op], "arguments_u64": words(args),
                  "plan_offset_bytes": str(node["offset"]),
                  "plan_prefix_sha256": sha(node["prefix"]),
                  "payload": pin(node["payload"]),
                  "result": capture.identity(), "inputs": cur["bindings"]}
        if op in (6, 7, 11, 12):
            require(capture.size == 0, "non-producing original node has a result")
        if op == 5:
            run = {"record": self.completed, "journal_failure_u64": str(h[7]),
                   "arguments_u64": words(args), "budget_seconds_u64": str(args[2]),
                   "mode_u64": str(args[4]), "result": capture.identity(),
                   "inputs": cur["bindings"], "source_execution_claimed": False}
            try:
                candidate_pid = self.driver_pid
                if candidate_pid is None:
                    request_part = next((part for part in capture.parts
                                         if part["name"] == "request"), None)
                    require(request_part is not None
                            and request_part["seen"] == request_part["size"]
                            and request_part["size"] >= 128,
                            "self-context requires a complete original RUN request")
                    candidate_pid = struct.unpack_from("<Q", request_part["raw"], 8)[0]
                    require(2 <= candidate_pid <= 2147483647,
                            "self-reported driver PID is outside the original domain")
                details, q, passed = capture.run(candidate_pid, self.deadline_ns)
                run.update(details)
                require(details["parts"]["shared"]["bytes"] == str(
                    self.handle(args[3])["size"] if args[3] else 0),
                    "RUN shared snapshot extent differs")
                for ident, fd in zip([args[0], args[1]], (
                        int(details["request"]["image_fd_u64"]), int(details["request"]["stdin_fd_u64"]))):
                    known = self.handle(ident).get("fd")
                    require(known is None or known == fd, "RUN descriptor differs from observed live fd")
                    self.handle(ident)["fd"] = fd
                passed_handles = ([args[3]] if args[3] else []) + list(args[5:])
                for ident, fd in zip(passed_handles, passed):
                    known = self.handle(ident).get("fd")
                    require(known is None or known == fd, "RUN passed descriptor differs from observed live fd")
                    self.handle(ident)["fd"] = fd
                all_known = all(item["current_sha256"] is not None for item in cur["bindings"])
                run["input_comparison_eligible"] = all_known
                if all_known:
                    logical_inputs = [{"bytes": item["bytes"], "sha256": item["current_sha256"],
                                       "kind_u64": item["kind_u64"]}
                                      for item in cur["bindings"]]
                    run["input_comparison_key_sha256"] = sha(encoded({
                        "inputs": logical_inputs, "argv": details["request"]["argv"],
                        "environment_hex": details["request"]["environment_hex"],
                        "mode_u64": str(args[4]), "budget_seconds_u64": str(args[2])}))
                else:
                    run["input_comparison_key_sha256"] = None
                # Only the dedicated shared operand is fully captured after a RUN.
                # Other passed mutable descriptors can change without a snapshot;
                # their old construction hash must not become a false current pin.
                for ident in passed_handles:
                    handle = self.handle(ident)
                    if handle["kind"] in (1, 3, 4):
                        handle["current_sha256"] = None
                        handle["unknown_reason"] = "passed mutable handle has no complete post-RUN snapshot"
                if args[3]:
                    handle = self.handle(args[3])
                    handle["current_sha256"] = details["parts"]["shared"]["sha256"]
                    handle["observation"] = {"record": self.completed, "part": "shared"}
                    handle.pop("unknown_reason", None)
                run["decoded"] = True
                run["original_driver_custody_fields_valid"] = details["receipt"][
                    "original_driver_custody_fields_valid"]
                require(h[7] != 0 or run["original_driver_custody_fields_valid"],
                        "zero-failure journal declares invalid owner custody")
                if self.driver_pid is None and run["original_driver_custody_fields_valid"]:
                    context_candidate = candidate_pid
            except InvalidJournal as error:
                if h[7] == 0:
                    raise
                run.update(decoded=False, diagnostic_error=str(error),
                           original_driver_custody_fields_valid=False,
                           input_comparison_eligible=False, input_comparison_key_sha256=None,
                           available_parts=capture.part_pins(), result_prefix_hex=bytes(capture.first).hex())
            self.runs.append(run)
            record["run_index"] = len(self.runs) - 1
        if h[7]:
            self.failures.append({"record": self.completed, "header_u64": words(h),
                                  "failure_u64": str(h[7])})
        else:
            self.commit_result(node, capture, record)
        if context_candidate is not None:
            self.driver_pid = context_candidate
            self.context_record = self.completed
        self.records.append(record)
        self.last.append(record)
        self.counts[str(op)] += 1
        self.result_bytes[str(op)] += capture.size
        self.completed += 1
        self.current = None

    def commit_result(self, node, capture, record):
        op, args, ident = node["op"], node["args"], node["id"]
        if op == 11:
            for old in args:
                del self.handles[old]
            return
        if not ident:
            return
        result_sha = capture.digest.hexdigest()
        size = capture.size
        if op == 2:
            require(size == len(node["payload"]) and result_sha == sha(node["payload"]),
                    "literal result is not its complete plan payload")
        if op == 3:
            source = self.handle(args[0])
            count = source["size"] - args[1] if args[2] == U64 else args[2]
            require(size == count, "slice result extent differs")
        if op == 4:
            require(size == sum(self.handle(value)["size"] for value in args),
                    "concatenated result extent differs")
        if op in (8, 16, 17):
            source = self.handle(args[0])
            require(size == source["size"], "shared construction result extent differs")
            if source["current_sha256"] is not None:
                require(result_sha == source["current_sha256"], "shared construction result bytes differ")
        if op in (9, 10, 15):
            require(size == 8, "scalar result is not one complete u64")
        if op == 9:
            fd, = struct.unpack("<Q", bytes(capture.first))
            require(3 <= fd <= 2147483647, "fd-number result exceeds original bounds")
            original = self.handle(args[0])
            require(original.get("fd") is None or original["fd"] == fd,
                    "live fd number changed without handle retirement")
            original["fd"] = fd
            record["result_u64"] = str(fd)
        if op == 10:
            observed, = struct.unpack("<Q", bytes(capture.first))
            require(observed == self.handle(args[0])["size"], "size result differs from actual live extent")
            record["result_u64"] = str(observed)
        if op == 13:
            require(size == 32, "SHA result is not 32 complete bytes")
            current = self.handle(args[0])["current_sha256"]
            if current is not None:
                require(bytes(capture.first).hex() == current, "SHA result differs from complete live bytes")
        if op == 14:
            parent = self.handle(args[0])
            part_name = ("receipt", "stdout", "stderr", "shared", "request")[args[1]]
            part = parent.get("parts", {}).get(part_name)
            require(part is not None and part["complete"] and part["bytes"] == str(size)
                    and part["sha256"] == result_sha, "result-part bytes differ from the complete RUN result")
        kind = 2 if op == 5 else {8: 1, 16: 3, 17: 4}.get(op, 0)
        self.handles[ident] = {"kind": kind, "record": self.completed, "size": size,
                               "current_sha256": result_sha,
                               "observation": {"record": self.completed, "part": "complete_result"}}
        if op == 5:
            self.handles[ident]["parts"] = capture.part_pins()

    def finish(self):
        partial = None
        if self.current is not None:
            cur, capture = self.current, self.current["result"]
            partial = {"header_u64": words(cur["header"]),
                       "record": self.completed, "arguments_u64": words(cur["node"]["args"]),
                       "matched_prefix_bytes": str(cur["prefix_at"]),
                       "expected_prefix_bytes": str(len(cur["node"]["prefix"])),
                       "captured_result": capture.identity(),
                       "expected_result_bytes": str(capture.size),
                       "result_prefix_hex": bytes(capture.first).hex(),
                       "available_run_parts": capture.part_pins(),
                       "inputs": cur["bindings"]}
        complete = (self.completed == len(self.plan.nodes) and not self.header
                    and partial is None and not self.failures)
        return {
            "plan": self.plan.identity, "complete_records": self.completed,
            "started_records": self.started, "all_plan_records_complete": complete,
            "logical_bytes": str(self.logical), "logical_sha256": self.digest.hexdigest(),
            "last_complete_plan_prefix_bytes": str(
                self.plan.nodes[self.completed - 1]["end"] if self.completed else 32),
            "complete_operations": dict(self.counts),
            "result_bytes_by_operation": {key: str(value) for key, value in self.result_bytes.items()},
            "trailing_logical_header": {"bytes": str(len(self.header)), "hex": self.header.hex(),
                                        "sha256": sha(self.header)},
            "incomplete_record": partial, "failed_records": self.failures,
            "records": self.records, "run_custody": self.runs,
            "live_handles": [self.binding(ident) for ident in sorted(self.handles)],
        }

def _read_exact(stream, count):
    chunks, remaining = [], count
    while remaining:
        value = stream.read(min(remaining, MIB))
        require(type(value) is bytes and value, "physical input ended during a fixed read")
        chunks.append(value)
        remaining -= len(value)
    return b"".join(chunks)


def parse_stream(stream, plan_raw, *, expected_plan_sha256, expected_nodes,
                 driver_pid, deadline_ns, expected_physical_sha256=None,
                 driver_receipt=None, observation_deadline=None):
    """Parse a seekable, externally held immutable byte stream.

    No target is executed. Call parse_file for owned regular-file/ancestor/FD
    identity checks. An incomplete original stream is returned as incomplete,
    with its complete physical hash and exact available logical prefix.
    """
    require(stream.seekable(), "physical journal must be seekable for original AZ03 references")
    require(stream.tell() == 0, "physical journal must begin at byte zero")
    deadline_check(observation_deadline)
    plan = Plan(plan_raw, expected_plan_sha256, expected_nodes)
    journal = DiagnosticJournal(plan, driver_pid, deadline_ns)
    stream.seek(0, io.SEEK_END)
    total = stream.tell()
    require(type(total) is int and 0 <= total <= U64, "physical input extent is invalid")
    stream.seek(0)
    digest, boundaries = hashlib.sha256(), {}
    chunks, modes = Counter(), Counter()
    at = complete_at = 0
    incomplete = None
    malformed = None

    def forward(count):
        nonlocal at
        value = _read_exact(stream, count)
        digest.update(value)
        at += len(value)
        return value

    def tail(offset, prefix, reason, expected=None):
        data_hash = hashlib.sha256(prefix)
        first = bytearray(prefix[:256])
        count = len(prefix)
        while at < total:
            deadline_check(observation_deadline)
            value = forward(min(MIB, total - at))
            data_hash.update(value)
            first.extend(value[:max(0, 256 - len(first))])
            count += len(value)
        result = {"offset_bytes": str(offset), "available_bytes": str(count),
                  "sha256": data_hash.hexdigest(), "prefix_hex": first.hex(),
                  "reason": reason, "full_tail_retained_in_physical_source": True}
        if expected is not None:
            result["expected_frame_bytes"] = str(expected)
        return result

    try:
        while at < total:
            deadline_check(observation_deadline)
            start = at
            if total - at < 32:
                incomplete = tail(start, forward(total - at), "partial physical header")
                break
            header = forward(32)
            magic, raw_size, payload_size, mode = struct.unpack("<8s3Q", header)
            require(0 < raw_size <= 65504, "physical raw extent exceeds original decoder bound")
            if payload_size > total - at:
                incomplete = tail(start, header, "partial physical frame", 32 + payload_size)
                break
            # Necessary bound derived from the unchanged decoder: its least
            # productive token is 8 length bytes + one literal byte per output
            # byte. This does not discard a valid original AZ01/AZ02 frame.
            require(payload_size <= 9 * raw_size or magic == b"HIAQAZ03",
                    "physical payload cannot decode within the original raw bound")
            if magic == b"HIAQAZ03":
                require(payload_size == 8 and mode == 3, "original AZ03 header differs")
                frame = header + forward(8)
                prior, = struct.unpack_from("<Q", frame, 32)
                require(prior in boundaries and start - prior >= 64,
                        "AZ03 reference is not an earlier complete original boundary")
                length, original_size, expected_frame_hash = boundaries[prior]
                require(length <= start - prior and original_size == raw_size and length >= 64,
                        "original AZ03 distance/size predicates differ")
                position = stream.tell()
                try:
                    stream.seek(prior)
                    original = _read_exact(stream, length)
                finally:
                    stream.seek(position)
                require(sha(original) == expected_frame_hash,
                        "complete referenced physical frame changed during observation")
                decoded = decode(original)
            else:
                require(magic in (b"HIAQAZ01", b"HIAQAZ02"), "unknown physical journal frame")
                frame = header + forward(payload_size)
                decoded = decode(frame)
                boundaries[start] = (len(frame), raw_size, sha(frame))
            require(len(decoded) == raw_size, "physical decoder output size differs")
            chunks[magic.decode("ascii")] += 1
            modes[str(mode)] += 1
            journal.consume(decoded)
            complete_at = at
    except (InvalidJournal, AssertionError, struct.error) as error:
        malformed = {"type": type(error).__name__, "message": str(error),
                     "after_physical_bytes": str(at)}
        while at < total:
            deadline_check(observation_deadline)
            forward(min(MIB, total - at))
    require(at == total and stream.tell() == total, "physical stream was not read in full")
    require(stream.read(1) == b"", "physical input grew during the full observation")
    full_hash = digest.hexdigest()
    if expected_physical_sha256 is not None:
        require(type(expected_physical_sha256) is str
                and full_hash == expected_physical_sha256,
                "complete physical journal SHA256 differs from its admitted artifact")
    logical = journal.finish()
    complete = (malformed is None and incomplete is None
                and logical["all_plan_records_complete"])
    completion = {"observed": False, "qualified_cold_build": False}
    if driver_receipt is not None:
        require(type(driver_receipt) is bytes and len(driver_receipt) == 64
                and driver_receipt[:8] == b"HIAQOK01",
                "original driver completion receipt extent/magic differs")
        r = struct.unpack_from("<4Q", driver_receipt)
        require(complete and r[1] == len(plan.nodes) and r[2] == len(plan_raw)
                and r[3] == total and driver_receipt[32:] == bytes.fromhex(full_hash),
                "original driver completion receipt does not bind the full journal and plan")
        completion = {"observed": True, "pin": pin(driver_receipt),
                      "header_u64": words(r), "qualified_cold_build": False}
    report = {
        "schema": SCHEMA,
        "diagnostic_status": "MALFORMED" if malformed else
            ("COMPLETE_PLAN_RECORDED" if complete else "INCOMPLETE_OR_FAILED_ORIGINAL"),
        "original_driver_pid_u64": None if journal.driver_pid is None else str(journal.driver_pid),
        "original_outer_deadline_ns": str(journal.deadline_ns),
        "encoded_bytes": str(total), "encoded_sha256": full_hash,
        "full_physical_hash_complete": True,
        "complete_physical_bytes": str(complete_at),
        "incomplete_physical_frame": incomplete, "malformed": malformed,
        "chunks": dict(chunks), "modes": dict(modes),
        "all_plan_records_and_physical_frames_complete": complete,
        "driver_completion": completion,
        "scope": {
            "diagnostic_only": True, "native_executed": False,
            "owner_budget_or_cleanup_qualified": False, "whole_cold_qualified": False,
            "installation_qualified": False, "performance_comparison_qualified": False,
            "cpu_time_inferred": False, "start_time_inferred_from_deadline": False,
            "prior_failures_reclassified": False,
        },
        **logical,
    }
    if journal.self_reported_context:
        report["driver_pid_provenance"] = {
            "kind": "journal-self-context-consistency-only",
            "external_process_identity_proved": False,
            "first_complete_valid_run_record": journal.context_record,
            "context_available": journal.driver_pid is not None,
            "absent_context_not_substituted": True,
        }
    deadline_check(observation_deadline)
    if malformed is not None:
        raise InvalidJournal("malformed original journal: " + malformed["message"], report)
    return report


def journal_progress(raw, plan, driver_pid, deadline_ns, *,
                     expected_plan_sha256, expected_nodes,
                     expected_physical_sha256=None, driver_receipt=None):
    """Bytes convenience API; all physical bytes are still completely hashed."""
    require(type(raw) is bytes, "journal_progress requires immutable bytes")
    return parse_stream(io.BytesIO(raw), plan, expected_plan_sha256=expected_plan_sha256,
                        expected_nodes=expected_nodes, driver_pid=driver_pid,
                        deadline_ns=deadline_ns, expected_physical_sha256=expected_physical_sha256,
                        driver_receipt=driver_receipt)


def file_stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def parent_chain(path):
    chain = []
    for directory in reversed(path.parents):
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode),
                "journal input ancestor is not an ordinary directory")
        chain.append((directory, (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)))
    return chain


@contextmanager
def held_regular(path):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "journal input alias is refused")
    require(path.anchor == "/" and len(path.parts) > 1
            and all(part not in (".", "..") for part in path.parts[1:]),
            "ordinary absolute journal input path required")
    directory_flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptors, held = [], []
    fd, stream, named, parent = None, None, None, None

    def directory_identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)

    try:
        current = os.open("/", directory_flags)
        descriptors.append(current)
        before = os.fstat(current)
        require(stat.S_ISDIR(before.st_mode)
                and directory_identity(before) == directory_identity(os.stat("/", follow_symlinks=False)),
                "journal input root descriptor differs")
        held.append((current, None, "/", before))
        for component in path.parts[1:-1]:
            entry = os.stat(component, dir_fd=current, follow_symlinks=False)
            require(stat.S_ISDIR(entry.st_mode), "journal input ancestor is not an ordinary directory")
            child = os.open(component, directory_flags, dir_fd=current)
            descriptors.append(child)
            actual = os.fstat(child)
            require(directory_identity(actual) == directory_identity(entry),
                    "journal input ancestor changed before held-directory open")
            held.append((child, current, component, actual))
            current = child
        parent, leaf = current, path.parts[-1]
        named = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        require(stat.S_ISREG(named.st_mode) and named.st_nlink == 1
                and named.st_uid == os.getuid(), "journal input must be owned, regular and single-linked")
        fd = os.open(leaf, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        before = os.fstat(fd)
        require(file_stamp(before) == file_stamp(named), "journal input changed before held-FD read")
        stream = os.fdopen(fd, "rb", closefd=False)
        yield stream, before
    finally:
        try:
            if stream is not None:
                stream.close()
            if fd is not None:
                require(file_stamp(os.fstat(fd)) == file_stamp(named)
                        == file_stamp(os.stat(path.parts[-1], dir_fd=parent, follow_symlinks=False)),
                        "held journal input changed during observation")
            for current, retained_parent, component, before in reversed(held):
                entry = os.stat(component, follow_symlinks=False) if retained_parent is None else os.stat(
                    component, dir_fd=retained_parent, follow_symlinks=False)
                require(directory_identity(os.fstat(current)) == directory_identity(before)
                        == directory_identity(entry),
                        "journal input ancestor changed during observation")
        finally:
            try:
                if fd is not None:
                    os.close(fd)
            finally:
                for descriptor in reversed(descriptors):
                    os.close(descriptor)


def parse_file(journal_path, plan_path, *, expected_plan_sha256, expected_nodes,
               expected_physical_sha256, driver_pid, deadline_ns,
               driver_receipt_path=None, expected_receipt_sha256=None,
               observation_deadline=None):
    deadline_check(observation_deadline)
    with held_regular(plan_path) as (plan_stream, plan_info):
        require(32 <= plan_info.st_size <= 64 * MIB, "original plan file extent differs")
        plan = _read_exact(plan_stream, plan_info.st_size)
        require(plan_stream.read(1) == b"", "original plan file grew")
        receipt = None
        if driver_receipt_path is not None:
            require(expected_receipt_sha256 is not None, "expected driver receipt hash is required")
            with held_regular(driver_receipt_path) as (receipt_stream, receipt_info):
                require(receipt_info.st_size == 64, "driver receipt must contain all 64 bytes")
                receipt = _read_exact(receipt_stream, 64)
                require(sha(receipt) == expected_receipt_sha256
                        and receipt_stream.read(1) == b"", "complete driver receipt identity differs")
        with held_regular(journal_path) as (stream, original):
            report = parse_stream(stream, plan, expected_plan_sha256=expected_plan_sha256,
                                  expected_nodes=expected_nodes, driver_pid=driver_pid,
                                  deadline_ns=deadline_ns,
                                  expected_physical_sha256=expected_physical_sha256,
                                  driver_receipt=receipt, observation_deadline=observation_deadline)
            report["physical_file"] = {
                "path": str(Path(journal_path).absolute()), "bytes": str(original.st_size),
                "mode": oct(stat.S_IMODE(original.st_mode)),
                "device_u64": str(original.st_dev), "inode_u64": str(original.st_ino),
            }
    deadline_check(observation_deadline)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--journal", type=Path, required=True)
    parser.add_argument("--journal-sha256", required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--plan-nodes", required=True)
    parser.add_argument("--driver-pid", required=True)
    parser.add_argument("--outer-deadline-ns", required=True)
    parser.add_argument("--driver-receipt", type=Path)
    parser.add_argument("--driver-receipt-sha256")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--observation-seconds", type=int, default=300)
    args = parser.parse_args()
    require(1 <= args.observation_seconds <= 900, "finite independent diagnostic budget required")
    deadline = time.monotonic() + args.observation_seconds
    report = parse_file(args.journal, args.plan, expected_plan_sha256=args.plan_sha256,
                        expected_nodes=args.plan_nodes, expected_physical_sha256=args.journal_sha256,
                        driver_pid=args.driver_pid, deadline_ns=args.outer_deadline_ns,
                        driver_receipt_path=args.driver_receipt,
                        expected_receipt_sha256=args.driver_receipt_sha256,
                        observation_deadline=deadline)
    report["observation_budget_seconds"] = args.observation_seconds
    raw = encoded(report)
    require(args.output.parent.resolve(strict=True) == args.output.parent.absolute(),
            "ordinary output parent required")
    descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_CLOEXEC | os.O_NOFOLLOW, 0o400)
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(descriptor)
    finally:
        os.close(descriptor)
    with held_regular(args.output) as (stream, info):
        require(info.st_size == len(raw) and _read_exact(stream, info.st_size) == raw,
                "complete diagnostic report publication differs")
    deadline_check(deadline)
    print(json.dumps({"diagnostic_status": report["diagnostic_status"],
                      "report": str(args.output), **pin(raw),
                      "whole_cold_qualified": False}, sort_keys=True), flush=True)
    deadline_check(deadline)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

