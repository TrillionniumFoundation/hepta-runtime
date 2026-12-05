#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare real native profile-file effects with unchanged original PinnedFile."""
import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import time

from qualify_controller_startup import Guarded, load_images, native_call
from qualify_pool_profile_policy import PROFILE_PIN, CONFIG_PIN, full_u64_entry, pin, stamp

Q = lambda *words: struct.pack("<" + "Q" * len(words), *words)
MAX = (1 << 64) - 1
INVALID, SHORT, CALL, GROW = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFF0, 0xFFFFFFD0
CANCEL = "observation validation cancelled or expired before authority acceptance"
ENTRY = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64,
    ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64)
OBSERVER = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p,
                            ctypes.c_void_p, ctypes.c_uint64)


class Images(ctypes.Structure):
    _fields_ = [(name, ctypes.c_void_p) for name in ("file", "policy", "sha_stream", "error_text")]


class Result(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_void_p)] + [
        (name, ctypes.c_uint64) for name in ("extent", "effects", "reads", "bytes_read",
            "sha_calls", "current_calls", "live_handles_at_terminal")]


def request(path, *, mode=0, maximum=262144, private=True, executable=False, fixed=False,
            expected=None, expected_stamp=None, digest=None, checked=False, deadline=None):
    path = os.fsencode(path)
    flags = int(private) + 2 * int(executable) + 4 * int(fixed)
    if expected is not None:
        flags |= 8
        if len(expected) == 64 and all(char in "0123456789abcdef" for char in expected):
            digest = bytes.fromhex(expected)
        else:
            flags |= 16
            digest = bytes(32)
    if deadline is None:
        deadline = time.monotonic_ns() + 30_000_000_000 if checked else 0
    return (b"HPOFQ001" + Q(mode, flags, maximum, os.geteuid(), len(path), int(checked),
             deadline & MAX, deadline >> 64)
            + Q(*(expected_stamp or [0] * 10)) + (digest or bytes(32)) + Q(0) + path)


def original(path, *, kind="file_load", maximum=262144, private=True,
             executable=False, fixed=False, expected=None, expected_stamp=None,
             digest=None, checked=False, identity=False, **extra):
    row = {"kind": kind, "path": os.fsencode(path).hex(), "maximum": maximum,
           "private": private, "executable": executable, "fixed_refusal": fixed,
           "expected": expected, "stamp": expected_stamp, "digest": (digest or bytes(32)).hex(),
           "checked": checked, "identity": identity}
    row.update(extra)
    return row


def decode(raw):
    assert len(raw) >= 176 and raw[:8] == b"HPOFR001"
    words = struct.unpack("<8Q", raw[:64])
    assert words[1] in (0, 1) and words[7] == 0
    result = {"ok": words[1] == 0, "errno": words[2], "maximum": words[5],
              "flags": words[6], "stamp": list(struct.unpack("<10Q", raw[64:144])),
              "digest": raw[144:176].hex()}
    if result["ok"]:
        assert words[2] == words[3] == 0 and len(raw) == 176 + words[4]
        result["capture"] = raw[176:]
    else:
        assert words[4] == 0 and len(raw) == 176 + words[3]
        result["error"] = raw[176:].decode("utf-8")
    return result


class NativeFiles:
    def __init__(self, runtime, build):
        construction = json.loads((build / "CONSTRUCTION.json").read_bytes())
        assert construction["status"] == "PASS" and not construction["public_route_qualified"]
        for name, expected in construction["source_inputs"].items():
            assert pin((runtime / name).read_bytes()) == expected, name
        self.images = load_images(runtime, build)
        for image in self.images.values():
            full_u64_entry(image)
        self.libraries = {}
        for label, record in construction["carrier_libraries"].items():
            path = build / record["path"]
            assert pin(path.read_bytes()) == {key: record[key] for key in ("bytes", "sha256")}
            lib = ctypes.CDLL(str(path), use_errno=True)
            lib.hia_pool_profile_file_run.argtypes = [
                ctypes.POINTER(Images), ctypes.c_void_p, ctypes.c_uint64,
                ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(Result)]
            lib.hia_pool_profile_file_run.restype = ctypes.c_int
            lib.hia_pool_profile_file_result_free.argtypes = [ctypes.POINTER(Result)]
            lib.hia_pool_profile_file_result_free.restype = None
            if label == "observed":
                lib.hia_pool_profile_file_run_observed.argtypes = (
                    lib.hia_pool_profile_file_run.argtypes + [OBSERVER, ctypes.c_void_p])
                lib.hia_pool_profile_file_run_observed.restype = ctypes.c_int
            else:
                assert not hasattr(lib, "hia_pool_profile_file_run_observed")
            self.libraries[label] = lib
        self.calls = 0
        self.observations = []

    def call(self, wire, hook=None, *, initial_stop=0, protocol_failure=False, trace=True):
        stop = ctypes.c_uint64(initial_stop)
        callback_errors, frames, returns, grows = [], [], [], []
        native = self.images["pool_profile_file"]._entry
        def entry(source, extent, out, capacity, work, work_capacity):
            before = ctypes.string_at(out, capacity)
            try:
                code = int(native(source, extent, out, capacity, work, work_capacity))
                returns.append(code)
                if code in (INVALID, SHORT):
                    assert ctypes.string_at(out, capacity) == before
                elif code == GROW:
                    raw = ctypes.string_at(out, 32)
                    assert raw[:8] == b"HGRWS002" and struct.unpack_from("<Q", raw, 24)[0] == 0
                    assert ctypes.string_at(out + 32, capacity - 32) == before[32:]
                    grows.append(list(struct.unpack("<3Q", raw[8:])))
                elif code != CALL:
                    assert 176 <= code <= capacity
                    assert ctypes.string_at(out + code, capacity - code) == before[code:]
                return code
            except BaseException as error:
                callback_errors.append(repr(error))
                return INVALID
        native_observer = ENTRY(entry)
        addresses = Images(
            ctypes.cast(native_observer, ctypes.c_void_p).value if trace else self.images["pool_profile_file"]._address,
            self.images["pool_profile_policy"]._address,
            self.images["pool_profile_sha_stream"]._address,
            self.images["pool_profile_error_text"]._address)
        def observe(context, after, frame_pointer, work, capacity):
            try:
                frame = struct.unpack("<16Q", ctypes.string_at(frame_pointer, 128))
                frames.append({"after": after, "sequence": frame[1], "kind": frame[2],
                               "result": frame[10], "extent": frame[11]})
                if hook:
                    hook(after, frame, work, capacity, stop)
            except BaseException as error:
                callback_errors.append(repr(error))
        callback = OBSERVER(observe)
        lib = self.libraries["observed" if hook else "production"]
        source = ctypes.create_string_buffer(wire, len(wire))
        result = Result()
        before_fds = len(os.listdir("/proc/self/fd"))
        if hook:
            rc = lib.hia_pool_profile_file_run_observed(
                ctypes.byref(addresses), ctypes.addressof(source), len(wire),
                ctypes.byref(stop), ctypes.byref(result), callback, None)
        else:
            rc = lib.hia_pool_profile_file_run(
                ctypes.byref(addresses), ctypes.addressof(source), len(wire),
                ctypes.byref(stop), ctypes.byref(result))
        system_error = ctypes.get_errno()
        try:
            assert not callback_errors, callback_errors
            assert source.raw == wire
            assert len(os.listdir("/proc/self/fd")) == before_fds, "Actual descriptors leaked"
            stats = {name: getattr(result, name) for name, _ in Result._fields_[1:]}
            if protocol_failure:
                assert rc == -1 and system_error == errno.EPROTO, (rc, system_error, returns)
                assert result.bytes is None and result.extent == 0
                answer = {"protocol_error": True}
            else:
                assert rc == 0, (rc, system_error, returns, frames[-5:])
                assert stats["live_handles_at_terminal"] == 0, stats
                raw = ctypes.string_at(result.bytes, result.extent)
                answer = decode(raw)
                answer["response_pin"] = pin(raw)
            self.calls += 1
            self.observations.append({
                "request": pin(wire), "protocol_failure": protocol_failure,
                "stats": stats, "native_returns": returns, "growths": grows,
                "frames": frames, "response": answer.get("response_pin"),
            })
            return answer, stats
        finally:
            lib.hia_pool_profile_file_result_free(ctypes.byref(result))


class Oracle:
    def __init__(self, runtime, executable, receipt, area):
        self.executable = executable
        report = json.loads(receipt.read_bytes())
        assert report["exit_code"] == 0 and report["complete_original_prefix_retained"]
        assert report["installed_configuration_stub_always_refuses"]
        assert pin(executable.read_bytes()) == {key: report["executable"][key] for key in ("bytes", "sha256")}
        for name, expected in report["source_inputs"].items():
            assert pin((runtime / name).read_bytes()) == expected, name
        self.input = (area / "original-input.jsonl").open("xb")
        self.output = (area / "original-output.jsonl").open("xb")
        self.stderr = (area / "original.stderr").open("xb")
        self.calls = 0

    def call(self, value):
        wire = (json.dumps(value, sort_keys=True) + "\n").encode()
        result = subprocess.run([str(self.executable)], input=wire, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=30, check=True)
        self.input.write(wire)
        self.output.write(result.stdout)
        self.stderr.write(result.stderr)
        self.calls += 1
        rows = result.stdout.splitlines()
        assert len(rows) == 1
        return json.loads(rows[0])

    def close(self):
        for stream in (self.input, self.output, self.stderr):
            stream.close()


def agree(expected, observed, stats, *, capture=None, exact_stamp=True, checks=False):
    assert observed["ok"] == expected["ok"], (expected, observed, stats)
    if not expected["ok"]:
        assert observed["error"] == expected["error"], (expected, observed, stats)
    else:
        value = expected["value"]
        assert observed["digest"] == value["digest"]
        if exact_stamp:
            assert observed["stamp"] == value["stamp"]
        if capture is not None:
            assert bytes.fromhex(value["bytes"]) == capture == observed["capture"]
    if checks:
        assert stats["current_calls"] == expected["current_checks"], (expected, observed, stats)


def save(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)


def mutate(path, case):
    kind = case["mutation"]
    if kind == "overwrite":
        with path.open("r+b") as stream:
            stream.seek(case["offset"])
            stream.write(bytes([case["byte"]]))
    elif kind == "append":
        with path.open("ab") as stream:
            stream.write(bytes([case["byte"]]))
    elif kind == "truncate":
        with path.open("r+b") as stream:
            stream.truncate(case["length"])
    elif kind == "replace":
        target = path.with_suffix(".replacement")
        save(target, bytes.fromhex(case["replacement"]))
        target.replace(path)
    elif kind == "unlink":
        path.unlink()
    else:
        raise AssertionError(kind)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "oracle", "oracle-receipt", "report"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    assert hashlib.sha256((runtime / "src/mcp/runtime/ssh_observation_profile.rs").read_bytes()).hexdigest() == PROFILE_PIN
    assert hashlib.sha256((runtime / "src/mcp/runtime/config.rs").read_bytes()).hexdigest() == CONFIG_PIN
    assert not args.report.exists()
    area = args.report.with_suffix("")
    area.mkdir(mode=0o700)
    fixtures = area / "fixtures"
    fixtures.mkdir(mode=0o700)
    native = NativeFiles(runtime, args.build)
    authority = Oracle(runtime, args.oracle, args.oracle_receipt, area)
    categories = {}
    def count(name):
        categories[name] = categories.get(name, 0) + 1
    try:
        contents = {}
        for size in [0, 1, 8, 63, 64, 65, 16383, 16384, 16385, 65537,
                     13 * 16384 + 7, 262144, 16 * 1024 * 1024]:
            body = (bytes(range(256)) * ((size + 255) // 256))[:size]
            path = fixtures / ("bytes-" + str(size))
            save(path, body)
            contents[size] = (path, body)
            expected = authority.call(original(path, maximum=size))
            answer, stats = native.call(request(path, maximum=size), trace=size < 1_000_000)
            agree(expected, answer, stats, capture=body)
            assert stats["bytes_read"] == size and stats["sha_calls"] >= 2
            count("initial_complete_load")
            if size in (0, 1, 16384, 16385, 13 * 16384 + 7, 16 * 1024 * 1024):
                initial_stamp = expected["value"]["stamp"]
                digest = bytes.fromhex(expected["value"]["digest"])
                for identity, checked in [(False, False), (False, True), (True, False)]:
                    observed = authority.call(original(path, kind="file_verify", maximum=size,
                        expected_stamp=initial_stamp, digest=digest, checked=checked, identity=identity))
                    answer, stats = native.call(request(path, mode=2 if identity else 1, maximum=size,
                        expected_stamp=initial_stamp, digest=digest, checked=checked),
                        trace=size < 1_000_000)
                    agree(observed, answer, stats, checks=checked)
                    assert stats["bytes_read"] == (0 if identity else size)
                    assert bool(stats["sha_calls"]) == (not identity)
                    count("full_verify_or_identity")
        path, body = contents[13 * 16384 + 7]
        for expected_pin in [hashlib.sha256(body).hexdigest(), "0" * 64, "A" * 64, "", "0" * 63]:
            observed = authority.call(original(path, expected=expected_pin))
            answer, stats = native.call(request(path, expected=expected_pin))
            agree(observed, answer, stats, capture=body if observed["ok"] else None)
            assert stats["bytes_read"] == len(body), "Initial bad pin was checked before the original complete read"
            count("expected_digest_after_complete_read")
        # Actual descriptor-walk errors and permission/link failures retain the
        # original OS/error ordering rather than preclassifying a raw pathname.
        missing = fixtures / "missing"
        symlink = fixtures / "symlink"
        symlink.symlink_to(path)
        parent_link = fixtures / "parent-link"
        parent_link.symlink_to(fixtures, target_is_directory=True)
        hard_source = fixtures / "hard-source"
        save(hard_source, b"hard")
        (fixtures / "hard-copy").hardlink_to(hard_source)
        fifo = fixtures / "fifo"
        os.mkfifo(fifo, 0o600)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        socket_path = fixtures / "sock"
        # The test directory can exceed sockaddr_un; use a private short child
        # only when the original filesystem path fits its actual socket ABI.
        socket_bound = len(os.fsencode(socket_path)) < 108
        if socket_bound:
            sock.bind(str(socket_path))
        bad_mode = fixtures / "wrong-mode"
        save(bad_mode, b"permissions")
        bad_mode.chmod(0o644)
        candidates = [
            (missing, {}), (symlink, {}), (parent_link / path.name, {}), (hard_source, {}),
            (fifo, {}), (fixtures, {}), (bad_mode, {}),
            (str(fixtures) + "/./" + path.name, {}), (str(fixtures) + "/../x", {}),
            (str(fixtures) + "//" + path.name + "/", {}),
            (str(fixtures) + "/" + "x" * 256, {}),
            (os.fsencode(fixtures) + b"/bad-\xff", {}),
            (path, {"maximum": len(body) - 1}), (path, {"private": False}),
            (Path("/usr/bin/ssh"), {"private": False, "executable": True, "maximum": 16777216}),
            (Path("/usr/bin/false"), {"private": False, "executable": True, "maximum": 16777216}),
            (Path("/usr/bin/false").resolve(strict=True),
             {"private": False, "executable": True, "fixed": True, "maximum": 16777216}),
        ]
        if socket_bound:
            candidates.append((socket_path, {}))
        try:
            for candidate, options in candidates:
                observed = authority.call(original(candidate, **options))
                answer, stats = native.call(request(candidate, **options))
                agree(observed, answer, stats)
                count("real_descriptor_and_metadata")
        finally:
            sock.close()
        initial_stamp = stamp(path)
        digest = hashlib.sha256(body).digest()
        for index in range(10):
            changed = initial_stamp.copy()
            changed[index] ^= 1
            for identity in (False, True):
                expected = authority.call(original(path, kind="file_verify", expected_stamp=changed,
                    digest=digest, identity=identity))
                answer, stats = native.call(request(path, mode=2 if identity else 1,
                    expected_stamp=changed, digest=digest))
                agree(expected, answer, stats)
                assert stats["bytes_read"] == stats["sha_calls"] == 0
                count("all_stamp_fields")
        changed_digest = bytes([digest[0] ^ 1]) + digest[1:]
        for identity in (False, True):
            expected = authority.call(original(path, kind="file_verify",
                expected_stamp=initial_stamp, digest=changed_digest, identity=identity))
            answer, stats = native.call(request(path, mode=2 if identity else 1,
                expected_stamp=initial_stamp, digest=changed_digest))
            agree(expected, answer, stats)
            assert stats["bytes_read"] == (0 if identity else len(body))
            count("digest_distinct_from_identity")
        # Match the original metadata-preserving corruption control: restore
        # mtime and explicitly rebase the test-only stamp to prove all bytes are
        # still rehashed. The production profile never permits caller rebasing.
        changed_path = fixtures / "content-change"
        changed_body = body[:-1] + bytes([body[-1] ^ 1])
        save(changed_path, body)
        before = changed_path.stat()
        save(changed_path, changed_body)
        os.utime(changed_path, ns=(before.st_atime_ns, before.st_mtime_ns))
        changed_stamp = stamp(changed_path)
        expected = authority.call(original(changed_path, kind="file_verify",
            expected_stamp=changed_stamp, digest=digest, checked=True))
        answer, stats = native.call(request(changed_path, mode=1,
            expected_stamp=changed_stamp, digest=digest, checked=True))
        agree(expected, answer, stats, checks=True)
        assert not answer["ok"] and stats["bytes_read"] == len(body)
        count("all_bytes_with_rebased_test_stamp")
        checked_path = fixtures / "checked"
        checked_body = body[:32775]
        save(checked_path, checked_body)
        checked_stamp = stamp(checked_path)
        checked_digest = hashlib.sha256(checked_body).digest()
        baseline = authority.call(original(checked_path, kind="file_verify",
            expected_stamp=checked_stamp, digest=checked_digest, checked=True))
        assert baseline["ok"]
        checks = baseline["current_checks"]
        for fail_at in range(1, checks + 2):
            expected = authority.call(original(checked_path, kind="file_verify",
                expected_stamp=checked_stamp, digest=checked_digest, checked=True, fail_at=fail_at))
            seen = [0]
            def fail_current(after, frame, work, capacity, stop):
                if after == 0 and frame[2] == 1:
                    seen[0] += 1
                    if seen[0] == fail_at:
                        stop.value = 1
            answer, stats = native.call(request(checked_path, mode=1,
                expected_stamp=checked_stamp, digest=checked_digest, checked=True), fail_current)
            agree(expected, answer, stats, checks=True)
            count("each_original_check_current_position")
        past = authority.call(original(checked_path, kind="file_verify",
            expected_stamp=checked_stamp, digest=checked_digest, checked=True, fail_at=1))
        for deadline, stop in [(0, 0), (time.monotonic_ns() - 1, 0), ((1 << 128) - 1, 1)]:
            answer, stats = native.call(request(checked_path, mode=1, expected_stamp=checked_stamp,
                digest=checked_digest, checked=True, deadline=deadline), initial_stop=stop)
            agree(past, answer, stats, checks=True)
            assert stats["reads"] == 0
            count("actual_monotonic_deadline_or_stop")
        # The callback is the original verify_checked API. Mutate real files at
        # its exact numbered invocation, then compare native I/O/order and the
        # subsequent identity boundary. A mutation after the last content fence
        # can pass this individual method and must fail the fresh outer boundary.
        mutation_results = []
        for number, position in enumerate([1, 2, 4, checks - 2, checks - 1, checks]):
            for kind in ("overwrite", "append", "truncate", "replace", "unlink"):
                target = fixtures / ("mutate-" + str(number) + "-" + kind)
                data = checked_body
                case = {"mutate_at": position, "mutation": kind, "offset": len(data) - 1,
                        "byte": data[-1] ^ 1, "length": len(data) - 1,
                        "replacement": data.hex()}
                save(target, data)
                first_stamp = stamp(target)
                expected = authority.call(original(target, kind="file_verify", expected_stamp=first_stamp,
                    digest=checked_digest, checked=True, **case))
                boundary = None
                if expected["ok"]:
                    boundary = authority.call(original(target, kind="file_verify", expected_stamp=first_stamp,
                        digest=checked_digest, identity=True))
                    assert not boundary["ok"]
                target.unlink(missing_ok=True)
                save(target, data)
                second_stamp = stamp(target)
                seen = [0]
                def mutate_current(after, frame, work, capacity, stop):
                    if after == 0 and frame[2] == 1:
                        seen[0] += 1
                        if seen[0] == position:
                            mutate(target, case)
                answer, stats = native.call(request(target, mode=1, expected_stamp=second_stamp,
                    digest=checked_digest, checked=True), mutate_current)
                agree(expected, answer, stats, exact_stamp=False, checks=True)
                if boundary is not None:
                    after, after_stats = native.call(request(target, mode=2,
                        expected_stamp=second_stamp, digest=checked_digest))
                    agree(boundary, after, after_stats, exact_stamp=False)
                    count("fresh_boundary_after_late_mutation")
                mutation_results.append({"case": case, "original": expected,
                    "native_ok": answer["ok"], "native_checks": stats["current_calls"],
                    "subsequent_original_boundary": boundary})
                count("real_file_mutation_at_original_callback")
        # Full frame/output checks are native ABI controls, separate from Rust
        # behavior comparisons. No fake effect result is counted as real I/O.
        image = native.images["pool_profile_file"]
        valid = request(path)
        invalid = [b"", b"HPOFQ001", valid[:191], b"X" + valid[1:]]
        for offset, value in [(8, 3), (16, 32), (24, 16777217), (32, 1 << 32),
                              (40, 4097), (48, 2), (56, 1), (64, 1), (72, 1),
                              (152, 1), (184, 1), (16, 16)]:
            wire = bytearray(valid)
            struct.pack_into("<Q", wire, offset, value)
            invalid.append(bytes(wire))
        invalid.extend([valid + b"x", request(path, mode=1, expected="0" * 64),
                        request(path, mode=2, expected="bad")])
        raw_count = 0
        with Guarded(256) as out, Guarded(8) as work:
            for wire in invalid:
                ctypes.memset(out.address, 0xA5, out.size)
                assert native_call(image, wire, out, work) == INVALID
                assert out.read(out.size) == b"\xA5" * out.size
                raw_count += 1
            for size in (0, 1, 31):
                with Guarded(size) as short:
                    ctypes.memset(short.address, 0xA5, size)
                    assert native_call(image, valid, short, work) == SHORT
                    assert short.read(size) == b"\xA5" * size
                    raw_count += 1
        # Alter acknowledged immutable fields while a real file descriptor is
        # retained; rejection must leave output unchanged and close that exact
        # descriptor through the carrier's ownership table.
        for word in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 13, 14, 15]:
            fired = [False]
            def wrong_ack(after, frame, work, capacity, stop):
                if after == 1 and frame[2] == 5 and not fired[0]:
                    fired[0] = True
                    ctypes.c_uint64.from_address(work + 256 + word * 8).value ^= 1
            native.call(valid, wrong_ack, protocol_failure=True)
            assert fired[0]
            count("ack_immutable_field")
        for kind in ("high-result", "bad-extent", "retained-source", "child-reserved"):
            fired = [False]
            selected = 7 if kind == "child-reserved" else 5
            def bad_completion(after, frame, work, capacity, stop):
                if after == 1 and frame[2] == selected and not fired[0]:
                    fired[0] = True
                    if kind == "high-result":
                        ctypes.c_uint64.from_address(work + 256 + 80).value |= 1 << 32
                    elif kind == "bad-extent":
                        ctypes.c_uint64.from_address(work + 256 + 88).value = MAX
                    elif kind == "retained-source":
                        ctypes.c_ubyte.from_address(work + 512 + 192).value ^= 1
                    else:
                        ctypes.c_uint64.from_address(work + 45056 + 48).value = 1
            native.call(valid, bad_completion, protocol_failure=True)
            assert fired[0]
            count("ack_child_and_source_custody")
        (area / "native-observations.json").write_text(
            json.dumps(native.observations, sort_keys=True, indent=2) + "\n")
        (area / "mutation-observations.json").write_text(
            json.dumps(mutation_results, sort_keys=True, indent=2) + "\n")
        authority.close()
        report = {
            "schema": "hepta.runtime.pool-profile-file-qualification.v1", "status": "PASS",
            "original_rust_calls": authority.calls, "native_file_calls": native.calls,
            "native_raw_frame_calls": raw_count, "categories": categories,
            "full_u64_returns": True, "invalid_and_short_output_atomic": True,
            "actual_retained_descriptors_closed": True,
            "maximum_verified_file_bytes": 16777216, "streaming_read_maximum_bytes": 16384,
            "verification_workspace_bytes": 65536,
            "original_profile": pin((runtime / "src/mcp/runtime/ssh_observation_profile.rs").read_bytes()),
            "compiler_admission": pin((args.build / "COMPILER_ADMISSION.json").read_bytes()),
            "construction": pin((args.build / "CONSTRUCTION.json").read_bytes()),
            "original_oracle": pin(args.oracle.read_bytes()),
            "authority_input": pin((area / "original-input.jsonl").read_bytes()),
            "authority_output": pin((area / "original-output.jsonl").read_bytes()),
            "native_observations": pin((area / "native-observations.json").read_bytes()),
            "scope": "real PinnedFile load/full-verify/identity and current-check callback positions; not worker-ticket, full profile, startup or public-route qualification",
            "public_route_qualified": False,
        }
        args.report.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        print(json.dumps(report, sort_keys=True))
    finally:
        authority.close()


if __name__ == "__main__":
    main()
