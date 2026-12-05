#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify fixed system resolution against the complete original Rust owner."""
import argparse
import copy
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import struct
import time

from qualify_controller_startup import Guarded, load_images
from qualify_pool_profile_file import Oracle
from qualify_pool_profile_policy import full_u64_entry, pin

Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
MAX = (1 << 64) - 1
INVALID, SHORT, CALL, GROW = 0xffffffff, 0xfffffffe, 0xfffffff0, 0xffffffd0
NODE_FLAGS, WALK_FLAGS = 2752512, 722944
ENTRY = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64,
    ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64)
OBSERVER = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p,
    ctypes.c_void_p, ctypes.c_uint64)
OPEN = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_int,
    ctypes.c_char_p, ctypes.c_int, use_errno=True)
READLINK = ctypes.CFUNCTYPE(ctypes.c_ssize_t, ctypes.c_void_p, ctypes.c_int,
    ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, use_errno=True)


class Images(ctypes.Structure):
    _fields_ = [(name, ctypes.c_void_p) for name in ("resolution", "policy", "error_text", "metadata")]


class Result(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_void_p)] + [
        (name, ctypes.c_uint64) for name in ("extent", "effects", "opens", "stats",
            "readlinks", "closes", "live_handles_at_terminal")]


class Syscalls(ctypes.Structure):
    _fields_ = [("openat_call", OPEN), ("readlinkat_call", READLINK)]


def encoded_prior(entry, value):
    path = bytes.fromhex(value["path"])
    records = []
    for part in value["components"]:
        name = bytes.fromhex(part["path"])
        link = b"" if part["link"] is None else bytes.fromhex(part["link"])
        records.append(Q(int(part["link"] is not None), len(name), len(link), 0)
                       + Q(*part["stamp"]) + name + link)
    body = b"".join(records)
    return b"HPOSR001" + Q(0, entry, 0, 0, len(path), len(records), len(body)) + path + body


def request(entry, expected=None):
    prior = b"" if expected is None else encoded_prior(entry, expected)
    return b"HPOSQ001" + Q(entry, len(prior), 0) + prior


def decode(raw):
    assert len(raw) >= 64 and raw[:8] == b"HPOSR001"
    status, entry, eno, error_length, path_length, count, trace = struct.unpack("<7Q", raw[8:64])
    assert status in (0, 1) and entry in (0, 1)
    if status:
        assert path_length == count == trace == 0 and len(raw) == 64 + error_length
        return {"ok": False, "errno": eno, "error": raw[64:].decode()}
    assert eno == error_length == 0 and len(raw) == 64 + path_length + trace
    value = {"path": raw[64:64 + path_length].hex(), "components": []}
    cursor = 64 + path_length
    while cursor < len(raw):
        kind, size, link_size, zero = struct.unpack_from("<4Q", raw, cursor)
        words = list(struct.unpack_from("<10Q", raw, cursor + 32))
        assert kind in (0, 1) and zero == 0 and (kind != 0 or link_size == 0)
        start = cursor + 112
        value["components"].append({"path": raw[start:start + size].hex(), "stamp": words,
            "link": raw[start + size:start + size + link_size].hex() if kind else None})
        cursor = start + size + link_size
    assert cursor == len(raw) and len(value["components"]) == count
    return {"ok": True, "value": value}


class Native:
    def __init__(self, runtime, build):
        self.runtime, self.build = runtime, build
        self.receipt = json.loads((build / "CONSTRUCTION.json").read_bytes())
        assert self.receipt["status"] == "PASS" and not self.receipt["public_route_qualified"]
        for name, expected in self.receipt["source_inputs"].items():
            assert pin((runtime / name).read_bytes()) == expected, name
        self.images = load_images(runtime, build)
        for image in self.images.values():
            full_u64_entry(image)
        common = self.receipt["metadata_common_library"]
        common_path = build / common["path"]
        assert pin(common_path.read_bytes()) == {k: common[k] for k in ("bytes", "sha256")}
        self.common = ctypes.CDLL(str(common_path), use_errno=True)
        self.common.hia_runtime_statx_global.argtypes = []
        self.common.hia_runtime_statx_global.restype = ctypes.c_void_p
        self.common.hia_runtime_statx_load.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint64)]
        self.common.hia_runtime_statx_load.restype = ctypes.c_int
        assert not hasattr(self.common, "hia_runtime_statx_reset")
        self.cell = self.common.hia_runtime_statx_global()
        initial = ctypes.c_uint64(MAX)
        assert self.cell and self.common.hia_runtime_statx_load(self.cell, ctypes.byref(initial)) == 0
        assert initial.value == 0
        self.libs = {}
        for label, row in self.receipt["carrier_libraries"].items():
            path = build / row["path"]
            assert pin(path.read_bytes()) == {k: row[k] for k in ("bytes", "sha256")}
            lib = ctypes.CDLL(str(path), use_errno=True)
            lib.hia_runtime_statx_global.argtypes = []
            lib.hia_runtime_statx_global.restype = ctypes.c_void_p
            assert lib.hia_runtime_statx_global() == self.cell, "Consumers linked separate global availability cells"
            lib.hia_pool_system_resolution_run.argtypes = [
                ctypes.POINTER(Images), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64, ctypes.POINTER(Result)]
            lib.hia_pool_system_resolution_run.restype = ctypes.c_int
            lib.hia_pool_system_resolution_result_free.argtypes = [ctypes.POINTER(Result)]
            lib.hia_pool_system_resolution_result_free.restype = None
            if label == "observed":
                lib.hia_pool_system_resolution_run_observed.argtypes = (
                    lib.hia_pool_system_resolution_run.argtypes + [
                        OBSERVER, ctypes.c_void_p, ctypes.POINTER(Syscalls), ctypes.c_void_p])
                lib.hia_pool_system_resolution_run_observed.restype = ctypes.c_int
            else:
                assert not hasattr(lib, "hia_pool_system_resolution_run_observed")
            self.libs[label] = lib
        self.observations = []
        self.calls = 0

    def call(self, wire, *, script=None, hook=None, returned=None, policy_returned=None,
             rejected=None):
        callbacks, frames, operations, returns, growths = [], [], [], [], []
        cursor = 0
        image = self.images["pool_system_resolution"]
        def entry(source, size, output, cap, work, workspace):
            before = ctypes.string_at(output, cap)
            try:
                code = int(returned) if returned is not None else int(
                    image._entry(source, size, output, cap, work, workspace))
                returns.append(code)
                if code in (INVALID, SHORT):
                    assert ctypes.string_at(output, cap) == before
                elif code == GROW:
                    assert cap >= 32
                    raw = ctypes.string_at(output, 32)
                    assert raw[:8] == b"HGRWS002" and struct.unpack_from("<Q", raw, 24)[0] == 0
                    assert ctypes.string_at(output + 32, cap - 32) == before[32:]
                    growths.append(list(struct.unpack("<3Q", raw[8:])))
                elif code == CALL:
                    assert ctypes.string_at(output, cap) == before
                elif returned is None:
                    assert 64 <= code <= cap
                    assert ctypes.string_at(output + code, cap - code) == before[code:]
                return code
            except BaseException as error:
                callbacks.append(repr(error))
                return INVALID
        wrapper = ENTRY(entry)
        policy_wrapper = ENTRY(lambda *_: policy_returned) if policy_returned is not None else None
        images = Images(ctypes.cast(wrapper, ctypes.c_void_p).value,
            ctypes.cast(policy_wrapper, ctypes.c_void_p).value if policy_wrapper else
                self.images["pool_profile_policy"]._address,
            self.images["pool_profile_error_text"]._address,
            self.images["pool_statx_metadata"]._address)
        def observe(context, after, pointer, work, workspace):
            try:
                frame = struct.unpack("<16Q", ctypes.string_at(pointer, 128))
                frames.append({"after": after, "sequence": frame[1], "kind": frame[2],
                    "result": frame[10], "extent": frame[11]})
                if hook is not None:
                    hook(after, frame, work, workspace)
            except BaseException as error:
                callbacks.append(repr(error))
        observer = OBSERVER(observe)
        def take(kind, name, flags=None):
            nonlocal cursor
            assert script is not None and cursor < len(script), (kind, name, cursor)
            row = script[cursor]
            cursor += 1
            assert row["kind"] == kind and bytes.fromhex(row["name"]) == name, (row, kind, name)
            if flags is not None:
                assert row["flags"] == flags
            return row
        def record(kind, name, flags, rc, eno):
            operations.append({"kind": kind, "name": name.hex(), "flags": flags,
                "ok": rc >= 0, "errno": eno if rc < 0 else 0,
                "extent": rc if kind == "readlink" and rc >= 0 else None})
        def openat(context, fd, name, flags):
            try:
                row = take("open", name, flags)
                if "errno" in row:
                    ctypes.set_errno(row["errno"])
                    record("open", name, flags, -1, row["errno"])
                    return -1
                try:
                    rc = os.open(bytes.fromhex(row["actual"]), flags)
                except OSError as error:
                    ctypes.set_errno(error.errno)
                    record("open", name, flags, -1, error.errno)
                    return -1
                record("open", name, flags, rc, 0)
                return rc
            except BaseException as error:
                callbacks.append(repr(error))
                ctypes.set_errno(errno.EINVAL)
                return -1
        def readlink(context, fd, name, destination, capacity):
            try:
                row = take("readlink", name)
                if "errno" in row:
                    ctypes.set_errno(row["errno"])
                    record("readlink", name, None, -1, row["errno"])
                    return -1
                raw = bytes.fromhex(row["target"])[:capacity]
                ctypes.memmove(destination, raw, len(raw))
                record("readlink", name, None, len(raw), 0)
                return len(raw)
            except BaseException as error:
                callbacks.append(repr(error))
                ctypes.set_errno(errno.EINVAL)
                return -1
        open_cb, link_cb = OPEN(openat), READLINK(readlink)
        syscalls = Syscalls(open_cb, link_cb)
        use_observed = script is not None or hook is not None
        lib = self.libs["observed" if use_observed else "production"]
        result = Result()
        source = ctypes.create_string_buffer(wire, len(wire))
        before_fds = len(os.listdir("/proc/self/fd"))
        if use_observed:
            rc = lib.hia_pool_system_resolution_run_observed(ctypes.byref(images),
                self.cell, ctypes.addressof(source), len(wire), ctypes.byref(result), observer, None,
                ctypes.byref(syscalls) if script is not None else None, None)
        else:
            rc = lib.hia_pool_system_resolution_run(ctypes.byref(images),
                self.cell, ctypes.addressof(source), len(wire), ctypes.byref(result))
        eno = ctypes.get_errno()
        try:
            assert source.raw == wire
            assert len(os.listdir("/proc/self/fd")) == before_fds, "Actual descriptors leaked"
            assert not callbacks, callbacks
            if script is not None and rejected is None:
                assert cursor == len(script), (cursor, len(script))
            stats = {n: getattr(result, n) for n, _ in Result._fields_[1:]}
            if rejected is not None:
                assert rc == -1 and eno == rejected, (rc, eno, returns, frames[-8:])
                assert not result.bytes and result.extent == 0
                answer = {"protocol_error": eno}
            else:
                assert rc == 0, (rc, eno, returns, frames[-8:])
                assert result.live_handles_at_terminal == 0, stats
                raw = ctypes.string_at(result.bytes, result.extent)
                answer = decode(raw)
                answer["response"] = pin(raw)
            self.calls += 1
            self.observations.append({"request": pin(wire), "scripted": script is not None,
                "stats": stats, "native_returns": returns, "growths": growths, "frames": frames,
                "explicit_syscalls": operations, "response": answer.get("response"),
                "rejected_errno": rejected})
            return answer, stats, operations
        finally:
            lib.hia_pool_system_resolution_result_free(ctypes.byref(result))


def open_step(name, actual=None, *, error=None, flags=NODE_FLAGS):
    result = {"kind": "open", "name": os.fsencode(name).hex(), "flags": flags}
    if error is None:
        result["actual"] = os.fsencode(actual).hex()
    else:
        result["errno"] = error
    return result


def link_step(target=None, *, error=None):
    result = {"kind": "readlink", "name": ""}
    if error is None:
        result["target"] = os.fsencode(target).hex()
    else:
        result["errno"] = error
    return result


def scripted_fixtures():
    candidates = []
    for path in ("/bin", "/sbin", "/lib", "/lib64"):
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1:
            candidates.append(path)
    assert len(candidates) >= 2, "Two actual root-owned system aliases are required by these fixtures"
    alias, alternate = candidates[:2]
    # O_PATH | O_NOFOLLOW observes the selected name itself. The original fixed
    # refusal entry can be an alias on this host, so select its actual terminal
    # regular descriptor object for scripted leaf steps without assuming that
    # the public /usr/bin/false name is a regular inode.
    file, directory = os.path.realpath("/usr/bin/false"), os.path.realpath("/usr")
    file_info, directory_info = os.lstat(file), os.lstat(directory)
    assert stat.S_ISREG(file_info.st_mode) and file_info.st_uid == 0
    assert stat.S_ISDIR(directory_info.st_mode) and directory_info.st_uid == 0
    fixtures = []
    def add(label, entry, script):
        fixtures.append({"label": label, "entry": entry, "script": script})
    direct = [open_step("bin", directory), open_step("sh", file)]
    add("descriptor_direct", 0, direct)
    add("intermediate_file", 0, [open_step("bin", file)])
    add("final_directory", 0, [open_step("bin", directory), open_step("sh", directory)])
    add("special_inode", 0, [open_step("bin", "/dev/null")])
    add("world_writable_directory", 0, [open_step("bin", "/tmp")])
    for code in (errno.ENOENT, errno.EACCES, errno.EINTR, errno.ETIMEDOUT):
        add("open_error_" + str(code), 0, [open_step("bin", error=code)])
    for target in ("usr", "/usr", "./usr", "//./usr//./"):
        add("relative_or_absolute_" + target.encode().hex(), 0,
            [open_step("bin", alias), link_step(target), open_step("bin", alias),
             open_step("usr", directory), open_step("sh", file)])
    add("leading_curdir", 0, [open_step("bin", alias), link_step("."),
        open_step("bin", alias), open_step("sh", file)])
    add("parent_root_walk", 0, [open_step("bin", alias), link_step("usr/../usr"),
        open_step("bin", alias), open_step("usr", directory),
        open_step("usr", directory), open_step("sh", file)])
    prefix = [open_step("usr", "/usr"), open_step("bin", "/usr/bin"),
              open_step("false", alias)]
    add("parent_absolute_descriptor_walk", 1, prefix + [
        link_step("../bin/f"), open_step("false", alias),
        open_step("usr", "/usr", flags=WALK_FLAGS),
        open_step("bin", "/usr/bin"), open_step("f", file)])
    add("missing_target", 1, prefix + [link_step("/"), open_step("false", alias)])
    add("escape_root", 0, [open_step("bin", alias), link_step(".."), open_step("bin", alias)])
    add("empty_alias_target", 0, [open_step("bin", alias), link_step(b"")])
    add("alias_read_failure", 0, [open_step("bin", alias), link_step(error=errno.EIO)])
    add("alias_target_over_bound", 0, [open_step("bin", alias), link_step(b"x" * 4097)])
    add("reopen_failure", 0, [open_step("bin", alias), link_step("usr"),
                             open_step("bin", error=errno.EACCES)])
    add("reopened_complete_stamp_changed", 0, [open_step("bin", alias), link_step("usr"),
                                             open_step("bin", alternate)])
    add("nul_component", 0, [open_step("bin", alias), link_step(b"bad\0name"), open_step("bin", alias)])
    raw_name = b"u\xff"
    add("non_utf8_component", 0, [open_step("bin", alias), link_step(raw_name),
        open_step("bin", alias), open_step(raw_name, directory), open_step("sh", file)])
    long_name = b"x" * 4096
    add("full_4096_byte_alias", 0, [open_step("bin", alias), link_step(long_name),
        open_step("bin", alias), open_step(long_name, directory), open_step("sh", file)])
    script = []
    for i in range(9):
        name = "bin" if i == 0 else "loop"
        script.append(open_step(name, alias))
        if i != 8:
            script.extend((link_step("loop"), open_step(name, alias)))
    add("original_eight_alias_bound", 0, script)
    add("original_64_step_bound", 0,
        [open_step("bin", alias), link_step("/" + "u/../" * 32 + "last"),
         open_step("bin", alias)] + [open_step("u", directory) for _ in range(32)])
    return fixtures, {"alias": alias, "alternate_alias": alternate,
        "terminal_regular_file": file, "directory": directory}


def raw_controls(native):
    image = native.images["pool_system_resolution"]
    valid = request(0)
    malformed = [b"", valid[:31], b"BADINPUT" + valid[8:],
        valid[:8] + Q(2) + valid[16:], valid[:16] + Q(1) + valid[24:],
        valid[:24] + Q(1)]
    for size in (1, 63, 64):
        malformed.append(b"HPOSQ001" + Q(0, size, 0) + bytes(size))
    observations = []
    for wire in malformed:
        with Guarded(max(1, len(wire))) as source, Guarded(96) as out, Guarded(8) as work:
            if wire:
                ctypes.memmove(source.address, wire, len(wire))
            ctypes.memset(out.address, 0xa7, out.size)
            ctypes.memset(work.address, 0, work.size)
            before = out.read(out.size), work.read(work.size)
            code = int(image._entry(source.address, len(wire), out.address, out.size, work.address, work.size))
            assert code == INVALID and (out.read(out.size), work.read(work.size)) == before
            observations.append({"request": pin(wire), "code": code, "atomic": True})
    # A zero-length prior is the legal initial request, so its bounded
    # workspace response is GROW, not malformed-input rejection.
    with Guarded(len(valid)) as source, Guarded(96) as out, Guarded(8) as work:
        ctypes.memmove(source.address, valid, len(valid))
        ctypes.memset(out.address, 0xa7, out.size)
        ctypes.memset(work.address, 0, work.size)
        before = out.read(out.size), work.read(work.size)
        code = int(image._entry(source.address, len(valid), out.address, out.size,
                                work.address, work.size))
        raw = out.read(out.size)
        kind, need, reserved = struct.unpack("<3Q", raw[8:32])
        assert code == GROW and raw[:8] == b"HGRWS002"
        assert kind == 1 and need > work.size and reserved == 0
        assert raw[32:] == before[0][32:] and work.read(work.size) == before[1]
        assert source.read(len(valid)) == valid
        observations.append({"valid_initial_request_growth": True, "code": code,
                             "required_workspace": need, "unchanged_workspace": True})
    with Guarded(32) as source, Guarded(31) as out, Guarded(8) as work:
        ctypes.memmove(source.address, valid, len(valid))
        ctypes.memset(out.address, 0x91, out.size)
        before = out.read(out.size), work.read(work.size)
        code = int(image._entry(source.address, len(valid), out.address, out.size, work.address, work.size))
        assert code == SHORT and (out.read(out.size), work.read(work.size)) == before
        observations.append({"short_output": 31, "code": code, "atomic": True})
    for code in ((1 << 32) | CALL, (1 << 32) | GROW):
        native.call(valid, returned=code, rejected=errno.EPROTO)
        observations.append({"full_u64_return_rejected": code})
    def corrupt(after, frame, work, capacity):
        if after and frame[1] == 1:
            ctypes.memmove(work + 256 + 8, Q(frame[1] + 1), 8)
    native.call(valid, hook=corrupt, rejected=errno.EPROTO)
    observations.append({"bad_ack_rejected_and_actual_fd_closed": True})
    return observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "oracle", "oracle-receipt", "report"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    runtime, build = args.runtime.resolve(strict=True), args.build.resolve(strict=True)
    assert not args.report.exists()
    area = args.report.with_suffix("")
    area.mkdir(mode=0o700)
    native = Native(runtime, build)
    authority = Oracle(runtime, args.oracle, args.oracle_receipt, area)
    observations, baseline, controls = [], {}, []
    started = time.monotonic_ns()
    counts = {}
    def compare(label, entry, expected=None, script=None):
        old = {"kind": "resolve" if expected is None else "verify", "entry": entry}
        if expected is not None:
            old["expected"] = expected
        if script is not None:
            old["script"] = script
        try:
            observed = authority.call(old)
        except subprocess.CalledProcessError as error:
            # Retain the exact failed original invocation; the authority and its
            # complete original functions are unchanged by this diagnostic.
            wire = (json.dumps(old, sort_keys=True) + "\n").encode()
            (area / "failed-original-input.json").write_bytes(wire)
            (area / "failed-original.stdout").write_bytes(error.stdout or b"")
            (area / "failed-original.stderr").write_bytes(error.stderr or b"")
            (area / "failed-original-report.json").write_text(json.dumps({
                "label": label, "argv": error.cmd, "exit_code": error.returncode,
                "input": pin(wire), "stdout": pin(error.stdout or b""),
                "stderr": pin(error.stderr or b"")}, sort_keys=True, indent=2) + "\n")
            raise
        answer, stats, effects = native.call(request(entry, expected), script=script)
        assert answer["ok"] == observed["ok"], (label, observed, answer)
        if observed["ok"]:
            if expected is None:
                assert answer["value"] == observed["value"], (label, observed, answer)
        else:
            assert answer["error"] == observed["error"], (label, observed, answer)
        if script is not None:
            assert effects == observed["effects"]["effects"], (label, effects, observed)
        counts["scripted" if script is not None else "actual_system"] = counts.get(
            "scripted" if script is not None else "actual_system", 0) + 1
        observations.append({"label": label, "request": pin(request(entry, expected)),
            "original_ok": observed["ok"], "error": observed.get("error"),
            "native_stats": stats, "original_effects": observed["effects"]})
        return observed
    try:
        for entry in (0, 1):
            value = compare("actual_fixed_" + str(entry), entry)
            assert value["ok"], value
            baseline[entry] = value["value"]
            compare("actual_resolution_unchanged_" + str(entry), entry, baseline[entry])
            for field in range(4):
                changed = copy.deepcopy(baseline[entry])
                changed["components"][0]["stamp"][field] ^= 1
                assert not compare("directory_identity_" + str(entry) + "_" + str(field),
                                   entry, changed)["ok"]
            changed = copy.deepcopy(baseline[entry])
            for field in range(4, 10):
                changed["components"][0]["stamp"][field] ^= 1
            assert compare("directory_nonidentity_fields_" + str(entry), entry, changed)["ok"]
            changed = copy.deepcopy(baseline[entry])
            changed["components"][0]["path"] = b"//./".hex()
            changed["path"] = (b"//" + bytes.fromhex(changed["path"])[1:] + b"/.").hex()
            assert compare("original_path_components_equal_" + str(entry), entry, changed)["ok"]
            changed = copy.deepcopy(baseline[entry])
            changed["path"] = (bytes.fromhex(changed["path"]) + b"/..").hex()
            assert not compare("parent_component_not_collapsed_" + str(entry), entry, changed)["ok"]
            changed = copy.deepcopy(baseline[entry])
            changed["components"].pop()
            assert not compare("component_count_changed_" + str(entry), entry, changed)["ok"]
            aliases = [i for i, part in enumerate(baseline[entry]["components"]) if part["link"] is not None]
            if aliases:
                position = aliases[0]
                for field in range(10):
                    changed = copy.deepcopy(baseline[entry])
                    changed["components"][position]["stamp"][field] ^= 1
                    assert not compare("alias_full_stamp_" + str(entry) + "_" + str(field),
                                       entry, changed)["ok"]
                changed = copy.deepcopy(baseline[entry])
                original = bytes.fromhex(changed["components"][position]["link"])
                changed["components"][position]["link"] = original.replace(b"/", b"//./").hex()
                assert compare("link_path_components_equal_" + str(entry), entry, changed)["ok"]
                changed = copy.deepcopy(baseline[entry])
                changed["components"][position]["link"] = (original + b"/different").hex()
                assert not compare("link_target_changed_" + str(entry), entry, changed)["ok"]
        fixtures, fixture_objects = scripted_fixtures()
        (area / "scripted-fixtures.json").write_text(json.dumps(fixtures, sort_keys=True, indent=2) + "\n")
        for row in fixtures:
            compare(row["label"], row["entry"], script=row["script"])
        parent_case = next(row for row in fixtures if row["label"] == "parent_absolute_descriptor_walk")
        native.call(request(parent_case["entry"]), script=parent_case["script"],
                    policy_returned=(1 << 32) | 64, rejected=errno.EPROTO)
        controls = raw_controls(native)
        final_cache = ctypes.c_uint64(MAX)
        assert native.common.hia_runtime_statx_load(native.cell, ctypes.byref(final_cache)) == 0
        assert final_cache.value in (1, 2), "Actual metadata never established the shared availability state"
        assert all(lib.hia_runtime_statx_global() == native.cell for lib in native.libs.values())
        for name, expected in native.receipt["source_inputs"].items():
            assert pin((runtime / name).read_bytes()) == expected, name
        report = {"schema": "hepta.runtime.pool-system-resolution-native-qualification.v1",
            "status": "PASS", "public_route_qualified": False, "elapsed_ns": time.monotonic_ns() - started,
            "original_observations": authority.calls, "native_calls": native.calls,
            "categories": counts, "framing_and_carrier_controls": len(controls),
            "original_complete_profile_prefix": True,
            "original_receipt": {"path": str(args.oracle_receipt), **pin(args.oracle_receipt.read_bytes())},
            "native_construction": {"path": str(build / "CONSTRUCTION.json"),
                                    **pin((build / "CONSTRUCTION.json").read_bytes())},
            "scripted_fixture_objects": fixture_objects,
            "scripted_syscalls_only": ["openat", "readlinkat"],
            "scripted_metadata_from_real_descriptors": True,
            "same_shared_atomic_capability_for_both_carriers": True,
            "terminal_statx_availability": final_cache.value,
            "scope": "fixed_system_resolution and verify_resolution; not PinnedSystemProgram load/full hash, full Profile, startup or public pool"}
        (area / "original-native-observations.json").write_text(json.dumps(observations, sort_keys=True, indent=2) + "\n")
        (area / "native-observations.json").write_text(json.dumps(native.observations, sort_keys=True, indent=2) + "\n")
        (area / "controls.json").write_text(json.dumps(controls, sort_keys=True, indent=2) + "\n")
    except BaseException as error:
        (area / "failure.json").write_text(json.dumps({"error": repr(error), "original_calls": authority.calls,
            "native_calls": native.calls, "partial_observations": observations,
            "partial_native": native.observations}, sort_keys=True, indent=2) + "\n")
        raise
    finally:
        authority.close()
    report["evidence"] = {p.name: pin(p.read_bytes()) for p in area.iterdir() if p.is_file()}
    args.report.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
