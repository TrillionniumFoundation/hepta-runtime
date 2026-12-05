#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare native registry-directory preparation with Rust 1.95 create_dir_all."""

import argparse
import ctypes
import json
import os
from pathlib import Path
import subprocess

from qualify_binding import pack, sha, word

GROW = 0xffffffd0
CALL = 0xfffffff0
PENDING = 0xfffffffd


class NativeDirectory:
    def __init__(self, carrier, images):
        self.carrier, self.images = carrier, images
        self.syscall = ctypes.CDLL(None, use_errno=True).syscall
        self.syscall.restype = ctypes.c_long

    def mkdir(self, original):
        """Mechanical test host for the frozen HSHMKFX1 ABI, with real syscalls."""
        request = original
        path_size = word(request, 24)
        out = self.carrier.Guarded(32)
        work = self.carrier.Guarded(512 + 10 * (path_size + 1))
        trace = []
        slot = work.address + 96
        slots = (ctypes.c_uint64 * 12).from_address(slot)
        metadata = ctypes.create_string_buffer(256)
        meta_address = ctypes.addressof(metadata)
        for _ in range(4 * (path_size + 1)):
            code = self.images["mkdir"].call(request, out, work)
            if code != PENDING:
                assert code == 32, (code, trace)
                return code, ctypes.string_at(out.address, code), trace
            assert ctypes.string_at(slot, 8) == b"HSHMKFX1"
            assert slots[1] == len(trace) + 1 and not any(slots[6:])
            action, at, size, argument = slots[2:6]
            metadata.raw = bytes(len(metadata))
            mode = 0
            if action == 3:
                assert (at, size, argument) == (0, 0, 4095)
                result = self.syscall(332, 0, ctypes.c_void_p(), 0, argument, ctypes.c_void_p())
                raw_path = b""
            else:
                assert at == 513 + path_size and size <= path_size
                raw_path = ctypes.string_at(work.address + at, size + 1)
                assert raw_path.endswith(b"\0") and b"\0" not in raw_path[:-1]
                raw_path = raw_path[:-1]
                pointer = ctypes.c_void_p(work.address + at)
                if action == 1:
                    assert argument == 0o777
                    result = self.syscall(83, pointer, argument)
                elif action == 2:
                    assert argument == 4095
                    result = self.syscall(332, -100, pointer, 0, argument, ctypes.c_void_p(meta_address))
                    if result == 0:
                        mode = ctypes.c_uint16.from_address(meta_address + 28).value
                else:
                    assert action == 4 and argument == 0
                    result = self.syscall(262, -100, pointer, ctypes.c_void_p(meta_address), 0)
                    if result == 0:
                        mode = ctypes.c_uint32.from_address(meta_address + 24).value
            error = ctypes.get_errno() if result == -1 else 0
            assert result in (-1, 0)
            raw_result = -error if error else 0
            slots[6:10] = [1, raw_result & ((1 << 64) - 1), error, mode]
            trace.append({"action": action, "path": raw_path.hex(), "errno": error, "mode": mode})
            request = request[:8] + pack(2, 0) + request[24:]
        raise AssertionError(("native mkdir never completed", trace))

    def drive(self, wire):
        work = self.carrier.Guarded(1024)
        out = self.carrier.Guarded(32)
        trace = []
        deliveries = []
        for _ in range(20):
            code = self.images["directory"].call(wire, out, work)
            if code == GROW:
                frame = ctypes.string_at(out.address, 32)
                assert frame[:8] == b"HGRWS002"
                kind, extent = word(frame, 8), word(frame, 16)
                if kind == 1:
                    work = work.grow(extent)
                else:
                    assert kind == 2
                    out = out.grow(extent)
                continue
            if code != CALL:
                assert 32 <= code <= out.size, (code, deliveries)
                final = ctypes.string_at(out.address, code)
                assert final[:8] == b"HRCFGM01" and word(final, 24) == code - 32
                assert ctypes.c_uint64.from_address(work.address + 80).value <= 2
                return code, final, trace, deliveries
            action = (ctypes.c_uint64 * 14).from_address(work.address + 256)
            assert ctypes.string_at(work.address + 256, 8) == b"PJODA001"
            assert action[1] == len(deliveries) + 1 and action[2] == len(deliveries) and not any(action[8:])
            request = ctypes.string_at(work.address + action[4], action[5])
            if action[2] == 0:
                assert request[:8] == b"HSHMKQ01" and request[64:] == wire[64:]
                code, reply, trace = self.mkdir(request)
            else:
                assert action[2] == 1 and request[:8] == b"HMDERQ01"
                reply_out = self.carrier.Guarded(4096)
                reply_work = self.carrier.Guarded(4096)
                code = self.images["errno"].call(request, reply_out, reply_work)
                assert 24 < code <= reply_out.size, (code, request.hex())
                reply = ctypes.string_at(reply_out.address, code)
            assert len(reply) <= action[7]
            ctypes.memmove(work.address + action[6], reply, len(reply))
            action[8], action[9], action[12] = action[1], code, len(reply)
            deliveries.append({"action": action[2], "request_sha256": sha(request), "reply_sha256": sha(reply)})
        raise AssertionError(("directory owner never completed", deliveries))


def registry_path(base, scenario):
    base.mkdir()
    root = os.fsencode(base)
    if scenario == "missing-ancestors":
        return root + b"/nested/deeper/jobs"
    if scenario == "repeated-separators":
        return root + b"//./nested///jobs"
    if scenario == "non-utf8":
        return root + b"/opaque\xff/jobs"
    if scenario == "nul":
        return root + b"/illegal\0byte/jobs"
    jobs = base / "jobs"
    if scenario == "existing":
        jobs.mkdir()
    elif scenario == "file-final":
        jobs.touch()
    elif scenario == "file-ancestor":
        (base / "blocking").touch()
        return root + b"/blocking/jobs"
    elif scenario == "symlink-final-directory":
        (base / "target").mkdir()
        jobs.symlink_to("target")
    elif scenario == "symlink-final-dangling":
        jobs.symlink_to("missing")
    elif scenario == "symlink-parent-loop":
        (base / "loop").symlink_to("loop")
        return root + b"/loop/jobs"
    return root + b"/jobs"


ORACLE = r'''
use std::{fs, io::{self, Read}, os::unix::ffi::OsStringExt, ffi::OsString, path::PathBuf};
fn main() {
    let mut raw = Vec::new();
    io::stdin().read_to_end(&mut raw).unwrap();
    if let Err(error) = fs::create_dir_all(PathBuf::from(OsString::from_vec(raw))) {
        print!("{error}");
        std::process::exit(1);
    }
}
'''


def qualify(args):
    # Import locally: the preflight uses the same mechanical directory fixture.
    from qualify_preflight import load_images

    args.output.mkdir()
    source = args.output / "registry-directory-oracle.rs"
    source.write_text(ORACLE)
    oracle = args.output / "registry-directory-oracle"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", str(source), "-o", str(oracle)], check=True)
    carrier, images = load_images(args.native, args.carrier)
    try:
        owner = NativeDirectory(carrier, images)
        rows = []
        for scenario in ("missing-ancestors", "repeated-separators", "non-utf8", "nul", "existing",
                         "file-final", "file-ancestor", "symlink-final-directory",
                         "symlink-final-dangling", "symlink-parent-loop"):
            expected_path = registry_path(args.output / f"{scenario}-rust", scenario)
            candidate_path = registry_path(args.output / f"{scenario}-hia", scenario)
            reference = subprocess.run([oracle], input=expected_path, stdout=subprocess.PIPE, check=False)
            assert reference.returncode in (0, 1), reference.returncode
            wire = b"PJODQ001" + pack(1, len(candidate_path), 0, 0, 0, 0, 0) + candidate_path
            code, reply, trace, deliveries = owner.drive(wire)
            assert code == len(reply) and word(reply, 8) == reference.returncode
            assert reply[32:] == reference.stdout, (scenario, reference.stdout, reply[32:])
            if b"\0" not in candidate_path:
                assert os.path.isdir(candidate_path) == os.path.isdir(expected_path)
            assert len(deliveries) == (2 if reference.returncode and scenario != "nul" else 1)
            rows.append({"case": scenario, "error": reply[32:].decode(), "actual_syscalls": trace,
                         "delivery": deliveries})
    finally:
        for image in images.values():
            image.close()
    report = dict(status="PASS", rust_oracle_source_sha256=sha(ORACLE.encode()), cases=rows,
                  actual_native_mkdir_algorithm=True, installed_process_cache_qualified=False,
                  ordinary_public_entry_qualified=False)
    (args.output / "RESULT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(f"PASS: {len(rows)} native directory / original Rust physical cases")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("native", "carrier", "output"):
        parser.add_argument("--" + field, type=Path, required=True)
    os.umask(0o077)
    qualify(parser.parse_args())
