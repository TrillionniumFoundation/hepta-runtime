#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare HIA startup role custody with the unmodified Rust Release::load."""

import argparse
import ctypes
import errno
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import tomllib

from qualify_binding import exact_item, pack, sha
from qualify_preflight import load_images


DATA = 8192
CALL = 0xFFFFFFF0
GROW = 0xFFFFFFD0
INVALID = 0xFFFFFFFF
SHORT = 0xFFFFFFFE
NO_FD = (1 << 64) - 1
WORDS = ctypes.c_uint64 * 11

RUST = r'''
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs::{File, OpenOptions, Permissions}, io::{self, Read, Seek, Write},
          os::fd::{AsRawFd, FromRawFd}, os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt,
          PermissionsExt}, path::Path, sync::{Arc, OnceLock}};

mod hia_contract {
    use super::*;
    pub const CATALOG_BYTES: &[u8] = include_bytes!("hia_tool_catalog.json");
    CONTRACT_SHA
}

mod mechanics {
    use super::*;
    STOCK_SEALED
}
use mechanics::sealed;
STOCK_LOAD

fn observe(path: &Path, pin: &str) -> Result<Value> {
    let release = Release::load(path, pin)?;
    let mut images = BTreeMap::new();
    for (name, mut file) in release.images {
        let descriptor = file.as_raw_fd();
        let offset = file.stream_position()?;
        let stat = file.metadata()?;
        let mut contents = vec![0; usize::try_from(stat.len())?];
        file.read_exact_at(&mut contents, 0)?;
        images.insert(name, json!({
            "bytes": contents.len(), "sha256": hia_contract::sha256(&contents),
            "offset": offset, "mode": stat.mode() & 0o777,
            "seals": unsafe { libc::fcntl(descriptor, libc::F_GET_SEALS) },
            "cloexec": unsafe { libc::fcntl(descriptor, libc::F_GETFD) } == libc::FD_CLOEXEC,
        }));
    }
    Ok(json!({"catalog":hia_contract::sha256(&release.catalog), "images":images}))
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().unwrap();
    let pin = args.next().unwrap();
    let result = observe(Path::new(&path), pin.to_str().unwrap());
    println!("{}", result.unwrap_or_else(|e| json!({
        "error": e.to_string(), "chain": format!("{e:#}"),
    })));
}
'''


def oracle(runtime, output, originals):
    releases = (runtime / "src/mcp/hia_controller_release.rs").read_text()
    helpers = (runtime / "src/mcp/hia_helper_process.rs").read_text()
    contracts = (runtime / "src/mcp/hia_contract.rs").read_text()
    assert sha(releases.encode()) == originals["src/mcp/hia_controller_release.rs"]
    assert sha(helpers.encode()) == originals["src/mcp/hia_helper_process.rs"]
    assert sha(contracts.encode()) == "6e1995f70190b81a63ece083127193c602043288af89eb838e37cbc9588a0bcf"
    start = releases.index("const CATALOG:")
    end = releases.index("\n\tfn native_job_pin(")
    stock_load = releases[start:end] + "\n}\n" + exact_item(releases, "fn native_job_limit(")
    stock_sealed = exact_item(helpers, "const SEALS:", "F_SEAL_WRITE;") + "\n" + exact_item(
        helpers, "pub(super) fn sealed(")
    raw = RUST.replace("CONTRACT_SHA", exact_item(contracts, "pub(super) fn sha256("))
    raw = raw.replace("STOCK_SEALED", stock_sealed).replace("STOCK_LOAD", stock_load).encode()
    source = output / "oracle/src"
    source.mkdir(parents=True)
    (source / "main.rs").write_bytes(raw)
    (source / "hia_tool_catalog.json").write_bytes((runtime / "src/mcp/hia_tool_catalog.json").read_bytes())
    lock = (runtime / "Cargo.lock").read_text()
    pinned = {(p["name"], p["version"], p.get("checksum")) for p in tomllib.loads(lock)["package"]}
    declared = tomllib.loads((runtime / "Cargo.toml").read_text())
    deps = []
    for name in ("anyhow", "serde", "serde_json", "sha2", "libc"):
        version = declared["target"]["cfg(unix)"]["dependencies"][name] if name == "libc" else (
            declared["dependencies"][name])
        req = version if isinstance(version, str) else version["version"]
        versions = [actual for dep, actual, _ in pinned if dep == name and actual.startswith(req)]
        assert len(versions) == 1, (name, versions)
        attrs = f'version = "={versions[0]}"'
        if isinstance(version, dict):
            attrs += ", features = " + json.dumps(version.get("features", []))
            if not version.get("default-features", True):
                attrs += ", default-features = false"
        deps.append(f"{name} = {{ {attrs} }}")
    (source.parent / "Cargo.toml").write_text(
        '[package]\nname = "original-controller-role-file"\nversion = "0.0.0"\n'
        'edition = "2024"\n[dependencies]\n' + "\n".join(deps) + "\n")
    (source.parent / "Cargo.lock").write_text(lock)
    with (output / "oracle-build.log").open("xb") as log:
        subprocess.run(["cargo", "+1.95.0", "metadata", "--offline", "--format-version", "1"],
                       cwd=source.parent, stdout=subprocess.DEVNULL, stderr=log, check=True)
        subset = tomllib.loads((source.parent / "Cargo.lock").read_text())["package"]
        assert all((p["name"], p["version"], p.get("checksum")) in pinned for p in subset if "source" in p)
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked"],
                       cwd=source.parent, stdout=log, stderr=subprocess.STDOUT, check=True)
    return source.parent / "target/debug/original-controller-role-file", sha(raw)


def original(binary, manifest, pin):
    result = subprocess.run([binary, manifest, pin], capture_output=True, check=True, timeout=20)
    return json.loads(result.stdout)


def image_identity(fd, extent):
    info = os.fstat(fd)
    assert extent == info.st_size
    return {
        "bytes": extent, "sha256": sha(os.pread(fd, extent, 0)),
        "mode": stat.S_IMODE(info.st_mode), "offset": os.lseek(fd, 0, os.SEEK_CUR),
        "seals": fcntl.fcntl(fd, fcntl.F_GET_SEALS),
        "cloexec": fcntl.fcntl(fd, fcntl.F_GETFD) == fcntl.FD_CLOEXEC,
    }


def original_error(status, error, role, path):
    plain = {
        3: "invalid installed HIA controller file extent or custody",
        5: "HIA controller file changed while read",
        6: "invalid HIA controller manifest identity" if role == 0 else f"invalid HIA controller role {path.name}",
        7: "installed HIA controller catalog differs from this runtime",
        8: f"invalid installed HIA controller executable {path.name}",
        14: "failed to write whole buffer",
    }
    if status == 1:
        return f"cannot open installed HIA controller file {path}"
    if status in plain:
        return plain[status]
    assert error, (status, error)
    return f"{os.strerror(error)} (os error {error})"


class Candidate:
    def __init__(self, runtime, output, build, carrier_path):
        self.carrier, self.images = load_images(build, carrier_path)
        bridge = runtime / "authoring/public_process_v1/controller_role_file_bridge.S"
        before = bridge.read_bytes()
        self.bridge_path = output / "controller-role-file-abi.so"
        command = ["cc", "-shared", "-fPIC", "-Wl,-z,noexecstack", str(bridge), "-o", str(self.bridge_path)]
        (output / "bridge.command").write_text(json.dumps(command) + "\n")
        result = subprocess.run(command, capture_output=True)
        (output / "bridge.log").write_bytes(result.stdout + result.stderr)
        (output / "bridge.exit").write_text(f"{result.returncode}\n")
        result.check_returncode()
        assert bridge.read_bytes() == before
        self.library = ctypes.CDLL(str(self.bridge_path))
        self.run = self.library.runtime_controller_role_file_effect
        self.run.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_void_p]
        self.run.restype = ctypes.c_uint32

    @staticmethod
    def request(role, pin, catalog=b""):
        return b"HCRFQ001" + pack(role, len(pin), len(catalog)) + pin + catalog

    def drive(self, role, path, pin, catalog=b"", control=None, execute=False):
        request = self.request(role, pin, catalog)
        before = set(os.listdir("/proc/self/fd"))
        calls = []
        output = self.carrier.Guarded(40)
        small = self.carrier.Guarded(8)
        assert self.images["controller_role"].call(request, output, small) == GROW
        grow = ctypes.string_at(output.address, 32)
        extent = int.from_bytes(grow[16:24], "little")
        assert grow == b"HGRWS002" + pack(1, extent, 0), grow.hex()
        work = self.carrier.Guarded(extent)
        frame = WORDS.from_address(work.address + 256)
        for _ in range(30):
            used = self.images["controller_role"].call(request, output, work)
            if used != CALL:
                assert used == 40, (hex(used), calls)
                reply = (ctypes.c_uint64 * 5).from_address(output.address)
                assert ctypes.string_at(output.address, 8) == b"HCRFR001", calls
                status, error, fd, length = reply[1:]
                if status:
                    assert fd == NO_FD and length == 0
                    outcome = {"error": original_error(status, error, role, path),
                               "status": status, "errno": error}
                elif fd == NO_FD:
                    outcome = {"bytes": length, "sha256": sha(ctypes.string_at(work.address + DATA, length))}
                else:
                    try:
                        outcome = image_identity(fd, length)
                        try:
                            os.pwrite(fd, b"!", 0)
                        except OSError as failed:
                            assert failed.errno == errno.EPERM
                        else:
                            raise AssertionError("published descriptor is writable")
                        if execute:
                            process = subprocess.run([f"/proc/self/fd/{fd}"], pass_fds=(fd,), timeout=3)
                            assert process.returncode == 41
                    finally:
                        os.close(fd)
                assert set(os.listdir("/proc/self/fd")) == before, (calls, outcome)
                assert self.images["controller_role"].call(request, output, work) == INVALID
                return outcome, calls

            assert ctypes.string_at(work.address + 256, 8) == b"HCRFX001"
            sequence, action, fd, offset, count, flags = frame[1:7]
            assert sequence == len(calls) + 1 and 1 <= action <= 12
            row = {"sequence": sequence, "action": action, "count": count, "flags": flags}
            if control is not None and control(action, "before", frame, row):
                frame[0] = int.from_bytes(b"HCRFA001", "little")
            else:
                assert self.run(work.address, work.size, os.fsencode(path), self.images["sha256"]._address) == 0
                if control is not None:
                    control(action, "after", frame, row)
            row["result"] = frame[8]
            calls.append(row)
        raise AssertionError(("no terminal HIA role state", calls))

    def abi_controls(self):
        small, out = self.carrier.Guarded(8), self.carrier.Guarded(40)
        request = self.request(0, b"")
        for invalid in (request[:31], b"garbage!" + request[8:], self.request(20, b""),
                        self.request(0, b"", b"x"), self.request(1, b"")):
            assert self.images["controller_role"].call(invalid, out, small) == INVALID
        assert self.images["controller_role"].call(request, self.carrier.Guarded(39), small) == SHORT


def executable(output):
    assembly = output / "real-role-test.S"
    assembly.write_text(".global _start\n.text\n_start:\n  mov $41, %edi\n  mov $60, %eax\n  syscall\n")
    binary = output / "real-role-test.elf"
    subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", "-Wl,-e,_start", str(assembly),
                    "-o", str(binary)], check=True)
    assert subprocess.run([binary], timeout=3).returncode == 41
    return binary.read_bytes()


def installation(output, label, names, catalog, image, role=None, content=None, fault=None):
    root = output / "installations" / label
    root.mkdir(parents=True)
    files = {}
    for index, name in enumerate(names[1:], 1):
        path = root / name
        raw = catalog if index == 1 else image
        if index != role:
            path.write_bytes(raw)
        elif fault == "missing":
            pass
        elif fault == "symlink":
            target = root / "target"
            target.write_bytes(raw)
            path.symlink_to(target.name)
        elif fault == "hardlink":
            target = root / "target"
            target.write_bytes(raw)
            os.link(target, path)
        elif fault == "directory":
            path.mkdir()
        elif fault == "fifo":
            os.mkfifo(path)
        else:
            if content is not None:
                raw = content
            path.write_bytes(raw)
            if fault == "writable":
                path.chmod(0o622)
        files[name] = sha(raw)
        if index == role and fault == "bad-pin":
            files[name] = "Σ"
    manifest = root / names[0]
    manifest.write_text(json.dumps({"schema": "hepta.hia.mcp.controller.v26", "files": files}, ensure_ascii=False))
    if role == 0 and content is not None:
        manifest.write_bytes(content)
    if role == 0 and fault == "writable":
        manifest.chmod(0o622)
    expect = "0" * 64 if role == 0 and fault == "bad-pin" else sha(manifest.read_bytes())
    return manifest, expect, files


def cases(output, candidate, binary, names, catalog, image):
    results = []
    manifest, pin, pins = installation(output, "valid", names, catalog, image)
    stock = original(binary, manifest, pin)
    assert len(stock["images"]) == 18
    first, actions = candidate.drive(0, manifest, pin.encode())
    assert first == {"bytes": manifest.stat().st_size, "sha256": pin}
    results.append(dict(label="manifest-before-decode", result=first, effects=actions))
    for role, name in enumerate(names[1:], 1):
        observed, actions = candidate.drive(role, manifest.parent / name, pins[name].encode(),
                                            catalog if role == 1 else b"", execute=role == 2)
        if role == 1:
            assert observed == {"bytes": len(catalog), "sha256": stock["catalog"]}
        else:
            assert observed == stock["images"][name], (name, observed)
        results.append(dict(label=name, result=observed, effects=actions))

    for role in (2, 15, 16, 17, 18, 19):
        limit = {15: 2 << 20, 16: 4 << 20, 17: 2 << 20}.get(role, 1 << 20)
        for delta in (0, 1):
            content = image + bytes(limit + delta - len(image))
            label = f"{names[role]}-limit-plus-{delta}"
            manifest, pin, pins = installation(output, label, names, catalog, image, role, content)
            stock = original(binary, manifest, pin)
            observed, actions = candidate.drive(role, manifest.parent / names[role], pins[names[role]].encode())
            if delta:
                assert observed["status"] == 3 and observed["error"] == stock["error"]
            else:
                assert observed == stock["images"][names[role]]
            results.append(dict(label=label, result=observed, effects=actions))

    invalid = (
        ("manifest-oversize", 0, bytes(16385), None, 3),
        ("manifest-writable", 0, None, "writable", 3),
        ("manifest-wrong-pin", 0, None, "bad-pin", 6),
        ("catalog-unequal-last-byte", 1, catalog[:-1] + b"!", None, 7),
        ("catalog-shorter", 1, catalog[:-1], None, 7),
        ("catalog-oversize", 1, catalog + b"!", None, 3),
        ("catalog-rejected-pin", 1, None, "bad-pin", 6),
        ("role-empty", 2, b"", None, 3),
        ("role-writable", 2, None, "writable", 3),
        ("role-absent", 2, None, "missing", 1),
        ("role-final-symlink", 2, None, "symlink", 1),
        ("role-fifo-nonblocking", 2, None, "fifo", 3),
        ("role-directory", 2, None, "directory", 3),
        ("role-wrong-pin-before-elf", 2, b"not an ELF", "bad-pin", 6),
        ("role-wrong-type", 2, image[:16] + b"\x03" + image[17:], None, 8),
        ("role-wrong-machine", 2, image[:18] + b"\x28" + image[19:], None, 8),
        ("role-short-elf", 2, image[:19], None, 8),
        ("role-hardlink", 2, None, "hardlink", 0),
    )
    for label, role, content, fault, status in invalid:
        manifest, pin, pins = installation(output, label, names, catalog, image, role, content, fault)
        stock = original(binary, manifest, pin)
        role_path = manifest.parent / names[role]
        expect = pin if role == 0 else pins[names[role]]
        observed, actions = candidate.drive(role, role_path, expect.encode(), catalog if role == 1 else b"")
        if status:
            assert observed["status"] == status and observed["error"] == stock["error"], (label, observed, stock)
            assert all(row["action"] not in (7, 8, 9, 10, 11, 12) for row in actions)
            if status == 1:
                assert f"(os error {observed['errno']})" in stock["chain"]
        else:
            assert observed == stock["images"][names[role]]
        results.append(dict(label=label, result=observed, effects=actions))
    return results


def fault_controls(output, candidate, image):
    rows = []
    for label, action, expected, return_value in (
        ("open-eintr", 1, 0, -errno.EINTR), ("read-eintr", 4, 0, -errno.EINTR),
        ("write-eintr", 8, 0, -errno.EINTR), ("read-failure", 4, 4, -errno.EIO),
        ("memfd-failure", 7, 9, -errno.EMFILE), ("write-failure", 8, 10, -errno.ENOSPC),
        ("mode-failure", 9, 11, -errno.EPERM), ("seal-failure", 10, 12, -errno.EPERM),
        ("rewind-failure", 11, 13, -errno.ESPIPE), ("zero-write", 8, 14, 0),
        ("short-read", 4, 0, None), ("short-write", 8, 0, None),
        ("truncate-after-stat", 2, 5, None), ("grow-after-stat", 2, 5, None),
        ("foreign-uid", 2, 3, None),
    ):
        path = output / label
        path.write_bytes(image)
        fired = False

        def control(current, phase, frame, note):
            nonlocal fired
            if fired or current != action:
                return False
            if return_value is not None and phase == "before":
                fired = True
                frame[8] = return_value & NO_FD
                note["control"] = label
                return True
            if label in ("short-read", "short-write") and phase == "before":
                frame[5] = 3
                return False
            if return_value is None and phase == "after":
                fired = True
                note["control"] = label
                if label == "truncate-after-stat":
                    path.write_bytes(image[:-1])
                elif label == "grow-after-stat":
                    path.write_bytes(image + b"!")
                elif label == "foreign-uid":
                    frame[9] = (frame[9] & 0xFFFFFFFF) | ((os.geteuid() + 1) << 32)
            return False

        observed, actions = candidate.drive(2, path, sha(image).encode(), control=control)
        assert fired and observed.get("status", 0) == expected, (label, observed, actions)
        if expected in (10, 11, 12, 13, 14):
            assert actions[-1]["action"] == 12
        elif expected and expected != 9:
            assert actions[-1]["action"] == 5
        rows.append(dict(label=label, result=observed, effects=actions))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "native", "carrier", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir()
    runtime = args.runtime.resolve(strict=True)
    prefix = runtime / "authoring/public_process_v1/staged/public_process_controller_role_file_v1"
    receipt = json.loads(prefix.with_name(prefix.name + "_composition.json").read_bytes())
    catalog = (runtime / "src/mcp/hia_tool_catalog.json").read_bytes()
    assert sha(catalog) == receipt["runtime_references"]["src/mcp/hia_tool_catalog.json"]
    stock, source = oracle(runtime, args.output, receipt["runtime_references"])
    runner = Candidate(runtime, args.output, args.native, args.carrier)
    runner.abi_controls()
    elf = executable(args.output)
    differential = cases(args.output, runner, stock, receipt["role_order"], catalog, elf)
    controls = fault_controls(args.output, runner, elf)
    result = dict(status="PASS", differential=differential, mechanical_fault_controls=controls,
                  original_source_sha256=source, original_binary_sha256=sha(stock.read_bytes()),
                  elf_fixture_sha256=sha(elf), bridge_sha256=sha(runner.bridge_path.read_bytes()),
                  construction_sha256=sha((args.native / "CONSTRUCTION.json").read_bytes()),
                  public_route_qualified=False)
    (args.output / "QUALIFICATION.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(f"{len(differential)} original release comparisons; {len(controls)} effect controls; 6 ABI controls")


if __name__ == "__main__":
    main()
