#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the native sealed-role cache with the original Rust on real FDs."""

import argparse
from contextlib import contextmanager, ExitStack
import ctypes
import errno
import fcntl
import json
import mmap
import os
from pathlib import Path
import subprocess
import tomllib

from qualify_admission import fixture, profile, request
from qualify_binding import exact_item, pack, sha, word
from qualify_preflight import load_images


NAMES = ("hia-job-entry", "hia-job-submit", "hia-job-observation", "hia-job-cancel", "hia-job-launch",
         "hia-worker-prepare", "hia-job-receipt", "hia-job-supervisor")
LIMITS = (2 << 20, 4 << 20, 2 << 20, 1 << 20, 1 << 20, 1 << 20, 1 << 20, 1 << 20)
SEALS = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
CALL = 0xFFFFFFF0
GROW = 0xFFFFFFD0
INVALID = 0xFFFFFFFF
SHORT = 0xFFFFFFFE
DATA = 8192
WORDS = ctypes.c_uint64 * 11

RUST = r'''
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs::File, io::{self, Read}, os::fd::{FromRawFd, OwnedFd},
          os::unix::fs::FileExt, sync::{Arc, OnceLock}};

struct Release {
    supervisor_protocol: u8,
    images: BTreeMap<&'static str, File>,
    native_artifacts: BTreeMap<&'static str, NativeJobArtifact>,
}
const NAMES: [&str; 8] = ["hia-job-entry", "hia-job-submit", "hia-job-observation", "hia-job-cancel",
    "hia-job-launch", "hia-worker-prepare", "hia-job-receipt", "hia-job-supervisor"];
const WORKER_PREPARE: &str = NAMES[5];
const JOB_RECEIPT: &str = NAMES[6];
const JOB_SUPERVISOR: &str = NAMES[7];
static RELEASE: OnceLock<Release> = OnceLock::new();
mod hia_contract {
    use super::*;
    CONTRACT_SHA
}
impl Release {
    CAPTURE_METHODS
}

fn once(action: u64, role: &str, pin: &str) -> Result<Value> {
    Ok(match action {
        1 => json!({"release":has_native_job_transport()}),
        2 => json!({"pin":native_job_artifact_sha256(role)?}),
        3 => {
            let bytes = native_job_artifact(role, pin)?;
            let shared = native_job_artifact(role, pin)?;
            ensure!(Arc::ptr_eq(&bytes, &shared), "original cache allocation not reused");
            json!({"bytes":bytes.len(),"sha256":hia_contract::sha256(&bytes)})
        },
        _ => anyhow::bail!("invalid oracle action"),
    })
}

fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    let input: Value = serde_json::from_str(&input).unwrap();
    let role = NAMES[input["role"].as_u64().unwrap() as usize];
    let protocol = input["protocol"].as_u64().unwrap() as u8;
    if protocol != 0 {
        let mut release = Release { supervisor_protocol: protocol, images: BTreeMap::new(),
            native_artifacts: BTreeMap::new() };
        if let Some(fd) = input["fd"].as_i64() {
            let own = unsafe { OwnedFd::from_raw_fd(fd.try_into().unwrap()) };
            release.images.insert(role, File::from(own));
        }
        if let Some(pin) = input["installed"].as_str() {
            release.native_artifacts.insert(role, NativeJobArtifact {
                sha256: pin.into(), bytes: OnceLock::new(),
            });
        }
        assert!(RELEASE.set(release).is_ok());
    }
    let result = once(input["action"].as_u64().unwrap(), role, input["expected"].as_str().unwrap());
    println!("{}", result.unwrap_or_else(|e| json!({"error":e.to_string()})));
}
'''


def oracle(runtime, output):
    releases = (runtime / "src/mcp/hia_controller_release.rs").read_text()
    contracts = (runtime / "src/mcp/hia_contract.rs").read_text()
    assert sha(releases.encode()) == "4cdd185f8903e6a3cd7262c41fdf77d079b2fcdd88ece9fdb65bdb590bb15df0"
    assert sha(contracts.encode()) == "6e1995f70190b81a63ece083127193c602043288af89eb838e37cbc9588a0bcf"
    start = releases.index("\n\tfn native_job_pin(")
    end = releases.index("\n}\n\nfn native_job_limit", start)
    fragments = [
        exact_item(releases, "struct NativeJobArtifact {"),
        exact_item(releases, "const NATIVE_JOB_ROLES:", "\n];"),
        exact_item(releases, "const NATIVE_JOB_HELPERS:", ";\n"),
        exact_item(releases, "fn native_job_limit("),
        exact_item(releases, '#[cfg(target_os = "linux")]\nfn verify_native_image_seals('),
        *(exact_item(releases, "pub(super) fn " + name + "(").replace("pub(super) ", "")
          for name in ("has_native_job_transport", "native_job_artifact_sha256", "native_job_artifact")),
    ]
    source = RUST.replace("CAPTURE_METHODS", releases[start:end]).replace(
        "CONTRACT_SHA", exact_item(contracts, "pub(super) fn sha256(")).encode()
    source += "\n".join(fragments).encode()
    src = output / "oracle/src"
    src.mkdir(parents=True)
    (src / "main.rs").write_bytes(source)
    lock = (runtime / "Cargo.lock").read_text()
    declared = tomllib.loads((runtime / "Cargo.toml").read_text())["dependencies"]
    pins = {(p["name"], p["version"], p.get("checksum")) for p in tomllib.loads(lock)["package"]}
    deps = []
    for name in ("anyhow", "serde_json", "libc", "sha2"):
        value = declared.get(name)
        if value is None and name == "libc":
            value = tomllib.loads((runtime / "Cargo.toml").read_text())["target"]['cfg(unix)']["dependencies"][name]
        value = value if isinstance(value, str) else value["version"]
        choices = [version for entry, version, _ in pins if entry == name and version.startswith(value)]
        assert len(choices) == 1, (name, value, choices)
        deps.append(f'{name} = "={choices[0]}"')
    (src.parent / "Cargo.toml").write_text('[package]\nname = "original-native-role-capture"\n'
        'version = "0.0.0"\nedition = "2024"\n[dependencies]\n' + "\n".join(deps) + "\n")
    (src.parent / "Cargo.lock").write_text(lock)
    with (output / "oracle-build.log").open("xb") as log:
        subprocess.run(["cargo", "+1.95.0", "metadata", "--offline", "--format-version", "1"],
                       cwd=src.parent, stdout=subprocess.DEVNULL, stderr=log, check=True)
        subset = tomllib.loads((src.parent / "Cargo.lock").read_text())["package"]
        assert all((p["name"], p["version"], p.get("checksum")) in pins for p in subset if "source" in p)
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked"],
                       cwd=src.parent, stdout=log, stderr=subprocess.STDOUT, check=True)
    return src.parent / "target/debug/original-native-role-capture", sha(source)


class RoleWorkspace:
    """Separate header and read-only data pages; queues can retain the mapping."""

    def __init__(self, limit):
        self.size = DATA + limit
        self.memory = mmap.mmap(-1, self.size + mmap.PAGESIZE * 2, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
        self.start = ctypes.addressof(ctypes.c_char.from_buffer(self.memory))
        self.address = self.start + mmap.PAGESIZE
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        for position in (self.start, self.address + self.size):
            assert self.libc.mprotect(position, mmap.PAGESIZE, 0) == 0
        self.frame = WORDS.from_address(self.address + 256)

    def check(self):
        assert self.address % mmap.PAGESIZE == 0

    def readonly(self, extent):
        data = self.address + DATA
        for row in Path("/proc/self/maps").read_text().splitlines():
            bounds, permissions, *_ = row.split()
            lower, upper = (int(value, 16) for value in bounds.split("-"))
            if lower <= data < upper:
                return upper >= data + extent and permissions.startswith("r--")
        return False

    def close(self):
        self.frame = None
        self.memory.close()


@contextmanager
def descriptor(data, seals=SEALS, *, path=None, writeonly=False):
    if path is not None:
        path.write_bytes(data)
    original = os.memfd_create("native-job-release-capture", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        with os.fdopen(os.dup(original), "wb", buffering=0) as stream:
            remaining = memoryview(path.read_bytes() if path is not None else data)
            while remaining:
                used = stream.write(remaining)
                assert used > 0
                remaining = remaining[used:]
        if seals:
            fcntl.fcntl(original, fcntl.F_ADD_SEALS, seals)
        selected = os.open(f"/proc/self/fd/{original}", os.O_WRONLY | os.O_CLOEXEC) if writeonly else original
        try:
            yield selected
        finally:
            if selected != original:
                os.close(selected)
    finally:
        os.close(original)


def private_wire(action=3, role=0, protocol=26, epoch=1, fd=None, installed=None, expected=""):
    flags = int(installed is not None) + 2 * int(fd is not None)
    return b"PJSCQ001" + pack(action, role, protocol, epoch, flags) + (
        installed.encode() if installed is not None else bytes(64)) + (expected.encode() if expected else bytes(64))


def decode(reply, ws):
    assert reply[:8] == b"PJNRR001" and word(reply, 32) == len(reply) - 40, reply[:80]
    if word(reply, 8) == 1:
        return {"error": reply[40:].decode()}
    assert word(reply, 8) == 0
    action = word(reply, 16)
    if action == 1:
        return {"release": bool(word(reply, 40))}
    if action == 2:
        return {"pin": reply[40:].decode()}
    assert action == 3 and len(reply) == 40
    extent = word(ctypes.string_at(ws.address, 48), 32)
    assert extent > 0 and word(ctypes.string_at(ws.address, 48), 24) == 7
    assert ws.readonly(extent)
    return {"bytes": extent, "sha256": sha(ctypes.string_at(ws.address + DATA, extent))}


class Candidate:
    def __init__(self, carrier, images, bridge):
        self.carrier, self.images = carrier, images
        self.library = ctypes.CDLL(str(bridge))
        self.bridge = self.library.runtime_observation_capture_effect
        self.bridge.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_int64, ctypes.c_void_p, ctypes.c_void_p]
        self.bridge.restype = ctypes.c_uint32

    def drive(self, wire, workspace, fd=None, *, interrupt=False, partial=False, stat_error=False, corrupt=False):
        output = self.carrier.Guarded(176)
        calls = []
        for _ in range(14):
            code = self.images["capture"].call(wire, output, workspace)
            if code != CALL:
                assert code <= output.size, (hex(code), calls)
                return ctypes.string_at(output.address, code), calls
            frame = workspace.frame
            assert ctypes.string_at(workspace.address + 256, 8) == b"PJSCX001"
            seq, action, offset, size, arg = frame[1:6]
            assert not calls or seq == calls[-1]["sequence"] + 1
            row = {"sequence": seq,"action": action,"offset": offset,"size": size,"argument": arg}
            injected = False
            if action == 3 and interrupt:
                frame[8], interrupt, injected = (1 << 64) - errno.EINTR, False, True
                row["control"] = "eintr"
            elif action == 3 and partial:
                first = os.pread(fd, size // 2, arg)
                assert 0 < len(first) < size
                ctypes.memmove(workspace.address + offset, first, len(first))
                frame[8], partial, injected = len(first), False, True
                row["control"] = "short-result-from-real-pread"
            elif action == 2 and stat_error:
                frame[8], stat_error, injected = (1 << 64) - errno.EIO, False, True
                row["control"] = "injected-stat-eio"
            if injected:
                ctypes.memmove(workspace.address + 256, b"PJSCA001", 8)
            else:
                args = (workspace.address, workspace.size, fd if fd is not None else -1,
                        self.images["sha256"]._address, self.images["errno"]._address)
                assert self.bridge(*args) == 0
                assert self.bridge(*args) == INVALID, "an ACK must not repeat a syscall"
            row.update(result=frame[8], extra=frame[9])
            calls.append(row)
            if corrupt:
                frame[1] += 1
                assert self.images["capture"].call(wire, output, workspace) == INVALID
                frame[1] -= 1
                frame[3] += 1
                assert self.images["capture"].call(wire, output, workspace) == INVALID
                frame[3] -= 1
                corrupt = False
        raise AssertionError(("capture policy did not finish", calls))


def compare(candidate, rust, name, row, *, controls=None, repeat=False):
    args = dict(row)
    fd = args.get("fd")
    role = args.get("role", 0)
    wire = private_wire(**args)
    rust_args = {"role": 0, "action": 3, "protocol": 26, "expected": "", **args}
    old = subprocess.run([str(rust)], input=json.dumps(rust_args).encode(), stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, pass_fds=(() if fd is None else (fd,)), timeout=60, check=True)
    assert not old.stderr
    expected = json.loads(old.stdout)
    workspace = RoleWorkspace(LIMITS[role])
    try:
        reply, actions = candidate.drive(wire, workspace, fd, **(controls or {}))
        result = decode(reply, workspace)
        if not (controls or {}).get("stat_error"):
            assert result == expected, (name, result, expected, actions)
        else:
            assert result == {"error": "Input/output error (os error 5)"} and actions[-1]["action"] == 6, actions
        if repeat:
            assert "bytes" in result
            bytes_again, calls_again = candidate.drive(wire, workspace)
            assert bytes_again == reply and not calls_again, (name, calls_again)
            retired_fd = private_wire(**(args | {"fd": None}))
            assert candidate.drive(retired_fd, workspace) == (reply, [])
            foreign_epoch = private_wire(**(args | {"epoch": 2}))
            out = candidate.carrier.Guarded(176)
            assert candidate.images["capture"].call(foreign_epoch, out, workspace) == INVALID
            assert decode(bytes_again, workspace) == result
        return {"case": name,"actual": result,"original": expected,"effects": actions,
                "reused_immutable_mapping": repeat,"synthetic_boundary_fault": controls or {} }
    finally:
        workspace.close()


def data_for(role, size):
    return (bytes(range(256)) * (size // 256) + bytes(range(size % 256))).replace(b"\0", bytes([role]), 1)


def composed(candidate, fault=None):
    profile_row = fixture("complete-profile-with-real-store", prepare=True)
    owned = {}
    with ExitStack() as stack:
        for role, entry in enumerate(profile_row["configured"].values()):
            raw = data_for(role, 1024)
            installed = sha(raw)
            entry["pin"] = "f" * 64 if fault == "pin" and role == 4 else installed
            fd = stack.enter_context(descriptor(raw, 0 if fault == "seals" and role == 4 else SEALS))
            workspace = RoleWorkspace(LIMITS[role])
            stack.callback(workspace.close)
            owned[role] = (fd, installed, workspace)
        capsule = profile(profile_row)
        effect_log = []
        reply = b""
        output, scratch = candidate.carrier.Guarded(512), candidate.carrier.Guarded(4096)
        for phase in range(12):
            code = candidate.images["admission"].call(request(profile_row, capsule, phase, reply), output, scratch)
            assert 48 <= code <= output.size
            ans = ctypes.string_at(output.address, code)
            assert ans[:8] == b"PJNAR001"
            action, role = word(ans, 8), word(ans, 16)
            if action in (4, 5):
                assert action == (5 if fault else 4) and phase == (6 if fault == "pin" else 11)
                sequence = [(1, 0)] + [(2, n) for n in range(5)]
                if fault != "pin":
                    sequence += [(3, n) for n in range(5)]
                assert [item[:2] for item in effect_log] == sequence
                assert all(not effects for a, _, effects in effect_log if a != 3)
                if fault == "seals":
                    assert ans[48:] == b"native job image has not retained all immutability seals"
                    assert [item["action"] for item in effect_log[-1][2]] == [1]
                if fault == "pin":
                    assert ans[48:] == b"native job artifact hia-job-launch differs from the configured identity"
                return {"final_role_fault": fault,"admission_action": action,"effects": effect_log}
            fd, pin, ws = owned[role]
            fields = dict(action=action, role=role, fd=fd, installed=pin)
            if action == 1:
                fields = dict(action=1)
            elif action == 3:
                fields["expected"] = ans[48:].decode()
            reply, effects = candidate.drive(private_wire(**fields), ws, fd)
            effect_log.append((action, role, effects))
    raise AssertionError("no final admission action")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "carrier", "bridge", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    a.output.mkdir()
    rust, original_source = oracle(a.runtime, a.output)
    carrier, images = load_images(a.build, a.carrier)
    states = []
    candidate = Candidate(carrier, images, a.bridge)
    before_fds = len(os.listdir("/proc/self/fd"))
    try:
        for protocol in (0, 25, 26):
            for action in (1, 2):
                states.append(compare(candidate, rust, f"protocol-{protocol}-action-{action}",
                                      dict(action=action,protocol=protocol,epoch=int(protocol != 0))))
        raw = data_for(0, 91)
        pin = sha(raw)
        for entry, flags, bound in (("no-role", None, pin), ("no-fd", pin, pin), ("pin-before-fd", pin, "f" * 64)):
            states.append(compare(candidate, rust, entry, dict(installed=flags, expected=bound)))
        for role, limit in enumerate(LIMITS):
            for size in (1, limit, limit + 1):
                raw = data_for(role, size)
                with descriptor(raw) as fd:
                    digest = sha(raw)
                    states.append(compare(candidate, rust, f"role-{role}-bytes-{size}",
                        dict(role=role,fd=fd,installed=digest,expected=digest), repeat=size <= limit))
        raw = data_for(3, 4441)
        for name, raw, flags, missing, writeonly in (
            ("empty-sealed", b"", SEALS, False, False),
            ("unsealed-with-wrong-bytes", raw, 0, True, False),
            ("future-write-is-not-write-seal", raw, 16 | (SEALS & ~fcntl.F_SEAL_WRITE), False, False),
            ("digest-after-read", raw, SEALS, True, False),
            ("actual-pread-ebadf", raw, SEALS, False, True),
        ):
            with descriptor(raw, flags, writeonly=writeonly) as fd:
                pin = "f" * 64 if missing else sha(raw)
                states.append(compare(candidate, rust, name, dict(role=3,fd=fd,installed=pin,expected=pin)))
        pin = sha(raw)
        physical = a.output / "installed-role-before-replacement"
        with descriptor(raw, path=physical) as fd:
            replacement = a.output / "replacement"
            replacement.write_bytes(b"a path is not trusted custody")
            replacement.replace(physical)
            row = dict(role=3,fd=fd,installed=pin,expected=pin)
            states.append(compare(candidate, rust, "installed-path-replaced-short-pread-and-interrupt", row,
                                  controls=dict(partial=True, interrupt=True, corrupt=True), repeat=True))
            states.append(compare(candidate, rust, "fstat-eio-mechanical-boundary", row, controls=dict(stat_error=True)))
        admissions = [composed(candidate, fault) for fault in (None, "seals", "pin")]
        output, short = carrier.Guarded(176), carrier.Guarded(8192)
        assert images["capture"].call(private_wire(installed=pin, expected=pin), output, short) == GROW
        assert ctypes.string_at(short.address, 8) == bytes(8)
        ws = RoleWorkspace(LIMITS[0])
        try:
            assert images["capture"].call(private_wire(installed=pin, expected=pin), carrier.Guarded(40), ws) == SHORT
            assert not any(ws.frame)
        finally:
            ws.close()
        assert before_fds == len(os.listdir("/proc/self/fd"))
        result = {"status":"PASS","cases":states,"composed_admissions":admissions,
                  "native_construction_sha256":sha((a.build / "CONSTRUCTION.json").read_bytes()),
                  "bridge_sha256":sha(a.bridge.read_bytes()),"original_source_sha256":original_source,
                  "original_binary_sha256":sha(rust.read_bytes()),"no_descriptor_leak":True,
                  "public_route_qualified":False,"startup_release_manifest_qualified":False}
        (a.output / "RESULT.json").write_text(json.dumps(result,indent=2,sort_keys=True) + "\n")
        print(f"PASS: {len(states)} sealed capture cases and {len(admissions)} real admission chains", flush=True)
    finally:
        for image in images.values():
            image.close()


if __name__ == "__main__":
    main()
