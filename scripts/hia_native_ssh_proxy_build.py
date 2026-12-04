#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build a source-bound static HIA SSH proxy artifact, without installing it."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
CAPSULE = "hepta-ssh-fdpass"
# Same compiler generation admitted by the default public Runtime build.
B3_SHA256 = "bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
MODULES = {
    "policy": "module.image.bin",
    "inventory": "ssh_proxy_inventory.image.bin",
    "diagnostics": "ssh_proxy_diagnostics.image.bin",
}
SOURCES = (
    "scripts/hia_native_ssh_proxy_build.py",
    "scripts/hia_native_build.py",
    "native/ssh_proxy_fdpass_linux.c",
    "native/ssh_proxy_fdpass_linux.S",
    *(f"native/ssh_proxy_{name}.hepta" for name in MODULES),
)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args], timeout=30)


def source_snapshot(commit):
    if git("rev-parse", "HEAD").decode().strip() != commit:
        raise ValueError("checkout does not match the full Runtime commit")
    tree = git("rev-parse", commit + "^{tree}").decode().strip()
    sources, snapshots = {}, {}
    for entry in git("ls-tree", "-rz", commit, "--", *SOURCES).split(b"\0")[:-1]:
        metadata, name = entry.split(b"\t", 1)
        mode, kind, oid = metadata.decode().split()
        relative = name.decode()
        path = ROOT / relative
        info = path.lstat()
        if (kind != "blob" or mode not in ("100644", "100755") or not stat.S_ISREG(info.st_mode)
                or path.resolve() != path or bool(info.st_mode & 0o111) != (mode == "100755")):
            raise ValueError(f"not an ordinary tracked build input: {relative}")
        data = git("cat-file", "blob", oid)
        if path.read_bytes() != data:
            raise ValueError(f"working bytes differ from pinned Runtime source: {relative}")
        sources[relative] = {"git_blob": oid, "mode": mode, "bytes": len(data), "sha256": digest(data)}
        snapshots[relative] = data
    if set(sources) != set(SOURCES):
        raise ValueError("incomplete SSH proxy build source")
    return {"commit": commit, "tree": tree, "files": sources}, snapshots


class BuildCancelled(BaseException):
    def __init__(self, signum):
        self.signum = signum


class Cancellation:
    def __init__(self):
        self.signum = None
        self.deferred = False

    def request(self, signum, _frame):
        if self.signum is None:
            self.signum = signum
            if not self.deferred:
                raise BuildCancelled(signum)

    @contextmanager
    def register_child(self):
        # Popen may have forked before returning its handle. On interruption
        # during that interval, acquire the handle before unwinding.
        self.deferred = True
        try:
            yield
        finally:
            self.deferred = False
            if self.signum is not None:
                raise BuildCancelled(self.signum)


def command(work, label, argv, timeout, cancellation):
    env = dict(os.environ, LC_ALL="C")
    started = time.monotonic_ns()
    receipt = {"argv": argv, "timeout_seconds": timeout, "pid": None, "returncode": None,
               "timed_out": False, "cancel_signal": None}
    child = None
    with (work / (label + ".stdout")).open("xb") as stdout, (work / (label + ".stderr")).open("xb") as stderr:
        try:
            try:
                with cancellation.register_child():
                    child = subprocess.Popen(argv, cwd=work, stdin=subprocess.DEVNULL, stdout=stdout,
                                             stderr=stderr, env=env, start_new_session=True)
                    receipt["pid"] = child.pid
                receipt["returncode"] = child.wait(timeout=timeout)
            except BaseException as failure:
                receipt["timed_out"] = isinstance(failure, subprocess.TimeoutExpired)
                if isinstance(failure, BuildCancelled):
                    receipt["cancel_signal"] = failure.signum
                if child is not None and child.returncode is None:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    child.wait()
                if child is not None:
                    receipt["returncode"] = child.returncode
                raise
            if receipt["returncode"] != 0:
                raise subprocess.CalledProcessError(receipt["returncode"], argv)
        finally:
            receipt["elapsed_ns"] = time.monotonic_ns() - started
            (work / (label + ".json")).write_text(json.dumps(receipt, indent=2) + "\n")
    return (work / (label + ".stdout")).read_text()


def check_elf(raw, symbols, images):
    """Bind each hidden entry to the exact flat image inside executable memory."""
    if raw[:7] != b"\x7fELF\x02\x01\x01" or len(raw) < 64:
        raise ValueError("capsule is not ELF64 little endian")
    kind, machine, _, entry, table, _, _, _, stride, count, *_ = struct.unpack_from("<HHIQQQIHHHHHH", raw, 16)
    if (kind, machine, stride) != (2, 62, 56) or not count or table + stride * count > len(raw):
        raise ValueError("capsule is not a Linux x86-64 executable")
    executable, stack = [], []
    for index in range(count):
        ptype, flags, offset, address, _, size, memory, _ = struct.unpack_from("<IIQQQQQQ", raw, table + index * stride)
        if ptype in (2, 3) or offset + size > len(raw):
            raise ValueError("capsule has a dynamic loader or truncated segment")
        if ptype == 0x6474E551:
            stack.append(flags)
        if ptype == 1 and flags & 1:
            if flags != 5 or memory < size:
                raise ValueError("capsule code is not read/execute-only")
            executable.append((address, address + size, offset))
    if stack != [6] or not any(start <= entry < end for start, end, _ in executable):
        raise ValueError("capsule stack or entry mapping is invalid")
    results = {}
    for name, data in images.items():
        symbol = f"hepta_ssh_proxy_{name}"
        rows = [line.split() for line in symbols.splitlines() if line.rstrip().endswith(" " + symbol)]
        if len(rows) != 1 or rows[0][3:6] != ["FUNC", "GLOBAL", "HIDDEN"]:
            raise ValueError(f"invalid capsule symbol: {symbol}")
        address, size = int(rows[0][1], 16), int(rows[0][2], 0)
        offsets = [offset + address - start for start, end, offset in executable
                   if start <= address and address + size <= end]
        if len(offsets) != 1 or size != len(data) or raw[offsets[0]:offsets[0] + size] != data:
            raise ValueError(f"capsule does not contain exact executable bytes: {symbol}")
        results[name] = {"symbol": symbol, "file_offset": offsets[0], "bytes": size}
    return results


def fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def build(args, cancellation):
    identity, snapshots = source_snapshot(args.runtime_commit)
    sys.path.insert(0, str(ROOT / "scripts"))
    from hia_native_build import NativeBuild, json_bytes, write_new

    output = args.output.absolute()
    output.mkdir(mode=0o700)
    work = output / "build"
    work.mkdir(mode=0o700)
    link = work / "link"
    link.mkdir(mode=0o700)
    builder = NativeBuild(args.hepta, work)
    if digest(builder.bootstrap().read_bytes()) != B3_SHA256:
        raise ValueError("native compiler generation is not the admitted B3")

    images, members = {}, {}
    for name, include in MODULES.items():
        source = f"ssh_proxy_{name}.hepta"
        write_new(link / source, snapshots["native/" + source])
        record = builder.compile(f"ssh-proxy-{name}", link / source, standalone=None)
        manifest = json.loads(record.read_bytes())
        image = (record.parent / "module.image.bin").read_bytes()
        if (digest(image) != manifest["image_sha256"] or manifest["compiler_sha256"] != B3_SHA256
                or manifest["source_sha256"] != identity["files"]["native/" + source]["sha256"]):
            raise ValueError(f"native module receipt differs: {name}")
        images[name] = image
        members[name] = {"manifest": str(record.relative_to(output)), "manifest_sha256": digest(record.read_bytes()),
                         "source_sha256": manifest["source_sha256"], "image_sha256": manifest["image_sha256"]}
        write_new(link / include, image)
    for source in ("ssh_proxy_fdpass_linux.c", "ssh_proxy_fdpass_linux.S"):
        write_new(link / source, snapshots["native/" + source])
    cc_version = command(link, "cc-version", ["cc", "--version"], 10, cancellation).splitlines()[0]
    readelf_version = command(link, "readelf-version", ["readelf", "--version"], 10, cancellation).splitlines()[0]
    argv = ["cc", "-static", "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", "-Wformat=2",
            "-fstack-protector-strong", "-D_FORTIFY_SOURCE=3", "-Wl,-z,noexecstack",
            "-o", CAPSULE, "ssh_proxy_fdpass_linux.c", "ssh_proxy_fdpass_linux.S"]
    command(link, "link", argv, 60, cancellation)
    symbols = command(link, "inspect", ["readelf", "-W", "-h", "-l", "-s", CAPSULE], 10, cancellation)
    raw = (link / CAPSULE).read_bytes()
    entries = check_elf(raw, symbols, images)
    if source_snapshot(args.runtime_commit)[0] != identity:
        raise ValueError("Runtime build input changed before publication")

    artifact = {
        "schema": "hepta.runtime.ssh-proxy-capsule.v1",
        "scope": "development_fixed_point_build_only",
        "target": "linux-x86_64",
        "runtime": identity,
        "compiler": {"commit": builder.identity["commit"], "tree": builder.identity["tree"], "b3_sha256": B3_SHA256},
        "modules": members,
        "embedded_entries": entries,
        "link": {"argv": argv, "cc_version": cc_version, "readelf_version": readelf_version},
        "capsule": {"name": CAPSULE, "bytes": len(raw), "sha256": digest(raw), "mode": "0500"},
    }
    # A fresh, private output root is the build's reservation. Stage both
    # files before exposing the directory; failed builds retain only evidence.
    pending = work / "artifact"
    pending.mkdir(mode=0o700)
    write_new(pending / CAPSULE, raw, 0o500)
    if stat.S_IMODE((pending / CAPSULE).stat().st_mode) != 0o500:
        raise ValueError("filesystem or umask did not preserve capsule mode 0500")
    document = json_bytes(artifact)
    write_new(pending / "manifest.json", document)
    write_new(pending / "SHA256SUMS", (f"{digest(raw)}  {CAPSULE}\n{digest(document)}  manifest.json\n").encode())
    fsync_directory(pending)
    pending.rename(output / "artifact")
    fsync_directory(work)
    fsync_directory(output)
    fsync_directory(output.parent)
    return output / "artifact" / "manifest.json", digest(document)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-commit", required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    cancellation = Cancellation()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, cancellation.request)
    try:
        manifest, sha = build(args, cancellation)
    except BuildCancelled as failure:
        print(f"SSH proxy build interrupted by signal {failure.signum}", file=sys.stderr)
        return 128 + failure.signum
    print(json.dumps({"manifest": str(manifest), "manifest_sha256": sha}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
