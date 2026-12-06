#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fresh native file/resolver construction; retain both complete original gates."""
import argparse
import ast
import copy
import ctypes
import errno
import hashlib
import json
import mmap
import os
from pathlib import Path
import random
import re
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import sys
import time
import traceback
from types import ModuleType, SimpleNamespace

P = "authoring/public_process_v1/"
T = "tests/hia_native/public_process_observation/"
SUPPORT_SHA = "834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
ORIGINAL_BUILDER_SHA = "aff630631b35cac6835ef66798e733f66c3077eb3b158961dc6a073521ef4649"
REFERENCE = {
    "author_pool_profile_policy.py": "e6b5ef2a6ebc8e1436747b6901cc9dc61186dd10dbd948f8376dd173c8d9e8bb",
    "pool_profile_policy.pseudo": "e06dfc93f19006e714ffc6dea67c9419889d4ed8863e32c26081d12d45e55826",
    "author_pool_profile_file.py": "e7494379845b1f7931d4f48c8b0f9b49e74369e23393930a023cd094369af598",
    "pool_profile_file.pseudo": "4bce2512ee7d2cafe87a457be4e48f58d09e5929ca3d3c4aa5dd7c1f2fdddd18",
    "author_pool_system_resolution.py": "c132798a0ad917bda00925b91eba797ff47b00e6d1db909e3c7061899f4269d7",
    "pool_system_resolution.pseudo": "6e434dcbf1f6d0e9e20c983879d3d4d49d9c611ac46d326d7afed84fe8665ae4",
    "qualify_pool_profile_file.py": "ca3a965d9bf9ecfb997e3d9c602a0363bad1a7077cc3fef45aad0866e2dfca09",
    "qualify_pool_profile_policy.py": "26c0f5d1cfc81651549342226ad97ba4a783272957d27906e190fad23ca9c034",
    "qualify_pool_system_resolution.py": "b503068fc73e16ef36959857431a8a7f6c7357b0f75a794fca2abff4f1be7c3f",
    "pool_profile_original_bridge.rs": "3d19c77307904df27c7084e7f81a5461dd42cf2b51ac7b0731fe37926c3be573",
    "pool_system_resolution_original_bridge.rs": "3545daebb03e3efd24d66d6c297aba4f41397f8bf7af9c6199ff6f9697e310ce",
    "statx_availability_native_bridge.S": "c35da90361e0658f5a53959f0b4aeea03d4a3a8770e10b75afd8e490f46bab1a",
    "statx_metadata_native_bridge.S": "05bc2608466ac86c3ca547240eeaedc213f28d3c5a0d29270cedf49faf929f5e",
}


def complete_declarations(text):
    """Remove only import execution and __main__; all declarations stay whole."""
    lines = text.splitlines(keepends=True)
    selected = []
    for node in ast.parse(text).body:
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.FunctionDef, ast.ClassDef)):
            selected.append("".join(lines[node.lineno - 1:node.end_lineno]))
    return "\n\n".join(selected)


def physical_tree(root):
    """Original mutable fixtures include intentional links, FIFOs and sockets."""
    rows = {}
    pending = [root]
    while pending:
        directory = pending.pop()
        for entry in sorted(os.scandir(directory), key=lambda v: v.name):
            path = Path(entry.path)
            info = path.lstat()
            row = {name: getattr(info, name) for name in
                ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid", "st_size", "st_mtime_ns", "st_ctime_ns")}
            if stat.S_ISLNK(info.st_mode):
                row["link"] = os.readlink(path)
            elif stat.S_ISDIR(info.st_mode):
                pending.append(path)
            elif stat.S_ISREG(info.st_mode):
                data = path.read_bytes()
                row["sha256"] = hashlib.sha256(data).hexdigest()
            after = path.lstat()
            assert all(getattr(after, name) == value for name, value in row.items() if name.startswith("st_")), path
            rows[str(path.relative_to(root))] = row
    return rows


def assembly_text(raw):
    text = raw.decode()
    assert not re.search(r"^\s*\.(?:data|bss|comm|lcomm|tbss|tdata)\b", text, re.M)
    rows = []
    for line in text.splitlines(keepends=True):
        if re.match(r"^\s*\.section\s+\.rodata(?:\.|,|\s|$)", line):
            rows.append(dict(before=line, after="\t.section .text\n", index=len(rows)))
    # Record every exact substitution in order, including duplicate directives.
    result, changes = [], []
    for index, line in enumerate(text.splitlines(keepends=True)):
        if re.match(r"^\s*\.section\s+\.rodata(?:\.|,|\s|$)", line):
            result.append("\t.section .text\n")
            changes.append(dict(line=index, before=line, after=result[-1]))
        else:
            result.append(line)
    restored = result.copy()
    for row in changes:
        assert restored[row["line"]] == row["after"]
        restored[row["line"]] = row["before"]
    assert "".join(restored).encode() == raw
    return "".join(result).encode(), changes


def construct(a, support, guard, commands):
    for name, digest in REFERENCE.items():
        assert support.pin(guard.capture(a.reference / name))["sha256"] == digest, name
    source_files = ["pool_profile_native_support.h", "pool_profile_file_native_bridge.h",
        "pool_profile_file_native_bridge.c", "pool_system_resolution_native_bridge.h",
        "pool_system_resolution_native_bridge.c"]
    for name in source_files:
        guard.capture(a.source / name)
    authored = a.output / "authored"
    authored.mkdir()
    members = {}
    for domain, stem in (("pool_profile_policy", "pool_profile_policy"),
                         ("pool_profile_file", "pool_profile_file"),
                         ("pool_system_resolution", "pool_system_resolution")):
        author_path = a.reference / ("author_" + stem + ".py")
        author = support.module(domain + "_native_author", author_path, guard.capture(author_path))
        for name, digest in author.REFERENCES.items():
            assert support.pin(guard.capture(a.runtime / name))["sha256"] == digest, name
        first = author.derive(a.runtime, a.hepta)
        second = author.derive(a.runtime, a.hepta)
        assert first == second
        path = authored / (domain + ".hepta")
        path.write_bytes(first[0])
        path.with_suffix(".json").write_bytes(first[1])
        guard.capture(path)
        guard.capture(path.with_suffix(".json"))
        members[domain] = path
    members.update(pool_profile_sha_stream=a.hepta / "examples/hia_bootstrap/cold_sha256_stream.hepta",
        pool_profile_error_text=a.runtime / "native/public_process_original_errno_v1.hepta",
        pool_statx_metadata=a.runtime / (P + "staged/public_process_statx_metadata_v1.hepta"))
    compiler_path = a.runtime / "scripts/public_hia_service_compiler.py"
    module = support.module("pool_primitives_current_compiler", compiler_path, guard.capture(compiler_path))
    compiler = module.CurrentServiceCompiler(a.runtime, a.hepta, a.cold, a.output)
    components = {}
    for name, path in members.items():
        raw = guard.capture(path)
        manifest = compiler.compile(name, path)
        metadata = json.loads(guard.capture(manifest))
        assert guard.capture(manifest.parent / metadata["source"]) == raw
        image = guard.capture(manifest.parent / metadata["image"])
        assert metadata["source_sha256"] == support.pin(raw)["sha256"]
        assert metadata["image_sha256"] == support.pin(image)["sha256"]
        assert json.loads(guard.capture(manifest.parent / "build.json"))["compiler_dependency"] == compiler.identity
        guard.tree(manifest.parent)
        components[name] = dict(source=support.pin(raw), manifest=str(manifest.relative_to(a.output)),
            manifest_identity=support.pin(guard.capture(manifest)), image_identity=support.pin(image))
    tools = {name: Path(shutil.which(name)).resolve(strict=True) for name in ("cc", "as", "ld", "nm", "readelf", "objcopy")}
    for name, path in tools.items():
        guard.capture(path)
        commands.run("version-" + name, [path, "--version"], timeout=30)
    for name in ("cc1", "collect2"):
        raw = commands.run("actual-" + name, [tools["cc"], "-print-prog-name=" + name], timeout=30)
        guard.capture(Path(raw.decode().strip()).resolve(strict=True))
    cflags = ["-std=c11", "-O2", "-ffreestanding", "-fno-builtin", "-fPIC", "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-fno-ident", "-fno-tree-loop-distribute-patterns",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-function"]
    cfiles = [a.source / (stem + ".c") for stem in ("pool_profile_file_native_bridge", "pool_system_resolution_native_bridge")]
    for index, path in enumerate(cfiles):
        raw = commands.run("headers-" + str(index), [tools["cc"], "-M", "-MT", "hia_input", path], timeout=30)
        text = raw.decode().replace("\\\n", " ")
        assert text.startswith("hia_input:")
        for name in shlex.split(text.split(":", 1)[1]):
            guard.capture(Path(name).resolve(strict=True))
    libraries, translations, production = {}, {}, None
    for label, flags in (("production", []), ("observed", ["-DHIA_POOL_FILE_NATIVE_OBSERVED", "-DHIA_POOL_RESOLUTION_NATIVE_OBSERVED"])):
        area = a.output / label
        area.mkdir()
        objects, proofs = [], []
        for index, path in enumerate(cfiles):
            first, replay = area / (path.stem + ".compiler.s"), area / (path.stem + ".replay.s")
            for ordinal, out in enumerate((first, replay)):
                commands.run(label + "-compile-" + str(index) + "-" + str(ordinal),
                    [tools["cc"], *cflags, *flags, "-S", path, "-o", out], timeout=60)
                guard.capture(out)
            raw = guard.capture(first)
            assert raw == guard.capture(replay)
            text, changes = assembly_text(raw)
            source = area / (path.stem + ".S")
            source.write_bytes(text)
            guard.capture(source)
            obj = area / (path.stem + ".o")
            commands.run(label + "-assemble-" + str(index), [tools["as"], "--64", "-o", obj, source], timeout=30)
            guard.capture(obj)
            objects.append(obj)
            proofs.append(dict(c_source=support.pin(guard.capture(path)), compiler_output=support.pin(raw),
                assembly=support.pin(text), assembly_path=str(source), complete_source_replay=True,
                readonly_section_projection=changes, whole_projection_inverse=True))
        for index, name in enumerate(("statx_availability_native_bridge.S", "statx_metadata_native_bridge.S")):
            source = a.reference / name
            obj = area / (source.stem + ".o")
            commands.run(label + "-metadata-" + str(index), [tools["as"], "--64", "-o", obj, source], timeout=30)
            guard.capture(obj)
            objects.append(obj)
        elf = area / "pool-primitives.elf"
        commands.run(label + "-link-elf", [tools["ld"], "-nostdlib", "-static", "--no-dynamic-linker",
            "-z", "noexecstack", "-e", "runtime_pool_profile_file_run_native", "-Ttext=0x100000", "-o", elf, *objects], timeout=30)
        raw = guard.capture(elf)
        allocated = support.elf_domain(raw)
        headers = commands.run(label + "-headers", [tools["readelf"], "-lW", elf], timeout=30)
        relocs = commands.run(label + "-relocations", [tools["readelf"], "-rW", elf], timeout=30)
        undefined = commands.run(label + "-undefined", [tools["nm"], "-u", elf], timeout=30)
        assert b"INTERP" not in headers and b"RWE" not in headers and b"GNU_STACK" in headers
        assert b"There are no relocations" in relocs and not undefined
        # These two test-only SysV exports call the unchanged hidden anchor
        # implementation. They are absent from the production single-text ELF.
        adapter = area / "test-anchor-abi.S"
        adapter.write_text(".text\n" + "\n".join(
            ".globl pool_primitives_test_anchor_" + name + "\n"
            ".type pool_primitives_test_anchor_" + name + ",@function\n"
            "pool_primitives_test_anchor_" + name + ":\n"
            "    jmp hia_runtime_statx_native_" + name + "\n"
            ".size pool_primitives_test_anchor_" + name + ",.-pool_primitives_test_anchor_" + name
            for name in ("init", "load")) + "\n.section .note.GNU-stack,\"\",@progbits\n")
        guard.capture(adapter)
        adapter_object = area / "test-anchor-abi.o"
        commands.run(label + "-test-anchor-abi", [tools["as"], "--64", "-o", adapter_object, adapter], timeout=30)
        guard.capture(adapter_object)
        library = area / "pool-primitives.so"
        commands.run(label + "-link-library", [tools["ld"], "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", library, *objects, adapter_object], timeout=30)
        guard.capture(library)
        dyn = commands.run(label + "-library-dynamic", [tools["readelf"], "-dW", library], timeout=30)
        assert b"NEEDED" not in dyn
        assert not commands.run(label + "-library-undefined", [tools["nm"], "-u", library], timeout=30)
        libraries[label] = dict(path=str(library.relative_to(a.output)), **support.pin(guard.capture(library)))
        translations[label] = dict(c_sources=proofs, elf=support.pin(raw), allocated=allocated,
            no_libc_tls_writable_storage_or_unresolved_relocations=True)
    receipt = dict(status="PASS", public_route_qualified=False, components=components, carrier_libraries=libraries,
        source_inputs={name: support.pin(guard.capture(a.runtime / name)) for name in (
            "src/mcp/runtime/ssh_observation_profile.rs", "src/mcp/runtime/config.rs")},
        compiler_admission=support.pin(guard.capture(a.output / "COMPILER_ADMISSION.json")),
        translations=translations, private_explicit_single_process_anchor=True)
    support.write(a.output / "CONSTRUCTION.json", receipt)
    guard.capture(a.output / "CONSTRUCTION.json")
    compiler._recheck()
    return compiler, receipt


def original(a, domain, support, guard, commands):
    raw = guard.capture(a.original_build_support)
    assert support.pin(raw)["sha256"] == ORIGINAL_BUILDER_SHA
    text = support.selected_source(raw.decode(), ("original",))
    before = 'bridge = guard.capture(args.source / (T + "pool_profile_specification_original_bridge.rs"))'
    after = 'bridge = guard.capture(args.reference / BRIDGE_NAME)'
    assert text.count(before) == 1
    derived = text.replace(before, after)
    assert derived.replace(after, before) == text
    ns = dict(T=T, Path=Path, os=os, json=json, tomllib=__import__("tomllib"),
        BRIDGE_NAME="pool_profile_original_bridge.rs" if domain == "file" else "pool_system_resolution_original_bridge.rs")
    module = support.module("pool_" + domain + "_original_build", a.original_build_support, derived, ns)
    folder = a.output / ("original-" + domain)
    folder.mkdir()
    arguments = SimpleNamespace(runtime=a.runtime, reference=a.reference, output=folder, rust_toolchain=a.rust_toolchain)
    class ScopedCommands:
        def run(self, label, argv, **kwargs):
            return commands.run(domain + "-" + label, argv, **kwargs)
    binary, proof = module.original(arguments, guard, ScopedCommands(), support)
    report = dict(proof, exit_code=0, executable=dict(path=str(binary), **support.pin(guard.capture(binary))),
        source_inputs={name: support.pin(guard.capture(a.runtime / name)) for name in (
            "src/mcp/runtime/ssh_observation_profile.rs", "src/mcp/runtime/config.rs",
            T + "pool_profile_original_Cargo.toml", T + "pool_profile_original_Cargo.lock")},
        crate_sources={name: support.pin(guard.capture(folder / "original" / name)) for name in
            ("src/main.rs", "src/mcp/runtime/profile.rs", "Cargo.toml", "Cargo.lock")},
        reporting_bridge=dict(path=str(a.reference / ns["BRIDGE_NAME"]), **support.pin(guard.capture(a.reference / ns["BRIDGE_NAME"]))),
        builder_whole_function_inverse=True, builder_original_function=support.pin(text.encode()),
        builder_adaptation=support.pin(derived.encode()))
    path = folder / "BUILD.json"
    support.write(path, report)
    guard.capture(path)
    return binary, path, report


class Mapping(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("data", ctypes.c_void_p), ("mapped", ctypes.c_uint64), ("capacity", ctypes.c_uint64)]


class Result(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_void_p)] + [(name, ctypes.c_uint64) for name in
        ("extent", "effects", "c0", "c1", "c2", "c3", "live_handles")] + [
        ("allocation", Mapping), ("self", ctypes.c_uint64), ("magic", ctypes.c_uint64)]


class NewFiles(ctypes.Structure):
    _fields_ = [(name, ctypes.c_void_p) for name in ("file", "policy", "sha_stream", "error_text", "metadata")]


RAW_OPEN = ctypes.CFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int)
RAW_LINK = ctypes.CFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_uint64)


class RawSyscalls(ctypes.Structure):
    _fields_ = [("open", RAW_OPEN), ("readlink", RAW_LINK)]


class NativeABI:
    """Test-only representation adapter; every original assertion stays active."""
    def __init__(self, library, images, anchor, observer, syscalls, output, guard):
        self.lib, self.images, self.anchor = library, images, anchor
        self.observer, self.syscalls, self.output, self.guard = observer, syscalls, output, guard
        self.pending, self.rows = {}, []
        ptr, n = ctypes.c_void_p, ctypes.c_uint64
        for name, args in (
            ("runtime_pool_profile_file_run_native", [ptr, ptr, ptr, n, ptr, ptr]),
            ("runtime_pool_system_resolution_run_native", [ptr, ptr, ptr, n, ptr]),
            ("runtime_pool_profile_file_result_free_native", [ptr]),
            ("runtime_pool_system_resolution_result_free_native", [ptr])):
            f = getattr(library, name)
            f.argtypes, f.restype = args, n
        for name, args in (
            ("runtime_pool_profile_file_run_observed_native", [ptr, ptr, ptr, n, ptr, ptr, ptr, ptr]),
            ("runtime_pool_system_resolution_run_observed_native", [ptr, ptr, ptr, n, ptr, ptr, ptr, ptr, ptr])):
            if hasattr(library, name):
                f = getattr(library, name)
                f.argtypes, f.restype = args, n

    def hia_runtime_statx_global(self):
        # Explicit test startup capability. This is not a production global()
        # export: the actual new transport receives this same pointer directly.
        return ctypes.addressof(self.anchor)

    def hia_runtime_statx_load(self, cell, output):
        f = self.lib.pool_primitives_test_anchor_load
        f.argtypes, f.restype = [ctypes.c_void_p, ctypes.c_void_p], ctypes.c_uint64
        assert cell == ctypes.addressof(self.anchor)
        return f(cell, output)

    def finish(self, domain, old_out, result, code, wire, size):
        assert 0 <= code < 1 << 64
        key = ctypes.cast(old_out, ctypes.c_void_p).value
        assert key not in self.pending
        self.pending[key] = (domain, result)
        ctypes.memmove(old_out, ctypes.byref(result), 64)
        before = ctypes.string_at(wire, size)
        row = dict(domain=domain, transport_u64=code, input_bytes=size, input_sha256=hashlib.sha256(before).hexdigest())
        prefix = self.output / (domain + "-" + str(len(self.rows)))
        path = prefix.with_suffix(".request")
        path.write_bytes(before)
        self.guard.capture(path)
        if code == 0:
            body = ctypes.string_at(result.bytes, result.extent)
            path = prefix.with_suffix(".response")
            path.write_bytes(body)
            self.guard.capture(path)
            row.update(output_bytes=len(body), output_sha256=hashlib.sha256(body).hexdigest())
        else:
            assert result.bytes is None and result.extent == 0
        self.rows.append(row)
        if code == 0:
            return 0
        if code == 0xffffffff:
            ctypes.set_errno(errno.EPROTO)
            return -1
        assert (1 << 64) - 4095 <= code < (1 << 64)
        ctypes.set_errno((1 << 64) - code)
        return -1

    def file(self, images, wire, size, stop, out, callback=None, context=None):
        old = ctypes.cast(images, ctypes.POINTER(ctypes.c_void_p * 4)).contents
        actual = NewFiles(*old, self.images["pool_statx_metadata"]._address)
        result = Result()
        args = [ctypes.byref(actual), ctypes.byref(self.anchor), wire, size, stop, ctypes.byref(result)]
        if callback is None:
            code = self.lib.runtime_pool_profile_file_run_native(*args)
        else:
            code = self.lib.runtime_pool_profile_file_run_observed_native(*args, callback, context)
        return self.finish("file", out, result, code, wire, size)

    hia_pool_profile_file_run = file
    hia_pool_profile_file_run_observed = file

    def resolution(self, images, cell, wire, size, out, callback=None, context=None, syscalls=None, syscall_context=None):
        assert cell == ctypes.addressof(self.anchor)
        result = Result()
        args = [images, cell, wire, size, ctypes.byref(result)]
        if callback is None:
            code = self.lib.runtime_pool_system_resolution_run_native(*args)
        else:
            raw = None
            if syscalls is not None:
                old = ctypes.cast(syscalls, ctypes.POINTER(self.syscalls)).contents
                def opened(*args):
                    rc = old.openat_call(*args)
                    return rc if rc >= 0 else -ctypes.get_errno()
                def linked(*args):
                    rc = old.readlinkat_call(*args)
                    return rc if rc >= 0 else -ctypes.get_errno()
                opened_cb, linked_cb = RAW_OPEN(opened), RAW_LINK(linked)
                raw = RawSyscalls(opened_cb, linked_cb)
            code = self.lib.runtime_pool_system_resolution_run_observed_native(*args,
                callback, context, ctypes.byref(raw) if raw is not None else None, syscall_context)
        return self.finish("resolution", out, result, code, wire, size)

    hia_pool_system_resolution_run = resolution
    hia_pool_system_resolution_run_observed = resolution

    def release(self, old):
        key = ctypes.cast(old, ctypes.c_void_p).value
        domain, result = self.pending.pop(key)
        f = getattr(self.lib, "runtime_pool_" + ("profile_file" if domain == "file" else "system_resolution") + "_result_free_native")
        assert f(ctypes.byref(result)) == 0
        assert bytes(result) == bytes(ctypes.sizeof(Result))
        ctypes.memset(old, 0, 64)

    hia_pool_profile_file_result_free = release
    hia_pool_system_resolution_result_free = release


def qualify(a, support, guard, commands, receipt):
    reader, loader_proof = support.loader(a.runtime, guard)
    guard.capture(a.runtime / "scripts/hia_native_loader.py")
    images = reader.load_images(a.runtime, a.output)
    original_images = {name: ctypes.string_at(v._address, v._size) for name, v in images.items()}
    sp = a.runtime / (T + "qualify_controller_startup.py")
    original_support = support.selected_source(guard.capture(sp).decode(), ("Guarded", "native_call"))
    gm = support.module("pool_primitives_guarded", sp, original_support, dict(ctypes=ctypes, mmap=mmap))
    globals = dict(argparse=argparse, ctypes=ctypes, errno=errno, hashlib=hashlib, json=json, os=os,
        Path=Path, random=random, socket=socket, stat=stat, struct=struct, subprocess=subprocess, time=time,
        copy=copy, Guarded=gm.Guarded, native_call=gm.native_call, load_images=lambda *_: images)
    policy_path = a.reference / "qualify_pool_profile_policy.py"
    policy = support.module("pool_native_original_policy_gate", policy_path,
        complete_declarations(guard.capture(policy_path).decode()), globals)
    globals.update(PROFILE_PIN=policy.PROFILE_PIN, CONFIG_PIN=policy.CONFIG_PIN,
        full_u64_entry=policy.full_u64_entry, pin=policy.pin, stamp=policy.stamp)
    for image in images.values():
        policy.full_u64_entry(image)
    file_path = a.reference / "qualify_pool_profile_file.py"
    files = support.module("pool_native_original_file_gate", file_path,
        complete_declarations(guard.capture(file_path).decode()), globals)
    globals["Oracle"] = files.Oracle
    resolution_path = a.reference / "qualify_pool_system_resolution.py"
    resolution = support.module("pool_native_original_resolution_gate", resolution_path,
        complete_declarations(guard.capture(resolution_path).decode()), globals)
    libraries = {name: ctypes.CDLL(str(a.output / value["path"])) for name, value in receipt["carrier_libraries"].items()}
    anchor = (ctypes.c_uint64 * 4)()
    init = libraries["production"].pool_primitives_test_anchor_init
    init.argtypes, init.restype = [ctypes.c_void_p], ctypes.c_uint64
    assert init(ctypes.byref(anchor)) == 0
    captured = a.output / "native-raw"
    captured.mkdir()
    adapters = {name: NativeABI(lib, images, anchor, files.OBSERVER, resolution.Syscalls, captured / name, guard)
                for name, lib in libraries.items()}
    for adapter in adapters.values():
        adapter.output.mkdir()
    calls = []
    def oracle_call(self, value):
        wire = (json.dumps(value, sort_keys=True) + "\n").encode()
        out = commands.run("original-observe-" + str(len(calls)), [self.executable], body=wire, timeout=30)
        row = commands.rows[-1]
        self.input.write(wire)
        self.output.write(out)
        # Commands binds the exact stderr even on failure. Successful original
        # observer stderr is retained unchanged in the original gate stream.
        err = Path(row["stderr"]["path"]).read_bytes()
        self.stderr.write(err)
        self.calls += 1
        calls.append(row)
        rows = out.splitlines()
        assert len(rows) == 1
        return json.loads(rows[0])
    files.Oracle.call = oracle_call
    def file_init(self, runtime, build):
        assert runtime == a.runtime and build == a.output
        self.images, self.libraries = images, adapters
        self.calls, self.observations = 0, []
    files.NativeFiles.__init__ = file_init
    def resolution_init(self, runtime, build):
        assert runtime == a.runtime and build == a.output
        self.runtime, self.build, self.receipt = runtime, build, receipt
        self.images, self.libs, self.common = images, adapters, adapters["production"]
        self.cell = ctypes.addressof(anchor)
        self.calls, self.observations = 0, []
    resolution.Native.__init__ = resolution_init
    reports, originals, evidence = {}, {}, {}
    try:
        for domain, module in (("file", files), ("resolution", resolution)):
            binary, path, proof = original(a, domain, support, guard, commands)
            originals[domain] = proof
            report = a.output / (domain + "-original-gate.json")
            previous = sys.argv
            sys.argv = [str(a.reference / ("qualify_pool_profile_file.py" if domain == "file" else "qualify_pool_system_resolution.py")),
                "--runtime", str(a.runtime), "--build", str(a.output), "--oracle", str(binary),
                "--oracle-receipt", str(path), "--report", str(report)]
            try:
                module.main()
            finally:
                sys.argv = previous
            reports[domain] = json.loads(guard.capture(report))
            assert reports[domain]["status"] == "PASS"
            evidence[str(report.with_suffix(""))] = physical_tree(report.with_suffix(""))
        for adapter in adapters.values():
            assert not adapter.pending
        metadata_controls = qualify_metadata_frames(a, support, guard, libraries["production"], images, anchor, files, resolution)
        value = ctypes.c_uint64((1 << 64) - 1)
        assert adapters["production"].hia_runtime_statx_load(ctypes.addressof(anchor), ctypes.byref(value)) == 0
        assert value.value in (1, 2)
        previous_value = value.value
        assert init(ctypes.byref(anchor)) == 0
        assert adapters["production"].hia_runtime_statx_load(ctypes.addressof(anchor), ctypes.byref(value)) == 0
        assert value.value == previous_value, "reinitialization reset the existing shared capability"
        for root, frozen in evidence.items():
            assert physical_tree(Path(root)) == frozen, root
        for name, image in images.items():
            assert ctypes.string_at(image._address, image._size) == original_images[name]
        return dict(original_gates=reports, original_builds=originals, loader=loader_proof,
            metadata_frame_controls=metadata_controls,
            native_abi_calls={name: adapter.rows for name, adapter in adapters.items()},
            explicit_single_startup_anchor=True, terminal_metadata_availability=value.value,
            complete_original_fixture_trees_terminal_reread=evidence,
            complete_original_cases_and_assertions=True, test_only_private_abi_representation_adapter=True,
            test_callbacks_on_regular_interpreter_thread=True)
    finally:
        for image in images.values():
            image.close()



def qualify_metadata_frames(a, support, guard, library, images, anchor, files, resolution):
    """Malformed actual HIA return framing, independent of semantic fixtures."""
    root = a.output / "metadata-frame-controls"
    root.mkdir()
    fixture = root / "file"
    fixture.write_bytes(b"actual profile metadata control\n")
    fixture.chmod(0o600)
    guard.capture(fixture)
    ENTRY = files.ENTRY
    actual = images["pool_statx_metadata"]._entry
    cases = []
    def bad(label, base, index, value):
        cases.append((label, base, index, value, False))
    for index in range(3, 25):
        bad("failure-nonzero-" + str(index), "failure", index, 1)
    for index in range(22, 25):
        bad("fallback-extra-" + str(index), "fallback", index, 1)
    for index in (25, 26, 27):
        bad("reserved-" + str(index), "actual", index, 1)
    for index in (6, 8, 11, 14, 16, 18, 22, 24):
        bad("statx-u32-width-" + str(index), "statx", index, 1 << 32)
    for index in (19, 20, 21):
        bad("statx-padding-" + str(index), "statx", index, 1)
    bad("statx-mode-width", "statx", 7, 1 << 16)
    bad("status", "actual", 1, 2)
    bad("success-errno", "actual", 2, 1)
    bad("failure-errno-zero", "failure", 2, 0)
    bad("failure-errno-range", "failure", 2, 4096)
    cases.extend((
        ("valid-ordinary-error", "failure", None, None, True),
        ("valid-fallback-opaque-stat64", "fallback", None, None, True),
        ("valid-statx", "statx", None, None, True)))
    rows = []
    for domain in ("file", "resolution"):
        wire = files.request(fixture) if domain == "file" else resolution.request(0)
        source = ctypes.create_string_buffer(wire)
        for label, base, index, value, accepted in cases:
            observations, errors = [], []
            def image(request, size, output, cap, work, workcap):
                try:
                    result = int(actual(request, size, output, cap, work, workcap))
                    if result != 224:
                        return result
                    before = ctypes.string_at(output, 224)
                    words = list(struct.unpack("<28Q", before))
                    assert words[1] == 0
                    if base == "failure":
                        words = [words[0], 1, 2] + [0] * 25
                    elif base == "fallback":
                        words[3] = 0
                        words[22:25] = [0, 0, 0]
                        # Original fallback copies all 144 syscall bytes,
                        # including opaque stat64 padding; it is not statx.
                        words[19:22] = [1, 2, 3]
                    elif base == "statx":
                        assert words[3] == 1
                    if index is not None:
                        words[index] = value
                    changed = struct.pack("<28Q", *words)
                    ctypes.memmove(output, changed, 224)
                    observations.append(dict(original=before.hex(), delivered=changed.hex()))
                    return result
                except BaseException:
                    errors.append(traceback.format_exc())
                    return 0xffffffff
            callback = ENTRY(image)
            metadata = ctypes.cast(callback, ctypes.c_void_p).value
            before_fds = set(os.listdir("/proc/self/fd"))
            result = Result()
            if domain == "file":
                typed = NewFiles(*(images[name]._address for name in (
                    "pool_profile_file", "pool_profile_policy", "pool_profile_sha_stream", "pool_profile_error_text")), metadata)
                code = library.runtime_pool_profile_file_run_native(ctypes.byref(typed), ctypes.byref(anchor), source, len(wire), None, ctypes.byref(result))
            else:
                typed = resolution.Images(*(images[name]._address for name in (
                    "pool_system_resolution", "pool_profile_policy", "pool_profile_error_text")), metadata)
                code = library.runtime_pool_system_resolution_run_native(ctypes.byref(typed), ctypes.byref(anchor), source, len(wire), ctypes.byref(result))
            assert not errors and observations, (domain, label, errors)
            if accepted:
                assert code == 0 and result.live_handles == 0, (domain, label, code)
                body = ctypes.string_at(result.bytes, result.extent)
                decoded = files.decode(body) if domain == "file" else resolution.decode(body)
                assert decoded["ok"] == (base != "failure"), (domain, label, decoded)
            else:
                assert code == 0xffffffff and bytes(result) == bytes(ctypes.sizeof(Result)), (domain, label, code)
                body = b""
            function = getattr(library, "runtime_pool_" + ("profile_file" if domain == "file" else "system_resolution") + "_result_free_native")
            assert function(ctypes.byref(result)) == 0
            assert set(os.listdir("/proc/self/fd")) == before_fds, (domain, label, "descriptor leak")
            row = dict(domain=domain, label=label, accepted=accepted, return_u64=code,
                metadata=observations, response=body.hex(), no_retained_descriptor=True)
            path = root / (str(len(rows)) + ".json")
            support.write(path, row)
            guard.capture(path)
            rows.append(dict(path=str(path), **support.pin(guard.capture(path))))
    return dict(cases=len(rows), actual_hia_with_only_final_frame_perturbation=True,
        original_semantic_corpus_unchanged=True, records=rows)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "rust-toolchain", "source", "reference", "support", "original-build-support", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    a = parser.parse_args()
    for name in ("runtime", "hepta", "cold", "rust_toolchain", "source", "reference", "support", "original_build_support"):
        setattr(a, name, getattr(a, name).resolve(strict=True))
    a.output = a.output.absolute()
    a.output.mkdir(mode=0o700)
    os.umask(0o022)
    temporary = a.output / "tmp"
    temporary.mkdir(mode=0o700)
    os.environ["TMPDIR"] = str(temporary)
    started = time.monotonic()
    raw = a.support.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SUPPORT_SHA
    support = ModuleType("pool_native_primitives_custody")
    support.__file__ = str(a.support)
    exec(compile(raw, str(a.support), "exec", dont_inherit=True), support.__dict__)
    guard = support.Guard()
    commands = support.Commands(a.output, guard)
    report = dict(schema="hepta.runtime.pool-native-primitives-qualified.v1", status="FAIL",
        complete_profile_qualified=False, public_pool_qualified=False, installed_configuration_qualified=False)
    try:
        assert sys.flags.isolated and not sys.flags.optimize and sys.dont_write_bytecode
        guard.capture(a.support)
        guard.capture(Path(__file__))
        guard.capture(Path(sys.executable).resolve(strict=True))
        guard.tree(a.source)
        guard.tree(a.reference)
        compiler, construction = construct(a, support, guard, commands)
        result = qualify(a, support, guard, commands, construction)
        support.write(a.output / "COMMANDS.json", commands.rows)
        assert json.loads(guard.capture(a.output / "COMMANDS.json")) == commands.rows
        compiler._recheck()
        guard.recheck()
        report.update(result, status="PASS", construction=construction, inputs=guard.identities(),
            all_inputs_terminal_reread=True, actual_images_terminal_reread=True)
    except BaseException:
        report["traceback"] = traceback.format_exc()
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        support.write(a.output / "RESULT.json", report)
        print(json.dumps(dict(status=report["status"], elapsed=report["elapsed_seconds"])), flush=True)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
