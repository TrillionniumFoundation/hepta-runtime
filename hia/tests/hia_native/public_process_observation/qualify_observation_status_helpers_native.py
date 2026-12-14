#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare actual installed status5 loans with pinned original Rust acquisition.

No helper child or public status loop is executed. Installed C startup and the
original Rust loader each create real sealed images from the same physical
fixtures. Direct HIA controls and forged-policy ABI controls have separate rows.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
import fcntl
import json
import os
from pathlib import Path
import queue
import struct
import sys
import threading
import time
import traceback
from types import ModuleType

sys.dont_write_bytecode = True
SUPPORT_PATH = Path(__file__).resolve().parent / "status_helpers_native_support.py"
SUPPORT_BEFORE = SUPPORT_PATH.stat()
SUPPORT_BYTES = SUPPORT_PATH.read_bytes()
SUPPORT_AFTER = SUPPORT_PATH.stat()
assert SUPPORT_PATH.resolve(strict=True) == SUPPORT_PATH
assert (SUPPORT_BEFORE.st_dev, SUPPORT_BEFORE.st_ino, SUPPORT_BEFORE.st_size,
        SUPPORT_BEFORE.st_mtime_ns, SUPPORT_BEFORE.st_ctime_ns) == (
        SUPPORT_AFTER.st_dev, SUPPORT_AFTER.st_ino, SUPPORT_AFTER.st_size,
        SUPPORT_AFTER.st_mtime_ns, SUPPORT_AFTER.st_ctime_ns)
_support = ModuleType("status_helpers_exact_captured_support")
_support.__file__ = str(SUPPORT_PATH)
exec(compile(SUPPORT_BYTES, str(SUPPORT_PATH), "exec", dont_inherit=True), _support.__dict__)
for _name in ("TESTS", "PREFIX", "Guard", "Commands", "pin", "write", "construct",
              "original_startup", "build_libraries", "rust_oracle"):
    globals()[_name] = getattr(_support, _name)

INVALID, SHORT, RESOURCE = 0xffffffff, 0xfffffffe, 0xfffffffc
MAXIMUM = (1 << 64) - 1
PTR, U64 = ctypes.c_void_p, ctypes.c_uint64
SOURCE_NAMES = {
    "author_observation_status_helpers.py", "observation_status_helpers.pseudo",
    "observation_status_helpers_native_bridge.S", "observation_status_helpers_native_bridge.h",
    "status_helpers_native_test_support.c", "status_helpers_original_driver.rs",
    "status_helpers_native_support.py", "qualify_observation_status_helpers_native.py",
}


def get(raw, at):
    return struct.unpack_from("<Q", raw, at)[0]


def put(raw, at, value):
    struct.pack_into("<Q", raw, at, value)


class Buffer:
    def __init__(self, capacity, raw=None):
        self.capacity = capacity
        self.memory = ctypes.create_string_buffer(capacity + 128)
        ctypes.memset(ctypes.addressof(self.memory), 0xa5, capacity + 128)
        self.address = ctypes.addressof(self.memory) + 64
        if raw is not None:
            assert len(raw) == capacity
            ctypes.memmove(self.address, raw, capacity)

    def read(self):
        data = self.memory.raw
        assert data[:64] == data[64 + self.capacity:] == b"\xa5" * 64
        return data[64:64 + self.capacity]


class Native:
    def __init__(self, library, image, cell):
        self.library, self.cell = library, cell
        self.calls = []
        new = library.status_test_new
        new.argtypes, new.restype = [PTR, PTR], PTR
        self.free = library.status_test_free
        self.free.argtypes, self.free.restype = [PTR], U64
        self.cap = new(image, ctypes.addressof(cell))
        assert self.cap
        self.methods = {}
        for action, name in ((1, "selected"), (2, "acquire")):
            fn = getattr(library, "status_test_" + name)
            fn.argtypes, fn.restype = [PTR, U64, PTR, U64], U64
            self.methods[action] = fn

    def invoke(self, action, role, capacity=112):
        output = Buffer(capacity)
        code = self.methods[action](self.cap, role, output.address, capacity)
        raw = output.read()
        self.calls.append(dict(action=action, role=role, capacity=capacity, code=code,
                               output=raw, capability=self.cap, cell_address=ctypes.addressof(self.cell)))
        if code != 112:
            assert code in (INVALID, SHORT, RESOURCE) and raw == b"\xa5" * capacity
            return code, raw
        assert raw[:8] == b"PJSFR001" and get(raw, 8) == 0
        assert get(raw, 88) == role and get(raw, 104) == 0 and get(raw, 80) == (self.cell.value or 0)
        return code, raw

    def close(self):
        assert self.cap and self.free(self.cap) == 0
        self.cap = None


def descriptor(fd):
    info = os.fstat(fd)
    raw = os.pread(fd, info.st_size, 0)
    assert len(raw) == info.st_size
    return dict(bytes=len(raw), sha256=pin(raw)["sha256"], offset=os.lseek(fd, 0, os.SEEK_CUR),
        mode=info.st_mode & 0o777, seals=fcntl.fcntl(fd, fcntl.F_GET_SEALS),
        cloexec=fcntl.fcntl(fd, fcntl.F_GETFD) == fcntl.FD_CLOEXEC, fd_at_least_3=fd >= 3)


def fd_set():
    return set(os.listdir("/proc/self/fd"))


def source_fd(owner, role):
    ordinal = 13 if role == 4 else 11
    return get(owner.read(16, 512 + 80 * ordinal), 0)


def inspect_result(native, role, acquired, owner, held):
    code, selected = native.invoke(1, role)
    assert code == 112
    chosen = bool(get(selected, 16))
    code, raw = acquired
    assert code == 112 and bool(get(raw, 16)) == chosen
    if get(raw, 24):
        assert get(raw, 32) == MAXIMUM and get(raw, 40) == 0
        return dict(selected=chosen, ok=False, context=get(raw, 64),
                    native_errno=get(raw, 48), native_outcome=get(raw, 24))
    fd, ownership = get(raw, 32), get(raw, 40)
    assert ownership == (2 if role == 4 else 1)
    row = dict(selected=chosen, ok=True, ownership=ownership, fd=fd,
               identity=descriptor(fd), different_from_source=fd != source_fd(owner, role))
    held.append((fd, ownership))
    return row


def exact_decision(row):
    keys = ("selected", "ok", "ownership", "identity", "different_from_source") if row["ok"] else (
        "selected", "ok", "context")
    return {key: row[key] for key in keys}


def descriptor_partition(values):
    assigned = {}
    return [assigned.setdefault(value, len(assigned)) for value in values]


def capture_native_calls(args, guard, label, calls):
    root = args.output / "observations"
    rows = []
    for index, call in enumerate(calls):
        row = dict(call)
        raw = row.pop("output")
        path = root / (label + f"-{index:03d}.bin")
        with path.open("xb") as stream:
            stream.write(raw)
        row["output"] = dict(path=str(path), **pin(guard.capture(path)))
        rows.append(row)
    return rows


def scenario(args, guard, commands, startup, carrier, library, images, oracle,
             label, version, kind="normal", role=0):
    root = args.output / "fixtures" / label
    root.parent.mkdir(exist_ok=True)
    manifest, expected, files = None, "", {}
    if version:
        files = startup.make_release(root, carrier.names, carrier.catalog, args.helper_elf, version)
        manifest = root / carrier.names[0]
        expected = startup.write_manifest(manifest, files, version)
        guard.tree(root)
    command = dict(scenario=kind, role=role, manifest=str(manifest) if manifest else None, pin=expected)
    original = json.loads(commands.run("original-" + label, [oracle],
        body=json.dumps(command, sort_keys=True).encode(), timeout=20))
    baseline = fd_set()
    cell = PTR()
    owner = None
    installed, installation_events, sealed = None, [], {}

    def install():
        nonlocal owner, installed, installation_events
        owner, installed, installation_events = carrier.invoke(manifest, expected, cell)
        assert owner is not None and installed["version"] == version
        for ordinal in range(2, 20):
            fd, extent = struct.unpack("<2Q", owner.read(16, 512 + 80 * ordinal))
            if extent:
                data = os.pread(fd, extent, 0)
                assert len(data) == extent
                sealed[ordinal] = (fd, data, descriptor(fd))

    if version and kind != "late":
        install()
    native = Native(library, images["status_helpers"]._address, cell)
    held, rows = [], []
    dropped = False
    try:
        if kind in ("normal", "late"):
            for phase in range(2):
                if phase == 1 and kind == "late":
                    install()
                for selected_role in range(5):
                    rows.append(inspect_result(native, selected_role,
                        native.invoke(2, selected_role), owner, held))
        elif kind == "concurrent":
            barrier = threading.Barrier(16)
            def run():
                barrier.wait(timeout=5)
                return native.invoke(2, role)
            with ThreadPoolExecutor(max_workers=16) as pool:
                futures = [pool.submit(run) for _ in range(16)]
                values = [future.result(timeout=5) for future in futures]
            rows = [inspect_result(native, role, value, owner, held) for value in values]
        else:
            fd = source_fd(owner, role)
            if kind == "bad-fd":
                saved = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3)
                os.close(fd)
                try:
                    first = native.invoke(2, role)
                finally:
                    os.dup2(saved, fd, inheritable=False)
                    os.close(saved)
            else:
                assert kind == "eintr"
                results = queue.Queue()
                inject = library.status_test_dup_eintr
                inject.argtypes, inject.restype = [ctypes.c_int], ctypes.c_int
                def interrupted():
                    try:
                        assert inject(fd) == 0
                        results.put(native.invoke(2, role))
                    except BaseException as error:
                        results.put(error)
                thread = threading.Thread(target=interrupted, daemon=True)
                thread.start()
                first = results.get(timeout=5)
                thread.join(timeout=5)
                assert not thread.is_alive() and not isinstance(first, BaseException), first
            assert get(first[1], 24) == 2 and get(first[1], 48) == (9 if kind == "bad-fd" else 4)
            rows.append(inspect_result(native, role, first, owner, held))
            rows.append(inspect_result(native, role, native.invoke(2, role), owner, held))
            other = 2 if role == 0 else 0
            rows.append(inspect_result(native, other, native.invoke(2, other), owner, held))
        assert [exact_decision(row) for row in rows] == [exact_decision(row) for row in original["rows"]], (label, rows, original)
        descriptors = [fd for fd, _ in held]
        assert descriptor_partition(descriptors) == descriptor_partition(original["retained_descriptors"]), label
        if kind == "concurrent":
            assert len(set(descriptors)) == (16 if role == 4 else 1)
        shared = None
        if kind == "normal" and version:
            fd = source_fd(owner, 0)
            assert os.lseek(fd, 7, os.SEEK_SET) == 7
            shared = []
            for selected_role in range(4):
                _, selected = native.invoke(1, selected_role)
                if get(selected, 16):
                    _, result = native.invoke(2, selected_role)
                    shared.append(os.lseek(get(result, 32), 0, os.SEEK_CUR))
            assert all(value == 7 for value in shared)
            assert os.lseek(fd, 0, os.SEEK_SET) == 0
        assert shared == original["shared_offsets"]
        identities = [descriptor(fd) for fd, _ in held]
        assert identities == original["identities_at_terminal"]
        owned = {fd for fd, ownership in held if ownership == 2}
        borrowed = {fd for fd, ownership in held if ownership == 1}
        native.close()
        dropped = True
        for fd in borrowed:
            try:
                os.fstat(fd)
            except OSError as error:
                assert error.errno == 9
            else:
                raise AssertionError("cache clone survived teardown")
        for fd in owned:
            assert descriptor(fd)["fd_at_least_3"]
        for ordinal, (fd, raw, identity) in sealed.items():
            assert descriptor(fd) == identity and os.pread(fd, len(raw), 0) == raw
        result = dict(label=label, scenario=kind, version=version, role=role,
            original=original, native=rows, shared_offsets=shared,
            original_installed=installed, original_startup_events=installation_events,
            cache_free_closed_all_borrowed=True, cache_free_preserved_all_caller_owned=True,
            startup_fds_retained=True,
            native_calls=capture_native_calls(args, guard, label, native.calls))
    finally:
        if not dropped:
            native.close()
        for fd in {fd for fd, ownership in held if ownership == 2}:
            os.close(fd)
        if owner is not None:
            carrier.retire(owner, cell)
    assert fd_set() == baseline, (label, baseline, fd_set())
    if version:
        guard.tree(root)
    return result


def direct_policy_controls(args, guard, image):
    run = ctypes.CFUNCTYPE(U64, PTR, U64, PTR, U64, PTR, U64)(image._address)
    controls = []
    valid = bytearray(1760)
    valid[:8] = b"PJSFQ001"
    put(valid, 8, 1)
    tests = [("absent-selection", valid, 112, 112)]
    for field, value in ((0, 0), (8, 0), (8, 4), (16, 5), (16, MAXIMUM), (24, 1),
                         (32, 1), (40, 3), (40, 1), (48, 1), (56, 1), (64, 1), (72, 1),
                         (80, 1), (88, 1), (96, 1), (104, 1), (112, 1), (1752, 1)):
        raw = bytearray(valid)
        put(raw, field, value)
        tests.append((f"invalid-{field}-{value}", raw, 112, INVALID))
    for size in (0, 7, 111, 1759, 1761):
        raw = bytes(valid[:size]).ljust(size, b"\0")
        tests.append(("extent-" + str(size), raw, 112, INVALID))
    for capacity in (0, 7, 111):
        tests.append(("short-output-" + str(capacity), valid, capacity, SHORT))
    for role in range(5):
        raw = bytearray(valid)
        put(raw, 8, 2)
        put(raw, 16, role)
        tests.append(("absent-acquire-" + str(role), raw, 112, 112))
    for index, (label, raw, capacity, expected) in enumerate(tests):
        raw = bytes(raw)
        source, output, work = Buffer(len(raw), raw), Buffer(capacity), Buffer(8)
        before_work = work.read()
        code = run(source.address, len(raw), output.address, capacity, work.address, 8)
        assert code == expected and source.read() == raw and work.read() == before_work, label
        actual = output.read()
        if code in (INVALID, SHORT):
            assert actual == b"\xa5" * capacity
        else:
            assert actual[:8] == b"PJSFR001" and get(actual, 16) == 0 and get(actual, 32) == MAXIMUM
        rows = {}
        for suffix, data in (("input", raw), ("output", actual), ("work", work.read())):
            path = args.output / "observations" / f"policy-{index:03d}.{suffix}"
            path.write_bytes(data)
            rows[suffix] = dict(path=str(path), **pin(guard.capture(path)))
        controls.append(dict(label=label, returncode=code, synthetic_private_input=True, **rows))
    return controls


def mechanical_controls(args, guard, library, startup, carrier):
    fake = library.status_test_fake_policy
    fake.argtypes, fake.restype = [PTR, U64, PTR, U64], PTR
    calls = library.status_test_fake_calls
    calls.argtypes, calls.restype = [], U64
    reply = bytearray(112)
    reply[:8] = b"PJSFR001"
    put(reply, 32, MAXIMUM)
    put(reply, 72, MAXIMUM)
    put(reply, 96, 1)
    variants = [("whole-u64-status", reply, (1 << 32) | 112, INVALID),
                ("exact-short", reply, SHORT, SHORT),
                ("unknown-status", reply, 0, INVALID)]
    for field, value in ((0, 0), (8, 2), (16, 2), (24, 3), (40, 3), (48, 4096),
                         (56, 3), (64, 4), (72, 0), (80, 1), (88, 1), (96, 2), (104, 1)):
        raw = bytearray(reply)
        put(raw, field, value)
        variants.append((f"malformed-{field}-{value}", raw, 112, INVALID))
    results = []
    for label, raw, result, expected in variants:
        before = fd_set()
        first = ctypes.create_string_buffer(bytes(raw), 112)
        address = fake(ctypes.addressof(first), result, ctypes.addressof(first), result)
        cell = PTR()
        native = Native(library, address, cell)
        try:
            code, _ = native.invoke(1, 0)
            assert code == expected and calls() == 1
            results.append(dict(label=label, test_only_forged_policy=True,
                calls=capture_native_calls(args, guard, "abi-" + label, native.calls)))
        finally:
            native.close()
        assert fd_set() == before
    # A successful real fcntl followed by a rejected policy reply must close the
    # pending clone, leave its sticky slot empty and retain the startup source.
    root = args.output / "fixtures/mechanical-pending-fd"
    files = startup.make_release(root, carrier.names, carrier.catalog, args.helper_elf, 26)
    manifest = root / carrier.names[0]
    expected = startup.write_manifest(manifest, files, 26)
    guard.tree(root)
    cell = PTR()
    owner, installed, events = carrier.invoke(manifest, expected, cell)
    assert owner is not None
    source = source_fd(owner, 0)
    source_before = descriptor(source)
    first = bytearray(reply)
    put(first, 8, 1)
    put(first, 16, 1)
    put(first, 72, source)
    put(first, 80, cell.value)
    put(first, 96, 2)
    second = bytearray(reply)
    put(second, 80, cell.value)
    put(second, 96, 3)
    after_dup = [("pending-high-status", second, (1 << 32) | 112, INVALID),
                 ("pending-invalid", second, INVALID, INVALID),
                 ("pending-short", second, SHORT, SHORT),
                 ("pending-no-owned-result", second, 112, INVALID)]
    for offset, value in ((0, 0), (88, 1), (104, 1)):
        invalid = bytearray(second)
        put(invalid, offset, value)
        after_dup.append((f"pending-malformed-{offset}", invalid, 112, INVALID))
    try:
        for label, raw, returned, expected_code in after_dup:
            before = fd_set()
            a = ctypes.create_string_buffer(bytes(first), 112)
            b = ctypes.create_string_buffer(bytes(raw), 112)
            address = fake(ctypes.addressof(a), 112, ctypes.addressof(b), returned)
            native = Native(library, address, cell)
            try:
                code, _ = native.invoke(2, 0)
                assert code == expected_code and calls() == 2
                assert ctypes.string_at(native.cap + 64 + 8, 40) == bytes(40)
                assert descriptor(source) == source_before
                results.append(dict(label=label, test_only_forged_policy=True,
                    actual_original_startup_cell=True, real_pending_clone_closed=True,
                    calls=capture_native_calls(args, guard, "abi-" + label, native.calls)))
            finally:
                native.close()
            assert fd_set() == before
        # Invalid selectors/capacities never reach even a valid private policy.
        a = ctypes.create_string_buffer(bytes(reply), 112)
        address = fake(ctypes.addressof(a), 112, ctypes.addressof(a), 112)
        empty = PTR()
        native = Native(library, address, empty)
        try:
            for role in (5, 1 << 32, MAXIMUM):
                code, _ = native.invoke(2, role)
                assert code == INVALID and calls() == 0
            for capacity in (0, 1, 111):
                code, _ = native.invoke(2, 0, capacity)
                assert code == SHORT and calls() == 0
            results.append(dict(label="private-role-and-capacity", cases=6, test_only_forged_policy=True,
                calls=capture_native_calls(args, guard, "abi-private-bounds", native.calls)))
        finally:
            native.close()
    finally:
        carrier.retire(owner, cell)
    guard.tree(root)
    return results


def mapped_libraries(guard, images, construction):
    rows = []
    executable_images = []
    for line in Path("/proc/self/maps").read_text().splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) != 6 or not fields[5].startswith("/"):
            continue
        path = Path(fields[5])
        if str(path) == "/memfd:hepta-runtime-native (deleted)":
            low, high = (int(value, 16) for value in fields[0].split("-"))
            assert fields[1].startswith("r-x") and "w" not in fields[1]
            matches = [(name, image) for name, image in images.items()
                       if low <= image._address and image._address + image._size <= high]
            assert len(matches) == 1, (fields, [name for name, _ in matches])
            name, image = matches[0]
            identity = pin(ctypes.string_at(image._address, image._size))
            assert identity == construction["components"][name]["image_identity"]
            executable_images.append(dict(name=name, mapping=fields[:5], address=image._address,
                                           identity=identity, admitted_full_image_bytes_equal=True))
            continue
        assert not str(path).endswith(" (deleted)"), str(path)
        if path.is_file():
            path = path.resolve(strict=True)
            guard.capture(path)
            rows.append(str(path))
    assert {row["name"] for row in executable_images} == set(images)
    return dict(file_libraries=sorted(set(rows)), admitted_hia_mappings=sorted(executable_images, key=lambda r: r["name"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "source", "authored", "rust-std", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    for name in ("runtime", "hepta", "cold", "source", "authored", "rust_std"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute()
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "observations").mkdir()
    started = time.monotonic()
    guard = Guard()
    commands = Commands(args.output, guard)
    report = dict(schema="hepta.runtime.observation-status-helpers-native-qualification.v1", passed=False,
        public_route_qualified=False, installed_status_owner_qualified=False,
        whole_runtime_qualified=False, environment_fallback_success_qualified=False,
        helper_process_execution_claimed=False, production_error_string_rendering_qualified=False)
    images = {}
    compiler = None
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode
        assert os.sysconf("SC_PAGE_SIZE") == 4096 and struct.calcsize("P") == 8
        assert {p.name for p in args.source.iterdir()} == SOURCE_NAMES
        guard.tree(args.source)
        assert guard.capture(SUPPORT_PATH) == SUPPORT_BYTES
        assert Path(__file__).resolve() == args.source / "qualify_observation_status_helpers_native.py"
        guard.capture(Path(sys.executable).resolve(strict=True))
        selectors = {k: v for k, v in os.environ.items() if k.startswith("HIA_LOCAL_MCP_")}
        assert not selectors, selectors
        for name in ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"):
            assert not os.environ.get(name), name
        compiler, images, construction, loader_proof = construct(args, guard, commands)
        library_path, args.helper_elf, production = build_libraries(args, guard, commands)
        startup, carrier, original_projection, exact_item = original_startup(args, guard, images, library_path)
        library = carrier.library
        oracle, rust_proof = rust_oracle(args, guard, commands, exact_item)
        before_mappings = mapped_libraries(guard, images, construction)
        report.update(construction=construction, loader=loader_proof, original_fixture_projection=original_projection,
            production=production, original_rust=rust_proof, original_interpreter=sys.version)
        cases = []
        for version in range(27):
            cases.append(scenario(args, guard, commands, startup, carrier, library, images, oracle,
                                  "normal-v" + str(version), version))
        cases.append(scenario(args, guard, commands, startup, carrier, library, images, oracle,
                              "late-publication", 26, "late"))
        for role in range(5):
            for kind in ("concurrent", "bad-fd", "eintr"):
                cases.append(scenario(args, guard, commands, startup, carrier, library, images, oracle,
                                      kind + "-role" + str(role), 26, kind, role))
        report["original_rust_installed_comparisons"] = cases
        report["direct_hia_controls"] = direct_policy_controls(args, guard, images["status_helpers"])
        report["mechanical_forged_policy_controls"] = mechanical_controls(args, guard, library, startup, carrier)
        report["counts"] = dict(scenarios=len(cases), physical_installed_scenarios=sum(bool(row["version"]) for row in cases),
            no_release_scenarios=sum(not row["version"] for row in cases), original_rust_processes=len(cases),
            semantic_rows=sum(len(row["native"]) for row in cases),
            native_capability_calls=sum(len(row["native_calls"]) for row in cases),
            direct_hia_controls=len(report["direct_hia_controls"]),
            mechanical_groups=len(report["mechanical_forged_policy_controls"]),
            mechanical_controls=sum(len(row["calls"]) for row in report["mechanical_forged_policy_controls"]))
        report["mapped_libraries_before"] = before_mappings
        report["mapped_libraries"] = mapped_libraries(guard, images, construction)
        assert report["mapped_libraries"] == before_mappings
        write(args.output / "COMMANDS.json", commands.rows)
        assert json.loads(guard.capture(args.output / "COMMANDS.json")) == commands.rows
        compiler._recheck()
        guard.tree(args.output / "observations")
        guard.recheck()
        report.update(all_inputs_terminal_reread=True, complete_observation_files_terminal_reread=True,
                      commands_exact_memory_and_streams_bound=True, passed=True)
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        report["inputs"] = guard.identities()
        report["commands"] = commands.rows
        write(args.output / "RESULT.json", report)
        for image in images.values():
            image.close()
        print(json.dumps({k: report[k] for k in ("passed", "elapsed_seconds", "counts") if k in report}), flush=True)


if __name__ == "__main__":
    main()
