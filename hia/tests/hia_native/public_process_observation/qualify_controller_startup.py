#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Differential startup, with real paths, sealed descriptors and one release cell."""

import argparse
import ctypes
import json
import mmap
import os
from pathlib import Path
import subprocess
from types import ModuleType

from qualify_binding import exact_item, pack, sha, word
import qualify_controller_role_file as role

LOADER_PIN = "367d600d808eaf95fe4e76d8d999b29ba46f1a3969e79fe20b70e23f79a48e96"
ACTION = 256
TABLE = 512
INVALID = 0xFFFFFFFF
SHORT = 0xFFFFFFFE
CALL = 0xFFFFFFF0
GROW = 0xFFFFFFD0
NO_FD = (1 << 64) - 1


class Guarded:
    def __init__(self, size):
        self.size = size
        page = mmap.PAGESIZE
        usable = (size + page - 1) // page * page
        self.memory = mmap.mmap(-1, usable + 2 * page, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
        base = ctypes.addressof(ctypes.c_char.from_buffer(self.memory))
        libc = ctypes.CDLL(None)
        libc.mprotect.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
        assert libc.mprotect(base, page, 0) == libc.mprotect(base + page + usable, page, 0) == 0
        self.address = base + page + usable - size

    def read(self, size, at=0):
        assert 0 <= at <= at + size <= self.size, (at, size, self.size)
        return ctypes.string_at(self.address + at, size)

    def close(self):
        self.memory.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def load_images(runtime, build):
    receipt = json.loads((build / "CONSTRUCTION.json").read_bytes())
    assert receipt["status"] == "PASS" and not receipt["public_route_qualified"]
    admission = (build / "COMPILER_ADMISSION.json").read_bytes()
    assert sha(admission) == receipt["compiler_admission"]["sha256"]
    proof = json.loads(admission)
    profile_path = runtime / "native/public_hia_service_compiler.json"
    profile_bytes = profile_path.read_bytes()
    assert sha(profile_bytes) == proof["profile"]["sha256"]
    profile = json.loads(profile_bytes)
    assert proof["original_complete_admission_executed"] is True
    assert proof["source_identity"]["commit"] == profile["source_commit"]
    assert proof["source_identity"]["tree"] == profile["source_tree"]
    assert proof["compiler"] == profile["compiler"]
    assert len(proof["original_physical_phase_readback"]) == profile["native_cold"]["phase_count"]
    loader_path = runtime / "scripts/hia_native_loader.py"
    loader_bytes = loader_path.read_bytes()
    assert sha(loader_bytes) == LOADER_PIN
    loader = ModuleType("controller_startup_test_loader")
    exec(compile(loader_bytes, str(loader_path), "exec"), loader.__dict__)
    # Only this test loader is bound to the complete declared current cold
    # receipt above. The retained runtime loader stays bound to d3e.
    loader.COMPILER_COMMIT = profile["source_commit"]
    images = {}
    for name, row in receipt["components"].items():
        path = build / row["manifest"]
        assert sha(path.read_bytes()) == row["manifest_identity"]["sha256"]
        metadata = json.loads(path.read_bytes())
        assert metadata["compiler_commit"] == profile["source_commit"]
        assert metadata["compiler_sha256"] == profile["compiler"]["sha256"]
        assert metadata["source_sha256"] == row["source"]["sha256"]
        role_image = loader.NativeModule(path, manifest_sha256=row["manifest_identity"]["sha256"])
        assert role_image.metadata["image_sha256"] == row["image_identity"]["sha256"]
        images[name] = role_image
    return images


def native_call(image, wire, result, work):
    request = ctypes.create_string_buffer(wire, len(wire))
    assert len(wire) <= image.metadata["input_capacity"]
    assert result.size <= image.metadata["output_capacity"]
    assert work.size <= image.metadata["workspace_capacity"]
    count = image._entry(ctypes.addressof(request), len(wire), result.address, result.size,
                         work.address, work.size)
    assert request.raw == wire
    return count


def assembly_bridge(runtime, output, stem, symbol, argtypes):
    source = runtime / ("authoring/public_process_v1/" + stem + ".S")
    library = output / (stem + ".so")
    subprocess.run(["cc", "-shared", "-Wl,-z,noexecstack", str(source), "-o", str(library)], check=True)
    handle = ctypes.CDLL(str(library))
    method = getattr(handle, symbol)
    method.argtypes = argtypes
    method.restype = ctypes.c_uint32
    return method


class Startup:
    def __init__(self, runtime, output, build, catalog, receipt):
        self.images = load_images(runtime, build)
        self.env_names = receipt["environment_order"]
        self.names = receipt["role_order"]
        cptr, size = ctypes.c_void_p, ctypes.c_uint64
        self.raw = assembly_bridge(runtime, output, "controller_startup_bridge",
                                   "runtime_controller_startup_effect", [cptr, size] + [cptr] * 4)
        self.file = assembly_bridge(runtime, output, "controller_role_file_bridge",
                                    "runtime_controller_role_file_effect", [cptr, size, cptr, cptr])
        self.libc = ctypes.CDLL(None)
        self.callbacks = [ctypes.cast(getattr(self.libc, name), cptr) for name in (
            "getenv", "realpath", "__errno_location")]
        self.catalog = catalog

    def role_file(self, wire, path):
        image = self.images["controller_role"]
        with Guarded(40) as out, Guarded(8) as small:
            assert native_call(image, wire, out, small) == GROW
            need = word(out.read(32), 16)
            with Guarded(need) as workspace:
                for _ in range(96):
                    code = native_call(image, wire, out, workspace)
                    if code == 40:
                        result = out.read(code)
                        extent = word(result, 32)
                        return result + workspace.read(extent, 8192)
                    assert code == CALL
                    call = (workspace.address, workspace.size, path, self.images["sha256"]._address)
                    assert self.file(*call) == 0
                    assert self.file(*call) == INVALID
        raise AssertionError("role effect did not finish")

    def child(self, opacity, phase, frame, work):
        _, _, _, ordinal, source, size, destination, capacity, aux, arg, _, _ = frame[:12]
        payload = work.read(size, source)
        if phase == 3:
            assert word(payload, 8) == ordinal
            assert work.read(1, aux + arg) == b"\0"
            result = self.role_file(payload, work.address + aux)
            code = 0
        else:
            scratch_size = (1 << 20) + 32776 if phase == 8 else (1 << 20)
            image_name = "controller_manifest_error" if phase == 8 else "controller_manifest"
            with Guarded(capacity) as output, Guarded(scratch_size) as scratch:
                code = native_call(self.images[image_name], payload, output, scratch)
                result = b"" if code == INVALID else output.read(code)
        assert len(result) <= capacity
        ctypes.memmove(work.address + destination, result, len(result))
        frame[10], frame[11] = code, len(result)
        frame[0] = opacity

    def start(self, path, pin, cell, control=None):
        raw_path = os.fsencode(path)
        raw_pin = pin.encode()
        request = b"HCSRQ001" + pack(len(raw_path), len(raw_pin), len(self.catalog)) + (
            raw_path + raw_pin + self.catalog)
        image = self.images["controller_startup"]
        before = set(os.listdir("/proc/self/fd"))
        prior = cell.value
        traces = []
        with Guarded(131152) as out, Guarded(8) as tiny:
            assert native_call(image, request, out, tiny) == GROW
            growth = out.read(32)
            extent = word(growth, 16)
            assert growth == b"HGRWS002" + pack(1, extent, 0)
            work = Guarded(extent)
            frame = (ctypes.c_uint64 * 12).from_address(work.address + ACTION)
            try:
                for _ in range(128):
                    status = native_call(image, request, out, work)
                    if status != CALL:
                        assert 80 <= status <= out.size, (hex(status), traces)
                        reply = out.read(status)
                        assert reply[:8] == b"HCSRR001"
                        assert native_call(image, request, out, work) == INVALID
                        code, ordinal, detail, error, version, protocol, flags, size, count = (
                            word(reply, offset) for offset in range(8, 80, 8))
                        if code:
                            assert prior == cell.value and set(os.listdir("/proc/self/fd")) == before, traces
                            problem = dict(stage=code, role=ordinal, detail=detail, errno=error)
                            if code == 6:
                                assert status == 80 + size and count == 0
                                problem["diagnostic"] = reply[80:].decode()
                            else:
                                assert status == 80
                            work.close()
                            return None, problem, traces
                        assert cell.value == work.address
                        installed = self.inspect(work, version, protocol, flags, size, count)
                        assert len(os.listdir("/proc/self/fd")) == len(before) + count
                        return work, installed, traces
                    assert frame[0] == int.from_bytes(b"HCSRX001", "little")
                    seq, phase, current = frame[1:4]
                    assert seq == len(traces) + 1
                    assert cell.value == prior
                    if phase == 1:
                        assert work.read(frame[5], frame[4]).decode() == self.env_names[current]
                    if phase == 3:
                        filename = os.fsdecode(work.read(frame[9], frame[8]))
                        if control:
                            control(current, filename)
                    if phase in (3, 4, 5, 8):
                        self.child(int.from_bytes(b"HCSRA001", "little"), phase, frame, work)
                    else:
                        args = (work.address, work.size, ctypes.addressof(cell), *self.callbacks)
                        assert self.raw(*args) == 0
                        assert self.raw(*args) == INVALID
                    traces.append([phase, current, frame[10], frame[11]])
            except BaseException:
                if cell.value != work.address:
                    work.close()
                raise
        raise AssertionError("startup owner did not finish")

    def inspect(self, work, version, protocol, flags, length, count):
        images = {}
        for ordinal in range(2, 20):
            raw = work.read(80, TABLE + 80 * ordinal)
            extent = word(raw, 8)
            if extent:
                descriptor = word(raw, 0)
                identity = role.image_identity(descriptor, extent)
                assert identity["sha256"].encode() == raw[16:]
                images[self.names[ordinal]] = identity
        assert len(images) == count
        artifacts = work.read(length, 15 << 20)
        if artifacts:
            # Original serde_json Value sorts keys deterministically and uses
            # no escape variants for the installed hex/pin alphabet.
            assert artifacts == json.dumps(json.loads(artifacts), sort_keys=True, separators=(",", ":")).encode()
        return dict(version=version, protocol=protocol, witness=bool(flags & 1), lifecycle=bool(flags & 2),
                    terminal_sha256=sha(artifacts) if artifacts else None,
                    catalog=sha(work.read(len(self.catalog), 1 << 19)), images=images)

    @staticmethod
    def retire(work, cell):
        assert cell.value == work.address
        for ordinal in range(2, 20):
            row = work.read(16, TABLE + ordinal * 80)
            if word(row, 8):
                os.close(word(row, 0))
        cell.value = None
        work.close()

    def close(self):
        for image in self.images.values():
            image.close()


def make_original(runtime, output, references):
    stock = (runtime / "src/mcp/hia_controller_release.rs").read_text()
    install = exact_item(stock, "pub fn install(").replace("pub fn install(", "fn install(", 1)
    template = role.RUST.replace("STOCK_LOAD\n", "STOCK_LOAD\n" + install + "\n")
    template = template.replace("collections::BTreeMap, fs::", "collections::BTreeMap, env, fs::")
    template = template.replace("    let release = Release::load(path, pin)?;", "    install(path, pin)?;\n    report()\n}\n\n"
                                "fn report() -> Result<Value> {\n    let release = RELEASE.get().unwrap();")
    template = template.replace("for (name, mut file) in release.images {",
                                "for (name, image) in &release.images {\n        let mut file = image.try_clone()?;")
    base = 'Ok(json!({"catalog":hia_contract::sha256(&release.catalog), "images":images}))'
    replacement = '''Ok(json!({"catalog":hia_contract::sha256(&release.catalog), "images":images,
        "protocol":release.supervisor_protocol, "witness":release.witness,
        "lifecycle":release.lifecycle_owner,
        "terminal_sha256":release.terminal_artifacts.as_ref().map(|value|
            hia_contract::sha256(&serde_json::to_vec(value).unwrap()))}))'''
    assert template.count(base) == 1
    template = template.replace(base, replacement)
    base = '    println!("{}", result.unwrap_or_else(|e| json!({'
    replacement = '''    if let Some(second_path) = args.next() {
        let second_pin = args.next().unwrap();
        let second = observe(Path::new(&second_path), second_pin.to_str().unwrap());
        println!("{}", json!({
            "first": result.unwrap_or_else(|e| json!({"error":e.to_string()})),
            "second": second.unwrap_or_else(|e| json!({"error":e.to_string()})),
            "installed": report().ok(),
        }));
        return;
    }
    println!("{}", result.unwrap_or_else(|e| json!({'''
    assert template.count(base) == 1
    previous = role.RUST
    try:
        role.RUST = template.replace(base, replacement)
        return role.oracle(runtime, output, references)
    finally:
        role.RUST = previous


def logical_roles(version):
    names = list(range(1, 12))
    for lower, ordinal in ((2, 12), (4, 13), (25, 14)):
        if version >= lower:
            names.append(ordinal)
    if version == 26:
        names.extend(range(15, 20))
    return names


def make_release(root, names, catalog, executable, version=26):
    root.mkdir()
    files = {}
    for ordinal in logical_roles(version):
        name = names[ordinal]
        content = catalog if ordinal == 1 else executable
        (root / name).write_bytes(content)
        files[name] = sha(content)
    return files


def write_manifest(path, files, version=26):
    raw = json.dumps(dict(schema=f"hepta.hia.mcp.controller.v{version}", files=files)).encode()
    path.write_bytes(raw)
    return sha(raw)


FAILURES = {
    1: "HIA controller release cannot be combined with per-role environment selectors",
    2: "missing HIA controller release directory",
    3: "HIA controller release directory must be canonical and absolute",
    7: "invalid installed HIA controller schema",
    8: "invalid installed HIA controller role inventory",
    9: "missing installed HIA controller role",
    10: "HIA controller release is already installed",
}


def error_text(row, names, path):
    stage = row["stage"]
    error = row["errno"]
    if stage == 6:
        return row["diagnostic"]
    if stage == 4:
        return f"{os.strerror(error)} (os error {error})"
    if stage == 5:
        ordinal = row["role"]
        if ordinal == 0 and row['detail'] == 1:
            return f'cannot open installed HIA controller file {os.fsdecode(path)}'
        user_path = Path(path) if ordinal == 0 else Path(path).parent / names[ordinal]
        return role.original_error(row["detail"], error, ordinal, user_path)
    return FAILURES[stage]


def success_cases(args, owner, stock, catalog, executable):
    cases = []
    root = args.output
    names = owner.names
    for version in range(1, 27):
        directory = root / f"release-v{version}"
        files = make_release(directory, names, catalog, executable, version)
        path = directory / names[0]
        pin = write_manifest(path, files, version)
        cell = ctypes.c_void_p()
        original = role.original(stock, path, pin)
        work, native, actions = owner.start(path, pin, cell)
        try:
            assert native == original | {"version":version}
            assert [row[1] for row in actions if row[0] == 3] == [0, *logical_roles(version)]
            assert actions[-1][:2] == [7, 0]
            cases.append(dict(case=f"complete-v{version}", native=native, effects=actions))
        finally:
            owner.retire(work, cell)
    directory = root / "max-terminal"
    files = make_release(directory, names, catalog, executable)
    maximum = 1 << 20
    for ordinal in (11, 12, 14):
        content = executable.ljust(maximum, bytes([ordinal]))
        name = names[ordinal]
        (directory / name).write_bytes(content)
        files[name] = sha(content)
    path = directory / names[0]
    pin = write_manifest(path, files)
    cell = ctypes.c_void_p()
    original = role.original(stock, path, pin)
    work, native, actions = owner.start(path, pin, cell)
    try:
        assert native == original | {"version":26} and native["terminal_sha256"]
        assert len(native["images"]) == 18 and all(native["images"][names[i]]["bytes"] == maximum for i in (11,12,14))
        cases.append(dict(case="all-terminal-roles-at-original-limit", native=native, effects=actions))
    finally:
        owner.retire(work, cell)
    return cases


def failures(args, owner, stock, catalog, executable):
    fields = owner.names
    output = args.output
    directory = output / "failure-fixtures"
    files = make_release(directory, fields, catalog, executable)
    normal = directory / fields[0]
    valid = write_manifest(normal, files)
    cell = ctypes.c_void_p()
    result = []

    def check(label, path, pin, *, stage=None, closes=None, typed=False, control=None):
        received, native, actions = owner.start(path, pin, cell, control=control)
        original = role.original(stock, path, pin)
        assert received is None and not cell.value and original.get("error")
        if stage is not None:
            assert native["stage"] == stage, (label,native,original)
        assert error_text(native, fields, path) == original["error"], (label,native,original)
        if typed:
            assert native["stage"] == 6
            assert [row[0] for row in actions].count(8) == 1
        if closes is not None:
            assert [row[1] for row in actions if row[0] == 6] == closes
        assert all(row[0] != 7 for row in actions)
        result.append(dict(case=label,native=native,original=original,effects=actions))

    check("missing-release-path", directory/"absent.json", valid, stage=5, closes=[])
    check("empty-path", "", valid, stage=2, closes=[])
    check("root-has-no-parent", "/", valid, stage=2, closes=[])
    check("relative-path", "rel/man.json", valid, stage=3, closes=[])
    check("missing-parent", directory/"absent"/fields[0], valid, stage=4, closes=[])
    check("non-directory-parent", str(normal)+"/child", valid, stage=5, closes=[])
    alias = output/"aliased-release"
    alias.symlink_to(directory, target_is_directory=True)
    check("symlink-parent", alias/fields[0], valid, stage=3, closes=[])
    (directory/"manifest-link").symlink_to(fields[0])
    check("symlink-manifest", directory/"manifest-link", valid, stage=5, closes=[])
    check("original-manifest-with-final-slash-still-opens-raw", str(normal)+"/", valid, stage=5, closes=[])
    check("wrong-manifest-pin", normal, "x"*64, stage=5, closes=[])
    check("non-64-byte-pin-refused-after-reading-manifest", normal, "x"*65536, stage=5, closes=[])
    wrong_schema = directory/"wrong-schema"
    raw = b'{"schema":"hepta.hia.mcp.controller.v27","files":{}}'
    wrong_schema.write_bytes(raw)
    check("wrong-schema", wrong_schema, sha(raw), stage=7, closes=[])
    invalid_json = directory/"invalid"
    invalid_json.write_bytes(b'{"schema":1,"files":{}}')
    check("typed-manifest-refusal-with-native-serde-diagnostic", invalid_json,
          sha(invalid_json.read_bytes()), stage=6, closes=[], typed=True)
    other = directory/"other.json"
    check("inventory-count-before-files", other, write_manifest(other, {}), stage=8, closes=[])
    missing = dict(files)
    missing["wrong-filename"] = missing.pop(fields[19])
    check("missing-final-planned-role-rolls-back-seventeen", other, write_manifest(other, missing),
          stage=9, closes=list(range(2,19)))
    wrong = dict(missing)
    wrong[fields[2]] = "bad"
    check("earlier-pin-before-later-missing-role", other, write_manifest(other, wrong), stage=5, closes=[])
    bad_last = dict(files)
    bad_last[fields[19]] = "x"*64
    check("bad-last-seal-input-rolls-back-seventeen", other, write_manifest(other, bad_last),
          stage=5, closes=list(range(2,19)))
    physical = directory/fields[19]
    retained = physical.read_bytes()
    replacement = directory/"physical-replacement"
    replacement.write_bytes(b"changed before the original final-role open")

    def replace_before_open(ordinal, filename):
        if ordinal == 19:
            assert Path(filename) == physical and not cell.value
            replacement.replace(physical)

    try:
        check("actual-final-role-path-replaced-before-open", normal, valid,
              stage=5, closes=list(range(2,19)), control=replace_before_open)
    finally:
        physical.write_bytes(retained)
    different = str(directory) + "//./" + fields[0]
    for label, path in (("repeated-separators-and-parent-dot", different),
                        ("non-utf8-basename", os.fsdecode(os.fsencode(directory)+b"/raw-\xfe.json"))):
        if label == "non-utf8-basename":
            Path(path).write_bytes(normal.read_bytes())
        original = role.original(stock, path, valid)
        work, admitted, effect = owner.start(path, valid, cell)
        try:
            assert work is not None and admitted == original | {"version":26}, (label,admitted,original)
            result.append(dict(case=label,native=admitted,effects=effect))
        finally:
            owner.retire(work, cell)
    for var in owner.env_names:
        before = os.environ.get(var)
        assert before is None, "qualification environment is not isolated"
        os.environ[var] = ""
        try:
            check("present-even-empty-"+var, "", valid, stage=1, closes=[])
        finally:
            del os.environ[var]
    return result


def repeated(args, owner, stock, catalog, executable):
    names=owner.names
    out=args.output
    first, second = out/"first-install", out/"later-install"
    files=make_release(first,names,catalog,executable)
    path=first/names[0]
    pin=write_manifest(path,files)
    others=make_release(second,names,catalog,executable)
    next_path=second/names[0]
    second_pin=write_manifest(next_path,others)
    cell=ctypes.c_void_p()
    installed, observed, initial=owner.start(path,pin,cell)
    assert installed is not None
    result=[]
    try:
        for label,test_pin,expected in (
            ("valid-later-release-is-loaded-before-once-collision",second_pin,10),
            ("invalid-later-release-keeps-its-earlier-pin-error", "0"*64,5),
        ):
            command = [stock,path,pin,next_path,test_pin]
            expected_values = json.loads(subprocess.run(command,capture_output=True,check=True,timeout=20).stdout)
            rejected, actual, events = owner.start(next_path,test_pin,cell)
            assert rejected is None and actual["stage"]==expected
            assert error_text(actual,names,next_path) == expected_values["second"]["error"]
            assert expected_values["first"]==expected_values["installed"]
            again = owner.inspect(installed,26,26,15,word(installed.read(8,120),0),18)
            assert again==observed==expected_values["installed"]|{"version":26}
            if expected == 10:
                assert [row[1] for row in events if row[0]==6]==list(range(2,20))
            result.append(dict(case=label,native=actual,original=expected_values["second"],effects=events))
    finally:
        owner.retire(installed,cell)
    absent = ctypes.c_void_p()
    corrupt = dict(files)
    corrupt[names[19]] = "x"*64
    wrong = write_manifest(path,corrupt)
    retry, refused, effects = owner.start(path,wrong,absent)
    assert retry is None and refused["role"] == 19
    recovered = write_manifest(path,files)
    work, actual, recovered_effects = owner.start(path,recovered,absent)
    try:
        assert actual == role.original(stock,path,recovered) | {"version":26}
        result.append(dict(case="failed-transaction-can-retry",failure=refused,failure_effects=effects,
                           recovery=actual,recovery_effects=recovered_effects))
    finally:
        owner.retire(work,absent)
    return result


def diagnostic_capacity_replay(args, owner, stock):
    path = args.output / "diagnostic-capacity-manifest.json"
    raw = b'{"schema":1.234567890123456789,"files":{}}'
    path.write_bytes(raw)
    pin = sha(raw)
    expected = role.original(stock, path, pin)["error"].encode()
    raw_path, raw_pin = os.fsencode(path), pin.encode()
    request = b"HCSRQ001" + pack(len(raw_path), len(raw_pin), len(owner.catalog)) + raw_path + raw_pin + owner.catalog
    image = owner.images["controller_startup"]
    cell = ctypes.c_void_p()
    before = set(os.listdir("/proc/self/fd"))
    traces = []
    with Guarded(80) as small, Guarded(8) as tiny:
        assert native_call(image, request, small, tiny) == GROW
        extent = word(small.read(32), 16)
        with Guarded(extent) as work:
            frame = (ctypes.c_uint64 * 12).from_address(work.address + ACTION)
            ctypes.memset(small.address, 0xA5, small.size)
            for _ in range(128):
                code = native_call(image, request, small, work)
                if code != CALL:
                    assert code == SHORT and small.read(80) == b"\xa5" * 80
                    break
                phase, current = frame[2:4]
                if phase in (3, 4, 5, 8):
                    owner.child(int.from_bytes(b"HCSRA001", "little"), phase, frame, work)
                else:
                    assert owner.raw(work.address, work.size, ctypes.addressof(cell), *owner.callbacks) == 0
                traces.append([phase, current, frame[10], frame[11]])
            else:
                raise AssertionError("diagnostic capacity owner did not finish")
            assert [row[1] for row in traces if row[0] == 3] == [0]
            assert [row[0] for row in traces].count(8) == 1
            assert not cell.value and not any(row[0] == 7 for row in traces)
            # The retry must publish the already captured, pin-checked bytes.
            # Changing the pathname cannot change its frozen diagnostic.
            path.write_bytes(b'{"files":{}}')
            with Guarded(80 + len(expected) - 1) as short:
                ctypes.memset(short.address, 0xA5, short.size)
                assert native_call(image, request, short, work) == SHORT
                assert short.read(short.size) == b"\xa5" * short.size
            with Guarded(80 + len(expected)) as exact:
                assert native_call(image, request, exact, work) == exact.size
                reply = exact.read(exact.size)
                assert reply[:8] == b"HCSRR001" and word(reply, 8) == 6
                assert word(reply, 64) == len(expected) and reply[80:] == expected
                assert native_call(image, request, exact, work) == INVALID
    assert not cell.value and set(os.listdir("/proc/self/fd")) == before
    return dict(case="diagnostic-exact-capacity-replay-without-path-reread",
                error=expected.decode(), effects=traces, unchanged_prefix_controls=2)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","build","receipt","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    args.output.mkdir()
    receipt=json.loads(args.receipt.read_bytes())
    originals=receipt["runtime_references"]
    catalog_path=args.runtime/"src/mcp/hia_tool_catalog.json"
    catalog=catalog_path.read_bytes()
    assert sha(catalog) == originals["src/mcp/hia_tool_catalog.json"]
    original, source=make_original(args.runtime,args.output,originals)
    executable=role.executable(args.output)
    owner=Startup(args.runtime,args.output,args.build,catalog,receipt)
    try:
        cases=success_cases(args,owner,original,catalog,executable)
        bad=failures(args,owner,original,catalog,executable)
        reentry=repeated(args,owner,original,catalog,executable)
        capacity=diagnostic_capacity_replay(args,owner,original)
    finally:
        owner.close()
    result=dict(status="PASS", success=cases, refusal_and_path_cases=bad, transactions=reentry,
                diagnostic_capacity=capacity, rust_source_sha256=source, construction_sha256=sha((args.build/"CONSTRUCTION.json").read_bytes()),
                raw_serde_diagnostic_parity=True,public_route_qualified=False)
    (args.output/"RESULT.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(f"{len(cases)} success, {len(bad)} refusal/path, {len(reentry)} repeated/rollback cases")


if __name__=="__main__":
    main()
