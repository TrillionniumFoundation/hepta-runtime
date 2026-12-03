#!/usr/bin/env python3
"""Rebind the exact E Worker through native producers for a private component.

This is a mixed-source diagnostic, never an installer receipt or qualification.
Original source, installation, business key and E HOLD evidence stay untouched.
"""
from __future__ import annotations
import argparse
import fcntl
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import selectors
import signal
import stat
import struct
import subprocess
import sys
import time
import traceback

D6 = "c981ee2e9a51406803735c230177321c5cdf59b4"
PACKAGE = "bb15a06f34401464522278c360ec0bc15008e6b271d1a7671fbffb1ca9ed56ab"
BUILDER = "d3f6ad17b19c179fa799e80d0220e2c20cfe17af2a007b40dd04c16219818073"
B3 = "acb6478d1a466d17210611c5fcbbd5aeec3109b0813e917f0bb5c8419f3c33a9"
ENTRY = "e1483e8c500ae263ab0450e63e63a3cb5b1423e686eee7dde428ae5a0982f01d"
CAPSULE = "60d3bdbdcde37eabd8c390393a27df1f5e540468ddb77e018b8b55e198ddf00d"
OLD_CARRIER = "4e30d17257ab34c86c6ea626ed1b4573795cb0667b5eed48774267cbab1cc46f"
NEW_CARRIER = "48d64cbbc64f25e27f242961d5125b3c8ac2adebdda050f87c5422ec8991fb3a"
CARRIER_REPORT = "0aa59c59e3ddd84c99b83d07b8d46fb73f47d125fefa1c7d4919d37b126c42d7"
SOURCE_BLOBS = {
    "examples/hia_bootstrap/source_worker_install_bind.hepta": "ebf7a62276d5023e78877422959851112aabe40c",
    "examples/hia_bootstrap/source_worker_capsule_check_evaluate_full.hepta": "6b5c791aeeecea4c31b08ea0254eb75f7064ca43",
    "examples/hia_bootstrap/installed_worker_entry.hepta": "b86c77c366b45098873b479ccc33b94b4aabf577",
    "examples/hia_bootstrap/selfhost.hepta": "d798af72bcb3614b871c940291a3ff0407216927",
    "examples/hia_bootstrap/source_build_packer.hepta": "fcc015f29e054cbe34358d0248132ac5ec62f8c4",
}
ROLE = "hia-agent-discovery-bootstrap-carrier"
CHILD_SECONDS = 120
CLEANUP_SECONDS = 3
OUTPUT_LIMIT = 4 << 20

def require(value, message):
    if not value:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}

def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def strict_json(raw):
    def unique(rows):
        value = {}
        for key, item in rows:
            require(key not in value, "duplicate JSON member")
            value[key] = item
        return value
    def bad(value):
        raise ValueError("nonfinite JSON member: " + value)
    return json.loads(raw, object_pairs_hook=unique, parse_constant=bad)

def write(path, raw, mode=0o600):
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.fsync(stream.fileno())

def save(path, value):
    write(path, encoded(value) + b"\n")

def read(path, maximum=16 << 20):
    path = Path(path)
    before = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
              "st_size", "st_mtime_ns", "st_ctime_ns")
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and not before.st_mode & 0o022 and before.st_uid in (0, os.geteuid())
            and 0 <= before.st_size <= maximum, "unsafe input " + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        captured = os.fstat(fd)
        require(all(getattr(before, k) == getattr(captured, k) for k in fields),
                "input changed before capture")
        with os.fdopen(os.dup(fd), "rb") as stream:
            raw = stream.read(maximum + 1)
        after = path.lstat()
        require(len(raw) == before.st_size
                and all(getattr(before, k) == getattr(after, k) for k in fields),
                "input changed during capture")
        return raw, {**pin(raw), "path": str(path),
                     "stat": [getattr(before, k) for k in fields]}
    finally:
        os.close(fd)

def exact(path, expected):
    raw, record = read(path)
    require(record["sha256"] == expected, "input hash differs: " + str(path))
    return raw, record

def sections(entry):
    require(176 <= len(entry) <= 1 << 20 and entry[:4] == b"\x7fELF",
            "invalid installed entry extent")
    n, = struct.unpack_from("<Q", entry, len(entry) - 8)
    require(104 <= n < len(entry) - 8, "invalid entry configuration extent")
    config = entry[-8-n:-8]
    header = struct.unpack_from("<13Q", config)
    require(config[:8] == b"HIAWEC01" and header[1] == n,
            "invalid entry configuration header")
    out, cursor = [], 104
    for offset in header[2:]:
        require(offset == cursor and cursor <= len(config) - 8,
                "entry configuration offsets differ")
        count, = struct.unpack_from("<Q", config, cursor)
        require(count <= len(config) - cursor - 8, "entry configuration is truncated")
        out.append(config[cursor+8:cursor+8+count])
        cursor += 8 + count
    require(cursor == len(config), "entry configuration trailing bytes")
    return config, out

def words(raw):
    require(raw and raw[-1:] == b"\0" and b"\0\0" not in raw, "invalid argument vector")
    return [part.decode("utf-8") for part in raw[:-1].split(b"\0")]

def bound_words(raw):
    require(len(raw) >= 9, "short bound argument vector")
    n, = struct.unpack_from("<Q", raw)
    require(n <= len(raw) - 8 and raw[8+n-1:8+n] == b"\0", "bad vector split")
    return words(raw[8:8+n]), words(raw[8+n:])

def roots_frame(roots):
    require(len(roots) <= 32 and len(set(roots)) == len(roots), "invalid artifact roots")
    result = struct.pack("<Q", len(roots))
    for root in roots:
        raw = os.fsencode(root)
        require(raw.startswith(b"/") and b"\0" not in raw and 1 <= len(raw) <= 4095,
                "invalid artifact root")
        result += struct.pack("<Q", len(raw)) + raw
    return result

def capsule_parts(raw):
    require(56 <= len(raw) <= 2 << 20, "invalid capsule extent")
    magic, version, count, ds, cs, bs, ars = struct.unpack_from("<8s6Q", raw)
    require(magic == b"HIANCP01" and version == 1 and count == 168,
            "different capsule capability")
    cursor = 56 + count * 48
    require(cursor + ds + cs + bs + ars == len(raw), "capsule sections do not exhaust bytes")
    rows = []
    for i in range(count):
        ordinal, size, digest = struct.unpack_from("<2Q32s", raw, 56 + 48*i)
        require(ordinal == i+1 and 64 <= size <= 8 << 20, "invalid capsule role row")
        rows.append((ordinal, size, digest))
    parts = []
    for size in (ds, cs, bs, ars):
        parts.append(raw[cursor:cursor+size])
        cursor += size
    return rows, parts

def binder_wire(mode, role, *parts):
    return (struct.pack("<8s3Q", b"HIAWIB01", mode, role, len(parts))
            + b"".join(struct.pack("<Q", len(part)) + part for part in parts))

def checker_wire(raw, mode, ordinal, digest=None):
    selected = sha256(raw).digest() if digest is None else digest
    require(len(selected) == 32, "invalid checker digest")
    return struct.pack("<8s3Q", b"HIAWCC01", mode, ordinal, len(raw)) + selected + raw

def run_owned(executable, arguments, input_bytes, directory, *, wall=CHILD_SECONDS,
              expected_rc=0, installed_path=None):
    """Own the PID through WNOWAIT, one kill, complete bounded drain and reap."""
    directory.mkdir(mode=0o700)
    write(directory / "stdin.raw", input_bytes)
    record = {"status": "HOLD", "executable": pin(executable),
              "arguments": list(arguments), "stdin": pin(input_bytes),
              "wall_limit_seconds": wall, "cleanup_limit_seconds": CLEANUP_SECONDS,
              "automatic_retry": False, "installed_path": str(installed_path) if installed_path else None}
    stream, input_fd = None, None
    files = {key: (directory / (key + ".raw")).open("xb") for key in ("stdout", "stderr")}
    active, sizes = {}, {"stdout": 0, "stderr": 0}
    selector = selectors.DefaultSelector()
    process, fd = None, None
    started = time.monotonic()
    try:
        require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
                "exclusive child reaping authority unavailable")
        input_fd = os.memfd_create("hia-worker-component-input",
                                   os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
        at = 0
        while at < len(input_bytes):
            written = os.write(input_fd, input_bytes[at:])
            require(written > 0, "short native input capture")
            at += written
        os.fchmod(input_fd, 0o600)
        fcntl.fcntl(input_fd, getattr(fcntl, "F_ADD_SEALS", 1033), 15)
        require(fcntl.fcntl(input_fd, getattr(fcntl, "F_GET_SEALS", 1034)) == 15,
                "native input descriptor was not completely sealed")
        require(os.lseek(input_fd, 0, os.SEEK_SET) == 0, "native input rewind failed")
        record["stdin_descriptor"] = {"sealed": True, "seals": 15, "offset": 0,
                                      "bytes": len(input_bytes)}
        stream = os.fdopen(input_fd, "rb")
        input_fd = None
        if installed_path is None:
            fd = os.memfd_create("hia-worker-component", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
            at = 0
            while at < len(executable):
                written = os.write(fd, executable[at:])
                require(written > 0, "short executable write")
                at += written
            os.fchmod(fd, 0o500)
            fcntl.fcntl(fd, getattr(fcntl, "F_ADD_SEALS", 1033), 15)
            require(fcntl.fcntl(fd, getattr(fcntl, "F_GET_SEALS", 1034)) == 15, "executable seals differ")
            record["sealed_executable"] = True
            command, inherited = ["/proc/self/fd/" + str(fd), *arguments], (fd,)
        else:
            require(exact(installed_path, sha256(executable).hexdigest())[0] == executable,
                    "installed entry changed")
            # The public entry discovers its installation using /proc/self/exe.
            # Its immutable, private, single-link path is intentionally preserved.
            command, inherited = [str(installed_path), *arguments], ()
            record["sealed_executable"] = False
        record["argv"] = command
        process = subprocess.Popen(command, cwd=directory, env={"PATH": ""},
            stdin=stream, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True, pass_fds=inherited)
        record["pid"] = process.pid
        for key, pipe in (("stdout", process.stdout), ("stderr", process.stderr)):
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, key)
            active[key] = pipe
        while True:
            require(time.monotonic() - started <= wall, "original child deadline expired")
            for key, _ in selector.select(0.02):
                name = key.data
                data = os.read(key.fileobj.fileno(), 65536)
                if not data:
                    selector.unregister(key.fileobj)
                    active.pop(name)
                    continue
                sizes[name] += len(data)
                require(sizes[name] <= OUTPUT_LIMIT, "native output exceeded original audit bound")
                files[name].write(data)
            terminal = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if terminal is not None and not active:
                record["status"] = "exited"
                break
    except BaseException as exc:
        record["error"] = {"type": type(exc).__name__, "message": str(exc)}
    finally:
        cleanup = time.monotonic()
        record["work_seconds"] = cleanup - started
        if process is not None:
            try:
                os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                    record["signal"] = "SIGKILL-before-reap"
                except ProcessLookupError:
                    record["signal"] = "group-absent-before-reap"
                record["returncode"] = process.wait(timeout=max(
                    0.01, CLEANUP_SECONDS - (time.monotonic() - cleanup)))
                try:
                    os.waitpid(process.pid, os.WNOHANG)
                except ChildProcessError:
                    record["exact_child_echild"] = True
                else:
                    raise ValueError("child ownership remains")
                record["cleanup_confirmed"] = True
            except BaseException as exc:
                record["cleanup_error"] = str(exc)
        else:
            record["cleanup_confirmed"] = True
        selector.close()
        if stream is not None:
            stream.close()
        if input_fd is not None:
            os.close(input_fd)
        if process is not None:
            for pipe in (process.stdout, process.stderr):
                if pipe is not None:
                    pipe.close()
        if fd is not None:
            os.close(fd)
        for file in files.values():
            file.flush()
            os.fsync(file.fileno())
            file.close()
        record["cleanup_seconds"] = time.monotonic() - cleanup
        record["streams_complete"] = not active
        record["files"] = {key: pin((directory / (key + ".raw")).read_bytes()) for key in files}
        save(directory / "process.json", record)
    require(record["status"] == "exited" and record.get("cleanup_confirmed") is True
            and record.get("exact_child_echild") is True and record["streams_complete"] is True
            and record["cleanup_seconds"] <= CLEANUP_SECONDS, "native child failed ownership/deadline")
    if expected_rc is None:
        require(type(record.get("returncode")) is int and record["returncode"] > 0,
                "negative native control did not refuse")
    else:
        require(record.get("returncode") == expected_rc and record["files"]["stderr"]["bytes"] == 0,
                "native child refused or wrote stderr")
    if installed_path is not None:
        require(exact(installed_path, sha256(executable).hexdigest())[0] == executable,
                "installed entry changed after call")
    return (directory / "stdout.raw").read_bytes(), record

def prepare(args, report, captured):
    source, original = args.source.resolve(), args.original.resolve()
    output = args.output.resolve()
    for path in (source, original, args.carrier.resolve().parent):
        require(not output.is_relative_to(path), "component output aliases an input authority")
    require(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=source).decode().strip() == D6,
            "source donor is not D6")
    require(subprocess.check_output(["git", "status", "--porcelain"], cwd=source) == b"",
            "source donor is dirty")
    sys.path.insert(0, str(source))
    from tools.build_hia_source_build import _source_bundle, _named_source_request, _compiled_sources
    from tools.generate_hia_worker_evaluate_launcher import inventory
    from tools.generate_hia_discovery_bootstrap_plan import BOOTSTRAP_FILES
    from tools.generate_hia_native_filter import read_adapter_binding, verify_adapter

    def capture(path, digest=None):
        raw, record = exact(path, digest) if digest else read(path)
        captured[str(path)] = record
        return raw
    def src(relative):
        raw = capture(source / relative)
        if relative in SOURCE_BLOBS:
            blob = sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            require(blob == SOURCE_BLOBS[relative], "source blob differs: " + relative)
        return raw
    release = original / "store" / PACKAGE
    require(release.is_dir() and not release.is_symlink(), "release directory absent")
    names = inventory()
    require(len(names) == 168 and len(set(names)) == 168 and names.count(ROLE) == 1,
            "full Worker role inventory differs")
    old_entry = capture(original / "hia-agent-worker", ENTRY)
    old_capsule = capture(original / "evaluate-full-worker-capsule.bin", CAPSULE)
    old_configuration, entry_parts = sections(old_entry)
    old_rows, cap_sections = capsule_parts(old_capsule)
    identities = strict_json(entry_parts[5])
    require(set(identities) == {"catalog_sha256", "backend_sha256", "worker_sha256", "native_helpers_sha256"},
            "entry identity keys differ")
    require(sha256(entry_parts[1]).hexdigest() == identities["native_helpers_sha256"],
            "profile identity differs")
    pins = b"".join(bytes.fromhex(identities[name + "_sha256"])
                    for name in ("catalog", "backend", "worker", "native_helpers"))
    before, after = bound_words(entry_parts[6])
    require(before[-1] == "--native-helpers-manifest", "profile argument insertion differs")
    roots = []
    for at, word in enumerate(before):
        if word == "--artifact-root":
            require(at + 1 < len(before), "artifact root argument absent")
            roots.append(before[at+1])
    root_bytes = roots_frame(roots)
    package = bytes.fromhex(PACKAGE)
    require(words(entry_parts[2]) == ["store/" + PACKAGE], "release package path differs")
    builder = capture(release / "hia-source-build", BUILDER)
    compiler = capture(args.b3.resolve(), B3)
    require(builder.count(compiler) == 1, "original B3 not uniquely embedded")
    launcher = capture(release / "hia-agent-evaluate-full-launcher")
    require(launcher == entry_parts[4], "full launcher differs from original entry")
    new_carrier = capture(args.carrier.resolve(), NEW_CARRIER)
    raw_carrier_report = capture(args.carrier_report.resolve(), CARRIER_REPORT)
    carrier_report = strict_json(raw_carrier_report)
    require(carrier_report.get("passed") is True
            and carrier_report.get("old_carrier_reproduced_exactly") is True
            and carrier_report.get("selfhost_output_matches_original_B3") is True
            and carrier_report["packs"]["new"]["sha256"] == NEW_CARRIER,
            "new bootstrap has no native producer evidence")
    for label, file in (("policy", "worker_bootstrap_flow.hepta"),
                        ("packer", "worker_bootstrap_flow_packer.hepta")):
        physical = args.carrier.resolve().parent.parent / "examples" / "hia_bootstrap" / file
        raw = capture(physical)
        row = next(c for c in carrier_report["calls"] if c["label"] == "new-" + label)
        require(row["source"] == pin(raw), "new bootstrap source differs")
    report["bootstrap_producer"] = {"report": pin(raw_carrier_report),
                                   "source_records": [c for c in carrier_report["calls"] if c["label"].startswith("new-")]}
    commands = report["commands"]
    def native(label, executable, arguments, wire, expected_rc=0):
        data, row = run_owned(executable, arguments, wire, output / "calls" / label,
                              expected_rc=expected_rc)
        row["label"] = label
        commands.append(row)
        return data
    common = {"selfhost.hepta": src("examples/hia_bootstrap/selfhost.hepta"),
              "source_build_packer.hepta": src("examples/hia_bootstrap/source_build_packer.hepta")}
    def kit(label, policy_path):
        sources = {"source_build_policy.hepta": src(policy_path), **common}
        kit_bytes = native(label + "-compile", builder, ["build"], _source_bundle(list(sources.values())))
        compiled = _compiled_sources(kit_bytes, sources)
        require(compiled["selfhost.hepta"] == compiler, "native kit changed the original compiler")
        elf = native(label + "-pack", builder, ["pack"], kit_bytes)
        require(elf[:4] == b"\x7fELF" and elf.endswith(b"".join(compiled.values())),
                "normal source-kit pack did not bind all compiled images")
        write(output / (label + ".elf"), elf, 0o500)
        return elf
    binder = kit("binder", "examples/hia_bootstrap/source_worker_install_bind.hepta")
    checker = kit("capsule-checker", "examples/hia_bootstrap/source_worker_capsule_check_evaluate_full.hepta")
    entry_source = {"entry.hepta": src("examples/hia_bootstrap/installed_worker_entry.hepta")}
    entry_kit = native("entry-compile", builder, ["sources"], _named_source_request(entry_source))
    flat = _compiled_sources(entry_kit, entry_source)["entry.hepta"]
    write(output / "entry.flat", flat)
    role_bytes, role_records = {}, []
    for ordinal, name in enumerate(names, 1):
        raw = capture(release / name, OLD_CARRIER if name == ROLE else None)
        old_row = old_rows[ordinal - 1]
        require(old_row == (ordinal, len(raw), sha256(raw).digest()), "original role row differs: " + name)
        response = native("role-" + str(ordinal).zfill(3), checker, ["build"],
                          checker_wire(raw, 2, ordinal))
        require(response == b"HIAWCO01" + sha256(raw).digest(), "native role authority differs")
        role_bytes[name] = raw
        role_records.append({"ordinal": ordinal, "name": name, **pin(raw)})
        if ordinal % 16 == 0:
            print(json.dumps({"phase": "native-role-authority", "completed": ordinal}), flush=True)
    report["original_roles"] = role_records
    catalog = src("docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
    require(sha256(catalog).hexdigest() == identities["catalog_sha256"], "catalog differs")
    compat = src("examples/hia_bootstrap/worker_verifier_compat.json")
    docs = struct.pack("<8sQ", b"HIADBF01", len(BOOTSTRAP_FILES))
    for _, name in BOOTSTRAP_FILES:
        body = src("docs/" + name)
        docs += struct.pack("<2Q", len(name), len(body)) + name.encode() + body
    require(docs == cap_sections[2], "bootstrap source documents differ from original capsule")
    request = native("discovery-request", binder, ["build"], binder_wire(6, 0, pins, root_bytes))
    discovery = native("discovery", role_bytes["hia-agent-discovery"], [], request)
    def rows_for(values):
        return b"".join(struct.pack("<2Q32s", i, len(values[name]), sha256(values[name]).digest())
                        for i, name in enumerate(names, 1))
    base_parts = (pins, catalog, root_bytes, compat, docs, discovery)
    reproduced = native("old-capsule", binder, ["build"], binder_wire(5, 6, *base_parts, rows_for(role_bytes)))
    require(reproduced == old_capsule, "old capsule did not reproduce byte-for-byte")
    response = native("old-capsule-authority", checker, ["build"], checker_wire(reproduced, 1, 0))
    require(response == b"HIAWCO01" + sha256(reproduced).digest(), "old capsule authority differs")
    config = native("old-entry-config", binder, ["build"],
                    binder_wire(3, 0, entry_parts[1], reproduced, launcher, pins, root_bytes, package))
    require(config == old_configuration, "old entry configuration did not reproduce byte-for-byte")
    entry_packer = capture(release / "hia-installed-worker-entry-pack")
    binding = read_adapter_binding(src("examples/hia_bootstrap/installed_worker_entry_packer.hepta"),
                                   src("tools/hia_installed_worker_entry.S"), calls=3)
    def pack_entry(label, configuration):
        code = flat + configuration + struct.pack("<Q", len(configuration))
        elf = native(label, entry_packer, [], b"HIAWEP01" + struct.pack("<Q", len(code)) + code)
        verify_adapter(elf, code, binding, entries=(0, 0, 0))
        return elf
    reproduced_entry = pack_entry("old-entry-pack", config)
    require(reproduced_entry == old_entry, "old entry did not reproduce byte-for-byte")
    report["old_capsule_reproduced"] = True
    report["old_entry_reproduced"] = True

    changed = dict(role_bytes)
    changed[ROLE] = new_carrier
    ordinal = names.index(ROLE) + 1
    response = native("new-role-authority", checker, ["build"], checker_wire(new_carrier, 2, ordinal))
    require(response == b"HIAWCO01" + sha256(new_carrier).digest(), "new role authority differs")
    candidate_cap = native("new-capsule", binder, ["build"], binder_wire(5, 6, *base_parts, rows_for(changed)))
    candidate_rows, candidate_parts = capsule_parts(candidate_cap)
    require(candidate_parts == cap_sections and all(
        candidate_rows[i] == old_rows[i] for i in range(168) if i != ordinal-1),
        "candidate capsule changed unrelated authority")
    require(candidate_rows[ordinal-1] == (ordinal, len(new_carrier), sha256(new_carrier).digest()),
            "candidate bootstrap row differs")
    response = native("new-capsule-authority", checker, ["build"], checker_wire(candidate_cap, 1, 0))
    require(response == b"HIAWCO01" + sha256(candidate_cap).digest(), "new capsule authority differs")
    candidate_config = native("new-entry-config", binder, ["build"],
        binder_wire(3, 0, entry_parts[1], candidate_cap, launcher, pins, root_bytes, package))
    candidate_entry = pack_entry("new-entry-pack", candidate_config)
    _, new_parts = sections(candidate_entry)
    require(all(new_parts[i] == entry_parts[i] for i in range(11) if i != 3),
            "candidate entry changed unrelated configuration")

    native("reject-wrong-capsule-digest", checker, ["build"],
           checker_wire(candidate_cap, 1, 0, digest=bytes(32)), expected_rc=None)
    native("reject-truncated-capsule", checker, ["build"],
           checker_wire(candidate_cap[:-1], 1, 0), expected_rc=None)
    native("reject-wrong-profile", binder, ["build"],
           binder_wire(3, 0, entry_parts[1] + b" ", candidate_cap, launcher, pins, root_bytes, package),
           expected_rc=None)
    native("reject-entry-frame-extent", entry_packer, [], b"HIAWEP01" + struct.pack("<Q", 1) + b"x",
           expected_rc=None)
    report["native_negative_controls"] = 4

    # Copy every E release file, preserving bytes/modes and single-link custody.
    # The old package directory spelling is retained only to reproduce this
    # component's bound relative paths; it confers no package hash qualification.
    installation = output / "installation"
    destination = installation / "store" / PACKAGE
    destination.mkdir(mode=0o700, parents=True)
    copied = []
    for path in sorted(release.iterdir()):
        raw = capture(path)
        value = new_carrier if path.name == ROLE else raw
        mode = stat.S_IMODE(path.lstat().st_mode)
        write(destination / path.name, value, mode)
        observed, info = read(destination / path.name)
        require(observed == value, "component copy changed")
        copied.append({"name": path.name, "mode": mode, **pin(value),
                       "original": pin(raw), "candidate_changed": path.name == ROLE})
    require(len(copied) == 364 and sum(row["candidate_changed"] for row in copied) == 1,
            "component release membership differs")
    os.chmod(destination, 0o500)
    write(installation / "worker.json", entry_parts[1], 0o400)
    write(installation / "evaluate-full-worker-capsule.bin", candidate_cap, 0o400)
    write(installation / "hia-agent-worker", candidate_entry, 0o500)
    report["candidate"] = {"entry": pin(candidate_entry), "capsule": pin(candidate_cap),
        "profile": pin(entry_parts[1]), "installation": str(installation), "roles": copied,
        "changed_native_role": ROLE, "artifact_roots": roots,
        "old_package_name_is_component_path_only": True}
    return candidate_entry, installation, identities, entry_parts

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "original", "b3", "carrier", "carrier-report", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args(argv)
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "run observer using Python -I -B")
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "requires non-root native Linux x86-64")
    os.umask(0o077)
    output = args.output.resolve()
    output.mkdir(mode=0o700)
    (output / "calls").mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.e-worker-bootstrap-entry-component.v1",
        "status": "HOLD", "product_source": D6,
        "observer": pin(Path(__file__).read_bytes()),
        "claims": {"original_E_qualified": False, "same_package_qualified": False,
                   "source_attestation_replaced": False, "production_activated": False,
                   "mcp_business_calls": 0, "worker_business_calls": 0, "model_requests": 0},
        "commands": [], "captured_inputs": {}}
    started = time.monotonic()
    try:
        prepare(args, report, report["captured_inputs"])
        for path, before in report["captured_inputs"].items():
            _, after = read(path)
            require(after == before, "input authority changed during component preparation")
        report["inputs_unchanged"] = True
        report["status"] = "PASS"
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc),
                           "traceback": traceback.format_exc()}
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        save(output / "REPORT.json", report)
        print(json.dumps({"status": report["status"], "report": str(output / "REPORT.json"),
                          "error": report.get("error", {}).get("message"),
                          "old_entry_reproduced": report.get("old_entry_reproduced"),
                          "old_capsule_reproduced": report.get("old_capsule_reproduced")}), flush=True)
    return 0 if report["status"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
