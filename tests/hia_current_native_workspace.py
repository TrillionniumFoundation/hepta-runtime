"""Bind the installed native workspace compiler to the original MCP campaign.

This module transports source bytes and reads identities. The installed ELF
owns workspace parsing, linking and mandatory Core admission. Its exact stdout
enters the existing eleven-tool client; this adds no service or proof method.
The fixed three-module control is not unseen Agent or NDU comparative evidence.
"""
from contextlib import contextmanager, ExitStack
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
from unittest.mock import patch


MANIFEST = "tests/fixtures/hia_current_native_workspace/manifest.json"
MANIFEST_SHA256 = "8da24775019dad00721a9c875a373e73983cce35136e28ff08a3f1ce37db4ca0"
CASES = (("baseline", 0), ("candidate", 0), ("unresolved-import", 2), ("invalid-admission", 2))
SOURCES = (
    "examples/hia_bootstrap/core_workspace_json.hepta",
    "examples/hia_bootstrap/core_admission.hepta",
    "examples/hia_bootstrap/core_json_frontend.hepta",
    "examples/hia_bootstrap/core_workspace_pipeline_packer.hepta",
    "examples/hia_bootstrap/selfhost.hepta",
)
HOST_PATHS = {
    "hepta.hia_core_workspace_json_native": ("link_workspace",),
    "hepta.hia_core_module_graph_native": ("encode_workspace", "link_workspace"),
    "hepta.hia_agent_assembly": ("render_assembly",),
    "hepta.hia_program": ("verify_program",),
    "hepta.hia_program_native": ("emit_program_machine",),
}
DESCRIPTOR = "workspace-toolchain.json"
EXECUTABLE = "hia-workspace-compile"
WIRE_LIMIT = 8 << 20
# Linux UAPI values are stable even when Python omits their exported names.
F_ADD_SEALS, F_GET_SEALS, EXECUTION_SEALS = 1033, 1034, 15
TOOLS = {"hia_describe", "hia_read", "hia_artifact", "hia_context", "hia_candidate", "hia_inspect",
         "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback"}


def need(condition, message):
    if not condition:
        raise ValueError("installed workspace: " + message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def document(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            need(key not in value, "duplicate JSON field")
            value[key] = item
        return value
    def invalid(value):
        raise ValueError("installed workspace: nonfinite JSON value " + value)
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def identity(info):
    return tuple(getattr(info, name) for name in (
        "st_dev", "st_ino", "st_mode", "st_uid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))


def read_file(path, maximum, *, mode=None, retain=True):
    path = Path(path).absolute()
    need(path.resolve(strict=True) == path and not any(p.is_symlink() for p in (path, *path.parents)),
         "input path is redirected")
    before = path.stat(follow_symlinks=False)
    need(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= maximum,
         "input is not an ordinary bounded file")
    if mode is not None:
        need(stat.S_IMODE(before.st_mode) == mode, "installed mode differs")
    digest, size, parts = hashlib.sha256(), 0, []
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        while part := stream.read(1 << 20):
            digest.update(part)
            size += len(part)
            need(size <= maximum, "input grew beyond its bounded extent")
            if retain:
                parts.append(part)
        after = os.fstat(stream.fileno())
    need(identity(before) == identity(opened) == identity(after) == identity(path.stat(follow_symlinks=False))
         and size == before.st_size, "input changed during readback")
    return b"".join(parts), {"path": str(path), "bytes": size, "sha256": digest.hexdigest(),
                            "physical": identity(before)}


def content(row):
    return {key: row[key] for key in ("bytes", "sha256")}


def exact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)



def descriptor_readback(descriptor, expected):
    """Check a held identity and every byte without following a proc symlink."""
    try:
        before = os.fstat(descriptor)
        need(identity(before) == tuple(expected["physical"])
             and stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= 4 << 20,
             "execution descriptor physical identity changed")
        parts, offset = [], 0
        while offset < before.st_size:
            part = os.pread(descriptor, min(1 << 20, before.st_size - offset), offset)
            need(part, "execution descriptor ended before its captured extent")
            parts.append(part)
            offset += len(part)
        need(not os.pread(descriptor, 1, offset)
             and identity(os.fstat(descriptor)) == identity(before),
             "execution descriptor changed during readback")
    except OSError as exc:
        raise ValueError("installed workspace: execution descriptor is unavailable") from exc
    need(pin(b"".join(parts)) == content(expected), "execution descriptor bytes changed")
    return {**content(expected), "physical": identity(before)}


def require_execution_image(value, executable):
    """Validate retained custody metadata; a closed fd is not reopened as proof."""
    need(type(value) is dict and set(value) == {"schema", "entry", "installed", "image"},
         "sealed execution record differs")
    need(value["schema"] == "hepta.runtime.sealed-installed-executable.v1"
         and type(value["entry"]) is str
         and re.fullmatch(r"/proc/[1-9][0-9]*/fd/[0-9]+", value["entry"]) is not None
         and exact(value["installed"]) == exact(executable), "sealed installed entry differs")
    image = value["image"]
    need(type(image) is dict and set(image) == {"bytes", "sha256", "physical", "seals"}
         and type(image["bytes"]) is int and content(image) == content(executable)
         and type(image["seals"]) is int and image["seals"] & EXECUTION_SEALS == EXECUTION_SEALS,
         "execution image lacks the complete installed bytes or seals")
    physical = image["physical"]
    need(type(physical) in (list, tuple) and len(physical) == 8
         and all(type(item) is int for item in physical)
         and stat.S_ISREG(physical[2]) and stat.S_IMODE(physical[2]) == 0o500
         and physical[3] == executable["physical"][3] and physical[4] == 0
         and physical[5] == image["bytes"], "sealed execution image identity differs")


def close_owned_descriptor(descriptor, lease):
    """Do not close a foreign file if an invalidated fd number was reused."""
    try:
        if identity(os.fstat(descriptor))[:2] == lease:
            os.close(descriptor)
    except OSError as exc:
        if exc.errno != errno.EBADF:
            raise


@contextmanager
def sealed_installed_executable(path, raw, executable):
    """Hold the installation and seal its checked bytes before any execution."""
    need(sys.platform == "linux" and callable(getattr(os, "memfd_create", None)),
         "sealed native execution is unavailable")
    native_elf(raw)
    need(pin(raw) == content(executable), "captured installed bytes differ")
    installed = document(exact(executable))
    owned = []
    try:
        held = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        owned.append((held, identity(os.fstat(held))[:2]))
        descriptor_readback(held, installed)
        sealed = os.memfd_create("hia-installed-workspace",
            getattr(os, "MFD_CLOEXEC", 1) | getattr(os, "MFD_ALLOW_SEALING", 2))
        owned.append((sealed, identity(os.fstat(sealed))[:2]))
        offset = 0
        while offset < len(raw):
            written = os.write(sealed, raw[offset:])
            need(type(written) is int and 0 < written <= len(raw) - offset,
                 "sealed image copy did not advance")
            offset += written
        os.fchmod(sealed, 0o500)
        fcntl.fcntl(sealed, F_ADD_SEALS, EXECUTION_SEALS)
        seals = fcntl.fcntl(sealed, F_GET_SEALS)
        image = {**content(installed), "physical": identity(os.fstat(sealed)), "seals": seals}
        entry = "/proc/" + str(os.getpid()) + "/fd/" + str(sealed)
        record = {"schema": "hepta.runtime.sealed-installed-executable.v1",
                  "entry": entry, "installed": installed, "image": image}
        require_execution_image(record, installed)
        frozen = exact(record)

        def recheck():
            descriptor_readback(held, installed)
            observed = descriptor_readback(sealed, image)
            try:
                observed["seals"] = fcntl.fcntl(sealed, F_GET_SEALS)
            except OSError as exc:
                raise ValueError("installed workspace: execution seals are unavailable") from exc
            need(exact(observed) == exact(image), "sealed execution image or seals changed")
            # Return independent snapshots; caller metadata cannot change the
            # private expectation used for subsequent kernel readbacks.
            return document(frozen)

        recheck()
        yield entry, document(frozen), recheck
        recheck()
    finally:
        for descriptor, lease in reversed(owned):
            close_owned_descriptor(descriptor, lease)


def read_inputs(runtime, selected):
    runtime = Path(runtime).absolute()
    need(Path(selected).absolute() == runtime / MANIFEST, "select the complete committed workspace fixture")
    raw, manifest = read_file(selected, 16384)
    need(manifest["sha256"] == MANIFEST_SHA256, "complete frozen workspace manifest differs")
    value = document(raw)
    inputs, identities = {}, {MANIFEST: manifest}
    for name in (*[name for name, _ in CASES], "workload"):
        row = value["inputs"][name]
        wanted = "tests/fixtures/hia_current_native_workspace/" + name + ".json"
        need(row["path"] == wanted, "workspace fixture path differs")
        inputs[name], captured = read_file(runtime / wanted, WIRE_LIMIT)
        need(content(captured) == {key: row[key] for key in ("bytes", "sha256")},
             "complete frozen workspace input differs: " + name)
        identities[wanted] = captured
    # Workload metadata is the original client input. Neither workspace nor
    # native Core output is parsed or reconstructed by a host implementation.
    workload = document(inputs["workload"])
    need(type(workload) is dict, "workload metadata is not an object")
    return inputs, workload, identities


def installed_descriptor(raw, executable, package, sources):
    expected = {
        "schema": "hepta.hia.installed-workspace-toolchain.v1", "executable": EXECUTABLE,
        "target": "x86_64-unknown-linux-gnu", "workspace_schema": "hepta.hia.core-workspace.v1",
        "input": "stdin", "default_output": "ELF relocatable object",
        "core_json_arguments": ["--core-json"], "core_json_output": "stdout",
        "mandatory_native_core_admission": True,
        "agent_import": {"tool": "hia_candidate", "change_kind": "import", "format": "core-json"},
        "agent_catalog_changed": False, "adoption_authority": False,
        "executable_sha256": executable["sha256"], "package_sha256": package["sha256"],
        "sources": {name: row["sha256"] for name, row in sources.items()},
    }
    need(exact(document(raw)) == exact(expected),
         "complete installed descriptor does not bind this source/package/ELF")
    return expected


def native_elf(raw):
    need(len(raw) >= 64 and raw[:7] == b"\x7fELF\x02\x01\x01"
         and struct.unpack_from("<HH", raw, 16) == (2, 62), "installed compiler is not its native ELF")
    offset = struct.unpack_from("<Q", raw, 32)[0]
    extent, count = struct.unpack_from("<HH", raw, 54)
    need(extent == 56 and 0 < count <= 128 and offset <= len(raw)
         and extent * count <= len(raw) - offset, "native ELF program table differs")
    need(all(struct.unpack_from("<I", raw, offset + extent * index)[0] != 3 for index in range(count)),
         "installed compiler requires a hosted interpreter")


def native_trace(raw, executable):
    text = raw.decode("utf-8")
    execs = [line for line in text.splitlines() if "execve(" in line or "execveat(" in line]
    need(len(execs) == 2 and 'execve("/usr/bin/prlimit",' in execs[0]
         and ('execve(' + json.dumps(executable) + ',') in execs[1]
         and all(re.search(r"= 0$", line) for line in execs),
         "native compiler execution trace differs from the bounded installed entry")
    after = text[text.index(execs[1]) + len(execs[1]):]
    need(not any(call in text for call in ("clone(", "clone3(", "fork(", "vfork("))
         and not any(call in after for call in ("open(", "openat(", "openat2(", "creat(",
                                               "execve(", "execveat(")),
         "installed workspace used a file or hosted subprocess after native entry")
    return {"execve": 2, "native_entry": executable, "native_file_opens_or_children": 0}


def compiler_command(trace, entry):
    return ["/usr/bin/strace", "-f", "-qq", "-s", "4096", "-e",
        "trace=execve,execveat,open,openat,openat2,creat,clone,clone3,fork,vfork", "-o", str(trace),
        "/usr/bin/prlimit", "--cpu=10:10", "--as=268435456:268435456", "--core=0:0", "--", entry, "--core-json"]


def capture_compiler(capture_owned, command, output, label, packet, expected_exit):
    """Retain an expected native refusal without changing the original owner."""
    caught = False
    try:
        row = capture_owned(command, output, label, cwd=output,
            env={"PATH": "", "LANG": "C", "LC_ALL": "C"}, timeout=20, packet=packet)
    except ValueError as exc:
        if expected_exit == 0:
            raise
        need(str(exc) == label + " failed; original captures are retained",
             "expected native refusal did not reach original owner terminal capture")
        row = document(read_file(output / (label + ".command.json"), 1 << 20)[0])
        caught = True
    owner = row.get("owner", {})
    need(caught == (expected_exit != 0) and type(row.get("exit_code")) is int
         and row["exit_code"] == expected_exit and row.get("output_finalized") is True
         and row.get("timed_out") is False and row.get("automatic_retry") is False
         and type(row.get("owner_exit_code")) is int and row["owner_exit_code"] == 0
         and owner.get("owned_tree_empty") is True and owner.get("closure_proof") == "waitpid_echild"
         and not owner.get("descendants_after_leader_exit") and not owner.get("cancelled"),
         "native compiler outcome or original owner closure differs")
    return row


def scenario_inputs(calls, texts, workload):
    """Bind both original import calls and contexts without parsing Core."""
    artifacts = [row for row in calls if row["tool"] == "hia_artifact"]
    imported = [row for row in artifacts if row["arguments"]["source"].get("text") in texts]
    need([row["arguments"]["source"] for row in imported]
         == [{"kind": "utf8", "text": text} for text in texts],
         "workspace native output was not the exact MCP program input")
    candidates = [row["arguments"]["change"] for row in calls if row["tool"] == "hia_candidate"]
    need(candidates == [{"kind": "import", "format": "core-json", "source": row["response"]["result"]["artifact"]}
                        for row in imported], "workspace imports did not consume both native artifacts")
    workload_text = json.dumps(workload, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False, allow_nan=False)
    workloads = [row for row in artifacts if row["arguments"]["source"].get("text") == workload_text]
    contexts = [row for row in calls if row["tool"] == "hia_context"]
    need(len(workloads) == len(contexts) == 2
         and all(row["arguments"]["source"] == {"kind": "utf8", "text": workload_text} for row in workloads)
         and [row["arguments"]["workload"] for row in contexts]
         == [row["response"]["result"]["artifact"] for row in workloads],
         "workspace contexts did not consume the complete frozen workload")


@contextmanager
def disabled_host_workspace():
    """Make accidental host parsing/linking/compilation fail during this case."""
    def forbidden(*args, **kwargs):
        raise AssertionError("replaced host workspace implementation entered")
    class BlockImports:
        def find_spec(self, fullname, path=None, target=None):
            if fullname in HOST_PATHS:
                forbidden()
            return None
    blocker = BlockImports()
    with ExitStack() as stack:
        for name, attributes in HOST_PATHS.items():
            module = sys.modules.get(name)
            if module is not None:
                for attribute in attributes:
                    if hasattr(module, attribute):
                        stack.enter_context(patch.object(module, attribute, forbidden))
        sys.meta_path.insert(0, blocker)
        try:
            yield sorted(name + "." + attribute for name, attributes in HOST_PATHS.items() for attribute in attributes)
        finally:
            sys.meta_path.remove(blocker)


def compile_installed(*, runtime, source, installation, selected, manifest, output, capture_owned):
    """Run both builds and native refusals; return only the two native programs."""
    runtime, source, installation, output = map(Path, (runtime, source, installation, output))
    inputs, workload, input_pins = read_inputs(runtime, manifest)
    descriptor_raw, descriptor = read_file(installation / DESCRIPTOR, 16384, mode=0o400)
    executable_raw, executable = read_file(installation / EXECUTABLE, 4 << 20, mode=0o500)
    native_elf(executable_raw)
    need(content(executable) == content(selected["members"][EXECUTABLE]),
         "installed workspace differs from the complete admitted release member")
    _, package = read_file(selected["package"], 512 << 20, retain=False)
    need(package["sha256"] == selected["package_sha256"], "actual release package differs")
    sources = {name: read_file(source / name, 8 << 20)[1] for name in SOURCES}
    installed_descriptor(descriptor_raw, executable, package, sources)
    output.mkdir(mode=0o700)
    (output / DESCRIPTOR).write_bytes(descriptor_raw)
    binding = {"schema": "hepta.runtime.current-installed-workspace.v1", "fixture": input_pins,
        "descriptor": descriptor, "executable": executable, "package": package, "sources": sources,
        "native_core_stdout_only": True, "host_core_parser_or_linker_used": False,
        "qualification_scope": "installed integration control; not unseen Agent or NDU comparative evidence"}
    records, programs = [], []
    with sealed_installed_executable(installation / EXECUTABLE, executable_raw, executable) as (
            entry, execution_image, recheck):
        binding["execution_image"] = execution_image
        binding_path = output / "input-binding.json"
        binding_path.write_text(json.dumps(binding, sort_keys=True, indent=2) + "\n")
        binding_path.chmod(0o400)
        binding_record = read_file(binding_path, 1 << 20, mode=0o400)[1]
        # The installed inode stays held for identity checks. Only its exact,
        # fully sealed bytes are executable, until the original owner proves
        # ECHILD. Neither a pathname reopen nor a later digest can choose code.
        for name, expected_exit in CASES:
            label = "workspace-" + name
            trace = output / (label + ".trace")
            command = compiler_command(trace, entry)
            image_before = recheck()
            row = capture_compiler(capture_owned, command, output, label, inputs[name], expected_exit)
            image_after = recheck()
            stdout, stdout_pin = read_file(output / (label + ".stdout"), WIRE_LIMIT)
            stderr, stderr_pin = read_file(output / (label + ".stderr"), 1 << 20)
            need(row.get("stdin") == pin(inputs[name])
                 and row.get("stdout") == content(stdout_pin) and row.get("stderr") == content(stderr_pin)
                 and (bool(stdout) if expected_exit == 0 else stdout == b"") and stderr == b"",
                 "original native compiler output differs from its frozen case")
            trace_raw, trace_pin = read_file(trace, 1 << 20)
            execution = native_trace(trace_raw, entry)
            stdin_raw, stdin_pin = read_file(output / (label + ".stdin"), WIRE_LIMIT)
            owner_raw, owner_pin = read_file(output / (label + ".command.json"), 1 << 20)
            need(stdin_raw == inputs[name] and exact(document(owner_raw)) == exact(row),
                 "original owner capture differs from its retained invocation")
            text = stdout.decode("utf-8")
            need(text.encode("utf-8") == stdout, "native Core text does not round-trip exactly")
            if expected_exit == 0:
                programs.append(text)
            records.append({"name": name, "command": row, "stdout": stdout_pin, "stderr": stderr_pin,
                            "trace": trace_pin, "execution": execution, "stdin": stdin_pin,
                            "owner_record": owner_pin, "image_before": image_before, "image_after": image_after})
    for captured in (descriptor, executable, package, *sources.values(), *input_pins.values()):
        need(read_file(captured["path"], max(1, captured["bytes"]), retain=False)[1] == captured,
             "original workspace input changed before publication")
    return {"baseline_program": programs[0], "candidate_program": programs[1], "workload": workload}, {
        **binding, "binding_record": binding_record, "commands": records}


def require_completed(parent, frozen):
    """Require the appended case's actual bytes and every original request key."""
    checks = parent.get("checks", {})
    need(checks.get("installed_workspace_original_eleven_tools_adopt_and_rollback") is True
         and checks.get("installed_workspace_restart_all_original_keys_without_new_job") is True
         and checks.get("installed_workspace_original_native_refusals") is True,
         "requested workspace campaign is incomplete")
    build = parent.get("workspace_build", {})
    need(build.get("schema") == "hepta.runtime.current-installed-workspace.v1"
         and exact(build.get("fixture")) == exact(frozen)
         and build.get("native_core_stdout_only") is True and build.get("host_core_parser_or_linker_used") is False
         and build.get("disabled_host_paths") == sorted(name + "." + item
             for name, attributes in HOST_PATHS.items() for item in attributes),
         "workspace compiler/source selection differs from this complete request")
    require_execution_image(build.get("execution_image"), build["executable"])
    binding_record = build.get("binding_record")
    need(type(binding_record) is dict, "original sealed input binding is missing")
    binding_raw, binding_actual = read_file(binding_record["path"], 1 << 20, mode=0o400)
    need(exact(binding_actual) == exact(binding_record), "original sealed input binding changed")
    binding_keys = ("schema", "fixture", "descriptor", "executable", "package", "sources",
                    "native_core_stdout_only", "host_core_parser_or_linker_used",
                    "qualification_scope", "execution_image")
    need(exact(document(binding_raw)) == exact({key: build[key] for key in binding_keys}),
         "sealed execution metadata differs from its original input binding")
    selected = parent["distribution_inputs"][0]
    need(build["package"]["sha256"] == selected["package_sha256"]
         and content(build["executable"]) == content(selected["members"][EXECUTABLE])
         and set(build["sources"]) == set(SOURCES), "workspace used another package or source domain")
    for captured in (build["descriptor"], build["executable"], build["package"], *build["sources"].values(), *frozen.values()):
        actual = read_file(captured["path"], max(1, captured["bytes"]), retain=False)[1]
        need(exact(actual) == exact(captured), "workspace terminal identity changed")
    descriptor_raw = read_file(build["descriptor"]["path"], 16384, mode=0o400)[0]
    installed_descriptor(descriptor_raw, build["executable"], build["package"], build["sources"])
    records = build.get("commands")
    need(type(records) is list and [row["name"] for row in records] == [name for name, _ in CASES],
         "workspace native invocation inventory differs")
    texts = []
    for row, (_, expected_exit) in zip(records, CASES):
        command = row["command"]
        need(exact(row.get("image_before")) == exact(build["execution_image"])
             and exact(row.get("image_after")) == exact(build["execution_image"])
             and row["execution"]["native_entry"] == build["execution_image"]["entry"],
             "native invocation lacks the same sealed descriptor before and after owner closure")
        need(command["argv"] == compiler_command(row["trace"]["path"], row["execution"]["native_entry"])
             and type(command.get("timeout_seconds")) is int and command["timeout_seconds"] == 20
             and type(command.get("exit_code")) is int and command["exit_code"] == expected_exit
             and command.get("timed_out") is False and command.get("output_finalized") is True
             and command.get("automatic_retry") is False,
             "workspace native process did not close under the original limits")
        need(command.get("owner", {}).get("owned_tree_empty") is True
             and command["owner"].get("closure_proof") == "waitpid_echild"
             and type(command.get("owner_exit_code")) is int and command["owner_exit_code"] == 0
             and not command["owner"].get("descendants_after_leader_exit")
             and not command["owner"].get("cancelled"),
             "workspace original local owner has not closed")
        input_name = "tests/fixtures/hia_current_native_workspace/" + row["name"] + ".json"
        need(command.get("stdin") == content(frozen[input_name]), "workspace native stdin differs")
        streams = {}
        for stream, maximum in (("stdout", WIRE_LIMIT), ("stderr", 1 << 20), ("trace", 1 << 20),
                                ("stdin", WIRE_LIMIT), ("owner_record", 1 << 20)):
            raw, observed = read_file(row[stream]["path"], maximum)
            need(exact(observed) == exact(row[stream]), "workspace native stream changed")
            if stream in ("stdin", "stdout", "stderr"):
                need(content(observed) == command[stream], "workspace stream differs from original owner capture")
            streams[stream] = raw
        need(exact(document(streams["owner_record"])) == exact(command), "workspace original owner record changed")
        need((bool(streams["stdout"]) if expected_exit == 0 else streams["stdout"] == b"")
             and streams["stderr"] == b""
             and native_trace(streams["trace"], row["execution"]["native_entry"]) == row["execution"],
             "workspace original native output or execution trace differs")
        if expected_exit == 0:
            texts.append(streams["stdout"].decode("utf-8"))
    case = parent.get("workspace_scenario", {})
    calls = case.get("calls", [])
    need(type(calls) is list and {row["tool"] for row in calls} == TOOLS,
         "workspace did not use the complete original eleven tools")
    workload_path = "tests/fixtures/hia_current_native_workspace/workload.json"
    workload = document(read_file(frozen[workload_path]["path"], WIRE_LIMIT)[0])
    scenario_inputs(calls, texts, workload)
    scenario = case["scenario"]
    need(scenario["evaluation"]["outcome"] == "improved"
         and scenario["evaluation"]["planned_workload_complete"] is True
         and scenario["rollback"]["active_artifact"] == scenario["baseline_build"]["native_artifact"],
         "workspace original adopt/rollback scenario did not complete")
    original = [{"tool": row["tool"], "request_key": row["arguments"]["request_key"],
                 "response": pin(exact(row["response"]).encode())}
                for row in calls if "request_key" in row["arguments"]]
    replay = parent.get("workspace_restart_replay", {})
    need(original and replay.get("original_keyed_responses") == original
         and replay.get("jobs_before_and_after")
         == parent.get("restart_replay", {}).get("jobs_before_and_after")
         and replay.get("jobs_before_and_after"), "workspace recovery omitted an original key or changed jobs")
