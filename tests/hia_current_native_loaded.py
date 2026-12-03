#!/usr/bin/env python3
"""Independently prove and execute MCP-selected bytes using one installed release.

This observer owns its own sealed mapping. It does not attest a previous Worker's
mapping, import the producer, or replace the bounded native evaluation campaign.
"""
from __future__ import annotations

import argparse
import base64
import csv
import ctypes
import _ctypes
import fcntl
from hashlib import sha256
import importlib.abc
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import time
import traceback
import zipfile

SCHEMA = "hepta.runtime.independent-loaded-consumer.v1"
RELEASE_SCHEMA = "hepta.runtime.independent-checker-release.v1"
REQUEST_SCHEMA = "hepta.runtime.independent-loaded-request.v1"
MAX_BYTES = 512 << 20
PRODUCERS = ("tools", "hepta.hia_program_native", "hepta.hia_machine",
             "hepta.hia_machine_x64", "hepta.hia_machine_elf", "hepta.hia_native_byte_abi",
             "hepta.hia_agent_service", "hepta.hia_agent_worker", "hepta.hia_native_differential")


def require(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def strict_json(raw):
    def fields(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "duplicate JSON field")
            value[key] = item
        return value
    def nonfinite(_value):
        raise ValueError("nonfinite JSON")
    return json.loads(raw, object_pairs_hook=fields, parse_constant=nonfinite)


def pin(raw):
    return {"sha256": sha256(raw).hexdigest(), "bytes": len(raw)}


class Capture(dict):
    def __init__(self):
        super().__init__()
        self.modes = {}


def ordinary(path, maximum=MAX_BYTES, *, single_link=True):
    path = Path(path)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and (not single_link or info.st_nlink == 1) and info.st_size <= maximum,
            "unsafe installed or input file: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_size", "st_mode", "st_nlink", "st_mtime_ns", "st_ctime_ns")
    require(len(raw) == info.st_size and all(getattr(info, key) == getattr(after, key) for key in fields),
            "file changed during capture: " + str(path))
    return raw, stat.S_IMODE(info.st_mode)


def file_pin(value, capture, *, single_link=True):
    require(type(value) is dict and type(value.get("path")) is str
            and Path(value["path"]).is_absolute(), "release member requires an absolute path")
    path = Path(value["path"])
    require(path.resolve(strict=True) == path, "release member traverses a symlink")
    raw, mode = ordinary(path, single_link=single_link)
    require(pin(raw) == {key: value[key] for key in ("sha256", "bytes")}
            and type(value.get("mode")) is int and mode == value["mode"],
            "release member changed: " + str(path))
    require(path not in capture or capture[path] == raw, "release member was rebound")
    capture[path] = raw
    if isinstance(capture, Capture):
        capture.modes[path] = mode
    return raw


def unchanged(capture):
    for path, raw in capture.items():
        current, mode = ordinary(path, single_link=False)
        require(current == raw and (not isinstance(capture, Capture) or capture.modes.get(path, mode) == mode),
                "captured release or input bytes/mode changed: " + str(path))


def release_binding(release, expected):
    require(release.get("schema") == RELEASE_SCHEMA and release.get("source") == expected["source"],
            "checker release belongs to another source")
    for field, expected_field in (("compiler", "compiler_sha256"), ("cold_report", "cold_report_sha256")):
        require(release.get(field, {}).get("sha256") == expected[expected_field],
                "checker release changed the original " + field)
    require(release.get("native_package", {}).get("store", {}).get("sha256") ==
            expected["native_package_sha256"]
            and release["native_package"].get("wheel", {}).get("sha256") == expected["native_wheel_sha256"],
            "checker and MCP used different native packages")
    native_root = release["native_package"].get("installation_root")
    require(type(native_root) is str and Path(native_root).is_absolute()
            and native_root == expected["native_installation_root"],
            "checker release does not name the original accepted native installation")
    solver = release.get("solver", {})
    require(solver.get("distribution") == "z3-solver" and solver.get("version") == "4.15.4.0"
            and type(solver.get("libraries")) is list and bool(solver["libraries"]),
            "release lacks its pinned solver and actual DSO inventory")
    companion = release.get("reference_companion", {})
    require(type(companion.get("site_packages")) is list and len(companion["site_packages"]) == 1
            and type(companion.get("installed_files")) is list and bool(companion["installed_files"])
            and type(companion.get("installed_records")) is list and bool(companion["installed_records"]),
            "release lacks its complete independent checker installation")
    root = Path(companion["installation_root"])
    site = Path(companion["site_packages"][0])
    require(root.is_absolute() and site.is_absolute() and site.is_relative_to(root),
            "checker site-packages is outside its installation")
    return root, site


def wheel_files(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        rows = archive.infolist()
        names = [row.filename for row in rows]
        require(len(names) == len(set(names)) and sum(row.file_size for row in rows) <= MAX_BYTES,
                "duplicate or oversized wheel inventory")
        for row in rows:
            name = PurePosixPath(row.filename)
            require(not name.is_absolute() and all(part not in ("", ".", "..") for part in name.parts)
                    and str(name) == row.filename.rstrip("/") and "\\" not in row.filename
                    and not stat.S_ISLNK(row.external_attr >> 16), "unsafe wheel member")
            if row.is_dir() or stat.S_ISDIR(row.external_attr >> 16):
                require(row.file_size == 0 and any(name.startswith(row.filename.rstrip("/") + "/")
                        for name in names if name != row.filename), "unclaimed wheel directory")
        files = {row.filename: archive.read(row) for row in rows
                 if not (row.is_dir() or stat.S_ISDIR(row.external_attr >> 16))}
    records = [name for name in files if name.endswith(".dist-info/RECORD")]
    require(len(records) == 1, "wheel lacks one complete RECORD")
    rows = list(csv.reader(io.StringIO(files[records[0]].decode("utf-8"))))
    require(all(len(row) == 3 for row in rows) and len(rows) == len(files)
            and len({row[0] for row in rows}) == len(rows) and {row[0] for row in rows} == set(files),
            "wheel RECORD is not the exact complete inventory")
    for name, digest, size in rows:
        if name == records[0]:
            require(digest == size == "", "wheel RECORD cannot self-hash")
        else:
            expected = "sha256=" + base64.urlsafe_b64encode(sha256(files[name]).digest()).rstrip(b"=").decode()
            require(digest == expected and size == str(len(files[name])), "wheel RECORD byte binding differs")
    return files


def installed_wheel(files, root, site, capture):
    for name, raw in files.items():
        parts = PurePosixPath(name).parts
        if len(parts) >= 3 and parts[0].endswith(".data"):
            kind = parts[1]
            require(kind in ("scripts", "purelib", "platlib", "data"), "unsupported wheel spread")
            target = root / "bin" if kind == "scripts" else root if kind == "data" else site
            path = target.joinpath(*parts[2:])
        else:
            path = site / name
        require(path in capture, "installed wheel member omitted from complete custody: " + name)
        if not name.endswith(".dist-info/RECORD"):
            require(capture[path] == raw, "installed wheel payload differs after spread: " + name)


def installed_record(path, site, root, capture):
    rows = list(csv.reader(io.StringIO(capture[path].decode("utf-8"))))
    names = set()
    for row in rows:
        require(len(row) == 3, "malformed installed RECORD")
        name, digest, size = row
        target = (site / name).resolve(strict=True)
        require(target.is_relative_to(root) and target in capture and target not in names,
                "installed RECORD escaped or duplicated its complete inventory")
        names.add(target)
        if not digest and not size:
            require(target == path or target.suffix == ".pyc", "unhashed installed executable payload")
        else:
            expected = "sha256=" + base64.urlsafe_b64encode(sha256(capture[target]).digest()).rstrip(b"=").decode()
            require(digest == expected and size == str(len(capture[target])), "installed RECORD differs")
    return names


def installed_record_inventory(reference, solver, records, entries, site, root, capture):
    expected = {site / name for files in (reference, solver) for name in files
                if name.endswith(".dist-info/RECORD")}
    declared = {Path(row["path"]) for row in records}
    require(len(expected) == 2 and len(records) == 2 and declared == expected,
            "installed RECORD selection differs from the two original wheels")
    owned = set()
    for path in sorted(expected):
        owned.update(installed_record(path, site, root, capture))
    require(owned == {Path(row["path"]) for row in entries},
            "installed file custody is not the complete union of both RECORDs")


def installed_package(files, package, site, capture):
    selected = {name: raw for name, raw in files.items() if name.startswith(package + "/")}
    require(selected and package + "/__init__.py" in selected, "wheel omitted its Python package")
    physical = {path.relative_to(site).as_posix() for path in (site / package).rglob("*")
                if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"}
    require(physical == set(selected), "installed package inventory differs from its wheel")
    for name, expected in selected.items():
        path = site / name
        require(path in capture and capture[path] == expected, "installed package byte absent from wheel custody")
    return selected


def admit_release(release, expected, capture):
    root, site = release_binding(release, expected)
    require(root.resolve(strict=True) == root and site.resolve(strict=True) == site,
            "checker installation path changed")
    for field in ("compiler", "cold_report"):
        file_pin(release[field], capture)
    file_pin(release["native_package"]["store"], capture, single_link=False)
    file_pin(release["native_package"]["wheel"], capture)
    companion = release["reference_companion"]
    python = Path(companion["python"])
    require(python.is_absolute() and python.is_relative_to(root)
            and python.resolve(strict=True) == Path(companion["python_binary"]["path"]),
            "checker interpreter is not the selected installed environment")
    file_pin(companion["python_binary"], capture)
    require(Path(sys.executable).absolute() == python, "consumer started under another interpreter")
    entries = companion["installed_files"]
    require(len({row["path"] for row in entries}) == len(entries), "duplicate installed file custody")
    for row in entries:
        require(Path(row["path"]).is_relative_to(root), "checker member escaped its installation root")
        file_pin(row, capture)
    for row in companion["installed_records"]:
        require(Path(row["path"]) in capture and Path(row["path"]).name == "RECORD",
                "installed RECORD was omitted from complete custody")
        file_pin(row, capture)
    reference = wheel_files(file_pin(companion["wheel"], capture))
    solver = wheel_files(file_pin(release["solver"]["wheel"], capture))
    installed_wheel(reference, root, site, capture)
    installed_wheel(solver, root, site, capture)
    installed_record_inventory(reference, solver, companion["installed_records"], entries, site, root, capture)
    packages = {**installed_package(reference, "hepta", site, capture),
                **installed_package(solver, "z3", site, capture)}
    provenances = [raw for name, raw in reference.items()
                   if name.endswith("/native/default/full_cost/provenance.json")]
    require(len(provenances) == 1, "reference wheel lacks one actual native provenance")
    provenance = strict_json(provenances[0])
    require(provenance.get("compiler_sha256") == expected["compiler_sha256"]
            and provenance.get("cold_report_sha256") == expected["cold_report_sha256"]
            and provenance.get("source_manifest") == expected["source_manifest"]
            and provenance.get("runtime_source_transformations") == {},
            "companion proof components belong to another cold/source/compiler")
    source_python = expected["source_python"]
    for name, raw in packages.items():
        if name.startswith("hepta/") and name.endswith(".py"):
            require(source_python.get(name) == sha256(raw).hexdigest(),
                    "installed checker Python differs from selected source: " + name)
    proof = release["proof_bundle"]
    require(Path(proof["path"]) in capture, "proof bundle is outside complete installed custody")
    file_pin(proof, capture)
    owners = proof.get("owners")
    require(type(owners) is list and len(owners) >= 2
            and len({row["selector"] for row in owners}) == len(owners),
            "installed native proof owner inventory is incomplete")
    for owner in owners:
        for field in ("manifest", "image", "source"):
            require(Path(owner[field]["path"]) in capture, "proof owner escaped installed wheel custody")
            file_pin(owner[field], capture)
    for library in release["solver"]["libraries"]:
        path = Path(library["path"])
        require(path in capture and path.is_relative_to(site / "z3"),
                "solver DSO is not inside the wheel-verified installation")
        file_pin(library, capture)
    return site, packages


class CapturedPackages(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Compile admitted source buffers; -B alone would still read stale pyc."""
    def __init__(self, site, files):
        self.site, self.files = site, files

    def find_spec(self, fullname, path=None, target=None):
        require(not any(fullname == name or fullname.startswith(name + ".") for name in PRODUCERS),
                "independent consumer forbids producer import: " + fullname)
        if fullname.split(".")[0] not in ("hepta", "z3"):
            return None
        relative = fullname.replace(".", "/")
        package = relative + "/__init__.py"
        name = package if package in self.files else relative + ".py"
        require(name in self.files, "unadmitted checker import: " + fullname)
        return importlib.util.spec_from_file_location(fullname, self.site / name, loader=self,
            submodule_search_locations=[str((self.site / name).parent)] if name == package else None)

    def create_module(self, spec):
        return None

    def get_source(self, fullname):
        relative = fullname.replace(".", "/")
        name = relative + "/__init__.py" if relative + "/__init__.py" in self.files else relative + ".py"
        return self.files[name].decode("utf-8")

    def get_data(self, path):
        return self.files[Path(path).relative_to(self.site).as_posix()]

    def get_resource_reader(self, fullname):
        # Resource bytes stay under the wheel-verified read-only install mount.
        root = self.site / fullname.replace(".", "/")
        class Reader:
            def files(self):
                return root
            def open_resource(self, resource):
                return (root / resource).open("rb")
            def resource_path(self, resource):
                return str(root / resource)
            def is_resource(self, resource):
                return (root / resource).is_file()
            def contents(self):
                return (path.name for path in root.iterdir())
        return Reader()

    def exec_module(self, module):
        name = Path(module.__file__).relative_to(self.site).as_posix()
        exec(compile(self.files[name], module.__file__, "exec", dont_inherit=True), module.__dict__)


def closed_workload(workload):
    expected = [{"function": "transform", "arguments": [x],
                 "expected": {"status": "returned", "values": [(x + 17) & 255]}}
                for x in range(256)]
    require(type(workload) is dict and workload.get("schema") == "hepta.hia.agent.workload.v1"
            and type(workload.get("warmup_iterations")) is int and workload["warmup_iterations"] == 0
            and type(workload.get("repetitions")) is int and workload["repetitions"] == 1
            and encoded(workload.get("cases")) == encoded(expected),
            "independent consumer requires the complete original 256-case task")
    return expected


def machine_subject(request, checked, core, obj, final):
    require(request.get("phase") in ("candidate_after_restart", "baseline_after_rollback")
            and request.get("actor") == "independent_installed_consumer"
            and request.get("worker_live_mapping_proved") is False,
            "loaded evidence has an unsupported actor or lifecycle scope")
    selection = request["selection"]
    operation = "hia_adopt" if request["phase"] == "candidate_after_restart" else "hia_rollback"
    require(selection.get("operation") == operation
            and selection.get("response", {}).get("active_artifact") == request["native_artifact"],
            "consumer did not select its actual MCP active_artifact")
    require(pin(core)["sha256"] == request["candidate"]["sha256"]
            and pin(final)["sha256"] == request["native_artifact"]["sha256"],
            "MCP-selected Core or final image bytes differ")
    build = request["build"]
    require(build.get("schema") == "hepta.hia.agent.build.v1"
            and build.get("candidate") == request["candidate"]
            and build.get("context") == request["context"]
            and build.get("native_artifact") == request["native_artifact"]
            and build.get("core_sha256") == checked.sha256
            and build.get("output_kind") == "shared"
            and build.get("foreign_buffer_exports") == []
            and build.get("object_sha256") == pin(obj)["sha256"]
            and build.get("object_artifact") == request["object_artifact"]
            and request["object_artifact"]["sha256"] == pin(obj)["sha256"],
            "MCP build receipt is not the exact source/object/final triple")
    native = build.get("native_build", {})
    require(native.get("core_sha256") == checked.sha256
            and native.get("object_sha256") == pin(obj)["sha256"]
            and native.get("artifact_sha256") == pin(final)["sha256"],
            "native build metadata selected different actual bytes")
    functions = checked.as_dict()["functions"]
    require(len(functions) == 1 and functions[0]["name"] == "transform"
            and len(functions[0]["params"]) == 1 and functions[0]["params"][0].get("type") == "u8"
            and functions[0]["returns"] == ["u8"] and functions[0]["effects"] == [],
            "unreviewed independent execution ABI")


def semantic_result(validation, checked, obj, final):
    subject = validation.get("subject", {})
    require(validation.get("ok") is True and validation.get("complete") is True
            and validation.get("status") == "smt_validated"
            and validation.get("validation_mode") == "independent_supplied_bytes"
            and validation.get("checker", {}).get("producer_reemission_used") is False
            and subject.get("core_sha256") == checked.sha256
            and subject.get("object_sha256") == pin(obj)["sha256"]
            and subject.get("final_image_sha256") == pin(final)["sha256"]
            and subject.get("entry_symbol") == "transform"
            and subject.get("foreign_buffer_exports") == [],
            "fresh independent proof did not validate the complete supplied triple")


def sealed_image(raw):
    fd = os.memfd_create("hia-independent-consumer", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        remaining = memoryview(raw)
        while remaining:
            count = os.write(fd, remaining)
            require(count > 0, "sealed image write made no progress")
            remaining = remaining[count:]
        seals = 1 | 2 | 4 | 8
        fcntl.fcntl(fd, getattr(fcntl, "F_ADD_SEALS", 1033), seals)
        require(fcntl.fcntl(fd, getattr(fcntl, "F_GET_SEALS", 1034)) & seals == seals
                and os.fstat(fd).st_size == len(raw) and os.pread(fd, len(raw) + 1, 0) == raw,
                "sealed file byte readback differs")
        return fd
    except BaseException:
        os.close(fd)
        raise


def observe_loaded(obj, final, validation, cases, bind):
    fd, library = sealed_image(final), None
    try:
        library = ctypes.CDLL("/proc/self/fd/" + str(fd), mode=os.RTLD_LOCAL | os.RTLD_NOW)
        function = library.transform
        function.argtypes, function.restype = [ctypes.c_uint8], ctypes.c_uint8
        before = bind(obj, final, "transform", fd, function)
        require(before.get("exact_sealed_file_bytes_observed") is True
                and before.get("exact_live_executable_bytes_observed") is True
                and before.get("image_binding") == validation["image_binding"],
                "semantic proof and actual RX mapping differ")
        observations = []
        for case in cases:
            value = function(*case["arguments"])
            require(value == case["expected"]["values"][0], "actual native result differs")
            observations.append({"arguments": case["arguments"], "values": [value]})
        after = bind(obj, final, "transform", fd, function)
        require(before == after, "actual mapping changed during the complete workload")
        return {"loaded_before": before, "loaded_after": after, "native_calls": len(observations),
                "observations": observations, "resources_closed": True}
    finally:
        try:
            if library is not None:
                _ctypes.dlclose(library._handle)
        finally:
            os.close(fd)


def state_bytes(root):
    directory = Path(root) / "store"
    require(directory.is_dir() and not directory.is_symlink(), "native Store namespace is absent")
    observed, size = {}, 0
    for path in sorted(directory.rglob("*")):
        require(not path.is_symlink(), "native Store namespace contains a symbolic link")
        if path.is_file():
            raw, mode = ordinary(path)
            size += len(raw)
            require(size <= MAX_BYTES, "native Store observation exceeds its bounded namespace")
            observed[path.relative_to(directory).as_posix()] = {**pin(raw), "mode": mode}
    require({"namespace.bin", "wal.lock", "wal.data"} <= set(observed),
            "native Store observation lacks its actual namespace and journal")
    return observed


def slot_snapshot(request):
    """Read the actual native Store under one rolled-back read transaction."""
    value = request["slot_store"]
    require(value.get("read_only_observer") is True, "slot observation must be read-only")
    require(value.get("release") == request["expected"]["native_installation_root"],
            "slot observer selected another native installation")
    from hepta.hia_agent_store_native import NativeStoreConnection
    roles = value["roles"]
    before = state_bytes(value["state_root"])
    connection = NativeStoreConnection(value["state_root"], value["release"],
        roles["hia-agent-store"]["sha256"], roles["hia-artifact"]["sha256"],
        roles["hia-agent-artifact-capture"]["sha256"])
    try:
        connection.begin_immediate()
        row = connection.slot_lookup(request["selection"]["response"]["target_slot"])
        require(row is not None, "selected current slot is absent after restart")
        version = connection.version_lookup(row["name"], row["generation"])
        require(version is not None, "current slot generation has no actual artifact")
        active = strict_json(version["artifact"])
        snapshot = {"target_slot": row["name"], "context_id": row["context_id"],
                    "current": {"generation": row["generation"], "epoch": row["epoch"]},
                    "active_artifact": active, "in_flight_leases": connection.slot_lease_count(row["name"]),
                    "snapshot_is_adoption_authority": False}
        selected = request["selection"]["response"]
        require(snapshot["current"] == selected["current"]
                and snapshot["active_artifact"] == selected["active_artifact"] == request["native_artifact"]
                and snapshot["context_id"] == request["context"]["id"],
                "actual current native slot differs from the MCP-selected generation/artifact")
    finally:
        try:
            if connection.in_transaction:
                connection.rollback()
        finally:
            connection.close()
    require(state_bytes(value["state_root"]) == before, "read-only native slot observer changed stored bytes")
    snapshot["read_transaction_rolled_back"] = True
    snapshot["store_bytes_unchanged"] = True
    return snapshot


def solver_observation(release):
    import z3
    require(tuple(z3.get_version()) == (4, 15, 4, 0), "loaded solver version differs from pinned wheel")
    expected = {row["path"]: row for row in release["solver"]["libraries"]}
    loaded = {line.split()[-1] for line in Path("/proc/self/maps").read_text().splitlines()
              if len(line.split()) >= 6 and "libz3" in line.split()[-1].lower()}
    require(loaded and loaded <= set(expected), "actual solver mapping escaped pinned installed DSO")
    for path in loaded:
        require(pin(ordinary(path)[0]) == {key: expected[path][key] for key in ("sha256", "bytes")},
                "actual loaded solver library bytes differ from wheel RECORD")
    return {"version": list(z3.get_version()), "full_version": z3.get_full_version(),
            "mapped_libraries": sorted(loaded), "wheel": release["solver"]["wheel"]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("request", "release", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("request-sha256", "release-sha256"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize,
            "independent installed consumer requires Python -I -S -B")
    require(sys.platform == "linux" and os.uname().machine == "x86_64",
            "independent loaded consumer requires Linux x86-64")
    require(not any(name.startswith(("HEPTA_", "HIA_")) for name in os.environ),
            "ambient component selectors are forbidden")
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    report = {"schema": SCHEMA, "status": "HOLD", "actor": "independent_installed_consumer",
              "worker_live_mapping_proved": False, "second_model_turn": False}
    capture, started = Capture(), time.monotonic()
    try:
        request_raw, _ = ordinary(args.request, 16 << 20)
        release_raw, _ = ordinary(args.release, 16 << 20)
        require(pin(request_raw)["sha256"] == args.request_sha256
                and pin(release_raw)["sha256"] == args.release_sha256, "observer input pin differs")
        capture[args.request], capture[args.release] = request_raw, release_raw
        request, release = strict_json(request_raw), strict_json(release_raw)
        require(request.get("schema") == REQUEST_SCHEMA, "unsupported independent request")
        report.update(request=pin(request_raw), release=pin(release_raw), phase=request["phase"])
        require(all(not Path(path).exists() for path in request["expected"]["forbidden_source_files"]),
                "source checkout is visible to the independent installed consumer")
        routes = Path("/proc/net/route").read_text().splitlines()
        require(len(routes) <= 1, "independent consumer has a network route")
        report["isolation"] = {"source_checkout_files_visible": False, "network_route_present": False,
                               "python_no_site": True, "host_stdlib_is_trusted": True}
        site, packages = admit_release(release, request["expected"], capture)
        require(not any(name.split(".")[0] in ("hepta", "z3") for name in sys.modules),
                "checker or solver was imported before release admission")
        loader = CapturedPackages(site, packages)
        sys.meta_path.insert(0, loader)
        # Only captured hepta/z3 modules can be imported; other dependencies stay in stdlib.
        from hepta.hia_default_native import default_safe_core_pair
        pair = default_safe_core_pair()
        require(len(pair) == 2 and all(part is not None for part in pair)
                and getattr(pair[1], "_default_elf_binder", None) is not None,
                "installed wheel omitted native decoder, CNF solver, or ELF binder")
        for part in pair:
            part._default_package_binding.check_files()
        report["solver"] = solver_observation(release)
        report["installed_proof_bundle"] = release["proof_bundle"]
        if request["phase"] != "admission":
            from hepta.hia_program import verify_program
            from hepta.hia_safe_core import validate_safe_core_artifact
            from hepta.hia_safe_core_loaded import bind_loaded_safe_core_artifact
            data = {name: file_pin(request["files"][name], capture)
                    for name in ("core", "object", "final", "build_receipt")}
            require(pin(data["build_receipt"])["sha256"] == request["build_receipt"]["sha256"]
                    and strict_json(data["build_receipt"]) == request["build"],
                    "retained build receipt differs from its MCP bytes")
            report["slot_before"] = slot_snapshot(request)
            checked = verify_program(data["core"])
            machine_subject(request, checked, data["core"], data["object"], data["final"])
            cases = closed_workload(request["workload"])
            require(type(request.get("proof_timeout_ms")) is int
                    and 100 <= request["proof_timeout_ms"] <= 60000, "proof budget changed")
            validation = validate_safe_core_artifact(checked, data["object"], data["final"],
                timeout_ms=request["proof_timeout_ms"], query_directory=args.output / "queries")
            semantic_result(validation, checked, data["object"], data["final"])
            report["semantic_validation"] = validation
            report["execution"] = observe_loaded(data["object"], data["final"], validation, cases,
                                                 bind_loaded_safe_core_artifact)
            report["slot_after"] = slot_snapshot(request)
            require(report["slot_before"] == report["slot_after"],
                    "current slot changed across independent proof and actual execution")
            report["selection"] = request["selection"]
            report["triple"] = {name: pin(data[name]) for name in ("core", "object", "final")}
            report["context"] = request["context"]
            report["native_artifact"] = request["native_artifact"]
        unchanged(capture)
        report["imports"] = {name: str(getattr(module, "__file__", "")) for name, module in sys.modules.items()
                             if name.split(".")[0] in ("hepta", "z3")}
        report.update(status="PASS", producer_imported=False, captured_source_loader=True)
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    report["elapsed_seconds"] = time.monotonic() - started
    (args.output / "report.json").write_bytes(encoded(report) + b"\n")
    print(json.dumps({"status": report["status"], "report": str(args.output / "report.json")}))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
