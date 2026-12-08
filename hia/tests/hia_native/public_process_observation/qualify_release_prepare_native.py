#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run the complete original release/prepare gates on new mechanical carriers.

Production sources export distinct *_text APIs. The explicit test wrapper
adapts the old ctypes ABI to one private test anchor and the admitted metadata
image. Original case bodies, Rust sources, assertions and 20/10/15s limits are
unchanged. This qualifies these components, not the new public startup graph.
"""
import argparse
import ast
import ctypes
import importlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time
import tomllib
import traceback
from types import ModuleType

# -I excludes the script directory; only this explicit owned source directory
# is added. Its complete files are captured before any original helper loads.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_prepare_native_support import (
    TESTS, PREFIX, ORIGINAL_PINS, METADATA_PINS, STAGE_PINS,
    Guard, Build, pin, write, import_closure, check_loaded, component_sources,
    capture_construction, production, exact_projection,
)

PRODUCTION_PINS = {
    "controller_release_native_bridge.S": "7426ea4ad4c36b48a9a904b73a787fd73da152dd789a5ebd0049a070c2ff53e4",
    "controller_release_native_bridge.h": "530f8cf4a5a9f4f3b24b6e57a43a950cacbf5edb5594e523ecb816e38a7d922c",
    "observation_capture_native_bridge.S": "cc773617815277536381f9e4110fbd2e825749ce520b0d36bc5620461e006b73",
    "observation_capture_native_bridge.h": "f2e0c4f8b579ac111a46b966ca2ec4c4f827b041588bc53cc92c445405251aa3",
    "observation_capture_native_projection.py": "4ba7025d689c15aaa70b827c1d4e4cceaffb327cc190a1977969e2f003931915",
    "observation_prepare_native_bridge.S": "dc506e5efa443b73f9142d9b038a3a31c8fa3d8d72f0db817022f5e2a767a8cb",
    "observation_prepare_native_bridge.h": "56884e10712f70b8a7d5070fa7807bf4ca5f15405b1a41c374c67151c0147f4d",
}

def load(path, guard, name):
    raw = guard.capture(path); module = ModuleType(name); module.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module

def evidence_file(root, guard, name, data):
    path = root / name; path.write_bytes(data); guard.capture(path)
    return dict(path=str(path), **pin(data))

def preread(args, guard):
    assert sys.flags.isolated and sys.dont_write_bytecode
    assert os.sysconf("SC_PAGE_SIZE") == 4096 and struct.calcsize("P") == 8
    for name, value in os.environ.items():
        assert not (name.startswith(("CARGO_PROFILE_", "CARGO_TARGET_", "CARGO_BUILD_")) or
            name in ("RUSTC", "RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
                "CARGO_ENCODED_RUSTFLAGS", "RUSTC_BOOTSTRAP", "LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH")) or not value, name
    source_files = sorted(args.source.iterdir())
    assert all(p.is_file() and not p.is_symlink() for p in source_files)
    for path in source_files: guard.capture(path)
    assert Path(__file__).resolve() == args.source / "qualify_release_prepare_native.py"
    for name, expected in PRODUCTION_PINS.items():
        assert pin(guard.capture(args.source / name))["sha256"] == expected, name
    for name, expected in METADATA_PINS.items():
        assert pin(guard.capture(args.metadata_source / name))["sha256"] == expected, name
    closure = import_closure(args.runtime,
        [args.runtime / TESTS / name for name in ORIGINAL_PINS] +
        [args.runtime / TESTS / "qualify_observation_audit_worker.py"], guard)
    for path in component_sources(args).values(): guard.capture(path)
    for name in ("controller_startup_carrier.c", "controller_startup_bridge.S", "controller_role_file_bridge.S",
                 "controller_release_carrier.c", "observation_capture_bridge.S", "observation_prepare_carrier.c",
                 "borrowed_bytes_carrier.h"):
        guard.capture(args.runtime / PREFIX / name)
    for name in ("controller_startup", "controller_release", "observation_admission", "observation_prepare"):
        composition = args.runtime / PREFIX / "staged" / ("public_process_" + name + "_v1_composition.json")
        raw = guard.capture(composition); value = json.loads(raw)
        for field in ("runtime_references", "original_references"):
            for relative, expected in value.get(field, {}).items():
                data = guard.capture(args.runtime / relative)
                wanted = expected if isinstance(expected, str) else expected["sha256"]
                assert pin(data)["sha256"] == wanted, relative
    for name in ("Cargo.toml", "Cargo.lock", "src/mcp/hia_controller_release.rs", "src/mcp/hia_helper_process.rs",
                 "src/mcp/hia_contract.rs", "src/mcp/hia_tool_catalog.json", "src/mcp/runtime/native_jobs.rs",
                 "src/mcp/runtime/config.rs", "src/mcp/runtime/ssh.rs"):
        guard.capture(args.runtime / name)
    interpreter = Path(sys.executable).resolve(strict=True); guard.capture(interpreter)
    for root in [args.output, *args.output.parents, Path(os.environ.get("CARGO_HOME", str(Path.home()/".cargo")))]:
        directory = root if root.name == ".cargo" else root / ".cargo"
        for name in ("config", "config.toml"):
            path = directory / name
            if os.path.lexists(path):
                value = tomllib.loads(guard.capture(path).decode())
                assert not set(value) & {"profile", "target", "env"}, str(path)
                build = value.get("build", {})
                assert not set(build) & {"rustc", "rustc-wrapper", "rustc-workspace-wrapper", "rustflags", "target"}, str(path)
            else: guard.absent(path)
    guard.recheck()
    return dict(import_closure=closure, interpreter=dict(path=str(interpreter), version=sys.version,
        identity=pin(guard.files[interpreter])), source_files=[p.name for p in source_files])

def normal_construction(args, guard):
    builder = importlib.import_module("build_controller_startup")
    assert not os.path.lexists(args.build), str(args.build)
    argv = [str(args.runtime / TESTS / "build_controller_startup.py"), "--runtime", str(args.runtime),
        "--hepta", str(args.hepta), "--cold", str(args.cold), "--output", str(args.build), "--with-native-observers"]
    previous = sys.argv; sys.argv = argv
    try: builder.main()
    finally: sys.argv = previous
    receipt, authority, observers = capture_construction(args, guard)
    return dict(original_builder_executed_without_source_changes=True, argv=argv,
        component_count=len(receipt["components"]), native_observers=observers,
        compiler_admission=pin(guard.files[args.build / "COMPILER_ADMISSION.json"]),
        construction=pin(guard.files[args.build / "CONSTRUCTION.json"]))

class Commands:
    """Observe exact original commands and complete actual streams, without
    changing their argv, original check=True, timeouts, input or environment.
    Only inherited/discarded output is retained as independent test evidence.
    """
    def __init__(self, args, guard):
        self.args = args; self.guard = guard; self.rows = []; self.real = subprocess.run
        self.root = args.output / "command-evidence"; self.root.mkdir()
    def __call__(self, argv, *positional, **kw):
        assert not positional and not kw.get("shell")
        index = len(self.rows); row = dict(argv=list(map(str, argv)), cwd=str(kw.get("cwd", Path.cwd())),
            timeout=kw.get("timeout"), check=kw.get("check", False), env=kw.get("env"))
        self.rows.append(row)
        executable = Path(argv[0]) if "/" in str(argv[0]) else Path(shutil.which(str(argv[0])))
        executable = executable.resolve(strict=True); self.guard.capture(executable)
        row["executable"] = dict(path=str(executable), **pin(self.guard.files[executable]))
        if "input" in kw:
            body = kw["input"]; body = body.encode() if isinstance(body, str) else body
            row["stdin"] = evidence_file(self.root, self.guard, f"{index:03d}.stdin", body)
        old = dict(kw)
        if not kw.get("capture_output"):
            for name in ("stdout", "stderr"):
                if kw.get(name) in (None, subprocess.DEVNULL): kw[name] = subprocess.PIPE
        cargo = len(argv) > 2 and str(argv[0]) == "cargo" and argv[1] == "+1.95.0"
        if cargo:
            cwd = Path(kw["cwd"])
            self.guard.capture(cwd / "Cargo.toml")
            before = (cwd / "Cargo.lock").read_bytes()
            row["cargo_lock_before"] = evidence_file(self.root, self.guard, f"{index:03d}.Cargo.lock.before", before)
            for path in sorted((cwd / "src").rglob("*")):
                if path.is_file(): self.guard.capture(path)
        done = self.real(argv, **kw)
        row["returncode"] = done.returncode
        for name in ("stdout", "stderr"):
            data = getattr(done, name)
            target = old.get(name)
            if data is None and hasattr(target, "name"):
                target.flush(); data = Path(target.name).read_bytes()
            if data is None: data = b""
            if isinstance(data, str): data = data.encode()
            row[name] = evidence_file(self.root, self.guard, f"{index:03d}.{name}", data)
            if target is None and not old.get("capture_output") and data:
                getattr(sys, name).buffer.write(data); getattr(sys, name).flush()
        if cargo:
            self.guard.capture(cwd / "Cargo.lock")
            if argv[2] == "metadata":
                graph = json.loads(done.stdout)
                row["selected_graph"] = self.bind_graph(graph)
        if "-o" in argv:
            path = Path(argv[list(argv).index("-o") + 1]); self.guard.capture(path)
        return done
    def bind_graph(self, graph):
        roots = []
        for package in graph["packages"]:
            manifest = Path(package["manifest_path"]).resolve(strict=True)
            if package.get("source") is None:
                self.guard.capture(manifest); continue
            root = manifest.parent
            paths = sorted(p for p in root.rglob("*") if p.is_file())
            for path in paths:
                assert not path.is_symlink(), str(path)
                self.guard.capture(path)
            roots.append(dict(id=package["id"], manifest=str(manifest), files=len(paths)))
        return dict(resolve=graph["resolve"], packages=roots, all_selected_package_files_bound=True)

def rust_tools(args, guard, build):
    rustup = Path(shutil.which("rustup")).resolve(strict=True); guard.capture(rustup)
    rows = {}
    for name in ("cargo", "rustc"):
        raw = build.run("rustup-which-" + name, [rustup, "which", "--toolchain", "1.95.0", name])
        path = Path(raw.decode().strip()).resolve(strict=True); guard.capture(path)
        version = build.run(name + "-version", [path, "--version", "--verbose"])
        assert b"1.95.0" in version
        rows[name] = dict(path=str(path), identity=pin(guard.files[path]), version=version.decode())
    sysroot = Path(build.run("rust-sysroot", [rows["rustc"]["path"], "--print", "sysroot"]).decode().strip()).resolve(strict=True)
    host = next(line.split(": ", 1)[1] for line in rows["rustc"]["version"].splitlines() if line.startswith("host: "))
    for path in sorted((sysroot / "lib/rustlib" / host / "lib").iterdir()):
        if path.is_file(): guard.capture(path.resolve(strict=True))
    return dict(dispatcher=str(rustup), tools=rows, sysroot=str(sysroot), host=host, actual_standard_libraries_bound=True)

def execute_original(args, guard, metadata, commands):
    entry = "qualify_controller_release.py" if args.mode == "release" else "qualify_observation_prepare.py"
    path = args.runtime / TESTS / entry; raw = guard.capture(path); text = raw.decode()
    parsed = ast.parse(text); main = next(n for n in parsed.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    variable = "inputs" if args.mode == "release" else "files"
    assignment = next(n for n in main.body if isinstance(n, ast.Assign) and
        isinstance(n.targets[0], ast.Name) and n.targets[0].id == variable)
    old_inputs = ast.get_source_segment(text, assignment)
    old_carrier = next(ast.get_source_segment(text, n) for n in main.body if isinstance(n, ast.Assign) and
        isinstance(n.targets[0], ast.Name) and n.targets[0].id == "runner")
    changes = [(old_inputs, variable + "=_native_inputs(source)"),
        ("*map(str," + variable + ")", "*_native_cc_flags,*map(str," + variable + ")"),
        (old_carrier, old_carrier.replace("startup_carrier.Carrier", "_native_carrier"))]
    derived, proof = exact_projection(raw, changes)
    derived_path = args.output / ("adapted-" + entry); derived_path.write_text(derived); guard.capture(derived_path)
    evidence = args.output / "observations"; evidence.mkdir()
    startup_carrier = importlib.import_module("qualify_startup_carrier")
    captures = []; instances = []; oracle_rows = []; retained = {}

    def inputs(source):
        paths = [source / n for n in ("controller_startup_carrier.c", "controller_startup_bridge.S", "controller_role_file_bridge.S")]
        paths += [args.source / n for n in ("controller_release_native_bridge.S", "observation_capture_native_bridge.S",
            "observation_prepare_native_bridge.S", "release_prepare_native_test_exports.c")]
        paths += [args.metadata_source / n for n in ("statx_metadata_native_bridge.S", "statx_availability_native_bridge.S")]
        for p in paths: guard.capture(p)
        return paths

    def carrier(runtime, build, binary, receipt, catalog):
        guard.capture(binary)
        runner = startup_carrier.Carrier(runtime, build, binary, receipt, catalog)
        bind = runner.library.release_prepare_test_bind
        bind.argtypes = [ctypes.c_void_p, ctypes.c_uint64]; bind.restype = ctypes.c_int
        assert bind(metadata._address, int(args.fallback)) == 0
        state = runner.library.release_prepare_test_state
        state.argtypes = [ctypes.POINTER(ctypes.c_uint64)]; state.restype = ctypes.c_int
        initial = ctypes.c_uint64(); assert state(ctypes.byref(initial)) == 0
        assert initial.value == (2 if args.fallback else 0)
        instances.append((runner, state, initial.value))
        old_invoke, old_retire = runner.invoke, runner.retire
        def invoke(path, pin_value, cell, *rest, **kw):
            before = {p: p.read_bytes() for p in sorted(path.parent.iterdir()) if p.is_file()}
            result = old_invoke(path, pin_value, cell, *rest, **kw)
            assert before == {p: p.read_bytes() for p in before}
            owner = result[0]; index = len(captures); row = dict(manifest=str(path), expected_pin=pin_value, files={})
            for n, (p, data) in enumerate(before.items()):
                row["files"][p.name] = evidence_file(evidence, guard, f"install-{index:02d}-path-{n:02d}.bin", data)
            if owner is not None:
                leases = {}
                for ordinal in range(2, 20):
                    fd, held = struct.unpack("<2Q", owner.read(16, 512 + 80 * ordinal))
                    if held:
                        size = os.fstat(fd).st_size; data = os.pread(fd, size, 0); assert len(data) == size
                        leases[ordinal] = (fd, data)
                        row.setdefault("sealed_roles", {})[str(ordinal)] = evidence_file(evidence, guard,
                            f"install-{index:02d}-sealed-{ordinal:02d}.bin", data)
                retained[owner.address] = leases
            captures.append(row)
            return result
        def retire(owner, cell):
            for ordinal, (fd, data) in retained.pop(owner.address).items():
                assert os.fstat(fd).st_size == len(data) and os.pread(fd, len(data), 0) == data, ordinal
            return old_retire(owner, cell)
        runner.invoke = invoke; runner.retire = retire
        return runner

    namespace = dict(__name__="release_prepare_native_original_gate", __file__=str(path),
        _native_inputs=inputs, _native_carrier=carrier,
        _native_cc_flags=["-I", str(args.source), "-I", str(args.metadata_source), "-I", str(args.runtime / PREFIX)])
    exec(compile(derived, str(derived_path), "exec", dont_inherit=True), namespace)
    module = namespace if args.mode == "release" else namespace["release"].__dict__
    original_oracle = module["Oracle"]

    class Stream:
        def __init__(self, original, capture): self.original = original; self.capture = capture
        def write(self, data):
            count = self.original.write(data); self.capture.append(data[:count]); return count
        def readline(self, *a):
            data = self.original.readline(*a); self.capture.append(data); return data
        def __getattr__(self, name): return getattr(self.original, name)

    class Oracle(original_oracle):
        def __init__(self, binary, manifest=None, pin=None):
            guard.capture(binary)
            root = binary.parent.parent.parent
            for relative in ("Cargo.toml", "Cargo.lock", "src/main.rs", "src/hia_tool_catalog.json"):
                guard.capture(root / relative)
            self.observed_rows = []; self.evidence_index = len(oracle_rows); oracle_rows.append(self.observed_rows)
            super().__init__(binary, manifest, pin)
        def ask(self, row):
            incoming, outgoing = [], []
            old_in, old_out = self.process.stdin, self.process.stdout
            self.process.stdin, self.process.stdout = Stream(old_in, incoming), Stream(old_out, outgoing)
            try: result = super().ask(row)
            finally: self.process.stdin, self.process.stdout = old_in, old_out
            index = len(self.observed_rows); request, response = b"".join(incoming), b"".join(outgoing)
            assert request == json.dumps(row).encode() + b"\n" and json.loads(response) == result
            self.observed_rows.append(dict(
                request=evidence_file(evidence, guard, f"oracle-{self.evidence_index:02d}-{index:03d}.stdin", request),
                response=evidence_file(evidence, guard, f"oracle-{self.evidence_index:02d}-{index:03d}.stdout", response)))
            return result

    module["Oracle"] = Oracle
    gate = args.output / "gate"
    argv = [str(path), "--runtime", str(args.runtime), "--build", str(args.build), "--output", str(gate)]
    if args.mode == "prepare":
        argv += ["--physical-stage", str(args.physical_stage), "--fresh-observers", str(args.build / "native-observers")]
    previous_argv = sys.argv; sys.argv = argv; previous_run = subprocess.run; subprocess.run = commands
    try: namespace["main"]()
    finally:
        subprocess.run = previous_run; sys.argv = previous_argv; module["Oracle"] = original_oracle
    assert not retained and len(instances) == 1
    states = []
    for runner, state, initial in instances:
        final = ctypes.c_uint64(); assert state(ctypes.byref(final)) == 0
        assert final.value in (1, 2) and (not args.fallback or final.value == 2)
        states.append(dict(initial=initial, final=final.value, single_test_anchor=True,
            leaf_initialization_or_reset=False, installed_public_startup_anchor_qualified=False))
    original_report = json.loads(guard.capture(gate / "RESULT.json"))
    assert original_report["status"] == "PASS" and original_report["public_route_qualified"] is False
    if args.mode == "release":
        assert [row["version"] for row in original_report["cases"]] == [0, 1, 5, 6, 25, 26]
        last = original_report["cases"][-1]
        race = [r for r in last["cases"] if r.get("case") == "concurrent-first-capture"]
        assert len(race) == 1 and race[0]["callers"] == 12 and race[0]["actual_capture_chains"] == 1
    else:
        assert len(original_report["cases"]) == 26 and len(original_report["physical"]) == 4
        assert original_report["retained_hia_delivery"]["child_calls"] == 24
    return dict(projection=proof, argv=argv, original_report=original_report,
        original_report_identity=pin(guard.files[gate / "RESULT.json"]),
        installations=captures, actual_oracle_streams=oracle_rows, availability=states,
        original_startup_c_fixture_executed=True, actual_new_release_and_prepare_text_carriers=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("construct", "release", "prepare"), required=True)
    for name in ("runtime", "hepta", "cold", "audit-build", "build", "source", "metadata-source", "physical-stage", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--fallback", action="store_true")
    args = parser.parse_args()
    for name in ("runtime", "hepta", "cold", "audit_build", "source", "metadata_source", "physical_stage"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.build = args.build.absolute(); args.output = args.output.absolute(); args.output.mkdir()
    os.umask(0o077); started = time.monotonic(); guard = Guard(); compiler = None; images = {}
    report = dict(schema="hepta.runtime.release-prepare-native.v1", status="FAIL", mode=args.mode,
        forced_fallback=args.fallback, public_route_qualified=False, whole_release_qualified=False,
        new_installed_startup_graph_qualified=False)
    try:
        report["preread"] = preread(args, guard)
        sys.path.insert(0, str(args.runtime / TESTS)); sys.path.insert(0, str(args.runtime / "scripts"))
        for name, (size, expected) in STAGE_PINS.items():
            guard.capture(args.physical_stage / name, dict(bytes=size, sha256=expected))
        projection = load(args.source / "observation_capture_native_projection.py", guard, "release_capture_projection")
        derived, proof = projection.derive(guard.capture(args.runtime / PREFIX / "observation_capture_bridge.S"))
        assert guard.capture(args.source / "observation_capture_native_bridge.S") == derived
        report["capture_projection"] = proof
        if args.mode == "construct":
            report["construction"] = normal_construction(args, guard)
        else:
            # Freeze the new seventeen-image tuple before loading any of it.
            capture_construction(args, guard)
            support = load(args.runtime / TESTS / "finish_support.py", guard, "release_original_admission_support")
            compiler, audit, images, _ = support.admit_audit(args.runtime, args.hepta, args.cold,
                args.audit_build, args.output, guard)
            receipt, _, observers = capture_construction(args, guard, compiler)
            report["actual_metadata_component"] = audit["components"]["metadata"]
            report["seventeen_component_construction"] = pin(guard.files[args.build / "CONSTRUCTION.json"])
            build = Build(args.output, guard)
            for name, path in build.tools.items(): build.run(name + "-version", [path, "--version"])
            report["production"] = production(args, guard, build)
            report["rust_toolchain"] = rust_tools(args, guard, build)
            commands = Commands(args, guard)
            report["qualification"] = execute_original(args, guard, images["metadata"], commands)
            rows = build.rows + commands.rows
            write(args.output / "commands.json", rows); guard.capture(args.output / "commands.json")
            assert json.loads((args.output / "commands.json").read_bytes()) == rows
            report["commands"] = rows
            compiler._recheck()
        report["loaded_runtime_modules"] = check_loaded(args.runtime, guard)
        # Capture generated fixtures/reports only after their deliberate
        # replacement phases. Installed sealed inputs have independent copies.
        roots = [args.output] + ([args.build] if args.mode == "construct" else [])
        for root in roots:
            for path in sorted(root.rglob("*")):
                if path.is_file() and not path.is_symlink() and path.absolute() not in guard.files:
                    guard.capture(path)
        guard.recheck()
        report.update(status="PASS", elapsed_seconds=time.monotonic() - started,
            inputs=guard.identities(), absent_inputs=sorted(map(str, guard.missing)),
            complete_terminal_bytes_modes_and_absence_rechecked=True)
    except BaseException as error:
        report.update(error=dict(type=type(error).__name__, message=str(error), traceback=traceback.format_exc()),
            elapsed_seconds=time.monotonic() - started)
        raise
    finally:
        for image in images.values(): image.close()
        write(args.output / "RESULT.json", report)
    print(json.dumps(dict(status="PASS", mode=args.mode, fallback=args.fallback,
        elapsed_seconds=report["elapsed_seconds"], bound_inputs=len(guard.files), public_route=False)), flush=True)

if __name__ == "__main__": main()
